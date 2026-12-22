// Corrélation Sigma « event_count » : compter les événements vus par une autre règle, par groupe (une IP),
// et se déclencher quand il y en a assez dans une fenêtre de temps. C'est ce qui voit une rafale.
// Utilisé par : regle.go (Analyser lit la corrélation, Charger la relie aux règles qu'elle compte).
//
// Le sous-ensemble pris en charge (spec Sigma v2.1, « correlation rules ») : type event_count ; rules, par
// id ; group-by ; timespan (30s, 1m, 2h, 1d) ; condition gte. Le reste est refusé au chargement.
// Différence avec la spec : elle permet une fenêtre fixe (de 12:00 à 12:01), qui rate une rafale à cheval
// sur deux minutes. Ici la fenêtre GLISSE : on regarde la minute qui précède chaque événement.
//
// Sécurité : un attaquant choisit combien d'IP il utilise. La mémoire a donc un plafond (maxGroupes groupes,
// maxSeuil heures par groupe), et chaque événement coûte le même temps quel que soit le nombre de groupes.
package regle

import (
	"container/list"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/PiotrGc/sonde/internal/evenement"
)

const (
	// maxGroupes : au plus 10 000 groupes (IP) suivis par corrélation, soit 11 Mio mesurés pour un seuil de 30.
	maxGroupes = 10_000
	// maxSeuil borne condition.gte : on garde autant d'heures par groupe que le seuil (24 octets chacune),
	// soit 270 Mio mesurés au pire (10 000 groupes au seuil maximal).
	maxSeuil = 1000
)

// correlationYAML est le bloc « correlation » d'une règle. Les autres clés de la spec (aliases, generate,
// field, et gt, lt, lte, eq, neq dans condition) sont refusées par KnownFields, comme toute clé inconnue.
type correlationYAML struct {
	Type      string   `yaml:"type"`
	Rules     []string `yaml:"rules"`
	GroupBy   []string `yaml:"group-by"`
	Timespan  string   `yaml:"timespan"`
	Condition struct {
		Gte int `yaml:"gte"`
	} `yaml:"condition"`
}

// correlation est une corrélation compilée, avec son état : les groupes en cours.
//   - groupes : clé du groupe → son élément dans ordre, pour le retrouver tout de suite.
//   - ordre   : les mêmes groupes, du plus récemment actif (devant) au moins récent (derrière). Le groupe à
//     oublier est donc toujours le dernier : pas besoin de parcourir la table (cache « LRU »).
//   - perdus  : groupes encore actifs mais oubliés parce que le plafond était atteint.
//
// Pas protégée contre les accès simultanés : une seule goroutine lit le journal.
type correlation struct {
	ids     []string // les règles à compter, telles qu'écrites ; relier les transforme en regles
	regles  []*Regle
	groupBy []string
	fenetre time.Duration
	seuil   int

	groupes map[cleGroupe]*list.Element // la valeur de chaque élément est un *groupe
	ordre   *list.List
	perdus  int
}

// cleGroupe est l'empreinte des valeurs de group-by. Une empreinte plutôt que les valeurs elles-mêmes : elle
// fait 32 octets même si le champ, écrit par l'attaquant (un user-agent…), en fait 60 000.
type cleGroupe [sha256.Size]byte

// groupe est le suivi d'une IP.
//   - heures : les dernières heures vues, dans l'ordre d'arrivée, jamais plus que le seuil.
//   - muet   : pas de nouvelle alerte avant cette heure (une rafale n'alerte qu'une fois par fenêtre).
type groupe struct {
	cle    cleGroupe
	heures []time.Time
	muet   time.Time
}

// reDuree : un nombre de 1 à 9999 sans zéro devant, puis l'unité en minuscule. « 90m » passe ; « 0m »,
// « 1M » et « 1h30m » non.
var reDuree = regexp.MustCompile(`^([1-9][0-9]{0,3})([smhd])$`)

// unites : la durée de chaque unité de la spec.
var unites = map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}

// compilerCorrelation vérifie le bloc correlation et prépare une corrélation vide. Les règles à compter ne
// sont pas encore connues (elles sont dans d'autres fichiers) : relier les branche ensuite.
func compilerCorrelation(y correlationYAML) (*correlation, error) {
	duree := reDuree.FindStringSubmatch(y.Timespan)
	switch {
	case y.Type != "event_count":
		return nil, fmt.Errorf("type %q : seul event_count est pris en charge", y.Type)
	case len(y.Rules) == 0:
		return nil, errors.New("rules manquant")
	case len(y.GroupBy) == 0 || slices.Contains(y.GroupBy, ""):
		return nil, errors.New("group-by manquant ou vide")
	case duree == nil:
		return nil, fmt.Errorf("timespan %q : attendu un nombre et une unité (30s, 1m, 2h, 1d)", y.Timespan)
	case y.Condition.Gte < 1 || y.Condition.Gte > maxSeuil:
		return nil, fmt.Errorf("condition : gte de 1 à %d attendu", maxSeuil)
	}
	nombre, err := strconv.Atoi(duree[1])
	if err != nil {
		return nil, err
	}
	return &correlation{ids: y.Rules, groupBy: y.GroupBy, fenetre: time.Duration(nombre) * unites[duree[2]],
		seuil: y.Condition.Gte, groupes: map[cleGroupe]*list.Element{}, ordre: list.New()}, nil
}

// relier branche chaque corrélation sur les règles qu'elle compte, et marque celles-ci (Comptee).
// À appeler une fois toutes les règles lues. Refuse un id inconnu et une corrélation qui en compte une autre.
func relier(regles []*Regle) error {
	for _, r := range regles {
		if r.correlation == nil {
			continue
		}
		for _, id := range r.correlation.ids {
			i := slices.IndexFunc(regles, func(b *Regle) bool { return b.ID == id && b.correlation == nil })
			if i < 0 {
				return fmt.Errorf("%s : rules : aucune règle simple avec l'id %q", r.Nom, id)
			}
			regles[i].Comptee = true
			r.correlation.regles = append(r.correlation.regles, regles[i])
		}
		r.Source = r.correlation.regles[0].Source
	}
	return nil
}

// compter ajoute l'événement à son groupe s'il correspond à une des règles comptées, et dit s'il déclenche
// l'alerte : le seuil est atteint dans la fenêtre, et ce groupe n'a pas déjà alerté pendant cette fenêtre.
// Le temps est celui du journal, pas l'horloge : relire un vieux fichier donne les mêmes alertes.
// shortcut: les heures sont prises dans l'ordre d'arrivée ; à trier si une source écrit avec des secondes de désordre.
func (c *correlation) compter(e evenement.Evenement) bool {
	if !slices.ContainsFunc(c.regles, func(r *Regle) bool { return r.Correspond(e) }) {
		return false
	}
	cle, ok := c.cle(e)
	if !ok {
		return false // un champ de group-by manque : l'événement n'appartient à aucun groupe
	}

	// Oublier les groupes sans activité depuis une fenêtre : ils ne peuvent plus compter. Ils sont tous au
	// bout de la liste. Abs : si l'horloge a reculé, les vieux groupes sont « dans le futur », périmés aussi.
	for vieux := c.ordre.Back(); vieux != nil; vieux = c.ordre.Back() {
		heures := vieux.Value.(*groupe).heures
		if e.Heure.Sub(heures[len(heures)-1]).Abs() < c.fenetre {
			break
		}
		c.oublier(vieux)
	}

	element, connu := c.groupes[cle]
	if !connu {
		if c.ordre.Len() >= maxGroupes {
			c.oublier(c.ordre.Back()) // plafond atteint : le moins récemment actif laisse sa place
			c.perdus++
		}
		element = c.ordre.PushFront(&groupe{cle: cle})
		c.groupes[cle] = element
	}
	c.ordre.MoveToFront(element)

	// Garder les « seuil » dernières heures suffit : si la plus ancienne est dans la fenêtre, toutes y sont.
	g := element.Value.(*groupe)
	g.heures = append(g.heures, e.Heure)
	if len(g.heures) > c.seuil {
		g.heures = slices.Delete(g.heures, 0, 1)
	}
	if len(g.heures) < c.seuil || e.Heure.Sub(g.heures[0]) >= c.fenetre || e.Heure.Before(g.muet) {
		return false
	}
	g.muet = e.Heure.Add(c.fenetre)
	return true
}

// cle rend l'empreinte des valeurs de group-by, ou false si l'une d'elles manque.
func (c *correlation) cle(e evenement.Evenement) (cleGroupe, bool) {
	valeurs := make([][]string, len(c.groupBy))
	for i, champ := range c.groupBy {
		brut, _ := e.Champ(champ)
		if valeurs[i] = enTextes(brut); len(valeurs[i]) == 0 {
			return cleGroupe{}, false
		}
	}
	// %q met chaque valeur entre guillemets : ("a b", "c") et ("a", "b c") ne donnent pas la même clé.
	return sha256.Sum256(fmt.Appendf(nil, "%q", valeurs)), true
}

// oublier retire un groupe de la liste et de la table.
func (c *correlation) oublier(element *list.Element) {
	delete(c.groupes, c.ordre.Remove(element).(*groupe).cle)
}
