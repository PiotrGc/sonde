// Paquet regle : charger des règles de détection au format Sigma (un sous-ensemble de la spec v2.1) et dire
// si un Evenement y correspond.
// Utilisé par : main.go (option -regles) et le test des journaux d'exemple (regles/tests/).
// Les rafales (corrélation) sont dans correlation.go. Ce qu'il ne fait pas : les alertes (V0.5).
// Tout ce qui sort du sous-ensemble est REFUSÉ au chargement, jamais ignoré en silence : une règle à moitié
// comprise ne détecterait pas ce qu'elle annonce, et personne ne le verrait.
package regle

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// Regle est une règle chargée et compilée, prête à tester des événements.
//   - Nom    : le nom du fichier sans extension ; il relie la règle à ses journaux de test (regles/tests/<Nom>/).
//   - Source : la source d'événements visée (logsource.product) : « caddy », « journald », « racine » ou « gardien ».
//   - Tags   : les tags ATT&CK, tels qu'écrits dans la règle (« attack.t1595.003 »).
//   - Comptee : une corrélation compte cette règle ; elle ne doit donc pas alerter seule (un 401 isolé n'est
//     rien, dix en une minute si). C'est ce que dit la spec quand « generate » est absent.
//
// Une règle a soit une condition (règle simple), soit une correlation (rafale), jamais les deux.
type Regle struct {
	Nom, Titre, ID, Niveau, Source string
	Tags                           []string
	Comptee                        bool
	condition                      condition
	correlation                    *correlation
}

// Correspond dit si l'événement déclenche la règle. Règle simple : bonne source, et condition vraie.
// Corrélation : cet événement complète une rafale. Elle garde un compte d'un appel à l'autre : lui passer
// chaque événement une seule fois, dans l'ordre du journal.
func (r *Regle) Correspond(e evenement.Evenement) bool {
	if r.correlation != nil {
		return r.correlation.compter(e)
	}
	return e.Source == r.Source && r.condition(e)
}

// GroupesPerdus rend le nombre de groupes (IP) qu'une corrélation a oubliés alors qu'ils étaient encore
// actifs, faute de place : au-dessus de 0, des rafales ont pu passer inaperçues. Toujours 0 pour une règle simple.
func (r *Regle) GroupesPerdus() int {
	if r.correlation == nil {
		return 0
	}
	return r.correlation.perdus
}

// fichier est la forme YAML d'une règle Sigma, limitée aux clés que Sonde comprend. Le décodeur est réglé
// pour refuser toute autre clé (KnownFields) : une faute de frappe (« lvel ») ne passe pas inaperçue.
// Les clés descriptives (description, references…) ne changent rien à la détection, mais un analyste les lit.
type fichier struct {
	Title          string           `yaml:"title"`
	ID             string           `yaml:"id"`
	Status         string           `yaml:"status"`
	Description    string           `yaml:"description"`
	References     []string         `yaml:"references"`
	Author         string           `yaml:"author"`
	Date           string           `yaml:"date"`
	Modified       string           `yaml:"modified"`
	Tags           []string         `yaml:"tags"`
	Logsource      logsource        `yaml:"logsource"`
	Detection      map[string]any   `yaml:"detection"`
	Falsepositives []string         `yaml:"falsepositives"`
	Level          string           `yaml:"level"`
	Correlation    *correlationYAML `yaml:"correlation"`
}

// logsource : seul product est pris en charge ; il nomme directement la source d'événements de Sonde.
type logsource struct {
	Product string `yaml:"product"`
}

// sourcesConnues : les sources que Sonde sait lire. Une règle sur une autre source ne pourrait jamais se
// déclencher, donc elle est refusée.
var sourcesConnues = []string{"caddy", "journald", "racine", "gardien"}

// tagDisponibilite remplace la technique ATT&CK d'une règle qui voit une panne, pas une attaque (un service qui
// redémarre en boucle). Il faut l'écrire : une technique oubliée reste ainsi une erreur.
const tagDisponibilite = "sonde.disponibilite"

// Valeurs permises par la spec Sigma pour level et status.
var (
	niveaux = []string{"informational", "low", "medium", "high", "critical"}
	statuts = []string{"stable", "test", "experimental", "deprecated", "unsupported"}
)

// Formes attendues, en regex RE2 :
//   - reUUID      : « 0f1e2d3c-4b5a-4968-8776-655443322110 » passe, « 42 » non.
//   - reTechnique : un tag de technique ATT&CK, « attack.t1595 » ou « attack.t1595.003 » ; pas « attack.T1595 ».
//   - reTactique  : un tag de tactique, « attack.reconnaissance », « attack.initial-access ».
var (
	reUUID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reTechnique = regexp.MustCompile(`^attack\.t[0-9]{4}(\.[0-9]{3})?$`)
	reTactique  = regexp.MustCompile(`^attack\.[a-z]+(-[a-z]+)*$`)
)

// Analyser lit et compile une règle. nom sert de Nom (le fichier sans extension).
// Une corrélation ne se déclenche pas encore : Charger la relie d'abord aux règles qu'elle compte.
// Rend une erreur pour un YAML invalide, une clé inconnue, une métadonnée manquante ou fausse, ou une
// détection hors du sous-ensemble pris en charge.
func Analyser(nom string, donnees []byte) (*Regle, error) {
	// yaml.v3 refuse déjà les clés en double dans un même objet ; KnownFields refuse les clés inconnues.
	dec := yaml.NewDecoder(bytes.NewReader(donnees))
	dec.KnownFields(true)
	var f fichier
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("YAML : %w", err)
	}
	// Un fichier = une règle. Un second document (« --- », les collections Sigma) n'est pas pris en charge.
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("un seul document YAML par fichier")
	}

	switch {
	case f.Title == "":
		return nil, errors.New("title manquant")
	case !reUUID.MatchString(f.ID):
		return nil, errors.New("id manquant ou pas un UUID en minuscules")
	case !slices.Contains(niveaux, f.Level):
		return nil, fmt.Errorf("level %q : attendu l'un de %v", f.Level, niveaux)
	case f.Status != "" && !slices.Contains(statuts, f.Status):
		return nil, fmt.Errorf("status %q : attendu l'un de %v", f.Status, statuts)
	case f.Correlation != nil && (f.Logsource != logsource{} || f.Detection != nil):
		return nil, errors.New("correlation : ni logsource ni detection, ils sont dans la règle comptée")
	case f.Correlation == nil && !slices.Contains(sourcesConnues, f.Logsource.Product):
		return nil, fmt.Errorf("logsource.product %q : attendu l'un de %v", f.Logsource.Product, sourcesConnues)
	}
	if err := verifierTags(f.Tags); err != nil {
		return nil, err
	}
	r := &Regle{Nom: nom, Titre: f.Title, ID: f.ID, Niveau: f.Level, Source: f.Logsource.Product, Tags: f.Tags}
	var err error
	if f.Correlation != nil {
		if r.correlation, err = compilerCorrelation(*f.Correlation); err != nil {
			return nil, fmt.Errorf("correlation : %w", err)
		}
		return r, nil
	}
	if r.condition, err = compilerDetection(f.Detection); err != nil {
		return nil, fmt.Errorf("detection : %w", err)
	}
	return r, nil
}

// verifierTags : seuls les tags ATT&CK et tagDisponibilite sont pris en charge, et il faut au moins une technique
// ou tagDisponibilite. C'est une règle du projet (chaque détection dit au SOC quelle technique elle voit), pas de
// la spec Sigma.
func verifierTags(tags []string) error {
	technique := false
	for _, tag := range tags {
		switch {
		case reTechnique.MatchString(tag), tag == tagDisponibilite:
			technique = true
		case reTactique.MatchString(tag):
		default:
			return fmt.Errorf("tag %q : seuls les tags attack.<tactique>, attack.tNNNN[.NNN] et %s sont pris en charge", tag, tagDisponibilite)
		}
	}
	if !technique {
		return errors.New("aucun tag de technique ATT&CK (attack.tNNNN), ni " + tagDisponibilite)
	}
	return nil
}

// Charger lit toutes les règles (*.yml, *.yaml) d'un dossier, sans descendre dans les sous-dossiers (les
// journaux de test vivent dans regles/tests/). Une seule règle fausse fait échouer tout le chargement :
// Sonde ne démarre pas avec une partie de ses règles. Deux règles au même id aussi, comme une corrélation
// qui compte une règle absente du dossier.
// Rend les règles dans l'ordre des noms de fichier.
func Charger(dossier string) ([]*Regle, error) {
	entrees, err := os.ReadDir(dossier) // déjà triées par nom
	if err != nil {
		return nil, err
	}
	var regles []*Regle
	ids := map[string]string{} // id → nom de la première règle qui l'a pris
	for _, entree := range entrees {
		ext := filepath.Ext(entree.Name())
		if entree.IsDir() || (ext != ".yml" && ext != ".yaml") {
			continue
		}
		donnees, err := os.ReadFile(filepath.Join(dossier, entree.Name()))
		if err != nil {
			return nil, err
		}
		r, err := Analyser(strings.TrimSuffix(entree.Name(), ext), donnees)
		if err != nil {
			return nil, fmt.Errorf("%s : %w", entree.Name(), err)
		}
		if autre, pris := ids[r.ID]; pris {
			return nil, fmt.Errorf("%s : id déjà pris par %s", entree.Name(), autre)
		}
		ids[r.ID] = entree.Name()
		regles = append(regles, r)
	}
	if len(regles) == 0 {
		return nil, fmt.Errorf("%s : aucune règle (*.yml)", dossier)
	}
	if err := relier(regles); err != nil {
		return nil, err
	}
	return regles, nil
}
