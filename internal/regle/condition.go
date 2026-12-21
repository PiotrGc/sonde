// La condition d'une règle Sigma (« selection and not filtre ») : découpée en mots, puis analysée par
// descente récursive en une seule fonction de test.
// Utilisé par : selection.go (compilerDetection).
//
// Grammaire prise en charge, de la priorité la plus faible à la plus forte (celle de la spec Sigma) :
//
//	ou     := et ( "or" et )*
//	et     := non ( "and" non )*
//	non    := "not" non | "(" ou ")" | ("1" | "all") "of" motif | nom
//
// motif est un nom de sélection avec * (« sel_* ») ; il doit désigner au moins une sélection.
// Refusé : « them », les agrégations (« | count() »), « near », tout mot inconnu.
package regle

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// reMotif : un nom de sélection où * remplace n'importe quelle suite (« sel_* », « *_web »).
var reMotif = regexp.MustCompile(`^[A-Za-z0-9_*]+$`)

// analyseur parcourt les mots de la condition, de gauche à droite.
type analyseur struct {
	mots       []string
	pos        int
	selections map[string]condition
}

// analyserCondition compile le texte de la condition. Toute sélection citée doit exister.
func analyserCondition(texte string, selections map[string]condition) (condition, error) {
	// Les parenthèses collent aux noms (« (sel_a or sel_b) ») : on les entoure d'espaces avant de couper.
	texte = strings.NewReplacer("(", " ( ", ")", " ) ").Replace(texte)
	a := &analyseur{mots: strings.Fields(texte), selections: selections}
	c, err := a.ou()
	if err != nil {
		return nil, fmt.Errorf("condition : %w", err)
	}
	if reste := a.suivant(); reste != "" {
		return nil, fmt.Errorf("condition : mot inattendu %q", reste)
	}
	return c, nil
}

// suivant rend le mot courant sans avancer, "" à la fin.
func (a *analyseur) suivant() string {
	if a.pos < len(a.mots) {
		return a.mots[a.pos]
	}
	return ""
}

// ou : une suite de « et » reliés par or.
func (a *analyseur) ou() (condition, error) {
	gauche, err := a.et()
	for err == nil && a.suivant() == "or" {
		a.pos++
		var droite condition
		if droite, err = a.et(); err == nil {
			g := gauche // copie : la fonction ci-dessous ne doit pas voir la prochaine valeur de gauche
			gauche = func(e evenement.Evenement) bool { return g(e) || droite(e) }
		}
	}
	return gauche, err
}

// et : une suite de « non » reliés par and.
func (a *analyseur) et() (condition, error) {
	gauche, err := a.non()
	for err == nil && a.suivant() == "and" {
		a.pos++
		var droite condition
		if droite, err = a.non(); err == nil {
			g := gauche
			gauche = func(e evenement.Evenement) bool { return g(e) && droite(e) }
		}
	}
	return gauche, err
}

// non : la plus petite unité, éventuellement niée.
func (a *analyseur) non() (condition, error) {
	mot := a.suivant()
	a.pos++
	switch mot {
	case "not":
		c, err := a.non()
		if err != nil {
			return nil, err
		}
		return func(e evenement.Evenement) bool { return !c(e) }, nil
	case "(":
		c, err := a.ou()
		if err != nil {
			return nil, err
		}
		if a.suivant() != ")" {
			return nil, errors.New("parenthèse non fermée")
		}
		a.pos++
		return c, nil
	case "1", "all":
		return a.quantifie(mot == "all")
	case "":
		return nil, errors.New("condition vide ou incomplète")
	case ")", "and", "or", "of":
		return nil, fmt.Errorf("mot inattendu %q", mot)
	}
	c, ok := a.selections[mot]
	if !ok {
		return nil, fmt.Errorf("sélection inconnue %q", mot)
	}
	return c, nil
}

// quantifie : « 1 of motif » (au moins une des sélections) ou « all of motif » (toutes).
func (a *analyseur) quantifie(toutes bool) (condition, error) {
	if a.suivant() != "of" {
		return nil, errors.New(`« of » attendu après « 1 » ou « all »`)
	}
	a.pos++
	motif := a.suivant()
	a.pos++
	// « them » (toutes les sélections) n'est pas pris en charge : un motif explicite se relit mieux.
	if motif == "them" || !reMotif.MatchString(motif) {
		return nil, fmt.Errorf("motif %q : attendu un nom de sélection avec * (« them » n'est pas pris en charge)", motif)
	}
	var choisies []condition
	for nom, c := range a.selections {
		// path.Match compare un nom à un motif à jokers (* = n'importe quelle suite) ; reMotif a déjà
		// écarté ? et [, donc seul * a un sens ici.
		if ok, _ := path.Match(motif, nom); ok {
			choisies = append(choisies, c)
		}
	}
	if len(choisies) == 0 {
		return nil, fmt.Errorf("motif %q : aucune sélection ne correspond", motif)
	}
	// all of : vrai sauf si une sélection est fausse ; 1 of : faux sauf si une sélection est vraie.
	return func(e evenement.Evenement) bool {
		for _, c := range choisies {
			if c(e) != toutes {
				return !toutes
			}
		}
		return toutes
	}, nil
}
