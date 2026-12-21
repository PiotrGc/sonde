// Sélections Sigma : « champ|modificateurs: valeur ou liste de valeurs », compilées en fonctions de test.
// Utilisé par : regle.go (compilerDetection) ; la condition qui combine les sélections est dans condition.go.
//
// Le sous-ensemble pris en charge, et ce qu'il veut dire (spec Sigma v2.1) :
//   - plusieurs champs dans une sélection  → ils doivent TOUS correspondre (et) ;
//   - une liste de valeurs                 → UNE suffit (ou), sauf avec |all, où il les faut toutes (et) ;
//   - sans modificateur                    → égalité ;  |contains, |startswith, |endswith ;  |re (regex RE2) ;
//   - les textes se comparent SANS tenir compte de la casse, sauf |re, sensible à la casse comme dans la spec.
package regle

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// condition est un test compilé : une sélection, ou une combinaison de sélections.
type condition func(evenement.Evenement) bool

// reIdentifiant : le nom d'une sélection (« selection », « filtre_statique ») ; « sel-a » est refusé,
// parce que le tiret ne se lirait pas sans ambiguïté dans une condition.
var reIdentifiant = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// compilerDetection compile le bloc detection : chaque sélection, puis la condition qui les combine.
func compilerDetection(detection map[string]any) (condition, error) {
	brute, ok := detection["condition"]
	if !ok {
		return nil, errors.New("condition manquante")
	}
	texte, ok := brute.(string)
	if !ok {
		return nil, errors.New("condition : un seul texte attendu (une liste de conditions n'est pas prise en charge)")
	}
	selections := map[string]condition{}
	for nom, valeur := range detection {
		if nom == "condition" {
			continue
		}
		if !reIdentifiant.MatchString(nom) {
			return nil, fmt.Errorf("nom de sélection %q : lettres, chiffres et _ seulement", nom)
		}
		// Seule la forme « objet champ → valeur » est prise en charge. Refusées : une liste d'objets (un ou
		// entre plusieurs objets), une liste de mots-clés (recherche dans tout le journal), et toute autre clé
		// du bloc detection (timeframe, déjà obsolète dans la spec).
		champs, ok := valeur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("sélection %q : seule la forme « champ: valeur » est prise en charge", nom)
		}
		sel, err := compilerSelection(champs)
		if err != nil {
			return nil, fmt.Errorf("sélection %q : %w", nom, err)
		}
		selections[nom] = sel
	}
	return analyserCondition(texte, selections)
}

// compilerSelection : tous les champs de la sélection doivent correspondre.
// Une sélection vide est refusée : « et » de rien est vrai, elle se déclencherait sur tout.
func compilerSelection(champs map[string]any) (condition, error) {
	if len(champs) == 0 {
		return nil, errors.New("sélection vide")
	}
	var criteres []condition
	for cle, valeur := range champs {
		c, err := compilerCritere(cle, valeur)
		if err != nil {
			return nil, fmt.Errorf("%q : %w", cle, err)
		}
		criteres = append(criteres, c)
	}
	return func(e evenement.Evenement) bool {
		for _, c := range criteres {
			if !c(e) {
				return false
			}
		}
		return true
	}, nil
}

// compilerCritere compile une ligne « champ|mod1|mod2: valeur(s) ».
// Erreurs : champ vide, modificateur inconnu ou en double, deux modificateurs de comparaison, valeur d'un
// type non pris en charge, joker, regex invalide.
func compilerCritere(cle string, valeur any) (condition, error) {
	morceaux := strings.Split(cle, "|")
	champ, mods := morceaux[0], morceaux[1:]
	if champ == "" {
		return nil, errors.New("nom de champ vide")
	}
	mode, tous := "", false // mode : "" (égalité), contains, startswith, endswith ou re
	for _, m := range mods {
		switch {
		case m == "all" && !tous:
			tous = true
		case slices.Contains([]string{"contains", "startswith", "endswith", "re"}, m) && mode == "":
			mode = m
		default:
			return nil, fmt.Errorf("modificateur %q non pris en charge, en double, ou combiné à un autre modificateur de comparaison", m)
		}
	}
	valeurs, err := enValeurs(valeur)
	if err != nil {
		return nil, err
	}
	tests := make([]func(string) bool, len(valeurs))
	for i, v := range valeurs {
		if tests[i], err = comparateur(mode, v); err != nil {
			return nil, err
		}
	}

	return func(e evenement.Evenement) bool {
		brut, ok := e.Champ(champ)
		if !ok {
			return false // champ absent : rien ne correspond, quel que soit le modificateur
		}
		textes := enTextes(brut)
		for _, test := range tests {
			// Le champ peut porter plusieurs textes (un en-tête HTTP est une liste) : un seul suffit.
			trouve := slices.ContainsFunc(textes, test)
			if tous && !trouve {
				return false // |all : une valeur manque
			}
			if !tous && trouve {
				return true // sans |all : une valeur suffit
			}
		}
		return tous // au bout de la liste : avec |all, toutes trouvées ; sans, aucune
	}, nil
}

// comparateur rend le test d'une valeur selon le mode.
// Sécurité : les regex sont compilées par le paquet regexp de Go (RE2), en temps linéaire : un journal écrit
// par un attaquant ne peut pas bloquer Sonde (pas de ReDoS). RE2 refuse d'ailleurs les retours arrière (\1).
func comparateur(mode, v string) (func(string) bool, error) {
	if mode == "re" {
		re, err := regexp.Compile(v)
		if err != nil {
			return nil, fmt.Errorf("regex invalide (RE2) : %w", err)
		}
		// Une regex qui accepte le texte vide (« a* », « .* ») accepte presque tout : sans doute une erreur.
		// Pour chercher un champ vide, écrire « champ: '' ».
		if re.MatchString("") {
			return nil, fmt.Errorf("regex %q : accepte le texte vide", v)
		}
		return re.MatchString, nil
	}
	// Dans Sigma, * et ? sont des jokers, et \ les échappe (\* = une vraie étoile, \\ = un antislash).
	// Sonde ne gère pas les jokers : une valeur qui en contient est refusée, plutôt que comparée telle quelle
	// (« /admin* » chercherait une vraie étoile et ne détecterait jamais rien). Un \ seul reste un antislash.
	if strings.ContainsAny(v, "*?") || strings.Contains(v, `\\`) {
		return nil, fmt.Errorf("valeur %q : les jokers * et ? (et l'échappement \\\\) ne sont pas pris en charge", v)
	}
	// Comparaison sans casse : la valeur est mise en minuscules une fois ici, le texte du journal à chaque test.
	// shortcut: ToLower suit Unicode mais pas le « case folding » complet (ex. ß ≠ SS) ; suffisant pour des URI et des user-agents.
	v = strings.ToLower(v)
	if mode != "" && v == "" {
		return nil, fmt.Errorf("|%s avec une valeur vide : correspondrait à tout", mode)
	}
	switch mode {
	case "contains":
		return func(t string) bool { return strings.Contains(strings.ToLower(t), v) }, nil
	case "startswith":
		return func(t string) bool { return strings.HasPrefix(strings.ToLower(t), v) }, nil
	case "endswith":
		return func(t string) bool { return strings.HasSuffix(strings.ToLower(t), v) }, nil
	default:
		return func(t string) bool { return strings.ToLower(t) == v }, nil
	}
}

// enValeurs met la valeur d'un critère sous forme de liste de textes. Pris en charge : un texte, un entier
// (statut HTTP), ou une liste non vide de textes et d'entiers. Refusé : booléen, null, nombre à virgule,
// objet, liste imbriquée (la spec leur donne des sens que Sonde ne gère pas).
func enValeurs(valeur any) ([]string, error) {
	liste, ok := valeur.([]any)
	if !ok {
		liste = []any{valeur}
	}
	if len(liste) == 0 {
		return nil, errors.New("liste de valeurs vide")
	}
	textes := make([]string, len(liste))
	for i, v := range liste {
		switch v := v.(type) {
		case string:
			textes[i] = v
		case int:
			textes[i] = strconv.Itoa(v)
		default:
			return nil, fmt.Errorf("valeur %v (%T) : seuls les textes et les entiers sont pris en charge", v, v)
		}
	}
	return textes, nil
}

// enTextes rend un champ de l'événement sous forme de textes à comparer. Comme Sigma compare sans se soucier
// du type, un nombre devient son écriture décimale (404 → "404"). Une liste (en-têtes HTTP) donne un texte
// par élément. Un objet ou null ne donne rien : rien ne pourra y correspondre.
func enTextes(brut any) []string {
	switch v := brut.(type) {
	case string:
		return []string{v}
	case float64: // encoding/json décode tous les nombres en float64
		return []string{strconv.FormatFloat(v, 'f', -1, 64)}
	case bool:
		return []string{strconv.FormatBool(v)}
	case []any:
		var textes []string
		for _, element := range v {
			if _, imbrique := element.([]any); !imbrique { // une liste dans une liste n'est pas aplatie
				textes = append(textes, enTextes(element)...)
			}
		}
		return textes
	}
	return nil
}
