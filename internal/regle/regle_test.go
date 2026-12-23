// Tests du moteur de règles Sigma : modificateurs, conditions, casse, et surtout les refus au chargement.
// Les événements sont fictifs (IP de documentation, RFC 5737). Le test qui passe les vraies règles sur leurs
// journaux d'exemple est à part : exemples_test.go.
package regle

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// valide est une règle complète et correcte ; les tests de refus en cassent une partie à la fois.
const valide = `title: Essai
id: 0f1e2d3c-4b5a-4968-8776-655443322110
status: test
description: une règle d'essai
author: Piotr
date: 2026-12-21
tags:
  - attack.reconnaissance
  - attack.t1595.003
logsource:
  product: caddy
detection:
  selection:
    request.uri|contains: /.env
  condition: selection
falsepositives:
  - aucun
level: medium
`

// avecDetection remplace le bloc detection de la règle valide (indenté de 2 espaces, condition comprise).
func avecDetection(detection string) []byte {
	debut := strings.Index(valide, "detection:\n")
	fin := strings.Index(valide, "falsepositives:")
	return []byte(valide[:debut] + "detection:\n" + detection + valide[fin:])
}

// evt construit un événement Caddy à partir de son JSON.
func evt(t *testing.T, j string) evenement.Evenement {
	t.Helper()
	var champs map[string]any
	if err := json.Unmarshal([]byte(j), &champs); err != nil {
		t.Fatal(err)
	}
	return evenement.Evenement{Source: "caddy", Champs: champs}
}

// TestAnalyserRegleValide : les métadonnées utiles sont lues, la règle se déclenche sur sa cible.
func TestAnalyserRegleValide(t *testing.T) {
	r, err := Analyser("essai", []byte(valide))
	if err != nil {
		t.Fatal(err)
	}
	if r.Nom != "essai" || r.Titre != "Essai" || r.Niveau != "medium" || r.Source != "caddy" ||
		r.ID != "0f1e2d3c-4b5a-4968-8776-655443322110" || len(r.Tags) != 2 {
		t.Errorf("règle mal lue : %+v", r)
	}
	if !r.Correspond(evt(t, `{"request":{"uri":"/.env"}}`)) {
		t.Error("/.env pas détecté")
	}
	// Même champs, autre source : la règle ne regarde que les journaux de son logsource.
	autre := evt(t, `{"request":{"uri":"/.env"}}`)
	autre.Source = "journald"
	if r.Correspond(autre) {
		t.Error("règle caddy appliquée à journald")
	}
}

// TestTagDisponibilite : une règle de panne se passe de technique ATT&CK, si elle le dit par son tag.
func TestTagDisponibilite(t *testing.T) {
	texte := strings.Replace(valide, "  - attack.reconnaissance\n  - attack.t1595.003", "  - sonde.disponibilite", 1)
	if _, err := Analyser("essai", []byte(texte)); err != nil {
		t.Error(err)
	}
}

// TestModificateurs : chaque façon de comparer, sur un événement qui passe et un qui ne passe pas.
// La casse est ignorée partout, sauf pour re (comme le dit la spec Sigma).
func TestModificateurs(t *testing.T) {
	cas := []struct {
		nom, critere, evenement string
		attendu                 bool
	}{
		{"égalité", `request.uri: /admin`, `{"request":{"uri":"/admin"}}`, true},
		{"égalité stricte", `request.uri: /admin`, `{"request":{"uri":"/admin/x"}}`, false},
		{"égalité sans casse", `request.uri: /ADMIN`, `{"request":{"uri":"/Admin"}}`, true},
		{"contains", `request.uri|contains: wp-`, `{"request":{"uri":"/blog/WP-login.php"}}`, true},
		{"contains absent", `request.uri|contains: wp-`, `{"request":{"uri":"/blog"}}`, false},
		{"startswith", `request.uri|startswith: /.GIT`, `{"request":{"uri":"/.git/config"}}`, true},
		{"startswith au milieu", `request.uri|startswith: /.git`, `{"request":{"uri":"/x/.git/config"}}`, false},
		{"endswith", `request.uri|endswith: .PHP`, `{"request":{"uri":"/xmlrpc.php"}}`, true},
		{"endswith au début", `request.uri|endswith: .php`, `{"request":{"uri":"/.php/x"}}`, false},
		{"re", `request.uri|re: '^/a+$'`, `{"request":{"uri":"/aaa"}}`, true},
		{"re sensible à la casse", `request.uri|re: '^/admin'`, `{"request":{"uri":"/ADMIN"}}`, false},
		{"re (?i)", `request.uri|re: '(?i)^/admin'`, `{"request":{"uri":"/ADMIN"}}`, true},
		{"liste = ou", `request.uri|contains: [aaa, bbb]`, `{"request":{"uri":"/bbb"}}`, true},
		{"liste rien", `request.uri|contains: [aaa, bbb]`, `{"request":{"uri":"/ccc"}}`, false},
		{"all = et", `request.uri|contains|all: [aaa, bbb]`, `{"request":{"uri":"/aaa/bbb"}}`, true},
		{"all incomplet", `request.uri|contains|all: [aaa, bbb]`, `{"request":{"uri":"/aaa"}}`, false},
		{"nombre", `status: 404`, `{"status":404}`, true},
		{"nombre écrit en texte", `status: '404'`, `{"status":404}`, true},
		{"autre nombre", `status: 404`, `{"status":401}`, false},
		{"en-tête en liste", `request.headers.User-Agent|contains: sqlmap`,
			`{"request":{"headers":{"User-Agent":["Mozilla", "SQLMap/1.8"]}}}`, true},
		{"champ absent", `request.uri|contains: a`, `{"status":200}`, false},
		{"champ objet", `request|contains: a`, `{"request":{"uri":"/a"}}`, false},
	}
	for _, c := range cas {
		r, err := Analyser("essai", avecDetection("  sel:\n    "+c.critere+"\n  condition: sel\n"))
		if err != nil {
			t.Errorf("%s : %v", c.nom, err)
			continue
		}
		if got := r.Correspond(evt(t, c.evenement)); got != c.attendu {
			t.Errorf("%s : %v, attendu %v", c.nom, got, c.attendu)
		}
	}
}

// TestPlusieursChamps : dans une sélection, tous les champs doivent correspondre (et).
func TestPlusieursChamps(t *testing.T) {
	r, err := Analyser("essai", avecDetection("  sel:\n    request.uri: /login\n    status: 401\n  condition: sel\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Correspond(evt(t, `{"status":401,"request":{"uri":"/login"}}`)) {
		t.Error("les deux champs y sont")
	}
	if r.Correspond(evt(t, `{"status":200,"request":{"uri":"/login"}}`)) {
		t.Error("le statut ne correspond pas")
	}
}

// TestConditions : les formes de condition du sous-ensemble, et la priorité not > and > or.
func TestConditions(t *testing.T) {
	// sel_a : URI qui contient « a » ; sel_b : « b » ; filtre : statut 200.
	selections := "  sel_a:\n    request.uri|contains: a\n  sel_b:\n    request.uri|contains: b\n" +
		"  filtre:\n    status: 200\n"
	cas := []struct {
		condition, uri string
		statut         int
		attendu        bool
	}{
		{"sel_a", "/a", 404, true},
		{"sel_a and not filtre", "/a", 404, true},
		{"sel_a and not filtre", "/a", 200, false},
		{"1 of sel_*", "/b", 404, true},
		{"1 of sel_*", "/c", 404, false},
		{"all of sel_*", "/ab", 404, true},
		{"all of sel_*", "/a", 404, false},
		{"sel_a or sel_b", "/b", 404, true},
		{"not sel_a", "/b", 404, true},
		// and passe avant or : sel_b or (sel_a and filtre).
		{"sel_b or sel_a and filtre", "/a", 404, false},
		{"(sel_b or sel_a) and filtre", "/a", 200, true},
		{"not (sel_a or sel_b)", "/c", 404, true},
		{"not 1 of sel_*", "/a", 404, false},
	}
	for _, c := range cas {
		r, err := Analyser("essai", avecDetection(selections+"  condition: "+c.condition+"\n"))
		if err != nil {
			t.Errorf("%q : %v", c.condition, err)
			continue
		}
		e := evt(t, fmt.Sprintf(`{"request":{"uri":%q},"status":%d}`, c.uri, c.statut))
		if got := r.Correspond(e); got != c.attendu {
			t.Errorf("%q sur %s (%d) : %v, attendu %v", c.condition, c.uri, c.statut, got, c.attendu)
		}
	}
}

// TestReglesRefusees : tout ce qui sort du sous-ensemble est refusé au chargement, avec une erreur.
// Une règle à moitié comprise ne détecterait pas ce qu'elle annonce : mieux vaut ne pas démarrer.
func TestReglesRefusees(t *testing.T) {
	// remplacer : une règle valide dont un morceau est remplacé.
	remplacer := func(ancien, nouveau string) []byte { return []byte(strings.Replace(valide, ancien, nouveau, 1)) }
	// detection : une règle valide dont le bloc detection est remplacé.
	detection := func(d string) []byte { return avecDetection(d) }
	cas := map[string][]byte{
		"clé inconnue":              remplacer("level: medium", "level: medium\nniveau: haut"),
		"sans titre":                remplacer("title: Essai\n", ""),
		"id pas un UUID":            remplacer("id: 0f1e2d3c-4b5a-4968-8776-655443322110", "id: 42"),
		"niveau inconnu":            remplacer("level: medium", "level: grave"),
		"sans niveau":               remplacer("level: medium\n", ""),
		"statut inconnu":            remplacer("status: test", "status: fini"),
		"sans technique ATT&CK":     remplacer("  - attack.t1595.003\n", ""),
		"tag hors attack":           remplacer("  - attack.t1595.003", "  - attack.t1595.003\n  - cve.2021-44228"),
		"tag sonde inconnu":         remplacer("  - attack.t1595.003", "  - sonde.autre"),
		"source inconnue":           remplacer("product: caddy", "product: windows"),
		"logsource service":         remplacer("product: caddy", "product: caddy\n  service: sshd"),
		"deux documents":            []byte(valide + "---\n" + valide),
		"sans condition":            detection("  sel:\n    request.uri: /a\n"),
		"condition en liste":        detection("  sel:\n    request.uri: /a\n  condition: [sel]\n"),
		"sélection inconnue":        detection("  sel:\n    request.uri: /a\n  condition: autre\n"),
		"motif sans sélection":      detection("  sel:\n    request.uri: /a\n  condition: 1 of filtre*\n"),
		"them":                      detection("  sel:\n    request.uri: /a\n  condition: 1 of them\n"),
		"agrégation count":          detection("  sel:\n    request.uri: /a\n  condition: sel | count() > 5\n"),
		"near":                      detection("  sel:\n    request.uri: /a\n  condition: sel near sel\n"),
		"parenthèse ouverte":        detection("  sel:\n    request.uri: /a\n  condition: (sel\n"),
		"jeton en trop":             detection("  sel:\n    request.uri: /a\n  condition: sel sel\n"),
		"and sans droite":           detection("  sel:\n    request.uri: /a\n  condition: sel and\n"),
		"condition vide":            detection("  sel:\n    request.uri: /a\n  condition: ''\n"),
		"modificateur inconnu":      detection("  sel:\n    request.uri|base64: /a\n  condition: sel\n"),
		"modificateur cased":        detection("  sel:\n    request.uri|cased: /a\n  condition: sel\n"),
		"deux comparaisons":         detection("  sel:\n    request.uri|contains|startswith: /a\n  condition: sel\n"),
		"all en double":             detection("  sel:\n    request.uri|all|all: [a, b]\n  condition: sel\n"),
		"champ vide":                detection("  sel:\n    '|contains': /a\n  condition: sel\n"),
		"joker *":                   detection("  sel:\n    request.uri: /a*\n  condition: sel\n"),
		"joker ?":                   detection("  sel:\n    request.uri|contains: /a?\n  condition: sel\n"),
		"échappement \\\\":          detection("  sel:\n    request.uri|contains: 'a\\\\b'\n  condition: sel\n"),
		"regex invalide":            detection("  sel:\n    request.uri|re: '(a'\n  condition: sel\n"),
		"regex à retour arrière":    detection("  sel:\n    request.uri|re: '(a)\\1'\n  condition: sel\n"),
		"regex qui accepte le vide": detection("  sel:\n    request.uri|re: 'a*'\n  condition: sel\n"),
		"contains vide":             detection("  sel:\n    request.uri|contains: ''\n  condition: sel\n"),
		"liste vide":                detection("  sel:\n    request.uri: []\n  condition: sel\n"),
		"valeur booléenne":          detection("  sel:\n    request.uri: true\n  condition: sel\n"),
		"valeur nulle":              detection("  sel:\n    request.uri: null\n  condition: sel\n"),
		"liste imbriquée":           detection("  sel:\n    request.uri: [[a]]\n  condition: sel\n"),
		"sélection vide":            detection("  sel: {}\n  condition: sel\n"),
		"liste de sélections":       detection("  sel:\n    - request.uri: /a\n    - status: 404\n  condition: sel\n"),
		"mots-clés":                 detection("  sel:\n    - sqlmap\n  condition: sel\n"),
		"nom de sélection invalide": detection("  sel-a:\n    request.uri: /a\n  condition: sel-a\n"),
		"timeframe":                 detection("  sel:\n    request.uri: /a\n  timeframe: 5m\n  condition: sel\n"),
	}
	for nom, texte := range cas {
		_, err := Analyser("essai", texte)
		if err == nil {
			t.Errorf("%s : règle acceptée", nom)
			continue
		}
		t.Logf("%s → %v", nom, err) // go test -v : vérifier que chaque refus a la bonne raison

	}
}

// TestCharger : toutes les règles d'un dossier sont lues ; un fichier faux fait échouer tout le chargement,
// deux règles au même id aussi ; les sous-dossiers (journaux de test) sont laissés de côté.
func TestCharger(t *testing.T) {
	ecrire := func(dossier, nom, texte string) {
		if err := os.WriteFile(filepath.Join(dossier, nom), []byte(texte), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	autreID := strings.Replace(valide, "0f1e2d3c", "1f1e2d3c", 1)

	bon := t.TempDir()
	ecrire(bon, "a.yml", valide)
	ecrire(bon, "b.yaml", autreID)
	ecrire(bon, "LISEZMOI.md", "pas une règle")
	if err := os.Mkdir(filepath.Join(bon, "tests"), 0o700); err != nil {
		t.Fatal(err)
	}
	regles, err := Charger(bon)
	if err != nil || len(regles) != 2 || regles[0].Nom != "a" || regles[1].Nom != "b" {
		t.Fatalf("Charger = %v, %v", regles, err)
	}

	double := t.TempDir()
	ecrire(double, "a.yml", valide)
	ecrire(double, "b.yml", valide)
	if _, err := Charger(double); err == nil {
		t.Error("deux règles au même id acceptées")
	}

	casse := t.TempDir()
	ecrire(casse, "a.yml", valide)
	ecrire(casse, "b.yml", "title: [")
	if _, err := Charger(casse); err == nil {
		t.Error("fichier invalide accepté")
	}

	if _, err := Charger(t.TempDir()); err == nil {
		t.Error("dossier sans règle accepté")
	}
}
