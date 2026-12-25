// Tests de la corrélation (rafales) : seuil, groupes séparés, fenêtre glissante, une alerte par fenêtre,
// mémoire bornée, et refus au chargement. Les adresses sont celles de la documentation (RFC 5737 et 3849).
package regle

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// compteurValide compte les événements de la règle « valide » (regle_test.go), qui voit /.env : 3 en 1 min par IP.
const compteurValide = `title: Rafale
id: 2f1e2d3c-4b5a-4968-8776-655443322110
status: test
tags:
  - attack.t1595.003
correlation:
  type: event_count
  rules:
    - 0f1e2d3c-4b5a-4968-8776-655443322110
  group-by:
    - request.client_ip
  timespan: 1m
  condition:
    gte: 3
level: high
`

// minuit sert de repère : les heures des tests sont des durées depuis ce moment.
var minuit = time.Date(2025, 12, 21, 0, 0, 0, 0, time.UTC)

// chargerCorrelation charge la règle « valide » et la corrélation donnée, comme le ferait Sonde, et rend les deux.
func chargerCorrelation(t *testing.T, texte string) (base, rafale *Regle, err error) {
	t.Helper()
	dossier := t.TempDir()
	// La corrélation est lue AVANT la règle qu'elle compte (ordre des noms) : Charger doit s'en sortir.
	for nom, contenu := range map[string]string{"a-rafale.yml": texte, "b-base.yml": valide} {
		if err := os.WriteFile(filepath.Join(dossier, nom), []byte(contenu), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	regles, err := Charger(dossier)
	if err != nil {
		return nil, nil, err
	}
	return regles[1], regles[0], nil
}

// rafaleValide charge compteurValide, éventuellement modifié (ancien → nouveau).
func rafaleValide(t *testing.T, remplacements ...string) *Regle {
	t.Helper()
	_, r, err := chargerCorrelation(t, strings.NewReplacer(remplacements...).Replace(compteurValide))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// visite fabrique un accès à /.env (vu par la règle « valide ») depuis une IP, à une heure donnée.
func visite(ip string, quand time.Duration) evenement.Evenement {
	return evenement.Evenement{Heure: minuit.Add(quand), Source: "caddy", Champs: map[string]any{
		"request": map[string]any{"uri": "/.env", "client_ip": ip}}}
}

// alertes passe des accès d'une même IP, aux secondes données, et rend les secondes où la règle s'est déclenchée.
func alertes(r *Regle, ip string, secondes ...float64) []float64 {
	var vues []float64
	for _, s := range secondes {
		if r.Correspond(visite(ip, time.Duration(s*float64(time.Second)))) {
			vues = append(vues, s)
		}
	}
	return vues
}

// TestRafale : le seuil, la fenêtre glissante et le silence après une alerte (3 accès en 1 min).
func TestRafale(t *testing.T) {
	cas := []struct {
		nom      string
		secondes []float64
		attendu  []float64
	}{
		{"seuil pas atteint", []float64{0, 1}, nil},
		{"seuil atteint, au 3e accès", []float64{0, 1, 2}, []float64{2}},
		{"à cheval sur deux minutes", []float64{58, 59, 61}, []float64{61}},
		{"trop étalés", []float64{0, 40, 80, 120}, nil},
		{"juste dans la fenêtre", []float64{0, 1, 59.9}, []float64{59.9}},
		{"exactement 1 min : dehors", []float64{0, 1, 60}, nil},
		{"les vieux accès sortent de la fenêtre", []float64{0, 50, 70, 80}, []float64{80}},
		{"une seule alerte pour une rafale", []float64{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, []float64{2}},
		{"rafale qui dure : une alerte par minute", []float64{0, 1, 2, 30, 59, 61, 62, 63}, []float64{2, 62}},
		{"nouvelle rafale plus tard", []float64{0, 1, 2, 600, 601, 602}, []float64{2, 602}},
		// L'horloge recule d'une heure : l'ancien silence et les anciens accès ne comptent plus.
		{"horloge qui recule", []float64{3600, 3601, 3602, 0, 1, 2}, []float64{3602, 2}},
	}
	for _, c := range cas {
		if vues := alertes(rafaleValide(t), "192.0.2.1", c.secondes...); fmt.Sprint(vues) != fmt.Sprint(c.attendu) {
			t.Errorf("%s : alertes à %v, attendu %v", c.nom, vues, c.attendu)
		}
	}
}

// TestRafaleGroupes : chaque IP a son compte et son silence ; un accès sans IP n'est compté nulle part.
func TestRafaleGroupes(t *testing.T) {
	r := rafaleValide(t)
	if v := append(alertes(r, "192.0.2.1", 0, 1), alertes(r, "192.0.2.2", 2, 3)...); v != nil {
		t.Errorf("deux IP comptées ensemble : alertes à %v", v)
	}
	if v := append(alertes(r, "192.0.2.1", 4), alertes(r, "192.0.2.2", 5)...); len(v) != 2 {
		t.Errorf("alertes à %v, attendu une par IP", v)
	}

	r = rafaleValide(t)
	for range 5 {
		sansIP := visite("", 0)
		delete(sansIP.Champs["request"].(map[string]any), "client_ip")
		if r.Correspond(sansIP) {
			t.Fatal("accès sans IP comptés")
		}
	}

	// Deux champs : c'est le couple qui forme le groupe. Le même couple 3 fois alerte, des hôtes différents non.
	r = rafaleValide(t, "    - request.client_ip\n", "    - request.client_ip\n    - request.host\n")
	for i, hote := range []string{"a", "b", "c", "a", "a"} {
		e := visite("192.0.2.1", time.Duration(i)*time.Second)
		e.Champs["request"].(map[string]any)["host"] = hote
		if r.Correspond(e) != (i == 4) {
			t.Errorf("accès %d (hôte %s) : alerte inattendue ou manquante", i, hote)
		}
	}
}

// TestRafaleNeCompteQueSaRegle : un accès que la règle de base ne voit pas ne compte pas.
func TestRafaleNeCompteQueSaRegle(t *testing.T) {
	r := rafaleValide(t)
	for i := range 5 {
		e := visite("192.0.2.1", time.Duration(i)*time.Second)
		e.Champs["request"].(map[string]any)["uri"] = "/"
		if r.Correspond(e) {
			t.Fatal("accès ordinaire compté")
		}
	}
}

// TestRegleComptee : la règle comptée est marquée (elle n'alerte pas seule), pas la corrélation, qui prend
// la source de la règle qu'elle compte.
func TestRegleComptee(t *testing.T) {
	base, rafale, err := chargerCorrelation(t, compteurValide)
	if err != nil {
		t.Fatal(err)
	}
	if !base.Comptee || rafale.Comptee {
		t.Errorf("Comptee : base %v, rafale %v ; attendu true, false", base.Comptee, rafale.Comptee)
	}
	if rafale.Source != "caddy" || rafale.Niveau != "high" || rafale.Nom != "a-rafale" {
		t.Errorf("corrélation mal lue : %+v", rafale)
	}
}

// TestRafaleMemoireBornee : un flot d'IP ne fait pas grossir la mémoire au-delà du plafond, le nombre
// d'accès gardés par IP non plus ; les groupes perdus sont comptés, et Sonde détecte encore après le flot.
func TestRafaleMemoireBornee(t *testing.T) {
	r := rafaleValide(t)
	const flot = 3 * maxGroupes
	for i := range flot { // toutes dans la même minute : aucun groupe n'est périmé, seul le plafond joue
		r.Correspond(visite(fmt.Sprintf("2001:db8::%x", i), time.Duration(i)*time.Millisecond))
	}
	c := r.correlation
	if len(c.groupes) != maxGroupes || c.ordre.Len() != maxGroupes {
		t.Errorf("%d groupes dans la table, %d dans la liste ; attendu %d", len(c.groupes), c.ordre.Len(), maxGroupes)
	}
	if r.GroupesPerdus() != flot-maxGroupes {
		t.Errorf("%d groupes perdus, attendu %d", r.GroupesPerdus(), flot-maxGroupes)
	}
	if v := alertes(r, "192.0.2.1", 31, 32, 33, 34, 35, 36); len(v) != 1 {
		t.Errorf("après le flot : alertes à %v, attendu une", v)
	}
	if n := len(c.ordre.Front().Value.(*groupe).heures); n != 3 {
		t.Errorf("%d heures gardées pour une IP, attendu 3 (le seuil)", n)
	}
	// Une IP active reste : c'est la moins récente qui sort, pas la première arrivée.
	r = rafaleValide(t)
	alertes(r, "192.0.2.1", 0)
	for i := range maxGroupes - 1 {
		r.Correspond(visite(fmt.Sprintf("2001:db8::%x", i), time.Second))
	}
	alertes(r, "192.0.2.1", 2)
	r.Correspond(visite("192.0.2.2", 3*time.Second)) // fait sortir 2001:db8::0
	if v := alertes(r, "192.0.2.1", 4); len(v) != 1 {
		t.Error("l'IP la plus active a été oubliée")
	}
	// Une minute après, tout est périmé : un seul accès suffit à vider la table, sans rien compter comme perdu.
	perdus := r.GroupesPerdus()
	alertes(r, "192.0.2.3", 120)
	if len(r.correlation.groupes) != 1 || r.GroupesPerdus() != perdus {
		t.Errorf("%d groupes après une minute (%d perdus de plus), attendu 1 et 0", len(r.correlation.groupes), r.GroupesPerdus()-perdus)
	}
}

// TestValeursDistinctes : value_count compte les valeurs différentes de « field », pas les événements.
func TestValeursDistinctes(t *testing.T) {
	// Chaque accès : une seconde, puis la valeur comptée (« » : le champ manque).
	type acces struct {
		seconde int
		valeur  string
	}
	cas := []struct {
		nom     string
		acces   []acces
		attendu []int
	}{
		{"trois valeurs", []acces{{0, "a"}, {1, "b"}, {2, "c"}}, []int{2}},
		{"une valeur répétée", []acces{{0, "a"}, {1, "a"}, {2, "a"}, {3, "a"}, {4, "b"}, {5, "b"}}, nil},
		{"répétitions au milieu", []acces{{0, "a"}, {1, "b"}, {2, "a"}, {3, "b"}, {4, "c"}}, []int{4}},
		{"trop étalées", []acces{{0, "a"}, {40, "b"}, {80, "c"}}, nil},
		// « a », vue à 0 s, est revue à 50 s : c'est sa dernière heure qui compte, les trois sont dans la minute.
		{"valeur revue", []acces{{0, "a"}, {45, "b"}, {50, "a"}, {70, "c"}}, []int{70}},
		{"une seule alerte par fenêtre", []acces{{0, "a"}, {1, "b"}, {2, "c"}, {3, "d"}, {4, "e"}}, []int{2}},
		{"champ absent", []acces{{0, "a"}, {1, "b"}, {2, ""}, {3, ""}}, nil},
	}
	for _, c := range cas {
		r := rafaleValide(t, "event_count", "value_count", "gte: 3", "gte: 3\n    field: request.host")
		var vues []int
		for _, a := range c.acces {
			e := visite("192.0.2.1", time.Duration(a.seconde)*time.Second)
			if a.valeur != "" {
				e.Champs["request"].(map[string]any)["host"] = a.valeur
			}
			if r.Correspond(e) {
				vues = append(vues, a.seconde)
			}
		}
		if fmt.Sprint(vues) != fmt.Sprint(c.attendu) {
			t.Errorf("%s : alertes à %v, attendu %v", c.nom, vues, c.attendu)
		}
	}
}

// TestValeursDistinctesBornees : un tunnel de milliers de noms différents ne fait garder que « seuil » valeurs.
func TestValeursDistinctesBornees(t *testing.T) {
	r := rafaleValide(t, "event_count", "value_count", "gte: 3", "gte: 3\n    field: request.host")
	for i := range 5000 {
		e := visite("192.0.2.1", time.Duration(i)*time.Millisecond)
		e.Champs["request"].(map[string]any)["host"] = fmt.Sprint(i)
		r.Correspond(e)
	}
	g := r.correlation.ordre.Front().Value.(*groupe)
	if len(g.heures) != 3 || len(g.valeurs) != 3 {
		t.Errorf("%d heures et %d valeurs gardées, attendu 3 et 3", len(g.heures), len(g.valeurs))
	}
}

// TestDuree : les quatre unités de la spec.
func TestDuree(t *testing.T) {
	for texte, attendu := range map[string]time.Duration{
		"30s": 30 * time.Second, "90m": 90 * time.Minute, "2h": 2 * time.Hour, "1d": 24 * time.Hour,
	} {
		if r := rafaleValide(t, "1m", texte); r.correlation.fenetre != attendu {
			t.Errorf("%s = %v, attendu %v", texte, r.correlation.fenetre, attendu)
		}
	}
}

// TestCorrelationsRefusees : comme pour les règles simples, ce que Sonde ne comprend pas est refusé.
func TestCorrelationsRefusees(t *testing.T) {
	cas := map[string][2]string{
		"autre type":             {"type: event_count", "type: temporal"},
		"value_count sans field": {"type: event_count", "type: value_count"},
		"event_count avec field": {"gte: 3", "gte: 3\n    field: request.uri"},
		"field en liste":         {"gte: 3", "gte: 3\n    field: [request.uri, status]"},
		"sans type":              {"  type: event_count\n", ""},
		"sans règle":             {"  rules:\n    - 0f1e2d3c-4b5a-4968-8776-655443322110\n", ""},
		"règle inconnue":         {"- 0f1e2d3c", "- 9f1e2d3c"},
		"compte elle-même":       {"- 0f1e2d3c", "- 2f1e2d3c"},
		"sans group-by":          {"  group-by:\n    - request.client_ip\n", ""},
		"group-by vide":          {"- request.client_ip", "- ''"},
		"sans timespan":          {"  timespan: 1m\n", ""},
		"timespan sans unité":    {"timespan: 1m", "timespan: '60'"},
		"timespan nul":           {"timespan: 1m", "timespan: 0m"},
		"timespan en majuscule":  {"timespan: 1m", "timespan: 1M"},
		"timespan composé":       {"timespan: 1m", "timespan: 1h30m"},
		"sans condition":         {"  condition:\n    gte: 3\n", ""},
		"autre comparaison":      {"gte: 3", "gt: 3"},
		"deux comparaisons":      {"gte: 3", "gte: 3\n    lte: 5"},
		"seuil nul":              {"gte: 3", "gte: 0"},
		"seuil trop grand":       {"gte: 3", "gte: 1001"},
		"generate":               {"  timespan: 1m", "  timespan: 1m\n  generate: true"},
		"avec detection":         {"level: high", "level: high\ndetection:\n  sel:\n    status: 401\n  condition: sel"},
		"avec logsource":         {"level: high", "level: high\nlogsource:\n  product: caddy"},
		"sans technique ATT&CK":  {"  - attack.t1595.003", "  - attack.reconnaissance"},
	}
	for nom, c := range cas {
		texte := strings.Replace(compteurValide, c[0], c[1], 1)
		if texte == compteurValide {
			t.Fatalf("%s : rien n'a été remplacé", nom)
		}
		_, _, err := chargerCorrelation(t, texte)
		if err == nil {
			t.Errorf("%s : corrélation acceptée", nom)
			continue
		}
		t.Logf("%s → %v", nom, err) // go test -v : vérifier que chaque refus a la bonne raison
	}
}
