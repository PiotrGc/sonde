// Le test « detection-as-code » : chaque règle de regles/ est passée sur ses deux journaux d'exemple,
// regles/tests/<règle>/declenche.log (chaque ligne DOIT la déclencher) et ne-declenche-pas.log (AUCUNE ligne
// ne doit la déclencher). Une règle sans ses deux journaux fait échouer le test, un dossier de test sans
// règle aussi : on ne peut pas ajouter, renommer ou casser une règle sans que ce test le voie.
package regle

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"

	"github.com/PiotrGc/sonde/internal/caddy"
	"github.com/PiotrGc/sonde/internal/evenement"
)

// Les règles du dépôt, vues depuis ce paquet (internal/regle).
const (
	dossierRegles = "../../regles"
	dossierTests  = "../../regles/tests"
)

// TestReglesSurLeursJournaux : le test unique de toutes les règles livrées.
func TestReglesSurLeursJournaux(t *testing.T) {
	regles, err := Charger(dossierRegles)
	if err != nil {
		t.Fatal(err)
	}
	noms := map[string]bool{}
	for _, r := range regles {
		noms[r.Nom] = true
		t.Run(r.Nom, func(t *testing.T) {
			for fichier, attendu := range map[string]bool{"declenche.log": true, "ne-declenche-pas.log": false} {
				evenements := lireJournal(t, r.Source, filepath.Join(dossierTests, r.Nom, fichier))
				if len(evenements) == 0 {
					t.Errorf("%s : journal vide", fichier)
				}
				for i, e := range evenements {
					if r.Correspond(e) != attendu {
						t.Errorf("%s, ligne %d : déclenchée = %v, attendu %v", fichier, i+1, !attendu, attendu)
					}
				}
			}
		})
	}
	// Dans l'autre sens : chaque dossier de test doit avoir sa règle (sinon, règle renommée ou supprimée).
	dossiers, err := os.ReadDir(dossierTests)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dossiers {
		if !noms[d.Name()] {
			t.Errorf("regles/tests/%s : aucune règle de ce nom", d.Name())
		}
	}
}

// lireJournal décode toutes les lignes d'un journal d'exemple avec le décodeur de la source de la règle.
// Une ligne qui ne se décode pas fait échouer le test : un journal d'exemple doit être propre.
func lireJournal(t *testing.T, source, chemin string) []evenement.Evenement {
	t.Helper()
	if source != "caddy" {
		t.Fatalf("source %q : pas de décodeur dans ce test", source)
	}
	f, err := os.Open(chemin)
	if err != nil {
		t.Fatal(err) // journal absent : chaque règle doit avoir les deux
	}
	defer f.Close()
	var evenements []evenement.Evenement
	// bufio.Scanner suffit ici : ces journaux sont à nous, courts, et leurs lignes tiennent dans 64 Kio.
	lignes := bufio.NewScanner(f)
	for n := 1; lignes.Scan(); n++ {
		e, err := caddy.Decoder(lignes.Bytes())
		if err != nil {
			t.Fatalf("%s, ligne %d : %v", chemin, n, err)
		}
		evenements = append(evenements, e)
	}
	if err := lignes.Err(); err != nil {
		t.Fatal(err)
	}
	return evenements
}
