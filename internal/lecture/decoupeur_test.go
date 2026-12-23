// Tests du découpeur : lignes coupées entre deux morceaux, lignes trop longues jetées, lignes vides sautées.
package lecture

import (
	"strings"
	"testing"
)

// collecte rend une fonction « rendre » qui copie chaque ligne (le découpeur réutilise sa mémoire).
func collecte(lignes *[]string) func([]byte) {
	return func(b []byte) { *lignes = append(*lignes, string(b)) }
}

// TestDecoupeurMorceaux : une ligne coupée en plusieurs Read est recollée ; la fin sans \n sort avec Fin.
func TestDecoupeurMorceaux(t *testing.T) {
	var lignes []string
	d := &Decoupeur{Max: 100}
	for _, morceau := range []string{"un\ndeu", "x\n", "\n", "trois\nquat", "re"} {
		d.Ajouter([]byte(morceau), collecte(&lignes))
	}
	if got := strings.Join(lignes, "|"); got != "un|deux|trois" {
		t.Fatalf("avant Fin : %q", got)
	}
	d.Fin(collecte(&lignes))
	if got := strings.Join(lignes, "|"); got != "un|deux|trois|quatre" {
		t.Fatalf("après Fin : %q", got)
	}
	if d.Jetees.Load() != 0 {
		t.Errorf("Jetees = %d, attendu 0", d.Jetees.Load())
	}
}

// TestDecoupeurTropLong : Max octets passent, Max+1 sont jetés (même arrivés en plusieurs morceaux),
// et la ligne suivante est lue normalement.
func TestDecoupeurTropLong(t *testing.T) {
	var lignes []string
	d := &Decoupeur{Max: 5}
	d.Ajouter([]byte("12345\n123"), collecte(&lignes))
	d.Ajouter([]byte("456\nok\n"), collecte(&lignes))
	d.Ajouter([]byte("abcdefgh"), collecte(&lignes)) // trop longue, et sans \n : Fin doit la compter
	d.Fin(collecte(&lignes))
	if got := strings.Join(lignes, "|"); got != "12345|ok" {
		t.Errorf("lignes = %q, attendu 12345|ok", got)
	}
	if d.Jetees.Load() != 2 {
		t.Errorf("Jetees = %d, attendu 2", d.Jetees.Load())
	}
}
