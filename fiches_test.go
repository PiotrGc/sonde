// Test des fiches de réponse : une règle qui peut alerter sans que je sache quoi faire est une règle à moitié finie.
package main

import (
	"os"
	"strings"
	"testing"

	"github.com/PiotrGc/sonde/internal/regle"
)

// TestFichesDeReponse : chaque règle affichée a sa fiche, avec son niveau et sa technique, et aucune fiche ne parle d'une
// règle disparue.
func TestFichesDeReponse(t *testing.T) {
	texte, err := os.ReadFile("docs/fiches-de-reponse.md")
	if err != nil {
		t.Fatal(err)
	}
	regles, err := regle.Charger("regles")
	if err != nil {
		t.Fatal(err)
	}
	attendues := 0
	for _, r := range regles {
		if r.Comptee {
			continue // jamais affichée seule
		}
		attendues++
		entete := "\n## " + r.Nom + "\n*" + r.Niveau + ", " + techniques(r.Tags)
		if !strings.Contains(string(texte), entete) {
			t.Errorf("fiche absente, ou niveau et technique différents de la règle : %q", entete)
		}
	}
	// Une section de plus : les alertes sur Sonde elle-même.
	if n := strings.Count(string(texte), "\n## "); n != attendues+1 {
		t.Errorf("%d sections, attendu %d", n, attendues+1)
	}
}
