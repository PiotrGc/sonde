// Tests du décodeur du journal de Racine : l'heure, le découpage du nom, les lignes cassées, l'affichage échappé.
package racine

import (
	"strings"
	"testing"
	"time"
)

const ligne = `{"ts":"2026-12-25T12:00:00.123Z","client":"192.0.2.10","nom":"WwW.Example.org.","type":"A","code":"NOERROR","resultat":"resolue","duree_ms":31.2,"reponses":2}`

func TestDecoder(t *testing.T) {
	e, err := Decoder([]byte(ligne))
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 25, 12, 0, 0, 123e6, time.UTC); e.Source != "racine" || !e.Heure.Equal(want) {
		t.Errorf("source %q, heure %v", e.Source, e.Heure)
	}
	for champ, attendu := range map[string]any{"nom": "WwW.Example.org.", "domaine": "example.org", "sous_domaine": "www", "resultat": "resolue"} {
		if v, _ := e.Champ(champ); v != attendu {
			t.Errorf("%s = %v, attendu %v", champ, v, attendu)
		}
	}
}

// TestDecouper : le domaine parent est fait des deux dernières étiquettes, sans majuscules ni point final.
func TestDecouper(t *testing.T) {
	for nom, attendu := range map[string][2]string{
		"a.b.example.org.": {"a.b", "example.org"},
		"example.org.":     {"", "example.org"},
		"org.":             {"", "org"},
		".":                {"", ""},
		"A.EXAMPLE.org":    {"a", "example.org"},
		`a\046b.x.test.`:   {`a\046b`, "x.test"}, // un point DANS une étiquette, échappé par Racine
		"www.a.co.uk.":     {"www.a", "co.uk"},   // la limite connue
	} {
		if sous, domaine := decouper(nom); sous != attendu[0] || domaine != attendu[1] {
			t.Errorf("%s → %q, %q ; attendu %q", nom, sous, domaine, attendu)
		}
	}
}

func TestLignesCassees(t *testing.T) {
	for nom, l := range map[string]string{
		"pas du JSON":     `{"ts":`,
		"null":            `null`,
		"sans heure":      strings.Replace(ligne, `"ts"`, `"t"`, 1),
		"heure illisible": strings.Replace(ligne, "2026-12-25T", "hier ", 1),
		"heure absurde":   strings.Replace(ligne, "2026", "0001", 1),
		"sans nom":        strings.Replace(ligne, `"nom"`, `"n"`, 1),
		"nom vide":        strings.Replace(ligne, "WwW.Example.org.", "", 1),
		"nom en nombre":   strings.Replace(ligne, `"WwW.Example.org."`, "3", 1),
	} {
		if _, err := Decoder([]byte(l)); err == nil {
			t.Errorf("%s : ligne acceptée", nom)
		} else if strings.Contains(err.Error(), "xample") {
			t.Errorf("%s : l'erreur dévoile le nom : %v", nom, err)
		}
	}
}

// TestResume : tout ce qui sert à l'analyste, et rien qui pilote le terminal.
func TestResume(t *testing.T) {
	e, err := Decoder([]byte(strings.Replace(ligne, "WwW.Example.org.", `\u001b[31m.example.org.`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	want := `2026-12-25T12:00:00.123Z "192.0.2.10" "\x1b[31m.example.org." "A" "NOERROR" "resolue"`
	if got := Resume(e); got != want {
		t.Errorf("Resume = %s\nattendu   %s", got, want)
	}
}
