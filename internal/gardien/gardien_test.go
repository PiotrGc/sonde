// Tests du décodeur du journal du Gardien : les quatre actions, les lignes cassées, l'affichage échappé.
package gardien

import (
	"strings"
	"testing"
	"time"
)

const ligne = `{"ts":"2026-12-26T17:00:00.123Z","action":"modifie","chemin":"/home/exemple/.ssh/config","type":"fichier","champs":["contenu","droits"],"droits_avant":"0600","droits":"0644"}`

func TestDecoder(t *testing.T) {
	for _, action := range []string{"ajoute", "modifie", "supprime", "illisible"} {
		e, err := Decoder([]byte(strings.Replace(ligne, "modifie", action, 1)))
		if err != nil {
			t.Fatalf("%s : %v", action, err)
		}
		if want := time.Date(2026, 12, 26, 17, 0, 0, 123e6, time.UTC); e.Source != "gardien" || !e.Heure.Equal(want) {
			t.Errorf("source %q, heure %v", e.Source, e.Heure)
		}
		if v, _ := e.Champ("chemin"); v != "/home/exemple/.ssh/config" {
			t.Errorf("chemin = %v", v)
		}
	}
}

// TestSigneDeVie : le seul signe accepté est celui que le Gardien écrit, sans chemin. Affiché, il ne dit que son action.
func TestSigneDeVie(t *testing.T) {
	e, err := Decoder([]byte(`{"ts":"2026-12-26T17:05:00.123Z","action":"en_vie"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := Resume(e); got != `2026-12-26T17:05:00.123Z "en_vie"` {
		t.Errorf("Resume = %s", got)
	}
}

func TestLignesCassees(t *testing.T) {
	for nom, l := range map[string]string{
		"pas du JSON":       `{"ts":`,
		"null":              `null`,
		"sans heure":        strings.Replace(ligne, `"ts"`, `"t"`, 1),
		"heure absurde":     strings.Replace(ligne, "2026", "0001", 1),
		"sans chemin":       strings.Replace(ligne, `"chemin"`, `"c"`, 1),
		"signe avec chemin": strings.Replace(ligne, "modifie", "en_vie", 1),
		"chemin en nombre":  strings.Replace(ligne, `"/home/exemple/.ssh/config"`, "3", 1),
		// Une action que Sonde ne connaît pas ne déclencherait aucune règle, sans que personne ne le voie.
		"action inconnue": strings.Replace(ligne, "modifie", "renomme", 1),
	} {
		if _, err := Decoder([]byte(l)); err == nil {
			t.Errorf("%s : ligne acceptée", nom)
		} else if strings.Contains(err.Error(), "exemple") {
			t.Errorf("%s : l'erreur dévoile le chemin : %v", nom, err)
		}
	}
}

// TestResume : ce qui est présent est affiché, et un nom de fichier piégé ne pilote pas le terminal.
func TestResume(t *testing.T) {
	for l, attendu := range map[string]string{
		ligne: `2026-12-26T17:00:00.123Z "modifie" "/home/exemple/.ssh/config" type="fichier" champs="contenu,droits" droits_avant="0600" droits="0644"`,
		`{"ts":"2026-12-26T17:00:00Z","action":"ajoute","chemin":"/a\u001b[31m\nb","type":"lien","cible":"/tmp/\u202ex"}`: `2026-12-26T17:00:00Z "ajoute" "/a\x1b[31m\nb" type="lien" cible="/tmp/\u202ex"`,
		`{"ts":"2026-12-26T17:00:00Z","action":"illisible","chemin":"/a","raison":"trop gros pour être lu"}`:              `2026-12-26T17:00:00Z "illisible" "/a" raison="trop gros pour être lu"`,
	} {
		e, err := Decoder([]byte(l))
		if err != nil {
			t.Fatal(err)
		}
		if got := Resume(e); got != attendu {
			t.Errorf("Resume = %s\nattendu   %s", got, attendu)
		}
	}
}
