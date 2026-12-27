// Paquet gardien : décoder une ligne du journal du Gardien (https://github.com/PiotrGc/gardien), qui dit quand un
// fichier sensible du PC change : une ligne JSON par changement.
//
//	{"ts":"2026-12-26T17:00:00.123Z","action":"modifie","chemin":"/home/exemple/.ssh/config","type":"fichier","champs":["contenu","droits"],"droits_avant":"0600","droits":"0644"}
//
// Utilisé par : main.go (option -gardien) et le test des journaux d'exemple (regles/tests/).
//
// Un nom de fichier est hostile : qui peut créer un fichier choisit son nom. Le Gardien l'échappe déjà, Resume
// l'échappe encore. Il ne contient jamais de « / » : un nom ne peut pas imiter un autre dossier.
package gardien

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// actions : celles que le Gardien écrit (internal/photo/comparer.go de son dépôt).
var actions = []string{"ajoute", "modifie", "supprime", "illisible"}

// Decoder transforme une ligne en Evenement de source « gardien ». Les champs restent tels que le Gardien les écrit.
// Une action inconnue est une ligne invalide, donc comptée et signalée : ignorée, elle ne déclencherait aucune règle
// sans que personne ne le voie.
func Decoder(ligne []byte) (evenement.Evenement, error) {
	var champs map[string]any
	if err := json.Unmarshal(ligne, &champs); err != nil {
		return evenement.Evenement{}, fmt.Errorf("JSON invalide : %w", err)
	}
	ts, _ := champs["ts"].(string)
	heure, err := time.Parse(time.RFC3339, ts) // accepte aussi les millisecondes
	if err != nil || heure.Unix() <= 0 {
		return evenement.Evenement{}, errors.New("champ ts absent ou hors limites")
	}
	if action, _ := champs["action"].(string); !slices.Contains(actions, action) {
		return evenement.Evenement{}, errors.New("champ action absent ou inconnu")
	}
	if chemin, _ := champs["chemin"].(string); chemin == "" {
		return evenement.Evenement{}, errors.New("champ chemin absent")
	}
	return evenement.Evenement{Heure: heure.UTC(), Source: "gardien", Champs: champs}, nil
}

// Resume rend une ligne lisible : heure, action, chemin, puis les autres champs présents.
// %q met les textes entre guillemets et échappe tout caractère non imprimable : rien ne pilote le terminal.
func Resume(e evenement.Evenement) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %q %q", e.Heure.Format(time.RFC3339Nano), e.Champs["action"], e.Champs["chemin"])
	for _, champ := range []string{"type", "champs", "droits_avant", "droits", "cible", "raison"} {
		switch v := e.Champs[champ].(type) {
		case string:
			fmt.Fprintf(&b, " %s=%q", champ, v)
		case []any: // « champs » : ce qui a changé
			textes := make([]string, len(v))
			for i, element := range v {
				textes[i] = fmt.Sprint(element)
			}
			fmt.Fprintf(&b, " %s=%q", champ, strings.Join(textes, ","))
		}
	}
	return b.String()
}
