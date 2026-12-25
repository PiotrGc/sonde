// Paquet racine : décoder une ligne du journal de Racine (https://github.com/PiotrGc/racine), mon résolveur DNS :
// une ligne JSON par question.
//
//	{"ts":"2026-12-25T12:00:00.123Z","client":"127.0.0.1","nom":"example.org.","type":"A","code":"NOERROR","resultat":"resolue","duree_ms":31.2,"reponses":2}
//
// Utilisé par : main.go (option -racine) et le test des journaux d'exemple (regles/tests/).
//
// Vie privée : ces noms sont mon historique de navigation. Sonde n'affiche que ceux d'une détection (main.go refuse
// -racine sans -regles), et aucun ne va dans /metrics.
package racine

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// Decoder transforme une ligne en Evenement de source « racine », et y ajoute deux champs calculés pour les règles :
// « domaine » et « sous_domaine » (voir decouper). Les autres champs restent tels que Racine les écrit.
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
	nom, _ := champs["nom"].(string)
	if nom == "" {
		return evenement.Evenement{}, errors.New("champ nom absent")
	}
	champs["sous_domaine"], champs["domaine"] = decouper(nom)
	return evenement.Evenement{Heure: heure.UTC(), Source: "racine", Champs: champs}, nil
}

// decouper sépare « a.b.example.org. » en « a.b » et « example.org » : le domaine parent est fait des deux dernières
// étiquettes. En minuscules : le DNS ne distingue pas la casse, et certains clients la tirent au hasard ; un même nom
// compterait sinon pour plusieurs. Un point à l'intérieur d'une étiquette est écrit \046 par Racine : aucun doute.
// shortcut: sans la liste des suffixes publics, « a.co.uk » et « b.co.uk » ont le même parent, « co.uk ». L'erreur va
// vers la fausse alerte, jamais vers le tunnel manqué ; à revoir si co.uk, github.io… font sonner pour rien.
func decouper(nom string) (sousDomaine, domaine string) {
	nom = strings.ToLower(strings.TrimSuffix(nom, "."))
	i := strings.LastIndexByte(nom, '.')
	if i >= 0 {
		i = strings.LastIndexByte(nom[:i], '.')
	}
	if i < 0 {
		return "", nom
	}
	return nom[:i], nom[i+1:]
}

// Resume rend une ligne lisible : heure, client, nom, type, code, résultat.
// %q met les textes entre guillemets et échappe tout caractère non imprimable : rien ne pilote le terminal.
func Resume(e evenement.Evenement) string {
	return fmt.Sprintf("%s %q %q %q %q %q", e.Heure.Format(time.RFC3339Nano), texte(e, "client"), texte(e, "nom"),
		texte(e, "type"), texte(e, "code"), texte(e, "resultat"))
}

// texte lit un champ texte ; « - » s'il manque ou n'est pas un texte.
func texte(e evenement.Evenement, champ string) string {
	v, _ := e.Champ(champ)
	if s, ok := v.(string); ok {
		return s
	}
	return "-"
}
