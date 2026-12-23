// Paquet journald : décoder une entrée du journal système, telle que l'écrit « journalctl -a -o json » (un objet
// JSON plat par ligne, presque toutes les valeurs en texte).
// Utilisé par : main.go (option -journald) et le test des journaux d'exemple (regles/tests/).
//
// À qui se fier dans une entrée : les champs qui commencent par « _ » (_COMM, _UID…) sont écrits par journald, un
// programme ne peut pas les falsifier. Les autres (MESSAGE, SYSLOG_IDENTIFIER…) viennent du programme : n'importe
// quel compte peut écrire « logger -t sudo … ». Il peut donc provoquer une fausse alerte. Une corrélation doit, elle,
// s'appuyer sur un champ sûr : une fausse rafale ferait taire l'alerte pendant une fenêtre (voir redemarrage-service).
package journald

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// tsMax borne l'heure lue, en microsecondes : au-delà (an 5138), l'entrée est fausse. Même borne que pour Caddy.
const tsMax = 1e17

// Decoder transforme une ligne de « journalctl -o json » en Evenement de source « journald ».
// L'heure est celle de la réception par journald (__REALTIME_TIMESTAMP), pas celle qu'annonce le programme.
func Decoder(ligne []byte) (evenement.Evenement, error) {
	var champs map[string]any
	if err := json.Unmarshal(ligne, &champs); err != nil {
		return evenement.Evenement{}, fmt.Errorf("JSON invalide : %w", err)
	}
	texteTS, _ := champs["__REALTIME_TIMESTAMP"].(string)
	ts, err := strconv.ParseInt(texteTS, 10, 64)
	if err != nil || ts <= 0 || ts > tsMax {
		return evenement.Evenement{}, errors.New("champ __REALTIME_TIMESTAMP absent ou hors limites")
	}
	for nom, valeur := range champs {
		champs[nom] = enClair(valeur)
	}
	return evenement.Evenement{Heure: time.UnixMicro(ts).UTC(), Source: "journald", Champs: champs}, nil
}

// enClair remet en texte une valeur que journalctl, sans -a, a écrite en liste d'octets ([115, 117, 100, 111]) parce
// qu'elle contient un caractère non imprimable. Sans cela, un seul caractère de contrôle dans un message suffirait
// pour qu'aucune règle ne le voie. Un champ présent plusieurs fois est une liste de valeurs : elle reste une
// liste, chaque valeur étant remise en clair.
func enClair(valeur any) any {
	liste, ok := valeur.([]any)
	if !ok || len(liste) == 0 {
		return valeur
	}
	octets := make([]byte, 0, len(liste))
	for _, element := range liste {
		n, ok := element.(float64)
		if !ok || n < 0 || n > 255 || n != float64(byte(n)) {
			break
		}
		octets = append(octets, byte(n))
	}
	if len(octets) == len(liste) {
		return string(octets)
	}
	for i := range liste {
		liste[i] = enClair(liste[i])
	}
	return liste
}

// Resume rend une ligne lisible : heure, programme, unité systemd, message.
// %q met les textes entre guillemets et échappe tout caractère non imprimable : rien ne pilote le terminal.
// Le message peut contenir une commande entière, donc un mot de passe tapé en argument : il ne va que sur la
// sortie standard, jamais dans une métrique ni une alerte.
func Resume(e evenement.Evenement) string {
	unite := texte(e, "UNIT") // l'unité dont parle systemd ; sinon celle du programme qui écrit
	for _, champ := range []string{"USER_UNIT", "_SYSTEMD_UNIT"} {
		if unite == "-" {
			unite = texte(e, champ)
		}
	}
	return fmt.Sprintf("%s %q %q %q", e.Heure.Format(time.RFC3339Nano), texte(e, "SYSLOG_IDENTIFIER"), unite, texte(e, "MESSAGE"))
}

// texte lit un champ texte ; « - » s'il manque ou n'est pas un texte.
func texte(e evenement.Evenement, champ string) string {
	v, _ := e.Champ(champ)
	if s, ok := v.(string); ok {
		return s
	}
	return "-"
}
