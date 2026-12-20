// Paquet caddy : décoder une ligne du journal d'accès de Caddy (format JSON, une ligne par requête).
// Clés relevées sur le vrai Caddy du homelab le 20/12/2026 (sans recopier de valeur) : logger
// « http.log.access.logN », ts (secondes Unix, flottant), request.{client_ip, method, host, uri, headers},
// status, size, duration. Le même flux contient d'autres journaux (démarrage, erreurs) : ils sont écartés.
package caddy

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/PiotrGc/sonde/internal/evenement"
)

// ErrPasUnAcces signale une ligne JSON valide qui n'est pas un accès (démarrage, erreur…) : à ignorer,
// sans la compter comme invalide.
var ErrPasUnAcces = errors.New("pas une ligne d'accès")

// tsMax borne l'heure lue : au-delà (an 5138), la ligne est fausse. Évite aussi un dépassement à la conversion.
const tsMax = 1e11

// enTetesSecrets ne doivent jamais sortir de Sonde. Caddy les masque déjà (« REDACTED ») sauf si
// log_credentials est activé : on les retire quand même, au cas où.
var enTetesSecrets = []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie"}

// Decoder transforme une ligne de journal en Evenement de source « caddy ».
// Rend ErrPasUnAcces pour un autre journal de Caddy, une autre erreur pour une ligne cassée.
func Decoder(ligne []byte) (evenement.Evenement, error) {
	var champs map[string]any
	if err := json.Unmarshal(ligne, &champs); err != nil {
		return evenement.Evenement{}, fmt.Errorf("JSON invalide : %w", err)
	}
	// « null » décode sans erreur en une map nil : la conversion de type ci-dessous rend alors "".
	logger, _ := champs["logger"].(string)
	if !strings.HasPrefix(logger, "http.log.access") {
		return evenement.Evenement{}, ErrPasUnAcces
	}
	ts, ok := champs["ts"].(float64)
	if !ok || ts <= 0 || ts > tsMax {
		return evenement.Evenement{}, errors.New("champ ts absent ou hors limites")
	}
	if requete, ok := champs["request"].(map[string]any); ok {
		if entetes, ok := requete["headers"].(map[string]any); ok {
			for _, nom := range enTetesSecrets {
				delete(entetes, nom)
			}
		}
	}
	// ts = secondes.fraction : la partie entière donne les secondes, la fraction les nanosecondes.
	// Un float64 vers 1,7 milliard n'est précis qu'à ~0,2 µs : on arrondit à la microseconde, sinon
	// 1766253600.12 s'afficherait .119999886.
	secondes, fraction := math.Modf(ts)
	heure := time.Unix(int64(secondes), int64(fraction*1e9)).Round(time.Microsecond).UTC()
	return evenement.Evenement{Heure: heure, Source: "caddy", Champs: champs}, nil
}

// Resume rend une ligne lisible : heure, IP, méthode, URI, statut, user-agent.
// Tous les textes viennent de l'extérieur : %q les met entre guillemets et échappe tout caractère non
// imprimable (séquences d'échappement du terminal, inversion bidi), donc rien ne peut piloter le terminal.
func Resume(e evenement.Evenement) string {
	statut, _ := e.Champ("status")
	code, _ := statut.(float64)
	return fmt.Sprintf("%s %q %q %q %d %q", e.Heure.Format(time.RFC3339Nano),
		texte(e, "request.client_ip"), texte(e, "request.method"), texte(e, "request.uri"),
		int(code), texte(e, "request.headers.User-Agent"))
}

// texte lit un champ texte, ou le premier élément d'une liste de textes (les en-têtes HTTP) ; « - » sinon.
func texte(e evenement.Evenement, chemin string) string {
	v, _ := e.Champ(chemin)
	if liste, ok := v.([]any); ok && len(liste) > 0 {
		v = liste[0]
	}
	if s, ok := v.(string); ok {
		return s
	}
	return "-"
}
