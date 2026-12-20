// Tests du type Evenement : la lecture d'un champ par son chemin pointé.
// Les données sont fictives : 203.0.113.7 est une IP réservée à la documentation (RFC 5737).
package evenement

import (
	"encoding/json"
	"testing"
)

// exemple rend un événement Caddy fictif, décodé comme le fera le vrai lecteur (encoding/json → map[string]any).
func exemple(t *testing.T) Evenement {
	t.Helper()
	brut := `{"status":401,"request":{"client_ip":"203.0.113.7","uri":"/.env",
		"headers":{"User-Agent":["sqlmap/1.8"]}}}`
	var champs map[string]any
	if err := json.Unmarshal([]byte(brut), &champs); err != nil {
		t.Fatal(err)
	}
	return Evenement{Source: "caddy", Champs: champs}
}

// TestChampTrouve : un champ du premier niveau et un champ imbriqué sont trouvés avec leur valeur.
func TestChampTrouve(t *testing.T) {
	e := exemple(t)
	cas := map[string]any{
		"status":            float64(401), // encoding/json décode tout nombre en float64
		"request.client_ip": "203.0.113.7",
		"request.uri":       "/.env",
	}
	for chemin, attendu := range cas {
		v, ok := e.Champ(chemin)
		if !ok || v != attendu {
			t.Errorf("Champ(%q) = %v, %v ; attendu %v, true", chemin, v, ok, attendu)
		}
	}
	// Une valeur tableau (les en-têtes HTTP de Caddy) est rendue telle quelle : les règles décideront.
	v, ok := e.Champ("request.headers.User-Agent")
	if l, estListe := v.([]any); !ok || !estListe || len(l) != 1 || l[0] != "sqlmap/1.8" {
		t.Errorf("User-Agent = %v, %v ; attendu [sqlmap/1.8], true", v, ok)
	}
}

// TestChampAbsent : un chemin faux, un chemin qui traverse une valeur simple, un chemin vide → absent, sans panique.
func TestChampAbsent(t *testing.T) {
	e := exemple(t)
	for _, chemin := range []string{"inconnu", "request.inconnu", "status.code", "request.uri.x", "", "request."} {
		if v, ok := e.Champ(chemin); ok {
			t.Errorf("Champ(%q) = %v, true ; attendu absent", chemin, v)
		}
	}
	// Un événement sans champs du tout ne doit pas paniquer.
	if _, ok := (Evenement{}).Champ("status"); ok {
		t.Error("événement vide : champ trouvé")
	}
}
