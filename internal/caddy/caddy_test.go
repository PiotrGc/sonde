// Tests du décodeur des journaux d'accès de Caddy. Les lignes sont fictives (IP de documentation, RFC 5737),
// mais leur forme suit les clés relevées sur le vrai Caddy du homelab le 20/12/2026.
package caddy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// acces est une ligne d'accès fictive ; %s reçoit l'URI, pour les tests qui la font varier.
const acces = `{"level":"info","ts":1766253600.25,"logger":"http.log.access.log0","msg":"handled request",` +
	`"request":{"remote_ip":"203.0.113.7","client_ip":"203.0.113.7","proto":"HTTP/1.1","method":"GET",` +
	`"host":"homelab.example","uri":"%s","headers":{"User-Agent":["sqlmap/1.8"],"Authorization":["REDACTED"],` +
	`"Cookie":["REDACTED"]}},"status":404,"size":0,"duration":0.001}`

// ligne rend la ligne d'accès avec l'URI donnée, déjà échappée pour JSON.
func ligne(uri string) []byte { return []byte(strings.Replace(acces, "%s", uri, 1)) }

// TestDecoderAcces : heure exacte (fraction de seconde comprise), source, champs lisibles par chemin.
func TestDecoderAcces(t *testing.T) {
	e, err := Decoder(ligne("/.env"))
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2025, 12, 20, 18, 0, 0, 250_000_000, time.UTC); !e.Heure.Equal(want) {
		t.Errorf("Heure = %v, attendu %v", e.Heure, want)
	}
	// Le bruit du flottant ne doit pas se voir : .12 reste .120000, pas .119999886.
	e12, err := Decoder([]byte(`{"logger":"http.log.access.log0","ts":1766253600.12}`))
	if err != nil || e12.Heure.Nanosecond() != 120_000_000 {
		t.Errorf("ts .12 : %v, %v", e12.Heure, err)
	}
	if e.Source != "caddy" {
		t.Errorf("Source = %q", e.Source)
	}
	if v, _ := e.Champ("request.uri"); v != "/.env" {
		t.Errorf("request.uri = %v", v)
	}
}

// TestDecoderRetireLesSecrets : Authorization et Cookie ne survivent pas au décodage, même masqués.
func TestDecoderRetireLesSecrets(t *testing.T) {
	e, err := Decoder(ligne("/"))
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range []string{"Authorization", "Cookie"} {
		if _, ok := e.Champ("request.headers." + en); ok {
			t.Errorf("en-tête %s gardé", en)
		}
	}
	if _, ok := e.Champ("request.headers.User-Agent"); !ok {
		t.Error("User-Agent perdu")
	}
}

// TestDecoderRefus : les lignes qui ne sont pas des accès sont ErrPasUnAcces ; les lignes cassées, une autre erreur.
func TestDecoderRefus(t *testing.T) {
	pasAcces := []string{
		`{"level":"info","ts":1766253600,"logger":"http","msg":"server running"}`,
		`{"level":"error","ts":1766253600,"logger":"http.log.error.log0","status":502}`,
		`null`,
	}
	for _, l := range pasAcces {
		if _, err := Decoder([]byte(l)); !errors.Is(err, ErrPasUnAcces) {
			t.Errorf("%s : err = %v, attendu ErrPasUnAcces", l, err)
		}
	}
	casses := []string{
		`pas du json`,
		`[1,2]`,
		`{"logger":"http.log.access.log0"}`, // pas de ts
		`{"logger":"http.log.access.log0","ts":"hier"}`,        // ts pas un nombre
		`{"logger":"http.log.access.log0","ts":-5}`,            // ts négatif
		`{"logger":"http.log.access.log0","ts":1e300}`,         // ts absurde
		`{"logger":"http.log.access.log0","ts":1766253600.5,"`, // ligne tronquée
	}
	for _, l := range casses {
		if _, err := Decoder([]byte(l)); err == nil || errors.Is(err, ErrPasUnAcces) {
			t.Errorf("%s : err = %v, attendu une erreur de ligne invalide", l, err)
		}
	}
}

// TestResumeSansEchappement : une URI piégée (séquence d'échappement du terminal) sort échappée, jamais brute.
func TestResumeSansEchappement(t *testing.T) {
	e, err := Decoder(ligne(`/\u001b[2Jpiege\u202e`))
	if err != nil {
		t.Fatal(err)
	}
	r := Resume(e)
	if strings.ContainsAny(r, "\x1b\u202e") {
		t.Fatalf("caractère de contrôle brut dans %q", r)
	}
	want := `2025-12-20T18:00:00.25Z "203.0.113.7" "GET" "/\x1b[2Jpiege\u202e" 404 "sqlmap/1.8"`
	if r != want {
		t.Errorf("Resume =\n%s\nattendu\n%s", r, want)
	}
}

// TestResumeChampsManquants : une ligne d'accès sans requête se résume quand même, avec des tirets.
func TestResumeChampsManquants(t *testing.T) {
	e, err := Decoder([]byte(`{"logger":"http.log.access.log0","ts":1766253600}`))
	if err != nil {
		t.Fatal(err)
	}
	if r := Resume(e); r != `2025-12-20T18:00:00Z "-" "-" "-" 0 "-"` {
		t.Errorf("Resume = %s", r)
	}
}
