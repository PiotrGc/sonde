// Tests de la veille : plusieurs sources à la fois, et l'arrêt (fin du flux, Ctrl+C).
package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PiotrGc/sonde/internal/caddy"
	"github.com/PiotrGc/sonde/internal/gardien"
	"github.com/PiotrGc/sonde/internal/journald"
	"github.com/PiotrGc/sonde/internal/racine"
	"github.com/PiotrGc/sonde/internal/regle"
)

// nouvelleVeille prépare une veille sur ces deux chemins (« » : pas cette source), avec les règles du dépôt.
func nouvelleVeille(t *testing.T, cheminCaddy, cheminJournald string, entree io.Reader) (*veille, *bytes.Buffer) {
	t.Helper()
	regles, err := regle.Charger("regles")
	if err != nil {
		t.Fatal(err)
	}
	var sortie bytes.Buffer
	v := &veille{entree: entree, sortie: &sortie, regles: regles, detections: map[string]int{}}
	if cheminCaddy != "" {
		v.sources = append(v.sources, nouvelleSource("caddy", cheminCaddy, caddy.Decoder, caddy.Resume))
	}
	if cheminJournald != "" {
		v.sources = append(v.sources, nouvelleSource("journald", cheminJournald, journald.Decoder, journald.Resume))
	}
	return v, &sortie
}

// TestDeuxSources : les deux journaux d'exemple, lus en même temps, donnent chacun leurs détections et leur bilan.
func TestDeuxSources(t *testing.T) {
	f, err := os.Open("exemples/journald.log")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v, sortie := nouvelleVeille(t, "exemples/caddy.log", "-", f)
	if err := v.lire(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	for _, titre := range []string{"Traversée de chemin", "Ouverture de session", "Échec de sudo", "Shell root", "Service système qui redémarre"} {
		if n := strings.Count(sortie.String(), titre); n != 1 {
			t.Errorf("%q : %d détections, attendu 1\n%s", titre, n, sortie)
		}
	}
	if strings.Contains(sortie.String(), "redémarré par systemd") {
		t.Error("règle comptée par une corrélation affichée seule")
	}
	if strings.Contains(sortie.String(), "\x1b") {
		t.Error("séquence d'échappement du terminal affichée telle quelle")
	}
	var bilan bytes.Buffer
	v.bilan(&bilan)
	if want := "journald : lignes lues 12, invalides 1, trop longues 0"; !strings.Contains(bilan.String(), want) {
		t.Errorf("bilan sans %q :\n%s", want, &bilan)
	}
}

// TestViePrivee : le journal de Racine est un historique de navigation. La page /metrics n'en montre aucun nom, et la
// sortie seulement celui de la question qui déclenche l'alerte.
func TestViePrivee(t *testing.T) {
	v, sortie := nouvelleVeille(t, "", "", nil)
	v.sources = append(v.sources, nouvelleSource("racine", "regles/tests/tunnel-dns/declenche.log", racine.Decoder, racine.Resume))
	if err := v.lire(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(sortie.String(), "\n"); n != 1 || !strings.Contains(sortie.String(), ".fuite.test.") {
		t.Errorf("%d lignes affichées, attendu une seule, celle du tunnel :\n%s", n, sortie)
	}
	var b bytes.Buffer
	v.ecrireMetriques(&b)
	v.bilan(&b)
	if !strings.Contains(b.String(), `sonde_detections_total{regle="tunnel-dns",niveau="high",technique="T1071.004"} 1`+"\n") {
		t.Errorf("tunnel pas compté :\n%s", &b)
	}
	for _, interdit := range []string{".test", "example.org", "192.0.2.10"} {
		if strings.Contains(b.String(), interdit) {
			t.Errorf("la page ou le bilan contient %q", interdit)
		}
	}
}

// TestCheminsPasDansLaPage : un chemin, choisi par qui crée un fichier, va dans la sortie, jamais dans /metrics.
func TestCheminsPasDansLaPage(t *testing.T) {
	v, sortie := nouvelleVeille(t, "", "", nil)
	v.sources = append(v.sources, nouvelleSource("gardien", "regles/tests/cle-ssh-autorisee/declenche.log", gardien.Decoder, gardien.Resume))
	if err := v.lire(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(sortie.String(), "/.ssh/authorized_keys\""); n != 4 {
		t.Errorf("%d détections sur authorized_keys affichées, attendu 4 :\n%s", n, sortie)
	}
	var b bytes.Buffer
	v.ecrireMetriques(&b)
	if !strings.Contains(b.String(), `sonde_detections_total{regle="cle-ssh-autorisee",niveau="high",technique="T1098.004"} 10`+"\n") {
		t.Errorf("détections mal comptées :\n%s", &b)
	}
	for _, interdit := range []string{"/home", "/etc", "authorized_keys"} {
		if strings.Contains(b.String(), interdit) {
			t.Errorf("la page contient %q", interdit)
		}
	}
}

// TestJournalDePortier : Portier (https://github.com/PiotrGc/portier), mon reverse proxy, écrit son journal avec les clés de
// Caddy. « -caddy » le lit donc tel quel. Limite : Portier cache les valeurs après « ? », une attaque placée là ne se voit pas.
func TestJournalDePortier(t *testing.T) {
	v, sortie := nouvelleVeille(t, "", "", nil)
	s := nouvelleSource("caddy", "", caddy.Decoder, caddy.Resume)
	for _, cible := range []string{"/", "/.env", "/?fichier=REDACTED"} {
		v.traiter(s, []byte(`{"level":"info","ts":1766253600.25,"logger":"http.log.access.portier","msg":"handled request","request":`+
			`{"remote_ip":"127.0.0.1","client_ip":"192.0.2.9","proto":"HTTP/1.1","method":"GET","host":"a.test","uri":"`+cible+`",`+
			`"headers":{"User-Agent":["curl/8"]}},"status":404,"size":12,"duration":0.0015}`))
	}
	if s.lues != 3 || s.invalides != 0 || s.ignorees != 0 {
		t.Errorf("lues %d, invalides %d, ignorées %d", s.lues, s.invalides, s.ignorees)
	}
	if voulu := `2025-12-20T18:00:00.25Z "192.0.2.9" "GET" "/.env" 404 "curl/8"` + "\n"; strings.Count(sortie.String(), "\n") != 1 || !strings.HasSuffix(sortie.String(), voulu) {
		t.Errorf("affiché :\n%s", sortie)
	}
}

// TestSigneDeVie : le signe de vie du Gardien est une ligne lue, ni perdue, ni détectée, et aucune règle ne sonne.
func TestSigneDeVie(t *testing.T) {
	v, sortie := nouvelleVeille(t, "", "", nil)
	s := nouvelleSource("gardien", "", gardien.Decoder, gardien.Resume)
	v.traiter(s, []byte(`{"ts":"2026-12-26T17:05:00.123Z","action":"en_vie"}`))
	if s.lues != 1 || s.invalides != 0 || s.derniere.IsZero() || sortie.String() != "" {
		t.Errorf("lues %d, invalides %d, dernière %v, affiché %q", s.lues, s.invalides, s.derniere, sortie)
	}
}

// TestFluxTermine : la fin de l'entrée standard est normale en lecture simple, une erreur quand on la suit, même
// si l'autre source va bien. Sinon, journalctl tué laisserait Sonde tourner sans rien voir.
func TestFluxTermine(t *testing.T) {
	v, _ := nouvelleVeille(t, "", "-", strings.NewReader(""))
	if err := v.lire(context.Background(), false); err != nil {
		t.Errorf("lecture simple : %v", err)
	}
	chemin := filepath.Join(t.TempDir(), "acces.log")
	if err := os.WriteFile(chemin, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, arreter := context.WithTimeout(context.Background(), 10*time.Second)
	defer arreter()
	v, _ = nouvelleVeille(t, chemin, "-", strings.NewReader(""))
	if err := v.lire(ctx, true); err == nil || !strings.HasPrefix(err.Error(), "journald : ") {
		t.Errorf("flux suivi puis terminé : erreur = %v", err)
	}
}

// TestArret : Ctrl+C rend la main sans erreur, même si l'entrée standard n'envoie rien (lecture bloquée).
func TestArret(t *testing.T) {
	bloquee, ecrivain := io.Pipe()
	defer ecrivain.Close()
	v, _ := nouvelleVeille(t, "", "-", bloquee)
	ctx, arreter := context.WithCancel(context.Background())
	fini := make(chan error, 1)
	go func() { fini <- v.lire(ctx, true) }()
	arreter()
	select {
	case err := <-fini:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lire ne rend pas la main")
	}
}

// TestSourceIllisible : une source absente est une erreur, dans les deux façons de lire.
func TestSourceIllisible(t *testing.T) {
	for _, suivre := range []bool{false, true} {
		v, _ := nouvelleVeille(t, filepath.Join(t.TempDir(), "absent"), "", nil)
		if err := v.lire(context.Background(), suivre); err == nil {
			t.Errorf("suivre=%v : pas d'erreur", suivre)
		}
	}
}
