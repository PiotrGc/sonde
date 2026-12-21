// Tests de Lire (un fichier d'un coup) et de Suivre (comme « tail -F ») : fichier qui grossit,
// rotation (renommé puis recréé), troncature, départ à la fin du fichier.
package lecture

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestLire : tout le flux est découpé, la dernière ligne sans \n comprise.
func TestLire(t *testing.T) {
	var lignes []string
	d := &Decoupeur{Max: MaxLigne}
	if err := Lire(strings.NewReader("a\nb\nc"), d, collecte(&lignes)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(lignes, "|"); got != "a|b|c" {
		t.Errorf("lignes = %q", got)
	}
}

// suivi lance Suivre dans une goroutine et rend le canal des lignes lues et la fonction d'arrêt.
func suivi(t *testing.T, chemin string, depuisDebut bool) (<-chan string, func()) {
	t.Helper()
	ctx, arreter := context.WithCancel(context.Background())
	lignes := make(chan string, 10)
	fini := make(chan error, 1)
	go func() {
		d := &Decoupeur{Max: MaxLigne}
		fini <- Suivre(ctx, chemin, depuisDebut, 5*time.Millisecond, d, func(b []byte) { lignes <- string(b) })
	}()
	return lignes, func() {
		arreter()
		if err := <-fini; err != nil {
			t.Errorf("Suivre : %v", err)
		}
	}
}

// attendre lit la prochaine ligne, ou échoue au bout de 2 s.
func attendre(t *testing.T, lignes <-chan string, attendue string) {
	t.Helper()
	select {
	case l := <-lignes:
		if l != attendue {
			t.Fatalf("ligne = %q, attendu %q", l, attendue)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ligne %q jamais lue", attendue)
	}
}

// ajouter écrit à la fin du fichier, comme le fait Caddy.
func ajouter(t *testing.T, chemin, texte string) {
	t.Helper()
	f, err := os.OpenFile(chemin, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(texte); err != nil {
		t.Fatal(err)
	}
}

// TestSuivreRotationEtTroncature : les lignes ajoutées sont lues ; après une rotation (renommé, recréé)
// on lit le nouveau fichier depuis son début ; après une troncature, on repart du début.
// LINUX SEULEMENT : Windows refuse de renommer un fichier ouvert par un autre lecteur, donc la rotation
// ne se simule pas là-bas. Sonde ne tourne que sous Linux (le homelab).
func TestSuivreRotationEtTroncature(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("LINUX SEULEMENT : Windows ne renomme pas un fichier ouvert")
	}
	chemin := filepath.Join(t.TempDir(), "acces.log")
	ajouter(t, chemin, "a\n")
	lignes, arreter := suivi(t, chemin, true)
	defer arreter()

	attendre(t, lignes, "a")
	ajouter(t, chemin, "b\n")
	attendre(t, lignes, "b")

	// Rotation : l'ancien fichier est renommé, un nouveau prend sa place.
	// Caddy peut encore écrire une ligne dans l'ancien fichier juste après le renommage : elle doit être lue,
	// avant celles du nouveau.
	if err := os.Rename(chemin, chemin+".1"); err != nil {
		t.Fatal(err)
	}
	ajouter(t, chemin+".1", "c\n")
	ajouter(t, chemin, "ddd\n")
	attendre(t, lignes, "c")
	attendre(t, lignes, "ddd")

	// Troncature (copytruncate) : le fichier est vidé puis réécrit, plus court qu'avant.
	if err := os.WriteFile(chemin, []byte("e\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	attendre(t, lignes, "e")
}

// TestSuivreDepuisLaFin : sans depuisDebut, ce qui était déjà dans le fichier n'est pas relu.
func TestSuivreDepuisLaFin(t *testing.T) {
	chemin := filepath.Join(t.TempDir(), "acces.log")
	ajouter(t, chemin, "ancienne\n")
	lignes, arreter := suivi(t, chemin, false)
	defer arreter()
	time.Sleep(20 * time.Millisecond) // laisse Suivre ouvrir le fichier et aller à la fin
	ajouter(t, chemin, "nouvelle\n")
	attendre(t, lignes, "nouvelle")
}

// TestSuivreFichierAbsent : un fichier qui n'existe pas au départ est une erreur, pas une attente sans fin.
func TestSuivreFichierAbsent(t *testing.T) {
	d := &Decoupeur{Max: MaxLigne}
	err := Suivre(context.Background(), filepath.Join(t.TempDir(), "absent"), true, time.Millisecond, d, func([]byte) {})
	if err == nil {
		t.Error("pas d'erreur pour un fichier absent")
	}
}
