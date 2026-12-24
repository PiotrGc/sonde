// Test du tube nommé (mkfifo) : LINUX SEULEMENT (le suffixe _linux du nom de fichier), Windows n'en a pas.
package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestTubeNomme : tant que personne n'écrit dans le tube, la page dit que la source est fermée. Puis les lignes sont
// lues au fil de l'eau. Quand le programme qui écrit s'arrête, c'est une erreur, comme pour l'entrée standard.
func TestTubeNomme(t *testing.T) {
	exemple, err := os.ReadFile("exemples/journald.log")
	if err != nil {
		t.Fatal(err)
	}
	chemin := filepath.Join(t.TempDir(), "journald")
	if err := syscall.Mkfifo(chemin, 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ := nouvelleVeille(t, "", chemin, nil)
	v.seulementNeuf = true // comme dans le homelab : un tube n'a pas de fin où aller
	ctx, arreter := context.WithTimeout(context.Background(), 10*time.Second)
	defer arreter()
	fini := make(chan error, 1)
	go func() { fini <- v.lire(ctx, true) }()

	// attendre relit la page jusqu'à y trouver cette ligne.
	attendre := func(ligne string) {
		t.Helper()
		for range 500 {
			var b bytes.Buffer
			v.ecrireMetriques(&b)
			if strings.Contains(b.String(), ligne+"\n") {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("ligne jamais vue : %s", ligne)
	}
	time.Sleep(50 * time.Millisecond) // laisse la goroutine arriver à l'ouverture, qui doit bloquer
	attendre(`sonde_source_ouverte{source="journald"} 0`)

	ecrivain, err := os.OpenFile(chemin, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ecrivain.Write(exemple); err != nil {
		t.Fatal(err)
	}
	attendre(`sonde_source_ouverte{source="journald"} 1`)
	attendre(`sonde_lignes_total{source="journald",resultat="lue"} 12`)

	ecrivain.Close()
	if err := <-fini; err == nil || !strings.HasPrefix(err.Error(), "journald : ") {
		t.Errorf("tube fermé par celui qui écrit : erreur = %v", err)
	}
}
