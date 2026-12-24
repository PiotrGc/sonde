// Tests de la page /metrics : son contenu, ce qu'elle ne doit pas dévoiler, et l'accord avec les fichiers de
// Prometheus et de Grafana, qui interrogent ces métriques par leur nom.
package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// page rend la page après la lecture des deux journaux d'exemple.
func page(t *testing.T) string {
	t.Helper()
	v, _ := nouvelleVeille(t, "exemples/caddy.log", "exemples/journald.log", nil)
	if err := v.lire(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	v.ecrireMetriques(&b)
	return b.String()
}

// TestPageMetriques : les compteurs des deux journaux d'exemple, et rien qui vienne de leur contenu.
func TestPageMetriques(t *testing.T) {
	p := page(t)
	for _, ligne := range []string{
		`sonde_info{version="` + version + `"} 1`,
		`sonde_lignes_total{source="journald",resultat="lue"} 12`,
		`sonde_lignes_total{source="journald",resultat="invalide"} 1`,
		`sonde_lignes_total{source="caddy",resultat="trop_longue"} 0`,
		`sonde_source_ouverte{source="caddy"} 1`,
		`sonde_derniere_ligne_timestamp_seconds{source="journald"} 1766253800`,
		`sonde_detections_total{regle="user-agent-outil",niveau="medium",technique="T1595.002"} 2`,
		`sonde_detections_total{regle="boucle-service",niveau="high",technique=""} 1`,
		`sonde_detections_total{regle="rafale-401",niveau="high",technique="T1110.001"} 0`,
		`sonde_groupes_perdus_total 0`,
	} {
		if !strings.Contains(p, ligne+"\n") {
			t.Errorf("ligne absente : %s", ligne)
		}
	}
	for _, interdit := range []string{"203.0.113.7", "alice", "exemple.service", ".env", "reponse-401"} {
		if strings.Contains(p, interdit) {
			t.Errorf("la page contient %q", interdit)
		}
	}
	if t.Failed() {
		t.Log(p)
	}
}

// TestPageAvantLecture : avant toute ligne, chaque règle est déjà là, à 0, et l'heure de la dernière ligne est absente.
func TestPageAvantLecture(t *testing.T) {
	v, _ := nouvelleVeille(t, "exemples/caddy.log", "", nil)
	var b bytes.Buffer
	v.ecrireMetriques(&b)
	if n := strings.Count(b.String(), "\nsonde_detections_total{"); n != 10 {
		t.Errorf("%d règles exposées, attendu 10 (14 moins les 4 comptées)", n)
	}
	if !strings.Contains(b.String(), "\nsonde_source_ouverte{source=\"caddy\"} 0\n") {
		t.Error("source dite ouverte avant la lecture")
	}
	if strings.Contains(b.String(), "\nsonde_derniere_ligne_timestamp_seconds{") {
		t.Error("heure de la dernière ligne donnée sans aucune ligne")
	}
}

// TestServeurMetriques : seul GET /metrics répond.
func TestServeurMetriques(t *testing.T) {
	v, _ := nouvelleVeille(t, "exemples/caddy.log", "", nil)
	for requete, attendu := range map[string]int{"GET /metrics": 200, "POST /metrics": 405, "GET /": 404} {
		methode, chemin, _ := strings.Cut(requete, " ")
		r := httptest.NewRecorder()
		serveurMetriques(v).Handler.ServeHTTP(r, httptest.NewRequest(methode, chemin, nil))
		if r.Code != attendu {
			t.Errorf("%s : %d, attendu %d", requete, r.Code, attendu)
		}
	}
}

// TestVerifierAdresse : la page n'a pas de mot de passe, elle n'écoute que sur une adresse locale ou privée.
func TestVerifierAdresse(t *testing.T) {
	for adresse, bonne := range map[string]bool{
		"127.0.0.1:9102": true, "[::1]:9102": true, "10.213.47.2:9102": true,
		":9102": false, "0.0.0.0:9102": false, "[::]:9102": false, "203.0.113.7:9102": false, "localhost:9102": false, "127.0.0.1": false,
	} {
		if err := verifierAdresse(adresse); (err == nil) != bonne {
			t.Errorf("%s : %v", adresse, err)
		}
	}
}

// TestSeulementNeuf : avec les métriques, l'ancien contenu du fichier n'est pas relu. Chaque redémarrage
// renverrait sinon toutes les vieilles alertes sur le téléphone.
func TestSeulementNeuf(t *testing.T) {
	ligne, err := os.ReadFile("exemples/caddy.log")
	if err != nil {
		t.Fatal(err)
	}
	for _, neuf := range []bool{false, true} {
		chemin := filepath.Join(t.TempDir(), "acces.log")
		if err := os.WriteFile(chemin, ligne, 0o600); err != nil {
			t.Fatal(err)
		}
		v, _ := nouvelleVeille(t, chemin, "", nil)
		v.seulementNeuf = neuf
		ctx, arreter := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer arreter()
		if err := v.lire(ctx, true); err != nil {
			t.Fatal(err)
		}
		v.mu.Lock()
		if lues := v.sources[0].lues; (lues == 0) != neuf {
			t.Errorf("seulementNeuf=%v : %d lignes lues", neuf, lues)
		}
		v.mu.Unlock()
	}
}

// TestFichiersPrometheus : chaque métrique nommée dans les alertes et le tableau de bord existe vraiment dans la page. Une
// alerte sur un nom mal écrit ne se déclencherait jamais, sans aucune erreur.
func TestFichiersPrometheus(t *testing.T) {
	p := page(t)
	for _, fichier := range []string{"prometheus/alertes.yml", "grafana/sonde.json"} {
		texte, err := os.ReadFile(fichier)
		if err != nil {
			t.Fatal(err)
		}
		noms := regexp.MustCompile(`\bsonde_[a-z_]+`).FindAllString(string(texte), -1)
		if len(noms) == 0 {
			t.Errorf("%s : aucune métrique de Sonde", fichier)
		}
		for _, nom := range noms {
			if !strings.Contains(p, "# TYPE "+nom+" ") {
				t.Errorf("%s : métrique inconnue %s", fichier, nom)
			}
		}
	}
}
