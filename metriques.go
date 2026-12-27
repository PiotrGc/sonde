// La page /metrics de Sonde, au format texte de Prometheus, écrite à la main comme dans mes autres apps (pas de
// client_golang : une dépendance pour quelques lignes). Prometheus la lit, et ses règles (prometheus/alertes.yml)
// préviennent le téléphone par l'Alertmanager et le ntfy du homelab.
//
// Aucune étiquette ne vient d'un journal (ni IP, ni URI, ni nom de compte, ni nom de domaine, ni chemin) : la page ne dévoile rien, et un attaquant
// ne peut pas créer des séries sans fin dans Prometheus. L'IP se lit dans la sortie standard de Sonde.
//
// Le format (version 0.0.4) : https://prometheus.io/docs/instrumenting/exposition_formats/
package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// verifierAdresse n'accepte qu'une IP de la machine elle-même ou d'un réseau privé, avec un port. La page n'a pas
// de mot de passe : « :9102 » ou « 0.0.0.0:9102 », qui écoutent partout, sont refusés.
func verifierAdresse(adresse string) error {
	hote, _, err := net.SplitHostPort(adresse)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(hote); ip == nil || !ip.IsLoopback() && !ip.IsPrivate() {
		return fmt.Errorf("adresse %q : attendu une IP locale ou privée et un port (127.0.0.1:9102)", adresse)
	}
	return nil
}

// serveurMetriques rend le serveur de la page. Délais courts et en-têtes bornés : un client lent ne garde rien.
func serveurMetriques(v *veille) *http.Server {
	routes := http.NewServeMux()
	routes.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		// La page est préparée en mémoire : un client lent ne retient pas le verrou, donc pas la lecture des journaux.
		var page bytes.Buffer
		v.ecrireMetriques(&page)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Write(page.Bytes()) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter -- du texte brut (text/plain), sans rien qui vienne d'un journal
	})
	return &http.Server{Handler: routes, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: time.Minute, MaxHeaderBytes: 8 << 10}
}

// ecrireMetriques écrit la page. Toutes les séries existent dès le départ, à 0 : Prometheus mesure une hausse, et
// un compteur qui apparaîtrait directement à 1 n'en montrerait aucune. La première détection serait perdue.
func (v *veille) ecrireMetriques(w io.Writer) {
	v.mu.Lock()
	defer v.mu.Unlock()
	entete := func(nom, sorte, aide string) { fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", nom, aide, nom, sorte) }

	entete("sonde_info", "gauge", "La version de Sonde, toujours à 1.")
	fmt.Fprintf(w, "sonde_info{version=%q} 1\n", version)

	entete("sonde_lignes_total", "counter", "Lignes de journal lues, par source et par résultat du décodage.")
	for _, s := range v.sources {
		for _, r := range []struct {
			resultat string
			nombre   int
		}{{"lue", s.lues}, {"invalide", s.invalides}, {"trop_longue", int(s.decoupeur.Jetees.Load())}, {"ignoree", s.ignorees}} {
			fmt.Fprintf(w, "sonde_lignes_total{source=%q,resultat=%q} %d\n", s.nom, r.resultat, r.nombre)
		}
	}

	entete("sonde_source_ouverte", "gauge", "1 si la source est ouverte, 0 si Sonde attend qu'un programme écrive dans le tube.")
	for _, s := range v.sources {
		ouverte := 0
		if s.ouverte.Load() {
			ouverte = 1
		}
		fmt.Fprintf(w, "sonde_source_ouverte{source=%q} %d\n", s.nom, ouverte)
	}

	entete("sonde_derniere_ligne_timestamp_seconds", "gauge", "Heure du dernier événement lu, par source (absente avant le premier).")
	for _, s := range v.sources {
		if !s.derniere.IsZero() {
			fmt.Fprintf(w, "sonde_derniere_ligne_timestamp_seconds{source=%q} %d\n", s.nom, s.derniere.Unix())
		}
	}

	entete("sonde_detections_total", "counter", "Détections, par règle. technique : ATT&CK, vide pour une panne.")
	perdus := 0
	for _, r := range v.regles {
		perdus += r.GroupesPerdus()
		if r.Comptee {
			continue // jamais affichée ni alertée seule : la corrélation qui la compte a sa propre série
		}
		// %q échappe les guillemets et les barres obliques inverses, comme le veut le format.
		fmt.Fprintf(w, "sonde_detections_total{regle=%q,niveau=%q,technique=%q} %d\n", r.Nom, r.Niveau, techniques(r.Tags), v.detections[r.Nom])
	}

	entete("sonde_groupes_perdus_total", "counter", "Groupes (IP, services, domaines) oubliés faute de place : des rafales ont pu passer inaperçues.")
	fmt.Fprintf(w, "sonde_groupes_perdus_total %d\n", perdus)
}

// techniques rend les techniques ATT&CK des tags d'une règle, comme on les écrit d'habitude : « attack.t1110.001 »
// donne « T1110.001 ». Aucune tactique d'ATT&CK ne commence par un t.
func techniques(tags []string) string {
	var t []string
	for _, tag := range tags {
		if nom, ok := strings.CutPrefix(tag, "attack.t"); ok {
			t = append(t, "T"+nom)
		}
	}
	return strings.Join(t, ",")
}
