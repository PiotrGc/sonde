// Sonde : un mini-SIEM pour le homelab. Il lit les journaux (Caddy, journald, Racine, le Gardien), applique des règles au format
// Sigma et alerte. Il lit le journal d'accès de Caddy, le journal système, celui du résolveur DNS et celui des
// fichiers sensibles qui changent, seuls ou tous à la fois, et affiche chaque ligne, ou, avec -regles, seulement celles qui déclenchent une règle. Avec -metriques, il
// compte aussi ses détections pour Prometheus, qui envoie les alertes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/PiotrGc/sonde/internal/caddy"
	"github.com/PiotrGc/sonde/internal/gardien"
	"github.com/PiotrGc/sonde/internal/journald"
	"github.com/PiotrGc/sonde/internal/racine"
	"github.com/PiotrGc/sonde/internal/regle"
)

// version est affichée par « sonde -version ». Elle suit les versions du plan (V0.1 → 0.1.0).
const version = "1.5.0"

func main() {
	afficherVersion := flag.Bool("version", false, "affiche la version et quitte")
	cheminCaddy := flag.String("caddy", "", "journal d'accès de Caddy (JSON, une ligne par requête) à lire ; « - » : l'entrée standard")
	cheminJournald := flag.String("journald", "", "sortie de « journalctl -a -o json » à lire : un fichier, un tube nommé (mkfifo), ou « - » pour l'entrée standard")
	cheminRacine := flag.String("racine", "", "avec -regles : journal de Racine, le résolveur DNS (JSON, une ligne par question) à lire ; « - » : l'entrée standard")
	cheminGardien := flag.String("gardien", "", "journal du Gardien (JSON, une ligne par fichier changé, et son signe de vie) à lire : un fichier, un tube nommé, ou « - » pour l'entrée standard")
	suivre := flag.Bool("suivre", false, "continuer à lire ce qui arrive, comme « tail -F » (Ctrl+C pour arrêter)")
	dossierRegles := flag.String("regles", "", "dossier de règles Sigma (*.yml) ; n'affiche que les détections")
	adresseMetriques := flag.String("metriques", "", "avec -suivre et -regles : servir /metrics (Prometheus) sur cette adresse locale ou privée, par exemple 127.0.0.1:9102")
	flag.Parse()
	if *afficherVersion {
		fmt.Println("sonde", version)
		return
	}

	v := &veille{entree: os.Stdin, sortie: os.Stdout, detections: map[string]int{}, seulementNeuf: *adresseMetriques != ""}
	if *cheminCaddy != "" {
		v.sources = append(v.sources, nouvelleSource("caddy", *cheminCaddy, caddy.Decoder, caddy.Resume))
	}
	if *cheminJournald != "" {
		v.sources = append(v.sources, nouvelleSource("journald", *cheminJournald, journald.Decoder, journald.Resume))
	}
	if *cheminRacine != "" {
		v.sources = append(v.sources, nouvelleSource("racine", *cheminRacine, racine.Decoder, racine.Resume))
	}
	if *cheminGardien != "" {
		v.sources = append(v.sources, nouvelleSource("gardien", *cheminGardien, gardien.Decoder, gardien.Resume))
	}
	entreeStandard := 0
	for _, s := range v.sources {
		if s.chemin == "-" {
			entreeStandard++
		}
	}
	switch {
	case len(v.sources) == 0:
		quitter(2, errors.New("rien à lire ; essayer -caddy exemples/caddy.log, -journald exemples/journald.log ou -version"))
	case entreeStandard > 1:
		quitter(2, errors.New("un seul journal peut venir de l'entrée standard (« - »)"))
	case *cheminRacine != "" && *dossierRegles == "":
		quitter(2, errors.New("-racine demande -regles : sans règles, Sonde afficherait tout l'historique de navigation"))
	case *adresseMetriques != "" && (!*suivre || *dossierRegles == ""):
		quitter(2, errors.New("-metriques demande -suivre et -regles : sans eux, il n'y a rien à surveiller"))
	}

	// Les règles sont chargées AVANT de lire : une règle fausse arrête Sonde tout de suite, au lieu de
	// tourner sans elle sans que personne ne le sache.
	if *dossierRegles != "" {
		var err error
		if v.regles, err = regle.Charger(*dossierRegles); err != nil {
			quitter(1, fmt.Errorf("règles : %w", err))
		}
		fmt.Fprintf(os.Stderr, "sonde : %d règles chargées\n", len(v.regles))
	}

	if *adresseMetriques != "" {
		if err := verifierAdresse(*adresseMetriques); err != nil {
			quitter(2, fmt.Errorf("-metriques : %w", err))
		}
		ecoute, err := net.Listen("tcp", *adresseMetriques)
		if err != nil {
			quitter(1, fmt.Errorf("-metriques : %w", err))
		}
		// Sans ses métriques, Sonde ne préviendrait plus personne : autant s'arrêter, ce qui se voit.
		go func() { quitter(1, fmt.Errorf("-metriques : %w", serveurMetriques(v).Serve(ecoute))) }()
	}

	// Ctrl+C (SIGINT) ou un arrêt de conteneur (SIGTERM) annulent le contexte : lire rend la main proprement.
	ctx, arreter := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer arreter()
	err := v.lire(ctx, *suivre)
	v.bilan(os.Stderr)
	if err != nil {
		quitter(1, err)
	}
}

// quitter écrit l'erreur et arrête Sonde avec ce code (2 : mauvaises options, 1 : le reste).
func quitter(code int, err error) {
	fmt.Fprintln(os.Stderr, "sonde :", err)
	os.Exit(code)
}
