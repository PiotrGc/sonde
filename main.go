// Sonde : un mini-SIEM pour le homelab. Il lit les journaux (Caddy, journald), applique des règles au format
// Sigma et alerte. En V0.3, il lit le journal d'accès de Caddy et affiche chaque requête, ou, avec -regles,
// seulement celles qui déclenchent une règle, rafales comprises. Les alertes arrivent en V0.5.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/PiotrGc/sonde/internal/caddy"
	"github.com/PiotrGc/sonde/internal/lecture"
	"github.com/PiotrGc/sonde/internal/regle"
)

// version est affichée par « sonde -version ». Elle suit les versions du plan (V0.1 → 0.1.0).
const version = "0.3.0"

func main() {
	afficherVersion := flag.Bool("version", false, "affiche la version et quitte")
	cheminCaddy := flag.String("caddy", "", "journal d'accès de Caddy (JSON, une ligne par requête) à lire")
	suivre := flag.Bool("suivre", false, "avec -caddy : suivre le fichier comme « tail -F » (Ctrl+C pour arrêter)")
	dossierRegles := flag.String("regles", "", "avec -caddy : dossier de règles Sigma (*.yml) ; n'affiche que les détections")
	flag.Parse()
	switch {
	case *afficherVersion:
		fmt.Println("sonde", version)
	case *cheminCaddy != "":
		// Les règles sont chargées AVANT de lire : une règle fausse arrête Sonde tout de suite, au lieu de
		// tourner sans elle sans que personne ne le sache.
		var regles []*regle.Regle
		if *dossierRegles != "" {
			var err error
			if regles, err = regle.Charger(*dossierRegles); err != nil {
				fmt.Fprintln(os.Stderr, "sonde : règles :", err)
				os.Exit(1)
			}
			fmt.Fprintf(os.Stderr, "sonde : %d règles chargées\n", len(regles))
		}
		if err := lireCaddy(*cheminCaddy, *suivre, regles); err != nil {
			fmt.Fprintln(os.Stderr, "sonde :", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "sonde : rien à lire ; essayer -caddy exemples/caddy.log ou -version")
		os.Exit(2)
	}
}

// lireCaddy lit le journal de Caddy (d'un coup, ou en le suivant) et affiche sur la sortie standard :
//   - sans règles : un résumé de chaque accès ;
//   - avec règles : une ligne par détection (niveau, titre, tags ATT&CK, résumé de l'accès). Pour une rafale,
//     c'est l'accès qui atteint le seuil. Les règles comptées par une corrélation ne s'affichent pas seules.
//
// Le bilan des lignes sort ensuite sur la sortie d'erreur.
// shortcut: le suivi relit tout le fichier au démarrage ; à revoir en V0.5, quand une détection déclenchera une alerte.
func lireCaddy(chemin string, suivre bool, regles []*regle.Regle) error {
	var lues, invalides, ignorees, detections int
	d := &lecture.Decoupeur{Max: lecture.MaxLigne}
	rendre := func(ligne []byte) {
		e, err := caddy.Decoder(ligne)
		switch {
		case errors.Is(err, caddy.ErrPasUnAcces):
			ignorees++ // démarrage de Caddy, erreurs… : pas des accès, pas des lignes cassées non plus
		case err != nil:
			invalides++ // jamais le contenu de la ligne dans un message : il vient de l'extérieur
		case regles == nil:
			lues++
			fmt.Println(caddy.Resume(e))
		default:
			lues++
			for _, r := range regles {
				if !r.Comptee && r.Correspond(e) {
					detections++
					fmt.Printf("DÉTECTION %s %q [%s] %s\n", r.Niveau, r.Titre, strings.Join(r.Tags, " "), caddy.Resume(e))
				}
			}
		}
	}

	var err error
	if suivre {
		// Ctrl+C (SIGINT) ou un arrêt de conteneur (SIGTERM) annulent le contexte : Suivre rend la main proprement.
		ctx, arreter := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer arreter()
		err = lecture.Suivre(ctx, chemin, true, 500*time.Millisecond, d, rendre)
	} else {
		f, errOuvrir := os.Open(chemin)
		if errOuvrir != nil {
			return errOuvrir
		}
		defer f.Close()
		err = lecture.Lire(f, d, rendre)
	}
	perdus := 0
	for _, r := range regles {
		perdus += r.GroupesPerdus()
	}
	fmt.Fprintf(os.Stderr, "sonde : accès lus %d, lignes invalides %d, trop longues %d, autres journaux ignorés %d, détections %d, groupes perdus (mémoire pleine) %d\n",
		lues, invalides, d.Jetees, ignorees, detections, perdus)
	return err
}
