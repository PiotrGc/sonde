// Sonde : un mini-SIEM pour le homelab. Il lit les journaux (Caddy, journald), applique des règles au format
// Sigma et alerte. En V0.1, il lit le journal d'accès de Caddy et affiche chaque requête : les règles
// arrivent en V0.2.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/PiotrGc/sonde/internal/caddy"
	"github.com/PiotrGc/sonde/internal/lecture"
)

// version est affichée par « sonde -version ». Elle suit les versions du plan (V0.1 → 0.1.0).
const version = "0.1.0"

func main() {
	afficherVersion := flag.Bool("version", false, "affiche la version et quitte")
	cheminCaddy := flag.String("caddy", "", "journal d'accès de Caddy (JSON, une ligne par requête) à lire")
	suivre := flag.Bool("suivre", false, "avec -caddy : suivre le fichier comme « tail -F » (Ctrl+C pour arrêter)")
	flag.Parse()
	switch {
	case *afficherVersion:
		fmt.Println("sonde", version)
	case *cheminCaddy != "":
		if err := lireCaddy(*cheminCaddy, *suivre); err != nil {
			fmt.Fprintln(os.Stderr, "sonde :", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "sonde : rien à lire ; essayer -caddy exemples/caddy.log ou -version")
		os.Exit(2)
	}
}

// lireCaddy lit le journal de Caddy (d'un coup, ou en le suivant), affiche un résumé de chaque accès sur la
// sortie standard, puis le bilan des lignes sur la sortie d'erreur.
// shortcut: le suivi relit tout le fichier au démarrage ; à revoir en V0.5, quand une détection déclenchera une alerte.
func lireCaddy(chemin string, suivre bool) error {
	var lues, invalides, ignorees int
	d := &lecture.Decoupeur{Max: lecture.MaxLigne}
	rendre := func(ligne []byte) {
		e, err := caddy.Decoder(ligne)
		switch {
		case errors.Is(err, caddy.ErrPasUnAcces):
			ignorees++ // démarrage de Caddy, erreurs… : pas des accès, pas des lignes cassées non plus
		case err != nil:
			invalides++ // jamais le contenu de la ligne dans un message : il vient de l'extérieur
		default:
			lues++
			fmt.Println(caddy.Resume(e))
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
	fmt.Fprintf(os.Stderr, "sonde : accès lus %d, lignes invalides %d, trop longues %d, autres journaux ignorés %d\n",
		lues, invalides, d.Jetees, ignorees)
	return err
}
