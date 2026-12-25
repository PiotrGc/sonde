// La veille : lire toutes les sources à la fois, passer chaque événement aux règles, afficher les détections.
// Utilisé par : main.go. Le décodage d'une ligne est dans internal/caddy, internal/journald et internal/racine.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PiotrGc/sonde/internal/caddy"
	"github.com/PiotrGc/sonde/internal/evenement"
	"github.com/PiotrGc/sonde/internal/lecture"
	"github.com/PiotrGc/sonde/internal/regle"
)

// source est un journal à lire, et ses compteurs.
//   - chemin : un fichier, ou « - » pour l'entrée standard.
//   - derniere : l'heure du dernier événement lu.
//   - ouverte : faux tant que personne n'écrit dans le tube nommé (voir lireSource).
//   - lues, invalides, ignorees et derniere : protégés par veille.mu.
type source struct {
	nom, chemin               string
	decoder                   func([]byte) (evenement.Evenement, error)
	resume                    func(evenement.Evenement) string
	decoupeur                 *lecture.Decoupeur
	lues, invalides, ignorees int
	derniere                  time.Time
	ouverte                   atomic.Bool
}

func nouvelleSource(nom, chemin string, decoder func([]byte) (evenement.Evenement, error), resume func(evenement.Evenement) string) *source {
	return &source{nom: nom, chemin: chemin, decoder: decoder, resume: resume, decoupeur: &lecture.Decoupeur{Max: lecture.MaxLigne}}
}

// veille est l'état de Sonde. Chaque source est lue par sa goroutine ; mu laisse passer un seul événement à la fois,
// parce que les corrélations gardent un compte qui ne supporte pas les accès simultanés.
type veille struct {
	entree  io.Reader // ce que désigne le chemin « - »
	sortie  io.Writer
	sources []*source
	regles  []*regle.Regle // nil : afficher tous les événements
	// seulementNeuf : avec suivre, partir de la fin des fichiers. Quand une détection déclenche une alerte, relire
	// le fichier à chaque démarrage renverrait toutes les vieilles.
	seulementNeuf bool

	mu         sync.Mutex
	detections map[string]int // par Nom de règle
}

// lire lit toutes les sources. Sans suivre, jusqu'à leur fin. Avec suivre, jusqu'à l'annulation de ctx, ou
// jusqu'à ce qu'UNE source s'arrête : c'est alors une erreur, car Sonde continuerait à moitié aveugle sans que
// personne ne le voie.
func (v *veille) lire(ctx context.Context, suivre bool) error {
	finies := make(chan error, len(v.sources))
	for _, s := range v.sources {
		go func() {
			err := v.lireSource(ctx, s, suivre)
			if err != nil {
				err = fmt.Errorf("%s : %w", s.nom, err)
			}
			finies <- err
		}()
	}
	var erreurs []error
	for range v.sources {
		select {
		case <-ctx.Done():
			// Sans attendre les sources : une lecture de l'entrée standard ne s'interrompt pas.
			return nil
		case err := <-finies:
			if suivre {
				return err
			}
			erreurs = append(erreurs, err)
		}
	}
	return errors.Join(erreurs...)
}

// lireSource lit une source ; voir lire. Trois sortes de chemins : « - » (l'entrée standard), un tube nommé (mkfifo),
// ou un fichier. Le tube sert dans le homelab : un conteneur rootless n'a pas le droit de lire /var/log/journal, alors
// journalctl tourne sur l'hôte et écrit dans un tube que le conteneur lit. Un tube se lit comme l'entrée standard,
// jamais comme un fichier : on ne peut ni aller à sa fin, ni attendre qu'il grossisse.
// shortcut: avec seulementNeuf, ce qui est écrit pendant que Sonde est arrêté n'est jamais lu ; à revoir (garder la position dans un fichier) si Sonde s'arrête souvent.
func (v *veille) lireSource(ctx context.Context, s *source, suivre bool) error {
	rendre := func(ligne []byte) { v.traiter(s, ligne) }
	infos, err := os.Stat(s.chemin)
	estTube := err == nil && infos.Mode()&os.ModeNamedPipe != 0
	if s.chemin == "-" || estTube {
		flux := v.entree
		if estTube {
			// Ouvrir un tube bloque jusqu'à ce qu'un programme y écrive. Pendant ce temps, Sonde ne voit rien de cette
			// source : « ouverte » reste faux, et l'alerte SondeAveugle le dit.
			tube, err := os.Open(s.chemin)
			if err != nil {
				return err
			}
			defer tube.Close()
			flux = tube
		}
		s.ouverte.Store(true)
		err := lecture.Lire(flux, s.decoupeur, rendre)
		if err == nil && suivre && ctx.Err() == nil {
			err = errors.New("le flux s'est terminé alors qu'il fallait le suivre (la commande qui l'écrit s'est arrêtée ?)")
		}
		return err
	}
	s.ouverte.Store(true) // un fichier illisible arrête Sonde juste après : pas besoin d'un troisième état
	if suivre {
		return lecture.Suivre(ctx, s.chemin, !v.seulementNeuf, 500*time.Millisecond, s.decoupeur, rendre)
	}
	f, err := os.Open(s.chemin)
	if err != nil {
		return err
	}
	defer f.Close()
	return lecture.Lire(f, s.decoupeur, rendre)
}

// traiter décode une ligne, la compte, et affiche sur la sortie standard :
//   - sans règles : un résumé de chaque événement ;
//   - avec règles : une ligne par détection (niveau, titre, tags, résumé). Pour une rafale, c'est l'événement
//     qui atteint le seuil. Les règles comptées par une corrélation ne s'affichent pas seules.
func (v *veille) traiter(s *source, ligne []byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	e, err := s.decoder(ligne)
	switch {
	case errors.Is(err, caddy.ErrPasUnAcces):
		s.ignorees++ // démarrage de Caddy, erreurs… : pas des accès, pas des lignes cassées non plus
		return
	case err != nil:
		s.invalides++ // jamais le contenu de la ligne dans un message : il vient de l'extérieur
		return
	}
	s.lues++
	s.derniere = e.Heure
	if v.regles == nil {
		fmt.Fprintln(v.sortie, s.resume(e))
		return
	}
	for _, r := range v.regles {
		if !r.Comptee && r.Correspond(e) {
			v.detections[r.Nom]++
			fmt.Fprintf(v.sortie, "DÉTECTION %s %q [%s] %s\n", r.Niveau, r.Titre, strings.Join(r.Tags, " "), s.resume(e))
		}
	}
}

// bilan écrit les compteurs : une ligne par source, puis les détections.
func (v *veille) bilan(w io.Writer) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, s := range v.sources {
		fmt.Fprintf(w, "sonde : %s : lignes lues %d, invalides %d, trop longues %d, autres journaux ignorés %d\n",
			s.nom, s.lues, s.invalides, s.decoupeur.Jetees.Load(), s.ignorees)
	}
	detections, perdus := 0, 0
	for _, r := range v.regles {
		detections += v.detections[r.Nom]
		perdus += r.GroupesPerdus()
	}
	fmt.Fprintf(w, "sonde : détections %d, groupes perdus (mémoire pleine) %d\n", detections, perdus)
}
