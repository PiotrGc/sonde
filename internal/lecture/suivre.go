// Lire un fichier de journal d'un coup (Lire), ou le suivre pendant qu'il grossit (Suivre, comme « tail -F »).
package lecture

import (
	"context"
	"io"
	"os"
	"time"
)

// tailleMorceau est la taille de chaque lecture : assez pour plusieurs lignes, sans gros tampon.
const tailleMorceau = 32 << 10

// Lire passe tout le flux r au découpeur, jusqu'à la fin, puis termine la dernière ligne.
func Lire(r io.Reader, d *Decoupeur, rendre func([]byte)) error {
	buf := make([]byte, tailleMorceau)
	for {
		n, err := r.Read(buf)
		d.Ajouter(buf[:n], rendre)
		if err == io.EOF {
			d.Fin(rendre)
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Suivre lit le fichier chemin comme « tail -F » jusqu'à l'annulation de ctx :
//   - depuisDebut : lire ce qui est déjà dans le fichier ; sinon, partir de la fin (seulement le neuf) ;
//   - arrivé au bout, attendre pause puis regarder si des lignes ont été ajoutées ;
//   - rotation (le fichier a été renommé et un nouveau créé sous le même nom) : finir l'ancien, puis lire
//     le nouveau depuis son début ;
//   - troncature (le fichier est devenu plus court que notre position) : repartir du début.
//
// Le fichier doit exister au départ ; pendant une rotation, son absence passagère est attendue.
// shortcut: une troncature suivie d'une réécriture plus longue que l'ancienne position, entre deux pauses, passe inaperçue (comme tail -F) ; Caddy fait des rotations par renommage, pas par troncature.
// shortcut: deux rotations entre deux pauses font sauter un fichier entier, sans que rien ne le dise ; à revoir si un journal tourne plus d'une fois par pause (Racine : 10 Mo en 500 ms, soit 20 Mo par seconde).
func Suivre(ctx context.Context, chemin string, depuisDebut bool, pause time.Duration, d *Decoupeur, rendre func([]byte)) error {
	f, err := os.Open(chemin)
	if err != nil {
		return err
	}
	// f change à chaque rotation : la fermeture différée prend toujours le fichier ouvert à ce moment-là.
	defer func() { f.Close() }()
	if !depuisDebut {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			return err
		}
	}
	buf := make([]byte, tailleMorceau)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			d.Ajouter(buf[:n], rendre)
			continue // il en reste peut-être : relire avant d'attendre
		}
		if err != nil && err != io.EOF {
			return err
		}

		// Au bout du fichier : attendre, sauf si on nous demande d'arrêter.
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pause):
		}

		ouvert, err := f.Stat()
		if err != nil {
			return err
		}
		actuel, err := os.Stat(chemin)
		if err != nil {
			continue // rotation en cours : le nouveau fichier n'existe pas encore
		}
		if !os.SameFile(ouvert, actuel) {
			// Rotation. On finit d'abord l'ancien fichier (des lignes ont pu y arriver juste avant),
			// puis on passe au nouveau, lu depuis son début.
			nouveau, err := os.Open(chemin)
			if err != nil {
				continue
			}
			if err := Lire(f, d, rendre); err != nil {
				nouveau.Close()
				return err
			}
			f.Close()
			f = nouveau
			continue
		}
		position, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		if actuel.Size() < position {
			// Troncature : le bout de ligne en attente appartient à l'ancien contenu, on le jette.
			d.reste, d.tropLong = d.reste[:0], false
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
		}
	}
}
