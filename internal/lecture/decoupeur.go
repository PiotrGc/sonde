// Paquet lecture : transformer un flux d'octets (un fichier de journal qui grossit, la sortie d'une commande)
// en lignes complètes, sans jamais garder en mémoire plus qu'une ligne de taille bornée.
// Les journaux sont écrits en partie par des inconnus (l'URL, le user-agent) : une ligne géante est jetée
// et comptée, elle ne peut ni remplir la mémoire ni arrêter la lecture.
package lecture

import (
	"bytes"
	"sync/atomic"
)

// MaxLigne est la taille maximale d'une ligne gardée : 64 Kio, bien plus qu'une ligne de Caddy normale.
const MaxLigne = 64 << 10

// Decoupeur recolle les lignes coupées entre deux lectures. On lui donne les octets au fil de l'eau
// (Ajouter), il rend chaque ligne complète, sans son \n. Le zéro n'est pas utilisable : Max doit être fixé.
//   - Max    : taille maximale d'une ligne, en octets ; au-delà, la ligne entière est jetée.
//   - Jetees : le nombre de lignes jetées parce que trop longues (lu par l'appelant pour ses
//     compteurs, depuis une autre goroutine : d'où l'entier atomique).
type Decoupeur struct {
	Max    int
	Jetees atomic.Int64

	reste    []byte // le début de la ligne en cours, en attente de son \n
	tropLong bool   // la ligne en cours a déjà dépassé Max : on ignore tout jusqu'au prochain \n
}

// Ajouter découpe un morceau de flux et appelle rendre pour chaque ligne terminée et non vide.
// La tranche passée à rendre n'est valable que pendant l'appel (sa mémoire est réutilisée) : la copier
// si on la garde.
func (d *Decoupeur) Ajouter(morceau []byte, rendre func([]byte)) {
	for {
		i := bytes.IndexByte(morceau, '\n')
		if i < 0 {
			d.garder(morceau) // pas de fin de ligne : on attend la suite
			return
		}
		d.garder(morceau[:i])
		d.terminer(rendre)
		morceau = morceau[i+1:]
	}
}

// Fin termine la dernière ligne quand le flux s'arrête sans \n (fin d'un fichier lu d'un coup).
func (d *Decoupeur) Fin(rendre func([]byte)) {
	d.terminer(rendre)
}

// garder ajoute des octets à la ligne en cours, ou la marque trop longue si elle dépasse Max.
func (d *Decoupeur) garder(b []byte) {
	if d.tropLong {
		return
	}
	if len(d.reste)+len(b) > d.Max {
		d.tropLong, d.reste = true, d.reste[:0]
		return
	}
	d.reste = append(d.reste, b...)
}

// terminer rend la ligne en cours (ou la compte comme jetée) et repart sur une ligne vide.
func (d *Decoupeur) terminer(rendre func([]byte)) {
	if d.tropLong {
		d.Jetees.Add(1)
	} else if len(d.reste) > 0 {
		rendre(d.reste)
	}
	d.reste, d.tropLong = d.reste[:0], false
}
