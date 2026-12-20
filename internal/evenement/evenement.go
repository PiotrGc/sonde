// Paquet evenement : le format commun à toutes les sources de Sonde.
// Une ligne de Caddy (JSON imbriqué) et une entrée de journald (JSON plat) deviennent toutes deux un Evenement :
// les règles de détection n'ont ainsi qu'une seule façon de lire un champ, quelle que soit la source.
package evenement

import (
	"strings"
	"time"
)

// Evenement est une ligne de journal décodée.
//   - Heure  : le moment où l'événement a eu lieu (lu dans le journal, pas l'heure de lecture).
//   - Source : d'où il vient, « caddy » ou « journald » ; les règles Sigma le choisissent par leur logsource.
//   - Champs : le JSON décodé tel quel par encoding/json (objets → map[string]any, nombres → float64).
type Evenement struct {
	Heure  time.Time
	Source string
	Champs map[string]any
}

// Champ lit un champ par son chemin pointé, comme l'écrivent les règles Sigma : « request.uri » descend
// dans l'objet « request » puis prend « uri ». Rend (valeur, true) si le chemin existe, (nil, false) sinon :
// chemin vide, nom inconnu, ou chemin qui continue sous une valeur qui n'est pas un objet.
// shortcut: un nom de champ qui contient lui-même un point est inatteignable ; aucun champ de Caddy ni de journald n'en a.
func (e Evenement) Champ(chemin string) (any, bool) {
	var courant any = e.Champs
	for _, nom := range strings.Split(chemin, ".") {
		// Chaque étape doit être un objet JSON ; sinon (texte, nombre, tableau, nil) le chemin s'arrête là.
		objet, ok := courant.(map[string]any)
		if !ok {
			return nil, false
		}
		if courant, ok = objet[nom]; !ok {
			return nil, false
		}
	}
	return courant, true
}
