// Sonde : un mini-SIEM pour le homelab. Il lit les journaux (Caddy, journald), applique des règles au format
// Sigma et alerte. En V0.0, seule l'option -version existe : la suite arrive version par version.
package main

import (
	"flag"
	"fmt"
	"os"
)

// version est affichée par « sonde -version ». Elle suit les versions du plan (V0.0 → 0.0.0).
const version = "0.0.0"

func main() {
	afficherVersion := flag.Bool("version", false, "affiche la version et quitte")
	flag.Parse()
	if *afficherVersion {
		fmt.Println("sonde", version)
		return
	}
	// Rien d'autre à faire pour l'instant : on le dit plutôt que de rendre la main en silence.
	fmt.Fprintln(os.Stderr, "sonde : aucune source configurée (V0.0) ; essayer -version")
	os.Exit(2)
}
