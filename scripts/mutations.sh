#!/usr/bin/env sh
# Tests de mutation à la main : on casse exprès une règle, et au moins un test doit échouer. Une mutation
# qui « survit » montre un test qui manque. Même méthode que le dépôt candidatures.
# Travaille sur une COPIE du dépôt : les fichiers du dépôt ne sont jamais modifiés.
# Lancer depuis la racine du dépôt :  bash scripts/go.sh sh scripts/mutations.sh
# Chaque mutation compile, change un résultat, et son motif n'apparaît qu'une fois dans le fichier.
# Le code de sortie est le nombre de mutations qui survivent ou ne compilent pas.
set -u
rm -rf /tmp/m && cp -r /src /tmp/m && cd /tmp/m || exit 1
problemes=0

# muter NOM FICHIER ANCIEN NOUVEAU PAQUET
muter() {
  cp "$2" "$2.orig"
  n=$(grep -cF "$3" "$2")
  if [ "$n" != "1" ]; then echo "MOTIF INTROUVABLE ($n fois) : $1"; problemes=$((problemes + 1)); return; fi
  # Remplacement littéral, sans regex : les motifs passent par l'environnement (awk -v interpréterait les \).
  A="$3" B="$4" awk '{ a = ENVIRON["A"]; b = ENVIRON["B"]; i = index($0, a); if (i) $0 = substr($0, 1, i-1) b substr($0, i+length(a)); print }' "$2.orig" > "$2"
  if cmp -s "$2" "$2.orig"; then echo "PAS APPLIQUÉE : $1"; problemes=$((problemes + 1)); mv "$2.orig" "$2"; return; fi
  # Une mutation qui ne compile pas ne prouve rien : signalée, pas comptée comme détectée.
  if ! go test -count=1 -run '^$' "$5" >/dev/null 2>&1; then
    echo "NE COMPILE PAS : $1"; problemes=$((problemes + 1))
  elif go test -count=1 "$5" >/dev/null 2>&1; then
    echo "SURVIT     : $1"; problemes=$((problemes + 1))
  else
    echo "DÉTECTÉE   : $1"
  fi
  mv "$2.orig" "$2"
}

# ---------- V0.0 : lecture d'un champ par son chemin ----------
M=./internal/evenement/
F=internal/evenement/evenement.go
muter "nom de champ inconnu accepté" $F 'if courant, ok = objet[nom]; !ok {' 'if courant, ok = objet[nom]; false {' $M
muter "chemin découpé sur / au lieu du point" $F 'strings.Split(chemin, ".")' 'strings.Split(chemin, "/")' $M

# ---------- V0.1 : découpage des lignes, suivi du fichier, décodage de Caddy ----------
M=./internal/lecture/
F=internal/lecture/decoupeur.go
muter "ligne de Max octets jetée" $F 'if len(d.reste)+len(b) > d.Max {' 'if len(d.reste)+len(b) >= d.Max {' $M
muter "ligne vide rendue" $F '} else if len(d.reste) > 0 {' '} else if true {' $M
muter "ligne trop longue pas comptée" $F 'd.Jetees++' 'd.Jetees += 0' $M
F=internal/lecture/suivre.go
muter "rotation ignorée" $F 'if !os.SameFile(ouvert, actuel) {' 'if !os.SameFile(ouvert, ouvert) {' $M
muter "ancien fichier pas fini à la rotation" $F 'if err := Lire(f, d, rendre); err != nil {' 'if err := error(nil); err != nil {' $M
muter "troncature ignorée" $F 'if actuel.Size() < position {' 'if position < 0 {' $M
muter "ancien contenu relu au départ" $F 'if !depuisDebut {' 'if false {' $M

M=./internal/caddy/
F=internal/caddy/caddy.go
muter "journal d'erreurs pris pour un accès" $F 'strings.HasPrefix(logger, "http.log.access")' 'strings.HasPrefix(logger, "http.log")' $M
muter "en-têtes secrets gardés" $F 'delete(entetes, nom)' '_, _ = entetes, nom' $M
muter "heure absurde acceptée" $F 'ts <= 0 || ts > tsMax' 'ts <= 0' $M
muter "bruit du flottant affiché" $F '.Round(time.Microsecond)' '' $M
muter "URI affichée sans échappement" $F '"%s %q %q %q %d %q"' '"%s %q %q %s %d %q"' $M
muter "user-agent en liste ignoré" $F 'v = liste[0]' '_ = liste' $M

echo "Mutations à revoir : $problemes"
exit $problemes
