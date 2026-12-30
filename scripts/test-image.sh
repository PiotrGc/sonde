#!/usr/bin/env bash
# Tests de l'image Docker de Sonde (V0.7) : elle est petite et durcie, elle lit un fichier et un tube nommé montés en
# lecture seule, elle lit par un tube le journal du Gardien qu'elle ne peut pas ouvrir, elle ne dévoile pas les noms de celui de Racine, sa page /metrics est valide, elle s'arrête en erreur si un journal se tait, et proprement sur
# « docker stop ». Lancé par la CI après la construction de l'image, et à la main sous Linux avec Docker :
#   docker build -t sonde:test . && bash scripts/test-image.sh sonde:test
# Chaque test affiche OK ou ÉCHEC. Le code de sortie est le nombre d'échecs : 0 veut dire que tout passe.
set -u
cd "$(dirname "$0")/.." || exit 1

image=${1:-sonde:test}
# promtool et wget, pour lire et vérifier la page. Épinglée par digest, comme dans le homelab.
prom=prom/prometheus:v3.16.0@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06
nom=test-sonde
echecs=0

# verifier NOM CODE : affiche le résultat d'un test (CODE = le $? du test, 0 = réussi) et compte les échecs.
# Attention : aucun $(…) dans les arguments, il remettrait $? à 0 avant qu'on le lise.
verifier() {
  if [ "$2" = "0" ]; then echo "OK     $1"; else echo "ÉCHEC  $1"; echecs=$((echecs + 1)); fi
}

nettoyer() {
  exec 3>&- # ferme le tube : rien ne reste bloqué dessus
  [ -n "${suiveur:-}" ] && kill "$suiveur" 2>/dev/null
  docker rm -f "$nom" >/dev/null 2>&1
  [ -n "${tmp:-}" ] && rm -f "$tmp/acces.log" "$tmp/racine.log" "$tmp/journald" "$tmp/gardien" "$tmp/page" "$prive/gardien.log" "$prive/gardien.log.1" && rmdir "$prive" && rmdir "$tmp"
}
trap nettoyer EXIT
docker rm -f "$nom" >/dev/null 2>&1
tmp=$(mktemp -d) && prive=$(mktemp -d) || exit 1 # prive : hors de ce que le conteneur voit, comme le journal du Gardien
chmod 755 "$tmp" # lu par nobody dans le conteneur
: >"$tmp/acces.log" && : >"$tmp/racine.log" && mkfifo "$tmp/journald" && mkfifo "$tmp/gardien" && chmod 644 "$tmp/acces.log" "$tmp/racine.log" "$tmp/journald" "$tmp/gardien"
: >"$prive/gardien.log" && chmod 600 "$prive/gardien.log"

# page : la page /metrics, lue depuis un conteneur qui partage le réseau de Sonde (elle n'écoute que sur 127.0.0.1).
page() { docker run --rm --network "container:$nom" --entrypoint wget "$prom" -qO- http://127.0.0.1:9102/metrics 2>/dev/null; }
# attendre_ligne LIGNE : relit la page, 10 s au plus, jusqu'à y trouver cette ligne exacte. Elle reste dans $tmp/page.
attendre_ligne() {
  for _ in $(seq 20); do
    page >"$tmp/page"
    grep -qxF "$1" "$tmp/page" && return
    sleep 0.5
  done
  return 1
}

taille=$(docker image inspect --format '{{.Size}}' "$image")
[ "$taille" -lt 15000000 ]
verifier "image de moins de 15 Mo ($((taille / 1000000)) Mo)" $?
utilisateur=$(docker image inspect --format '{{.Config.User}}' "$image")
[ "$utilisateur" = "65534:65534" ]
verifier "utilisateur de l'image : 65534:65534 (trouvé : $utilisateur)" $?
[ "$(docker run --rm --network none "$image")" = "$(sed -n 's/^const version = "\(.*\)"$/sonde \1/p' main.go)" ]
verifier "sans option, elle donne la version de main.go" $?
sortie=$(docker run --rm --network none -v "$tmp:/journaux:ro" "$image" -caddy /journaux/acces.log -suivre -regles /regles -metriques 0.0.0.0:9102 2>&1)
[ $? = 2 ] && grep -q "adresse" <<<"$sortie"
verifier "écouter partout (0.0.0.0) est refusé" $?
sortie=$(docker run --rm --network none -v "$tmp:/journaux:ro" "$image" -racine /journaux/racine.log 2>&1)
[ $? = 2 ] && grep -q "historique" <<<"$sortie"
verifier "-racine sans -regles est refusé (il afficherait tout l'historique)" $?

docker run -d --name "$nom" --network none --read-only --cap-drop ALL --security-opt no-new-privileges --memory 64m \
  -v "$tmp:/journaux:ro" "$image" -caddy /journaux/acces.log -journald /journaux/journald \
  -racine /journaux/racine.log -gardien /journaux/gardien -suivre -regles /regles \
  -metriques 127.0.0.1:9102 >/dev/null
attendre_ligne 'sonde_source_ouverte{source="journald"} 0'
verifier "personne n'écrit dans le tube : la source journald est dite fermée" $?
nombre=$(find regles -maxdepth 1 -name '*.yml' | wc -l)
docker logs "$nom" 2>&1 | grep -q "sonde : $nombre règles chargées"
verifier "les $nombre règles du dépôt sont dans l'image" $?

exec 3>"$tmp/journald" # ce que fait journalctl dans le homelab : garder le tube ouvert et y écrire
cat exemples/journald.log >&3
cat exemples/caddy.log >>"$tmp/acces.log"
cat regles/tests/tunnel-dns/declenche.log >>"$tmp/racine.log"
attendre_ligne 'sonde_detections_total{regle="shell-root-sudo",niveau="medium",technique="T1548.003"} 1' \
  && grep -qxF 'sonde_source_ouverte{source="journald"} 1' "$tmp/page"
verifier "tube : un shell root est détecté" $?
attendre_ligne 'sonde_detections_total{regle="traversee-de-chemin",niveau="high",technique="T1190"} 1'
verifier "fichier : une traversée de chemin est détectée" $?
attendre_ligne 'sonde_detections_total{regle="tunnel-dns",niveau="high",technique="T1071.004"} 1'
verifier "Racine : un tunnel DNS est détecté" $?
! grep -qE '\.test|example\.org' "$tmp/page" && [ "$(docker logs "$nom" 2>/dev/null | grep -c '\.test\.')" = 1 ]
verifier "aucun nom de domaine dans la page, un seul dans la sortie : celui du tunnel" $?
# Comme dans le homelab : tail, sous mon compte, lit le journal 0600 et remplit le tube. Puis une rotation.
tail -n 0 -F "$prive/gardien.log" >"$tmp/gardien" 2>/dev/null &
suiveur=$!
attendre_ligne 'sonde_source_ouverte{source="gardien"} 1'
sleep 1 # tail a ouvert le tube, il lui reste à aller au bout du fichier
echo '{"ts":"2026-12-26T17:05:00.123Z","action":"en_vie"}' >>"$prive/gardien.log"
attendre_ligne 'sonde_lignes_total{source="gardien",resultat="lue"} 1' \
  && grep -qxF 'sonde_lignes_total{source="gardien",resultat="invalide"} 0' "$tmp/page" \
  && [ "$(docker logs "$nom" 2>/dev/null | grep -c en_vie)" = 0 ]
verifier "Gardien : son signe de vie est lu, ni perdu ni détecté" $?
cat regles/tests/cle-ssh-autorisee/declenche.log >>"$prive/gardien.log"
attendre_ligne 'sonde_detections_total{regle="cle-ssh-autorisee",niveau="high",technique="T1098.004"} 10'
verifier "Gardien : une clé SSH autorisée est détectée, par un tube" $?
mv "$prive/gardien.log" "$prive/gardien.log.1" && cat regles/tests/service-systemd-modifie/declenche.log >"$prive/gardien.log"
attendre_ligne 'sonde_detections_total{regle="service-systemd-modifie",niveau="medium",technique="T1543.002"} 12'
verifier "Gardien : après la rotation de son journal, rien n'est perdu ni répété" $?
! grep -qE '/home|/etc|authorized_keys' "$tmp/page"
verifier "aucun chemin de fichier dans la page" $?
docker run --rm -i --network none --entrypoint promtool "$prom" check metrics <"$tmp/page" >/dev/null 2>&1
verifier "promtool check metrics : page valide" $?

debut=$(date +%s%N)
docker stop "$nom" >/dev/null
duree_ms=$((($(date +%s%N) - debut) / 1000000))
[ "$(docker inspect --format '{{.State.ExitCode}}' "$nom")" = 0 ] && [ "$duree_ms" -lt 5000 ] && docker logs "$nom" 2>&1 | grep -q "détections"
verifier "docker stop : arrêt propre, bilan écrit, en ${duree_ms} ms" $?

for _ in $(seq 20); do kill -0 "$suiveur" 2>/dev/null || break; sleep 0.5; done
! kill -0 "$suiveur" 2>/dev/null
verifier "Sonde arrêtée : tail le voit et s'arrête (systemd le relancera)" $?

docker start "$nom" >/dev/null
attendre_ligne 'sonde_source_ouverte{source="journald"} 1'
exec 3>&- # journalctl s'arrête
code=$(timeout 10 docker wait "$nom")
[ "$code" = 1 ]
verifier "le tube se ferme : Sonde s'arrête en erreur (code ${code:-aucun})" $?

echo
echo "$echecs échec(s)."
exit "$echecs"
