#!/usr/bin/env bash
# Tests de passage des V0.4, V0.5 et V0.6, à lancer sous Arch, sans sudo :  bash scripts/verifier-v0.6.sh
#   1. les tests Go (dont la rotation des fichiers, qui ne se teste que sous Linux), les alertes (promtool), le binaire ;
#   2. V0.4 et V0.5 : le VRAI journald de ce PC, lu par sonde, et sa page /metrics ;
#   3. V0.5 et V0.6 : un Prometheus et un Grafana jetables (essai/compose.yaml) reçoivent une fausse attaque.
# Ce qu'il fait au PC : il écrit quelques fausses lignes « sonde-essai » dans le journal système, et lance quelques
# secondes un service utilisateur qui échoue exprès (sonde-essai.service). Il ne touche pas au homelab.
# À la fin, le Grafana d'essai reste allumé pour regarder le tableau ; la commande pour l'arrêter est affichée.
set -u
cd "$(dirname "$0")/.." || exit 1
echecs=0
tmp=$(mktemp -d) || exit 1
sonde_pid="" journal_pid=""
nettoyer() {
  [ -n "$journal_pid" ] && kill "$journal_pid" 2>/dev/null
  [ -n "$sonde_pid" ] && kill "$sonde_pid" 2>/dev/null
  systemctl --user stop sonde-essai.service 2>/dev/null
  # Seulement les fichiers créés ici ; rmdir refuse un dossier qui contiendrait autre chose.
  rm -f "$tmp/tuyau" "$tmp"/{go,promtool,detections,bilan,essai}.txt
  rmdir "$tmp"
}
trap nettoyer EXIT

# verifier NOM CODE : affiche le résultat d'un test (CODE = le $? du test, 0 = réussi) et compte les échecs.
verifier() {
  if [ "$2" = "0" ]; then echo "OK     $1"; else echo "ÉCHEC  $1"; echecs=$((echecs + 1)); fi
}

# attendre SECONDES COMMANDE… : relance la commande chaque seconde jusqu'à ce qu'elle réussisse, ou échoue au bout du délai.
attendre() {
  local reste=$1
  shift
  until "$@" >/dev/null 2>&1; do
    reste=$((reste - 1))
    [ "$reste" -le 0 ] && return 1
    sleep 1
  done
}

# ---------- 1. Le code ----------
bash scripts/go.sh sh -c 'test -z "$(gofmt -l .)" && go vet ./... && go test -count=1 ./...' >"$tmp/go.txt" 2>&1
code=$?
[ "$code" = 0 ] || cat "$tmp/go.txt"
verifier "gofmt, go vet et tous les tests Go" "$code"
bash scripts/go.sh go build -trimpath -ldflags="-s -w" -o sonde . && [[ "$(./sonde -version)" == "sonde "* ]]
verifier "Le binaire se construit et donne sa version" $?

mkdir -p essai/journaux
: >essai/journaux/acces.log
chmod 755 essai/journaux
chmod 644 essai/journaux/acces.log
essai() { docker compose -f essai/compose.yaml "$@"; }
essai run --rm --no-deps -v "$PWD/prometheus:/alertes:ro" -w /alertes --entrypoint promtool prometheus test rules alertes_test.yml >"$tmp/promtool.txt" 2>&1
code=$?
[ "$code" = 0 ] || cat "$tmp/promtool.txt"
verifier "Les alertes : promtool test rules" "$code"

# ---------- 2. Le vrai journald ----------
page() { curl -sf http://127.0.0.1:9102/metrics; }
# compteur REGLE : le nombre de détections de cette règle.
compteur() { page | sed -n "s/^sonde_detections_total{regle=\"$1\",.*} //p"; }
detectee() { [ "$(compteur "$1")" -gt 0 ]; }

mkfifo "$tmp/tuyau"
journalctl -a -f -n 0 -o json --output-fields=MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER,UNIT,USER_UNIT,_SYSTEMD_UNIT,_PID,_UID >"$tmp/tuyau" &
journal_pid=$!
./sonde -journald - -suivre -regles regles -metriques 127.0.0.1:9102 <"$tmp/tuyau" >"$tmp/detections.txt" 2>"$tmp/bilan.txt" &
sonde_pid=$!
attendre 10 page
verifier "sonde lit journald et sert http://127.0.0.1:9102/metrics" $?
sleep 1 # laisse journalctl se placer à la fin du journal

logger -t sudo "sonde-essai : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true"
attendre 10 detectee echec-sudo
verifier "Un échec de sudo est détecté" $?
logger -t sudo "sonde-essai : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/bash"
attendre 10 detectee shell-root-sudo
verifier "Un shell root par sudo est détecté" $?

# De faux redémarrages d'un service système, écrits par mon compte : leur _PID n'est pas 1, ils ne comptent pas.
for _ in 1 2 3 4 5 6; do
  printf 'MESSAGE_ID=5eb03494b6584870a536b337290809b3\nMESSAGE=sonde-essai\nUNIT=sonde-essai.service\n' | logger --journald
done
# Un vrai service en boucle, dans ma session : systemd le relance toutes les 200 ms.
systemd-run --user --quiet --collect --unit=sonde-essai -p Restart=always -p RestartSec=200ms -p StartLimitIntervalSec=0 /usr/bin/false
attendre 15 detectee boucle-service-utilisateur
verifier "Un vrai service utilisateur en boucle est détecté" $?
systemctl --user stop sonde-essai.service 2>/dev/null
[ "$(compteur boucle-service)" = 0 ]
verifier "De faux redémarrages d'un service système ne trompent pas sonde" $?
# La page doit être là : sans elle, « ! grep » réussirait pour une mauvaise raison.
contenu=$(page) && [ -n "$contenu" ] && ! grep -q "sonde-essai" <<<"$contenu"
verifier "La page /metrics ne contient aucun texte venu du journal" $?

# journalctl s'arrête : sonde doit s'arrêter aussi, en erreur, pas continuer sans rien voir.
kill "$journal_pid"
journal_pid=""
attendre 10 grep -q "le flux s'est terminé" "$tmp/bilan.txt"
code=$?
[ "$code" = 0 ] || kill "$sonde_pid" 2>/dev/null # sinon « wait » attendrait sans fin
wait "$sonde_pid"
[ "$?" = 1 ] && [ "$code" = 0 ]
verifier "journalctl arrêté : sonde s'arrête en erreur" $?
sonde_pid=""

# ---------- 3. Prometheus, l'alerte, et Grafana ----------
prometheus=http://127.0.0.1:9190
grafana=http://127.0.0.1:3090
lu() { curl -sfG "$prometheus/api/v1/query" --data-urlencode 'query=sonde_detections_total{regle="rafale-401"}' | grep -q '"value"'; }
# ALERTS est la série que Prometheus écrit lui-même pour chaque alerte en cours.
alerte() { curl -sfG "$prometheus/api/v1/query" --data-urlencode 'query=ALERTS{alertname="SondeDetection",regle="rafale-401",alertstate="firing"}' | grep -q '"value"'; }
tableau() { curl -sf "$grafana/api/dashboards/uid/sonde" | grep -q '"title":"Sonde"'; }

essai up -d --force-recreate >"$tmp/essai.txt" 2>&1
code=$?
[ "$code" = 0 ] || cat "$tmp/essai.txt"
verifier "Le banc d'essai démarre (sonde en conteneur, en lecture seule, sans aucun droit)" "$code"
attendre 60 lu
verifier "Prometheus lit sonde" $?
# La fausse attaque : les journaux d'exemple, remis à l'heure actuelle.
sed "s/\"ts\": *[0-9.]*/\"ts\":$(date +%s.%3N)/" regles/tests/rafale-401/declenche.log exemples/caddy.log >>essai/journaux/acces.log
attendre 60 alerte
verifier "Une rafale de mots de passe : l'alerte SondeDetection part (rafale-401)" $?
attendre 90 tableau
verifier "Grafana a chargé le tableau « Sonde »" $?

echo
if [ "$echecs" = 0 ]; then echo "Tous les tests automatiques sont passés."; else echo "$echecs échec(s)."; fi
echo "À regarder à l'œil : $grafana/d/sonde (le tableau) et $prometheus/alerts (les alertes)."
echo "Puis tout arrêter : docker compose -f essai/compose.yaml down -v"
exit "$echecs"
