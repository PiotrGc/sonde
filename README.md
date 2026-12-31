# sonde

[![CI](https://github.com/PiotrGc/sonde/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PiotrGc/sonde/actions/workflows/ci.yml)

Un mini-SIEM pour mon [homelab](https://github.com/PiotrGc/homelab). Il lit le journal d'accès de Caddy (ou de [Portier](https://github.com/PiotrGc/portier), mon reverse proxy), le journal système (journald), celui de [Racine](https://github.com/PiotrGc/racine), mon résolveur DNS, et celui du [Gardien](https://github.com/PiotrGc/gardien), qui dit quand un fichier sensible change. Il repère les comportements suspects avec des règles au format [Sigma](https://github.com/SigmaHQ/sigma-specification) taguées [MITRE ATT&CK](https://attack.mitre.org/), et m'alerte sur mon téléphone par l'Alertmanager et le ntfy du homelab. Écrit en Go, avec une seule dépendance hors de la bibliothèque standard : [go.yaml.in/yaml/v3](https://github.com/yaml/go-yaml), pour lire les règles.

sonde est **en lecture seule** : il lit des journaux, il n'agit jamais (pas de bannissement d'IP). Un outil qui avale des données écrites par n'importe qui sur Internet ne doit pas avoir le pouvoir de toucher au système.

```mermaid
flowchart LR
    caddy["Journal de Caddy<br/>(JSON, lecture seule)"] --> sonde
    journald["journald<br/>(lecture seule)"] --> sonde
    racine["Journal de Racine<br/>(DNS, lecture seule)"] --> sonde
    gardien["Journal du Gardien<br/>(fichiers changés, lecture seule)"] --> sonde
    regles["Règles Sigma<br/>+ ATT&CK"] --> sonde["sonde<br/>Go"]
    sonde -- "/metrics" --> prom["Prometheus"]
    prom --> am["Alertmanager"] --> ntfy["ntfy<br/>téléphone"]
    prom --> grafana["Grafana"]
```

![Le tableau Grafana de sonde pendant une fausse attaque](docs/tableau.png)

La capture montre une fausse attaque, sur le banc d'essai du dépôt. Sur le téléphone, la même attaque donne :
> **Sonde : rafale-401**
> Règle rafale-401 (high, T1110.001) déclenchée dans les 5 dernières minutes. Le détail (IP, message) est dans la sortie de sonde.

Et pour chaque règle, une [fiche de réponse](docs/fiches-de-reponse.md) dit quoi vérifier et quoi faire.

## Ce que sonde détecte
| Source | Comportement | ATT&CK |
|---|---|---|
| Caddy | chemins sensibles (`/.env`, `/wp-admin`…), rafale de 404 | T1595.003 |
| Caddy | user-agent d'outil d'attaque (sqlmap, nikto…) | T1595.002 |
| Caddy | rafale de 401 | T1110.001 |
| Caddy | traversée de chemin (`../`) | T1190 |
| journald | échecs de sudo, shell root par sudo | T1548.003 |
| journald | ouverture de session | T1078 |
| journald | service qui redémarre en boucle | aucune (disponibilité) |
| journald | Gardien arrêté | T1685 |
| Racine | tunnel DNS : des données cachées dans des noms de domaine | T1071.004 |
| Racine | rafale de domaines bloqués | T1568.002 |
| Gardien | clés SSH autorisées ou serveur SSH modifiés | T1098.004 |
| Gardien | service systemd ajouté ou modifié | T1543.002 |
| Gardien | configuration du shell modifiée | T1546.004 |
| Gardien | tâche cron ajoutée ou modifiée | T1053.003 |
| Gardien | programme lancé à l'ouverture de session | T1547.013 |
| Gardien | PAM (vérification des mots de passe) modifié | T1556.003 |

## Ce que j'ai appris
- **Écrire une détection, c'est surtout choisir ce qui ne doit pas alerter.** Chaque règle a un journal qui la déclenche et un qui ne la déclenche pas, et la CI refuse une règle sans les deux.
- **Se méfier de ce qu'on lit.** L'URL, le user-agent et même une ligne « sudo » du journal peuvent être écrits par un attaquant : taille bornée, regex en temps linéaire, texte échappé, et des champs que seul journald peut écrire pour les comptages.
- **Une surveillance muette est pire que pas de surveillance.** Si un journal ne lui arrive plus, ou si le Gardien n'envoie plus son signe de vie, sonde le dit par une alerte à part.
- **Lire le journal système depuis un conteneur sans droits**, avec un tube nommé au lieu d'un accès à `/var/log`.

## Essayer
Sans rien installer d'autre que Docker, depuis une copie du dépôt :
```sh
docker run --rm --network none -v "$PWD/exemples:/exemples:ro" ghcr.io/piotrgc/sonde:v1.5.0 -caddy /exemples/caddy.log -regles /regles
```
Ou avec le programme compilé (voir « Développer ») :

`exemples/caddy.log` est un journal **fictif** (IP de documentation, hôte `homelab.example`) qui contient un scan de `/.env`, sqlmap, une traversée de chemin, deux 401, une URI piégée avec une séquence d'échappement du terminal et une ligne cassée :
```sh
./sonde -caddy exemples/caddy.log            # lit le fichier d'un coup
./sonde -caddy /chemin/acces.log -suivre     # le suit comme « tail -F », Ctrl+C pour arrêter
./sonde -caddy exemples/caddy.log -regles regles   # n'affiche que les requêtes qui déclenchent une règle
./sonde -caddy regles/tests/rafale-401/declenche.log -regles regles   # 14 essais de mot de passe → une alerte
```
`exemples/journald.log` est son équivalent pour journald : une session, un échec de sudo, un shell root et un service en boucle.
```sh
./sonde -journald exemples/journald.log -regles regles   # 4 détections
./sonde -caddy exemples/caddy.log -journald exemples/journald.log -regles regles   # les deux à la fois
```
Pour le DNS, `regles/tests/` suffit : un fichier qui sort par morceaux au milieu d'une navigation ordinaire.
```sh
./sonde -racine regles/tests/tunnel-dns/declenche.log -regles regles   # 212 questions → une alerte
```
Pour les fichiers :
```sh
./sonde -gardien regles/tests/cle-ssh-autorisee/declenche.log -regles regles   # 10 changements → 10 détections
```
Chaque accès sort sur une ligne (heure, IP, méthode, URI, statut, user-agent), chaque entrée de journald aussi (heure, programme, unité, message), textes entre guillemets et échappés : `"/\x1b[31mrouge"` au lieu d'un terminal qui passe au rouge. Le bilan (lignes lues, invalides, trop longues, ignorées, puis détections et groupes perdus) sort sur la sortie d'erreur.

## Limites
- **Il voit, il n'empêche rien.** Et il ne voit que ce que ses règles décrivent : pas d'apprentissage, pas de détection d'anomalie.
- **Un attaquant lent ou réparti passe sous les rafales** : 9 essais par minute, ou une IP différente à chaque essai.
- **Qui a déjà mon compte peut tromper une partie de la surveillance** : inventer des lignes, écrire dans les tubes, imiter le signe de vie du Gardien.
- **Ce qui est écrit pendant que sonde est arrêté n'est pas relu.**
- Fait pour un seul PC : pas de stockage ni de recherche dans l'historique, contrairement à un vrai SIEM.

Le détail, source par source, est dans la [référence](docs/reference.md).

## Où en est le projet
Terminé avec la V1.5. sonde tourne dans mon homelab. Ce que chaque version a apporté depuis la V1.0 : [releases](https://github.com/PiotrGc/sonde/releases).

## Aller plus loin
- [Référence](docs/reference.md) : toutes les règles et leurs seuils, écrire une règle, lire chaque journal, métriques, alertes, image Docker.
- [Fiches de réponse](docs/fiches-de-reponse.md) : quoi vérifier et quoi faire, alerte par alerte.

## Sécurité
- Les journaux sont traités comme **hostiles** : taille de ligne limitée, JSON validé, regex RE2 (temps linéaire, pas de ReDoS), texte nettoyé avant d'aller dans une alerte.
- Journaux montés en lecture seule, jamais de socket Docker ni de conteneur privilégié, aucun port hors de `127.0.0.1` ou du réseau interne.
- Le dépôt ne contient **aucun vrai journal** : les exemples utilisent les IP réservées à la documentation (RFC 5737) et des noms inventés.

## Le tableau Grafana
`grafana/sonde.json` montre si sonde tourne, les détections par règle et par technique ATT&CK, le débit de chaque journal, et ce qui n'a pas pu être analysé. Le homelab charge ce même fichier.

Pour le voir sans toucher au homelab, le vérificateur lance un Prometheus et un Grafana jetables, puis leur envoie une fausse attaque :
```sh
bash scripts/verifier-v0.6.sh                       # vérifie la V0.4, la V0.5 et la V0.6 (0 échec attendu)
# le tableau : http://127.0.0.1:3090/d/sonde     les alertes : http://127.0.0.1:9190/alerts
docker compose -f essai/compose.yaml down -v        # tout arrêter
```

## Développer
Go n'est pas installé sur l'hôte : tout passe par l'image officielle, épinglée par digest (`scripts/go.sh`).
```sh
bash scripts/go.sh sh -c 'gofmt -l . && go vet ./... && go test -count=1 ./...'
bash scripts/go.sh sh scripts/mutations.sh
docker build -t sonde:test . && bash scripts/test-image.sh sonde:test
bash scripts/go.sh go build -trimpath -ldflags="-s -w" -o sonde . && ./sonde -version
```
