# sonde

[![CI](https://github.com/PiotrGc/sonde/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PiotrGc/sonde/actions/workflows/ci.yml)

Un mini-SIEM pour mon [homelab](https://github.com/PiotrGc/homelab). Il lit les journaux d'accès de Caddy et le journal système (journald), repère les comportements suspects avec des règles au format [Sigma](https://github.com/SigmaHQ/sigma-specification) taguées [MITRE ATT&CK](https://attack.mitre.org/), et m'alerte sur mon téléphone par l'Alertmanager et le ntfy du homelab. Écrit en Go, avec une seule dépendance hors de la bibliothèque standard : [go.yaml.in/yaml/v3](https://github.com/yaml/go-yaml), pour lire les règles.

sonde est **en lecture seule** : il lit des journaux, il n'agit jamais (pas de bannissement d'IP). Un outil qui avale des données écrites par n'importe qui sur Internet ne doit pas avoir le pouvoir de toucher au système.

```mermaid
flowchart LR
    caddy["Journal de Caddy<br/>(JSON, lecture seule)"] --> sonde
    journald["journald<br/>(lecture seule)"] --> sonde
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

## Ce que j'ai appris
- **Écrire une détection, c'est surtout choisir ce qui ne doit pas alerter.** Chaque règle a un journal qui la déclenche et un qui ne la déclenche pas, et la CI refuse une règle sans les deux.
- **Se méfier de ce qu'on lit.** L'URL, le user-agent et même une ligne « sudo » du journal peuvent être écrits par un attaquant : taille bornée, regex en temps linéaire, texte échappé, et des champs que seul journald peut écrire pour les comptages.
- **Une surveillance muette est pire que pas de surveillance.** Si un journal ne lui arrive plus, sonde le dit par une alerte à part.
- **Lire le journal système depuis un conteneur sans droits**, avec un tube nommé au lieu d'un accès à `/var/log`.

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

## État
- [x] **V0.0** : le dépôt, `sonde -version`, le format commun des événements et ses tests.
- [x] **V0.1** : lire le journal d'accès de Caddy, d'un coup ou en le suivant comme `tail -F` (rotation comprise) ; lignes géantes jetées, en-têtes secrets retirés, texte échappé avant affichage.
- [x] **V0.2** : les règles au format Sigma (un sous-ensemble), taguées ATT&CK, chacune testée sur un journal qui la déclenche et un qui ne la déclenche pas.
- [x] **V0.3** : la corrélation (rafales de 401 et de 404 par IP), en fenêtre glissante, avec une mémoire bornée et une seule alerte par fenêtre.
- [x] **V0.4** : lire journald (`journalctl` dans un tuyau), seul ou en même temps que Caddy ; règles sudo, sessions et services en boucle.
- [x] **V0.5** : la page `/metrics` pour Prometheus, et les alertes (`prometheus/alertes.yml`).
- [x] **V0.6** : le tableau Grafana (`grafana/sonde.json`) et un banc d'essai local (`essai/`).
- [x] **V0.7** : l'image Docker (`scratch`, nobody, lecture seule, 10 Mo), la CI, la lecture d'un tube nommé pour journald et l'alerte « Sonde ne voit plus »
- [x] **V0.8** : dans le [homelab](https://github.com/PiotrGc/homelab) (V1.17) : une fausse attaque à travers Caddy fait sonner le téléphone, de bout en bout
- [x] **V1.0** : la vitrine : les fiches de réponse, ce README

## Les règles
Les règles sont dans `regles/`, une par fichier YAML, au format [Sigma](https://github.com/SigmaHQ/sigma-specification). Les champs sont ceux du journal lu : pour Caddy, en chemin pointé (`request.uri`, `request.headers.User-Agent`, `status`) ; pour journald, ceux de `journalctl -o json` (`MESSAGE`, `SYSLOG_IDENTIFIER`, `UNIT`).

| Règle | Niveau | ATT&CK |
|---|---|---|
| `chemins-sensibles` : `/.env`, `/.git/`, WordPress, phpMyAdmin… | medium | T1595.003 |
| `user-agent-outil` : sqlmap, Nikto, Nmap, Nuclei… | medium | T1595.002 |
| `traversee-de-chemin` : `../` en clair ou encodé (`%2e%2e%2f`) | high | T1190 |
| `rafale-401` : 10 réponses 401 en 1 min pour la même IP | high | T1110.001 |
| `rafale-404` : 30 réponses 404 en 1 min pour la même IP | medium | T1595.003 |
| `reponse-401`, `reponse-404` : comptées par les deux rafales, jamais affichées seules | informational | T1110.001, T1595.003 |
| `echec-sudo` : mots de passe faux, compte absent de sudoers, commande non autorisée | medium | T1548.003 |
| `shell-root-sudo` : `sudo -i`, `sudo -s`, `sudo su`, `sudo bash` | medium | T1548.003 |
| `ouverture-session` : écran de connexion, console, SSH | low | T1078 |
| `boucle-service`, `boucle-service-utilisateur` : 5 relances en 10 min du même service | high | `sonde.disponibilite` |
| `redemarrage-service`, `redemarrage-service-utilisateur` : comptées par les deux boucles, jamais affichées seules | informational | `sonde.disponibilite` |

Une panne n'est pas une attaque : une règle sans technique ATT&CK doit porter le tag `sonde.disponibilite`, sinon elle est refusée.

Chaque règle a ses deux journaux d'exemple dans `regles/tests/<règle>/` : chaque ligne de `declenche.log` doit la déclencher, aucune ligne de `ne-declenche-pas.log`. Pour une rafale, `declenche.log` entier doit donner une seule alerte. Un seul test Go (`internal/regle/exemples_test.go`) les passe tous : une règle sans ses journaux, ou un journal sans sa règle, le fait échouer.

### Écrire une règle
1. Un fichier `regles/<nom>.yml`, avec un `id` neuf (`uuidgen`), un niveau et un tag `attack.tXXXX`.
2. `regles/tests/<nom>/declenche.log` : des lignes de journal qui doivent la déclencher. `ne-declenche-pas.log` : des lignes proches, mais normales. Données fictives seulement (IP de la RFC 5737).
3. Une fiche dans `docs/fiches-de-reponse.md`.
4. `bash scripts/go.sh go test ./...` : il manque un des trois, ou la règle se trompe, le test échoue et dit pourquoi.

**Le sous-ensemble de Sigma pris en charge :** sélections `champ: valeur` ou `champ: [liste]` (une valeur suffit), plusieurs champs dans une sélection (tous doivent correspondre) ; modificateurs `contains`, `startswith`, `endswith`, `re` (regex RE2) et `all` ; conditions avec `and`, `or`, `not`, parenthèses, `1 of sel_*` et `all of sel_*`. Les textes se comparent sans tenir compte de la casse, sauf `re`, comme le dit la spec. **Tout le reste est refusé au chargement** (jokers `*` et `?`, listes de mots-clés, `them`, agrégations, autres modificateurs, clés inconnues) : sonde ne démarre pas avec une règle qu'il ne comprendrait qu'à moitié.

### Les rafales (corrélation)
Une rafale est une règle de corrélation Sigma : elle compte les événements vus par une autre règle.
```yaml
correlation:
  type: event_count
  rules:
    - bf74e12f-a83b-4fa2-aff8-bd550e59566b  # reponse-401.yml
  group-by:
    - request.client_ip
  timespan: 1m
  condition:
    gte: 10
```
- **Fenêtre glissante** : sonde regarde la minute qui précède chaque événement. Avec une fenêtre fixe (de 18:00 à 18:01), 8 essais à la fin d'une minute et 6 au début de la suivante passeraient inaperçus.
- **Une alerte par fenêtre** : 50 essais en 30 secondes donnent une alerte, pas 41. Une attaque qui dure alerte de nouveau à chaque minute.
- **Mémoire bornée** : au plus 10 000 IP suivies par règle (11 Mio mesurés pour `rafale-404`). Au-delà, l'IP la moins récemment active est oubliée, et le bilan le dit (`groupes perdus`).
- **Pris en charge** : `event_count`, une ou plusieurs règles par `id`, `group-by`, `timespan` (`30s`, `1m`, `2h`, `1d`), `gte` de 1 à 1000. Le reste est refusé au chargement (`value_count`, `temporal`, `gt`, `aliases`, `generate`, corrélation de corrélations…).

**Ce que les rafales ne voient pas :** un attaquant lent (9 essais par minute), ou un attaquant qui change d'IP à chaque essai (facile en IPv6, où une seule machine dispose de tout un bloc d'adresses).

## Lire journald
sonde ne lance aucune commande : c'est `journalctl` qui lui envoie le journal, par un tuyau.
```sh
journalctl -a -f -n 0 -o json --output-fields=MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER,UNIT,USER_UNIT,_SYSTEMD_UNIT,_PID,_UID | ./sonde -journald - -suivre -regles regles
```
- **`-a` est obligatoire** : sans lui, `journalctl` remplace par `null` tout champ de 4 Kio ou plus. Une très longue commande sudo passerait inaperçue.
- **`--output-fields` ne garde que les champs lus par les règles.** Sans lui, une commande aux arguments énormes ferait dépasser 64 Kio à la ligne, qui serait jetée (sonde le compte, et alerte). Une règle qui lit un autre champ doit l'ajouter ici.
- **Si `journalctl` s'arrête, sonde s'arrête aussi, en erreur** : il ne continue pas à moitié aveugle.
- **Dans un conteneur, par un tube nommé** : voir « L'image Docker ».
- Sans être dans le groupe `systemd-journal`, `wheel` ou `adm`, `journalctl` ne montre que mes propres messages.
- **À qui se fier** : n'importe quel compte du PC peut écrire une fausse ligne (`logger -t sudo …`), donc provoquer une fausse alerte. Pour les services en boucle, sonde vérifie que la ligne vient bien de systemd (`_PID=1`, écrit par journald) : de faux redémarrages feraient sinon taire la vraie alerte.
- Une ligne de sudo contient la commande entière, donc un mot de passe tapé en argument. sonde ne l'affiche que sur sa sortie standard.

**Ce que ces règles ne voient pas :** un shell root ouvert depuis un autre programme (`sudo vim`, puis `:!sh`), et un conteneur qui redémarre en boucle (c'est Docker qui le relance, pas systemd).

## Métriques et alertes
```sh
journalctl -a -f -n 0 -o json --output-fields=MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER,UNIT,USER_UNIT,_SYSTEMD_UNIT,_PID,_UID | ./sonde -journald - -suivre -regles regles -metriques 127.0.0.1:9102
curl http://127.0.0.1:9102/metrics
```
| Métrique | Ce qu'elle compte |
|---|---|
| `sonde_detections_total{regle,niveau,technique}` | les détections de chaque règle, à 0 dès le départ |
| `sonde_lignes_total{source,resultat}` | les lignes `lue`, `invalide`, `trop_longue` ou `ignoree` |
| `sonde_source_ouverte{source}` | 1 si le journal est ouvert, 0 si sonde attend que quelqu'un écrive dans le tube |
| `sonde_derniere_ligne_timestamp_seconds{source}` | l'heure du dernier événement lu |
| `sonde_groupes_perdus_total` | les IP oubliées faute de place |
| `sonde_info{version}` | la version |

- **Aucune donnée des journaux dans les étiquettes** : ni IP, ni URI, ni compte. L'alerte donne la règle ; l'IP se lit dans la sortie de sonde.
- **Une adresse locale ou privée seulement** : la page n'a pas de mot de passe, donc `:9102` et `0.0.0.0:9102` sont refusés.
- **Seulement le neuf** : avec `-metriques`, sonde part de la fin du fichier. Un redémarrage ne renvoie pas les vieilles alertes, mais ce qui est écrit pendant l'arrêt n'est pas vu.

`prometheus/alertes.yml` contient quatre alertes : `SondeDetection` (une règle `medium` ou plus), `SondeAveugle` (sonde tourne, mais un journal ne lui arrive plus), `SondeLignesPerdues` et `SondeGroupesPerdus`. Elles sont testées par `promtool test rules` (`prometheus/alertes_test.yml`). Le homelab les charge telles quelles.

## L'image Docker
Publiée sur GHCR à chaque étiquette `v*` : `ghcr.io/piotrgc/sonde`. Elle part de `scratch` et ne contient que le binaire et les règles (`/regles`).

**Pourquoi un tube nommé.** En Docker rootless, aucun compte du conteneur n'a le droit de lire `/var/log/journal`, et c'est très bien ainsi. `journalctl` tourne donc sur l'hôte, sous mon compte, et écrit dans un tube que le conteneur lit. Rien ne va sur le disque, et seuls les champs utiles aux règles y passent.
```sh
mkdir -m 755 journaux && touch journaux/acces.log && mkfifo -m 644 journaux/journald
journalctl -a -f -n 0 -o json --output-fields=MESSAGE,MESSAGE_ID,SYSLOG_IDENTIFIER,UNIT,USER_UNIT,_SYSTEMD_UNIT,_PID,_UID > journaux/journald &
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges -v "$PWD/journaux:/journaux:ro" \
  ghcr.io/piotrgc/sonde:v1.0.0 -caddy /journaux/acces.log -journald /journaux/journald -suivre -regles /regles
```
Tant que personne n'écrit dans le tube, `sonde_source_ouverte{source="journald"}` vaut 0, et l'alerte `SondeAveugle` part au bout de 2 minutes.

## Le tableau Grafana
`grafana/sonde.json` montre si sonde tourne, les détections par règle et par technique ATT&CK, le débit de chaque journal, et ce qui n'a pas pu être analysé. Le homelab charge ce même fichier.

Pour le voir sans toucher au homelab, le vérificateur lance un Prometheus et un Grafana jetables, puis leur envoie une fausse attaque :
```sh
bash scripts/verifier-v0.6.sh                       # vérifie la V0.4, la V0.5 et la V0.6 (0 échec attendu)
# le tableau : http://127.0.0.1:3090/d/sonde     les alertes : http://127.0.0.1:9190/alerts
docker compose -f essai/compose.yaml down -v        # tout arrêter
```

## Sécurité
- Les journaux sont traités comme **hostiles** : taille de ligne limitée, JSON validé, regex RE2 (temps linéaire, pas de ReDoS), texte nettoyé avant d'aller dans une alerte.
- Journaux montés en lecture seule, jamais de socket Docker ni de conteneur privilégié, aucun port hors de `127.0.0.1` ou du réseau interne.
- Le dépôt ne contient **aucun vrai journal** : les exemples utilisent les IP réservées à la documentation (RFC 5737) et des noms inventés.

## Essayer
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
Chaque accès sort sur une ligne (heure, IP, méthode, URI, statut, user-agent), chaque entrée de journald aussi (heure, programme, unité, message), textes entre guillemets et échappés : `"/\x1b[31mrouge"` au lieu d'un terminal qui passe au rouge. Le bilan (lignes lues, invalides, trop longues, ignorées, puis détections et groupes perdus) sort sur la sortie d'erreur.

## Développer
Go n'est pas installé sur l'hôte : tout passe par l'image officielle, épinglée par digest (`scripts/go.sh`).
```sh
bash scripts/go.sh sh -c 'gofmt -l . && go vet ./... && go test -count=1 ./...'
bash scripts/go.sh sh scripts/mutations.sh
docker build -t sonde:test . && bash scripts/test-image.sh sonde:test
bash scripts/go.sh go build -trimpath -ldflags="-s -w" -o sonde . && ./sonde -version
```
