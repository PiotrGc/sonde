# sonde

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

## Ce que sonde va détecter
| Source | Comportement | ATT&CK |
|---|---|---|
| Caddy | chemins sensibles (`/.env`, `/wp-admin`…), rafale de 404 | T1595.003 |
| Caddy | user-agent d'outil d'attaque (sqlmap, nikto…) | T1595.002 |
| Caddy | rafale de 401 | T1110.001 |
| Caddy | traversée de chemin (`../`) | T1190 |
| journald | échecs de sudo, shell root par sudo | T1548.003 |
| journald | ouverture de session | T1078 |
| journald | service qui redémarre en boucle | — (disponibilité) |

## État
- [x] **V0.0** : le dépôt, `sonde -version`, le format commun des événements et ses tests.
- [x] **V0.1** : lire le journal d'accès de Caddy, d'un coup ou en le suivant comme `tail -F` (rotation comprise) ; lignes géantes jetées, en-têtes secrets retirés, texte échappé avant affichage.
- [x] **V0.2** : les règles au format Sigma (un sous-ensemble), taguées ATT&CK, chacune testée sur un journal qui la déclenche et un qui ne la déclenche pas.
- [ ] V0.3 : la corrélation (rafales)
- [ ] V0.4 : lire journald
- [ ] V0.5 : métriques et alertes
- [ ] V0.6 : le tableau Grafana
- [ ] V0.7 : le conteneur
- [ ] V0.8 : dans le homelab
- [ ] V1.0 : la vitrine

## Les règles
Les règles sont dans `regles/`, une par fichier YAML, au format [Sigma](https://github.com/SigmaHQ/sigma-specification). Les champs sont ceux du journal de Caddy, en chemin pointé (`request.uri`, `request.headers.User-Agent`, `status`).

| Règle | Niveau | ATT&CK |
|---|---|---|
| `chemins-sensibles` : `/.env`, `/.git/`, WordPress, phpMyAdmin… | medium | T1595.003 |
| `user-agent-outil` : sqlmap, Nikto, Nmap, Nuclei… | medium | T1595.002 |
| `traversee-de-chemin` : `../` en clair ou encodé (`%2e%2e%2f`) | high | T1190 |

Chaque règle a ses deux journaux d'exemple dans `regles/tests/<règle>/` : chaque ligne de `declenche.log` doit la déclencher, aucune ligne de `ne-declenche-pas.log`. Un seul test Go (`internal/regle/exemples_test.go`) les passe tous : une règle sans ses journaux, ou un journal sans sa règle, le fait échouer.

**Le sous-ensemble de Sigma pris en charge :** sélections `champ: valeur` ou `champ: [liste]` (une valeur suffit), plusieurs champs dans une sélection (tous doivent correspondre) ; modificateurs `contains`, `startswith`, `endswith`, `re` (regex RE2) et `all` ; conditions avec `and`, `or`, `not`, parenthèses, `1 of sel_*` et `all of sel_*`. Les textes se comparent sans tenir compte de la casse, sauf `re`, comme le dit la spec. **Tout le reste est refusé au chargement** (jokers `*` et `?`, listes de mots-clés, `them`, agrégations, autres modificateurs, clés inconnues) : sonde ne démarre pas avec une règle qu'il ne comprendrait qu'à moitié.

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
```
Chaque accès sort sur une ligne (heure, IP, méthode, URI, statut, user-agent), textes entre guillemets et échappés : `"/\x1b[31mrouge"` au lieu d'un terminal qui passe au rouge. Le bilan (lus, invalides, trop longs, ignorés) sort sur la sortie d'erreur.

## Développer
Go n'est pas installé sur l'hôte : tout passe par l'image officielle, épinglée par digest (`scripts/go.sh`).
```sh
bash scripts/go.sh sh -c 'gofmt -l . && go vet ./... && go test -count=1 ./...'
bash scripts/go.sh sh scripts/mutations.sh
bash scripts/go.sh go build -trimpath -ldflags="-s -w" -o sonde . && ./sonde -version
```
