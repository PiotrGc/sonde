# sonde

Un mini-SIEM pour mon [homelab](https://github.com/PiotrGc/homelab). Il lit les journaux d'accès de Caddy et le journal système (journald), repère les comportements suspects avec des règles au format [Sigma](https://github.com/SigmaHQ/sigma-specification) taguées [MITRE ATT&CK](https://attack.mitre.org/), et m'alerte sur mon téléphone par l'Alertmanager et le ntfy du homelab. Écrit en Go, sans dépendance hors de la bibliothèque standard pour l'instant.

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
- [ ] V0.1 : lire le journal de Caddy
- [ ] V0.2 : les règles Sigma
- [ ] V0.3 : la corrélation (rafales)
- [ ] V0.4 : lire journald
- [ ] V0.5 : métriques et alertes
- [ ] V0.6 : le tableau Grafana
- [ ] V0.7 : le conteneur
- [ ] V0.8 : dans le homelab
- [ ] V1.0 : la vitrine

## Sécurité
- Les journaux sont traités comme **hostiles** : taille de ligne limitée, JSON validé, regex RE2 (temps linéaire, pas de ReDoS), texte nettoyé avant d'aller dans une alerte.
- Journaux montés en lecture seule, jamais de socket Docker ni de conteneur privilégié, aucun port hors de `127.0.0.1` ou du réseau interne.
- Le dépôt ne contient **aucun vrai journal** : les exemples utilisent les IP réservées à la documentation (RFC 5737) et des noms inventés.

## Développer
Go n'est pas installé sur l'hôte : tout passe par l'image officielle, épinglée par digest (`scripts/go.sh`).
```sh
bash scripts/go.sh sh -c 'gofmt -l . && go vet ./... && go test -count=1 ./...'
bash scripts/go.sh sh scripts/mutations.sh
bash scripts/go.sh go build -trimpath -ldflags="-s -w" -o sonde . && ./sonde -version
```
