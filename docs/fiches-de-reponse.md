# Fiches de réponse

Une alerte ne sert à rien si je ne sais pas quoi faire ensuite. Une fiche par règle qui alerte : ce que ça veut dire, quoi vérifier, quoi faire. sonde n'agit jamais : c'est à moi de décider.

**Le premier geste, toujours le même :** lire le détail. L'alerte du téléphone ne donne que le nom de la règle ; l'adresse, la page et l'heure sont dans la sortie de sonde.
```sh
docker compose logs --since 1h sonde
```
Sur ce homelab, rien n'est ouvert sur Internet : une attaque par Caddy vient forcément d'un appareil de mon réseau Tailscale, ou d'un programme du PC. Une alerte `high` que je n'ai pas provoquée veut donc dire **un appareil à moi compromis**, pas un robot de passage.

## chemins-sensibles
*medium, T1595.003 : quelqu'un demande `/.env`, `/.git/`, `/wp-login.php`…*
1. **Le statut de la réponse.** 404 ou 401 : rien n'a fui. 200 : le fichier est exposé, le retirer tout de suite et changer les secrets qu'il contient.
2. **L'adresse.** Une adresse de mon tailnet : quel appareil, et quel programme tourne dessus ?

## user-agent-outil
*medium, T1595.002 : sqlmap, Nikto, Nmap, Nuclei…*
1. **Est-ce moi ?** Un test de sécurité lancé contre le homelab.
2. Sinon, chercher tout ce qu'a fait cette adresse, et surtout ses réponses 200.

## traversee-de-chemin
*high, T1190 : `../` dans l'adresse, pour lire un fichier hors du dossier servi.*
1. **Le statut.** 400, 403 ou 404 : l'essai a raté. 200 : refaire la même requête et comparer avec la page normale. Si un fichier du système sort, arrêter le service (`docker compose stop <service>`), puis corriger.
2. **Les autres essais** de la même adresse : une traversée est rarement seule.

## rafale-401
*high, T1110.001 : 10 mots de passe refusés en 1 minute pour la même adresse.*
1. **Un 200 ou un 303 juste après ?** Le mot de passe est trouvé : le changer dans le coffre, relancer le service, fermer les sessions.
2. **Est-ce une app à moi** avec un ancien mot de passe enregistré ? C'est la cause la plus courante.
3. Sinon, retirer l'appareil du réseau dans la console de Tailscale, puis l'examiner.

## rafale-404
*medium, T1595.003 : 30 pages introuvables en 1 minute pour la même adresse.*
1. **Les réponses 200 pendant la rafale** : c'est ce que le scan a trouvé.
2. **Une mise à jour vient-elle de casser des liens ?** Toutes les 404 ont alors la même page d'origine.

## echec-sudo
*medium, T1548.003 : mots de passe faux, compte absent de sudoers, commande non autorisée.*
1. **Est-ce moi**, à cette heure-là ? Trois fautes de frappe, ou un Ctrl+C.
2. Sinon : quel compte, quelle commande (`journalctl -t sudo --since -1h`) ? Un programme qui essaie sudo tourne avec ce compte : le trouver avant de changer le mot de passe.

## shell-root-sudo
*medium, T1548.003 : `sudo -i`, `sudo -s`, `sudo su`, `sudo bash`.*
1. **Est-ce moi ?** Le plus souvent, oui.
2. Sinon, considérer le PC comme compromis : ce qui a été tapé dans ce shell n'est pas dans le journal. Le couper du réseau avant de chercher.

## ouverture-session
*low, T1078 : écran de connexion, console, SSH. Visible dans Grafana seulement, sans notification.*
1. **Une heure ou un compte inhabituels ?** `last` et `loginctl list-sessions` disent d'où vient la session.

## boucle-service
*high, panne : un service système relancé 5 fois en 10 minutes.*
1. `systemctl status <service>` puis `journalctl -u <service> -n 50` : la raison est presque toujours dans les dernières lignes.
2. **Une mise à jour récente ?** Voir `/var/log/pacman.log`.

## boucle-service-utilisateur
*high, panne : la même chose pour un service de ma session, dont Docker en mode rootless.*
1. `systemctl --user status <service>` puis `journalctl --user -u <service> -n 50`.
2. **Si c'est `sonde-journal`**, sonde ne reçoit plus le journal système : l'alerte `SondeAveugle` suit au bout de 2 minutes.

## Les alertes sur sonde elle-même
- **SondeAveugle** : un journal ne lui arrive plus. Vérifier `systemctl --user status sonde-journal`.
- **SondeLignesPerdues** : des lignes invalides ou de plus de 64 Kio ont été jetées. Regarder qui les écrit : une ligne géante peut servir à cacher une requête.
- **SondeGroupesPerdus** : plus de 10 000 adresses à la fois. Une attaque très répartie, des rafales ont pu passer inaperçues.
