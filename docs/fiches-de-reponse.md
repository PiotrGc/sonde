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

## gardien-arrete
*high, T1685 : le service du Gardien s'est arrêté. Ce qui change sur les fichiers sensibles n'est plus vu.*
1. **Est-ce moi ?** `reference.sh`, une mise à jour du Gardien, le PC qui s'éteint. Rien à faire.
   Une ligne inventée ? `journalctl --user USER_UNIT=gardien.service _SYSTEMD_USER_UNIT=init.scope -n 20` ne montre que celles de systemd lui-même.
2. Sinon, `systemctl --user status gardien` : tourne-t-il de nouveau ? Puis `journalctl --user -u gardien -n 50`. `oom-kill` : la limite de 256 Mo est atteinte. `signal` : quelqu'un, ou un programme, l'a tué.
3. **Regarder ce qui a changé pendant l'arrêt**, avant de le relancer : `gardien -comparer ~/.config/gardien/reference.json`. Avec `-attendue` et l'empreinte notée sur mon téléphone, je sais en plus que la référence n'a pas été refaite.
4. **Son service a-t-il été changé ?** `systemctl --user cat gardien` montre tous ses réglages, avec leur fichier. Rien ne doit venir de `/run/user`.
5. Un arrêt que je n'explique pas, suivi d'un changement : considérer le compte comme compromis, et couper le PC du réseau.

## tunnel-dns
*high, T1071.004 : 20 longs sous-domaines différents sous un même domaine en 5 minutes.*
1. **Le domaine**, à la fin du nom affiché. Un antivirus, un CDN ou un service que j'utilise ? Le chercher **sans l'ouvrir** : son âge et son propriétaire (`whois <domaine>`). Un domaine inconnu créé il y a quelques jours est un très mauvais signe.
2. **Le programme.** sonde connaît l'appareil, pas le programme. Sur le PC : `ss -tunp` et `ps aux --sort=start_time`, en cherchant ce qui vient de démarrer.
3. **Un doute sérieux :** couper le réseau du PC, puis ajouter le domaine à la liste de blocage de Racine. Bloquer seulement ne suffit pas : le programme est toujours là.
4. **Ce qui est sorti :** le début des noms, dans le journal de Racine, contient les données (souvent en hexadécimal ou en base32). Considérer comme volés les secrets que ce compte pouvait lire, et les changer.

## rafale-domaines-bloques
*low, T1568.002 : 50 domaines différents de la liste de blocage en 5 minutes. Visible dans Grafana seulement, sans notification.*
1. **Est-ce que je naviguais ?** Beaucoup d'onglets ouverts d'un coup suffisent. Rien à faire.
2. **La nuit, ou sans navigateur ouvert :** regarder les noms dans le journal de Racine. Des suites de lettres au hasard (`xkqzvtr.test`) font penser à un logiciel malveillant qui cherche son serveur. Chercher alors le programme, comme pour `tunnel-dns`.

## cle-ssh-autorisee
*high, T1098.004 : `authorized_keys`, le dossier `.ssh` ou la configuration du serveur SSH ont changé.*
1. **Est-ce moi**, en ajoutant un appareil ? Alors refaire la référence du Gardien, sinon l'alerte revient à chacun de ses démarrages.
2. Sinon, **garder une copie** du fichier (`cp ~/.ssh/authorized_keys ~/preuve-ssh`), puis retirer la clé inconnue. La fin de la ligne dit souvent à qui elle est. Une clé peut limiter ou lancer une commande (`command="…"`) : tout lire.
3. **Quelqu'un est-il entré ?** `last`, puis `journalctl -u sshd --since -7d | grep Accepted`. Si oui, le PC est compromis : le couper du réseau.
4. **`type="lien"` ou `illisible`** : personne ne fait ça par accident. Regarder la cible (`ls -la ~/.ssh`) avant de toucher à quoi que ce soit.

## service-systemd-modifie
*medium, T1543.002 : un service, une minuterie ou un lien d'activation ajouté ou modifié.*
1. **Une installation ou une mise à jour à cette heure-là ?** `/var/log/pacman.log`, ou un `systemctl enable` de ma part.
2. Sinon, lire ce qu'il lance : `systemctl cat <nom>` (`systemctl --user cat <nom>` pour ma session), surtout les lignes `Exec`. Un programme dans `/tmp`, un nom qui imite un vrai service, une commande encodée : suspect.
3. **L'arrêter sans l'effacer :** `systemctl disable --now <nom>`, puis garder le fichier et le programme pour comprendre.

## config-shell-modifiee
*medium, T1546.004 : un fichier que le shell exécute à chaque terminal, ou sshd à chaque connexion (`~/.ssh/rc`), a changé.*
1. **Est-ce moi**, ou un installateur (rustup, nvm) que je viens de lancer ?
2. Sinon, **ne pas ouvrir de nouveau terminal** : il exécuterait la ligne ajoutée. Lire le fichier dans celui déjà ouvert, avec `cat -v`, qui montre les caractères cachés.
3. Chercher un `alias sudo`, une fonction `sudo`, un `PATH` modifié, un `curl … | sh`. Si `sudo` était détourné, le mot de passe est à changer, depuis un autre appareil ou un compte sain.

## tache-cron-modifiee
*medium, T1053.003 : `/etc/crontab`, un dossier `/etc/cron.*` ou la table d'un compte a changé.*
1. **Une installation ou une mise à jour à cette heure-là ?** `/var/log/pacman.log`, puis `pacman -Qo <fichier>` : un fichier qui n'appartient à aucun paquet a été posé à la main.
2. Sinon, lire la commande lancée et l'heure prévue. Un programme dans `/tmp`, un `curl … | sh`, une suite en base64 : suspect. Les tâches des comptes : `sudo ls -la /var/spool/cron`.
3. **Déplacer le fichier hors de `/etc/cron.*`** au lieu de l'effacer : la tâche ne part plus, et la preuve reste. Il fallait être root pour l'écrire : chercher comment.

## demarrage-session-modifie
*medium, T1547.013 : un programme lancé à l'ouverture de ma session, ajouté ou modifié.*
1. **Une application que je viens d'installer ou de régler ?** C'est la cause la plus courante.
2. Sinon, lire la ligne `Exec=` du fichier, avec `cat -v`. Un nom qui imite un vrai programme, un chemin dans `/tmp` ou un dossier caché : suspect.
3. **Ne pas fermer la session avant de l'avoir déplacé** : il partirait à la prochaine ouverture. Il tourne peut-être déjà : `ps aux --sort=start_time`.

## pam-modifie
*high, T1556.003 : les réglages ou un module de PAM, qui vérifie tous les mots de passe du PC, ont changé.*
1. **Une mise à jour à cette heure-là ?** `/var/log/pacman.log`, paquets `pam`, `pambase` ou `systemd`. Alors `pacman -Qkk pam pambase` ne doit rien signaler, sauf mes propres réglages, et la référence du Gardien est à refaire.
2. Sinon, **le PC est compromis** : il fallait être root. Le couper du réseau.
3. **Ne plus taper aucun mot de passe dessus**, `sudo` compris : le module peut les noter. Les changer depuis un autre appareil.
4. Chercher `pam_permit.so` ou `pam_exec.so` dans `/etc/pam.d`, et un `.so` qui n'appartient à aucun paquet (`pacman -Qo`). Puis réinstaller le système : des modules nettoyés à la main ne prouvent rien.

## Les alertes sur sonde elle-même
- **SondeAveugle** : un journal ne lui arrive plus. Vérifier `systemctl --user status sonde-journal` (ou, pour `gardien`, le service qui remplit son tube).
- **SondeLignesPerdues** : des lignes invalides ou de plus de 64 Kio ont été jetées. Regarder qui les écrit : une ligne géante peut servir à cacher une requête.
- **SondeGroupesPerdus** : plus de 10 000 adresses ou domaines à la fois. Une attaque très répartie, des rafales ont pu passer inaperçues.
- **SondeGardienMuet** : plus aucune ligne du Gardien depuis 11 minutes, alors qu'il écrit un signe de vie toutes les 5 minutes.
  1. `systemctl --user status gardien sonde-gardien` : le premier surveille, le second apporte son journal à sonde. Un Gardien antérieur à la V0.7 (`~/.local/bin/gardien -version`) n'écrit pas de signe.
  2. `tail -1 ~/.local/state/gardien/gardien.log` : si le dernier signe est récent, c'est le transport qui est en panne, pas le Gardien.
  3. Dit « active » mais muet : il est gelé. `ps -o stat= -p "$(systemctl --user show gardien -p MainPID --value)"` commence par `T`. Quelqu'un l'a fait exprès.
  4. Arrêté : `systemctl --user cat gardien` montre un réglage ajouté (`gardien.service.d`). Le garder, puis regarder ce qui a changé pendant le silence : `bash scripts/reference.sh EMPREINTE`, avec l'empreinte notée ailleurs.
