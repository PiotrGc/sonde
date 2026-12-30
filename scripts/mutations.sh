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
  n=$(grep -cF -- "$3" "$2")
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
muter "ligne trop longue pas comptée" $F 'd.Jetees.Add(1)' 'd.Jetees.Add(0)' $M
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

# ---------- V0.2 : règles Sigma (chargement, sélections, conditions) ----------
M=./internal/regle/
F=internal/regle/selection.go
muter "casse du journal prise en compte" $F 'return func(t string) bool { return strings.ToLower(t) == v }, nil' 'return func(t string) bool { return t == v }, nil' $M
muter "valeur de la règle pas en minuscules" $F 'v = strings.ToLower(v)' 'v = strings.TrimSpace(v)' $M
muter "contains sensible à la casse" $F 'return func(t string) bool { return strings.Contains(strings.ToLower(t), v) }, nil' 'return func(t string) bool { return strings.Contains(t, v) }, nil' $M
muter "|all ignoré" $F 'if tous && !trouve {' 'if false && !trouve {' $M
muter "un seul champ de la sélection suffit" $F 'if !c(e) {' 'if !c(e) && false {' $M
muter "jokers acceptés" $F 'if strings.ContainsAny(v, "*?") || strings.Contains(v, `\\`) {' 'if false {' $M
muter "regex qui accepte tout acceptée" $F 'if re.MatchString("") {' 'if false {' $M
muter "contains vide accepté" $F 'if mode != "" && v == "" {' 'if false {' $M
muter "nombre du journal pas lu" $F "return []string{strconv.FormatFloat(v, 'f', -1, 64)}" 'return nil' $M
muter "en-tête en liste ignoré" $F 'textes = append(textes, enTextes(element)...)' '_ = element' $M
muter "entier de la règle perdu" $F 'textes[i] = strconv.Itoa(v)' 'textes[i] = ""' $M
F=internal/regle/condition.go
muter "and lu comme or" $F 'gauche = func(e evenement.Evenement) bool { return g(e) && droite(e) }' 'gauche = func(e evenement.Evenement) bool { return g(e) || droite(e) }' $M
muter "not ignoré" $F 'return func(e evenement.Evenement) bool { return !c(e) }, nil' 'return c, nil' $M
muter "all of lu comme 1 of" $F 'return a.quantifie(mot == "all")' 'return a.quantifie(false)' $M
muter "mot en trop accepté" $F 'if reste := a.suivant(); reste != "" {' 'if reste := a.suivant(); false && reste != "" {' $M
muter "parenthèse non fermée acceptée" $F 'if a.suivant() != ")" {' 'if false {' $M
muter "motif qui prend toutes les sélections" $F 'if ok, _ := path.Match(motif, nom); ok {' 'if ok, _ := path.Match(motif, nom); ok || true {' $M
F=internal/regle/regle.go
muter "clé inconnue acceptée" $F 'dec.KnownFields(true)' 'dec.KnownFields(false)' $M
muter "second document accepté" $F 'if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {' 'if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) && false {' $M
muter "règle appliquée à toutes les sources" $F 'return e.Source == r.Source && r.condition(e)' 'return r.condition(e)' $M
muter "règle sans technique ATT&CK acceptée" $F 'if !technique {' 'if !technique && false {' $M
muter "id en double accepté" $F 'if autre, pris := ids[r.ID]; pris {' 'if autre, pris := ids[r.ID]; false && pris {' $M
muter "dossier sans règle accepté" $F 'if len(regles) == 0 {' 'if false {' $M

# ---------- V0.3 : la corrélation (rafales) ----------
F=internal/regle/correlation.go
muter "seuil dépassé au lieu d'atteint" $F 'if len(g.heures) < c.seuil ||' 'if len(g.heures) <= c.seuil ||' $M
muter "fenêtre de temps ignorée" $F 'e.Heure.Sub(g.heures[0]) >= c.fenetre ||' 'false ||' $M
muter "accès à une minute pile compté" $F 'e.Heure.Sub(g.heures[0]) >= c.fenetre' 'e.Heure.Sub(g.heures[0]) > c.fenetre' $M
muter "une alerte par requête" $F 'g.muet = e.Heure.Add(c.fenetre)' 'g.muet = e.Heure' $M
muter "heures gardées sans limite" $F 'g.heures = slices.Delete(g.heures, 0, 1)' 'g.heures = slices.Clone(g.heures)' $M
muter "IP comptées ensemble" $F 'fmt.Appendf(nil, "%q", valeurs)' 'fmt.Appendf(nil, "%d", len(valeurs))' $M
muter "accès sans IP compté" $F 'len(valeurs[i]) == 0 {' 'len(valeurs[i]) == 0 && false {' $M
muter "plafond de groupes ignoré" $F 'if c.ordre.Len() >= maxGroupes {' 'if false {' $M
muter "groupes perdus pas comptés" $F 'c.perdus++' 'c.perdus += 0' $M
muter "groupe actif oublié en premier" $F 'c.ordre.MoveToFront(element)' '_ = element' $M
muter "vieux groupes jamais oubliés" $F '.Abs() < c.fenetre {' '.Abs() < c.fenetre || true {' $M
muter "horloge qui recule ignorée" $F 'if e.Heure.Sub(heures[len(heures)-1]).Abs() < c.fenetre {' 'if e.Heure.Sub(heures[len(heures)-1]) < c.fenetre {' $M
muter "groupe oublié laissé dans la table" $F 'delete(c.groupes, c.ordre.Remove(element).(*groupe).cle)' 'c.ordre.Remove(element)' $M
muter "corrélation de corrélation acceptée" $F 'b.ID == id && b.correlation == nil' 'b.ID == id' $M
muter "règle comptée affichée seule" $F 'regles[i].Comptee = true' 'regles[i].Comptee = false' $M
muter "seuil sans maximum" $F '|| y.Condition.Gte > maxSeuil:' '|| false:' $M
F=internal/regle/regle.go
muter "logsource accepté dans une corrélation" $F '(f.Logsource != logsource{} || f.Detection != nil)' '(f.Detection != nil)' $M

# ---------- V0.4 : journald, plusieurs sources à la fois ----------
muter "tag sonde inconnu accepté" $F 'tag == tagDisponibilite:' 'strings.HasPrefix(tag, "sonde."):' $M
M=./internal/journald/
F=internal/journald/journald.go
muter "message en octets pas remis en clair" $F 'return string(octets)' 'return liste' $M
muter "nombres à virgule pris pour des octets" $F 'n != float64(byte(n))' 'false' $M
muter "champ répété pas remis en clair" $F 'liste[i] = enClair(liste[i])' '_ = enClair(liste[i])' $M
muter "heure absurde de journald acceptée" $F 'ts <= 0 || ts > tsMax' 'ts <= 0' $M
muter "message affiché sans échappement" $F '"%s %q %q %q"' '"%s %q %q %s"' $M
M=.
F=veille.go
muter "flux suivi qui se termine sans erreur" $F 'if err == nil && suivre && ctx.Err() == nil {' 'if false {' $M
muter "règle comptée affichée par la veille" $F 'if !r.Comptee && r.Correspond(e) {' 'if r.Correspond(e) {' $M
muter "arrêt qui attend l'entrée standard" $F 'case <-ctx.Done():' 'case <-context.Background().Done():' $M
muter "ligne invalide pas comptée" $F 's.invalides++' 's.invalides += 0' $M

# ---------- V0.5 : métriques et alertes ----------
muter "ancien contenu relu avec les métriques" $F '!v.seulementNeuf' 'true' $M
muter "heure de la dernière ligne pas gardée" $F 's.derniere = e.Heure' '_ = e.Heure' $M
F=metriques.go
muter "écoute partout acceptée" $F 'ip == nil || !ip.IsLoopback() && !ip.IsPrivate()' 'ip == nil && hote != ""' $M
muter "règle comptée exposée" $F 'if r.Comptee {' 'if false {' $M
muter "heure donnée avant toute ligne" $F 'if !s.derniere.IsZero() {' 'if true {' $M
muter "toutes les méthodes acceptées" $F '"GET /metrics"' '"/metrics"' $M
F=prometheus/alertes.yml
muter "alerte sur une métrique qui n'existe pas" $F 'increase(sonde_groupes_perdus_total[15m])' 'increase(sonde_groupes_total[15m])' $M

# ---------- V0.6 : le tableau Grafana ----------
muter "panneau sur une métrique qui n'existe pas" grafana/sonde.json 'time() - sonde_derniere_ligne_timestamp_seconds' 'time() - sonde_derniere_ligne_seconds' $M

# ---------- V0.7 : le tube nommé ----------
F=veille.go
muter "tube suivi comme un fichier" $F 'infos.Mode()&os.ModeNamedPipe != 0' 'infos.Mode()&os.ModeSocket != 0' $M
muter "tube dit ouvert avant qu'on y écrive" $F '			tube, err := os.Open(s.chemin)' '			s.ouverte.Store(true); tube, err := os.Open(s.chemin)' $M
muter "source jamais dite ouverte" metriques.go 'if s.ouverte.Load() {' 'if false {' $M

# ---------- V1.1 : Racine (DNS) et value_count ----------
M=./internal/racine/
F=internal/racine/racine.go
muter "casse du nom gardée" $F 'strings.ToLower(strings.TrimSuffix(nom, "."))' 'strings.TrimSuffix(nom, ".")' $M
muter "point final gardé" $F 'strings.ToLower(strings.TrimSuffix(nom, "."))' 'strings.ToLower(nom)' $M
muter "dernière étiquette seule comme parent" $F 'i = strings.LastIndexByte(nom[:i], '"'.'"')' '_ = i' $M
muter "heure absurde de Racine acceptée" $F '|| heure.Unix() <= 0' '' $M
muter "ligne sans nom acceptée" $F 'if nom == "" {' 'if false {' $M
muter "nom affiché sans échappement" $F '"%s %q %q %q %q %q"' '"%s %q %s %q %q %q"' $M
M=./internal/regle/
F=internal/regle/correlation.go
muter "valeurs répétées comptées" $F 'if i := slices.Index(g.valeurs, valeur); i >= 0 {' 'if i := slices.Index(g.valeurs, valeur); false && i >= 0 {' $M
muter "valeur revue gardée à sa première heure" $F 'g.heures = slices.Delete(g.heures, i, i+1)' 'g.heures = slices.Delete(g.heures, len(g.heures)-1, len(g.heures))' $M
muter "valeurs gardées sans limite" $F 'g.valeurs = slices.Delete(g.valeurs, 0, 1)' 'g.valeurs = slices.Clone(g.valeurs)' $M
muter "événement sans valeur compté" $F 'if len(textes) == 0 {' 'if false {' $M
muter "field pas vérifié" $F 'case (y.Type == "value_count") != (y.Condition.Field != ""):' 'case false:' $M
F=regles/question-dns-longue.yml
muter "questions bloquées prises pour un tunnel" $F '- bloquee' '- autre' $M
muter "noms locaux pris pour un tunnel" $F '- reservee' '- autre' $M
muter "adresses IPv6 prises pour un tunnel" $F 'domaine: ip6.arpa' 'domaine: ip7.arpa' $M
muter "tout ip6.arpa ignoré" $F "'^[0-9a-f](\.[0-9a-f]){31}\$'" "'^.'" $M
muter "ip6.arpa : longueur libre ignorée" $F '{31}' '+' $M
muter "ip6.arpa : tout type de question ignoré" $F 'type: PTR' 'type: [PTR, TXT]' $M
muter "longueur de 49 acceptée" $F '{50}' '{49}' $M
F=regles/tunnel-dns.yml
muter "seuil du tunnel à 19" $F 'gte: 20' 'gte: 19' $M
muter "tous les domaines comptés ensemble" $F '- domaine' '- type' $M
muter "tunnel : noms répétés comptés" $F 'field: sous_domaine' 'field: ts' $M
muter "tunnel : fenêtre d'une heure" $F 'timespan: 5m' 'timespan: 1h' $M
F=regles/rafale-domaines-bloques.yml
muter "seuil des domaines bloqués à 49" $F 'gte: 50' 'gte: 49' $M
muter "domaines bloqués : questions comptées" $F 'field: domaine' 'field: ts' $M
muter "domaines bloqués : appareils mélangés" $F '- client' '- code' $M

# ---------- V1.2 : le Gardien (fichiers sensibles) ----------
M=./internal/gardien/
F=internal/gardien/gardien.go
muter "action inconnue acceptée" $F 'if !slices.Contains(actions, action) {' 'if !slices.Contains(actions, action) && action == "" {' $M
muter "ligne sans chemin acceptée" $F '(chemin == "") != (action == enVie)' 'chemin != "" && action == enVie' $M
muter "signe de vie avec chemin accepté" $F '(chemin == "") != (action == enVie)' 'chemin == "" && action != enVie' $M
muter "signe de vie : chemin vide affiché" $F '.(string); ok {' '.(string); ok || true {' $M
muter "heure absurde du Gardien acceptée" $F '|| heure.Unix() <= 0' '' $M
muter "chemin affiché sans échappement" $F 'fmt.Fprintf(&b, " %q", chemin)' 'fmt.Fprintf(&b, " %s", chemin)' $M
muter "cible affichée sans échappement" $F 'fmt.Fprintf(&b, " %s=%q", champ, v)' 'fmt.Fprintf(&b, " %s=%s", champ, v)' $M
M=./internal/regle/
for F in regles/cle-ssh-autorisee.yml regles/service-systemd-modifie.yml regles/config-shell-modifiee.yml; do
  muter "$F : ajout ignoré" $F '      - ajoute' '      - supprime' $M
  muter "$F : modification ignorée" $F '- modifie' '- autre' $M
  muter "$F : illisible ignoré" $F '- illisible' '- autre' $M
  muter "$F : nouveau dossier vide signalé" $F 'type: dossier' 'type: autre' $M
  muter "$F : dossier modifié ou lien ajouté ignorés" $F '    action: ajoute' '    action: [ajoute, modifie, illisible]' $M
done
F=regles/cle-ssh-autorisee.yml
muter "ssh : dossier .ssh ignoré" $F '(/authorized_keys2?)?|' '/authorized_keys2?|' $M
muter "ssh : authorized_keys2 ignoré" $F 'keys2?' 'keys' $M
muter "ssh : fin du chemin libre" $F ")?)\$'" ")?)'" $M
muter "ssh : sshd_config.d ignoré" $F '(\.d(/.+)?)?' '' $M
F=regles/service-systemd-modifie.yml
muter "systemd : services utilisateur ignorés" $F '(system|user)' '(system)' $M
muter "systemd : user.control ignoré" $F '|\.control' '' $M
muter "systemd : user.attached ignoré" $F '|\.attached' '' $M
muter "systemd : transient ignoré" $F 'transient|' '' $M
muter "systemd : générateurs ignorés" $F '-generators|' '' $M
muter "systemd : dossier remplacé ignoré" $F '(/|$)' '/' $M
muter "systemd : début de nom suffisant" $F "(/|\$)'" "'" $M
F=regles/config-shell-modifiee.yml
for f in .bashrc .bash_profile .bash_login .bash_logout .profile .zshenv .zprofile .zshrc .zlogin .zlogout .ssh/rc; do
  muter "shell : $f ignoré" $F "      - /$f" '      - /autre' $M
done
for f in /etc/profile /etc/bash /etc/zsh /fish/config.fish /fish/conf.d /fish/functions; do
  muter "shell : $f ignoré" $F "      - $f" '      - /autre' $M
done
muter "shell : sshrc ignoré" $F 'chemin: /etc/ssh/sshrc' 'chemin: /autre' $M
muter "shell : fin de sshrc libre" $F 'chemin: /etc/ssh/sshrc' 'chemin|startswith: /etc/ssh/sshrc' $M
muter "shell : chemin système cherché partout" $F 'chemin|startswith' 'chemin|contains' $M

# ---------- V1.3 : le Gardien arrêté ----------
M=./internal/regle/
F=regles/gardien-arrete.yml
muter "gardien arrêté : tout service compte" $F 'USER_UNIT: gardien.service' 'USER_UNIT|endswith: .service' $M
muter "gardien arrêté : début de nom ignoré" $F 'USER_UNIT: gardien.service' 'USER_UNIT|endswith: gardien.service' $M
muter "gardien arrêté : mort ou planté ignoré" $F "- 'd9b373ed55a64feb8242e02dbe79a49c'" "- 'autre'" $M
muter "gardien arrêté : arrêt sans échec ignoré" $F "- '9d1aaa27d60140bd96365438aad20286'" "- 'autre'" $M
muter "gardien arrêté : démarrage compté" $F "- '9d1aaa27d60140bd96365438aad20286'" "- '9d1aaa27d60140bd96365438aad20286'
      - '39f53479d3a045ac8e11786248231fbf'" $M

# ---------- V1.4 : cron, autostart, PAM ----------
for F in regles/tache-cron-modifiee.yml regles/demarrage-session-modifie.yml regles/pam-modifie.yml; do
  muter "$F : ajout ignoré" $F '      - ajoute' '      - supprime' $M
  muter "$F : modification ignorée" $F '- modifie' '- autre' $M
  muter "$F : illisible ignoré" $F '- illisible' '- autre' $M
  muter "$F : nouveau dossier vide signalé" $F 'type: dossier' 'type: autre' $M
  muter "$F : dossier modifié ou lien ajouté ignorés" $F '    action: ajoute' '    action: [ajoute, modifie, illisible]' $M
done
F=regles/tache-cron-modifiee.yml
muter "cron : chemin cherché partout" $F "'^/(etc" "'/(etc" $M
muter "cron : fin du nom libre" $F "(/|\$)'" "'" $M
muter "cron : dossier remplacé ignoré" $F "(/|\$)'" "(/|b\$)'" $M
muter "cron : anacrontab ignoré" $F '(ana)?crontab|' 'crontab|' $M
muter "cron : dossiers cron.* ignorés" $F 'cron\.[a-z]+' 'cron\.allow' $M
muter "cron : tables des comptes ignorées" $F '|var/spool/cron)' ')' $M
F=regles/demarrage-session-modifie.yml
muter "autostart : système ignoré" $F '(\.config|xdg)' '(\.config)' $M
muter "autostart : tout dossier autostart" $F '/(\.config|xdg)/autostart' '/autostart' $M
muter "autostart : fin du nom libre" $F "(/|\$)'" "'" $M
muter "autostart : dossier remplacé ignoré" $F "(/|\$)'" "/'" $M
F=regles/pam-modifie.yml
muter "pam : chemin cherché partout" $F "'^/(etc" "'/(etc" $M
muter "pam : pam.conf ignoré" $F '|conf$)' ')' $M
muter "pam : fin de pam.d libre" $F '(d(/|$)' '(d' $M
muter "pam : fin de pam.conf libre" $F 'conf$' 'conf' $M
muter "pam : modules de Debian ignorés" $F '([^/]+/)?' '' $M
muter "pam : lib64 ignoré" $F '(64)?' '' $M
muter "pam : fin de security libre" $F "security(/|\$))'" "security)'" $M
muter "pam : /lib sans /usr ignoré" $F '(usr/)?lib' 'usr/lib' $M

echo "Mutations à revoir : $problemes"
exit $problemes
