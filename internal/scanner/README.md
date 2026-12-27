# Parcours des répertoires

`Scan(directories, exclude)` reçoit les chemins absolus normalisés par
`internal/config`. Une exclusion est appliquée avant l’ouverture de l’entrée.
Exclure un répertoire empêche donc la visite de ses descendants.

Le résultat inclut les racines. Les entrées et les erreurs sont triées par
chemin. Le type et les bits de mode Unix (`07777`) sont distincts. La taille
est celle que renvoie `fstat`. Pour un lien, `Target` conserve la cible telle
qu’elle est écrite, même si elle est relative ou inexistante. Pour un fichier
régulier lu avec succès, `SHA256` contient 64 caractères hexadécimaux en
minuscules. Ce champ reste vide pour les autres types et en cas d’erreur.

## Accès aux entrées

- `openat2` avec `RESOLVE_NO_SYMLINKS` interdit au noyau de suivre un lien
  dans chaque composant du chemin, y compris les parents de la racine.
  Une racine symbolique est refusée.
- Pour chaque descendant, la résolution repart du descripteur de la racine.
  `RESOLVE_BENEATH` impose de rester sous cette racine. Avec `O_PATH` et
  `O_NOFOLLOW`, un lien final est accessible en tant que lien. `readlinkat`
  utilise ce même descripteur avec un chemin vide, sans nouvelle recherche
  par nom.
- Les répertoires sont ouverts en lecture avec `O_DIRECTORY`. Pour les tubes,
  sockets et périphériques, le parcours se limite aux métadonnées.

## Calcul SHA-256

Le scanner conserve le descripteur `O_PATH` obtenu depuis la racine. Après
avoir vérifié le type régulier avec `fstat`, il rouvre cet objet en lecture
par son numéro dans `/proc/self/fd`. Le descripteur initial reste ouvert
pendant toute l’opération. Le nom surveillé peut donc être remplacé par un
lien, un tube ou un périphérique sans rediriger l’ouverture en lecture.

Le répertoire des descripteurs est ouvert une fois par parcours. Le scanner
vérifie avec `fstatfs` qu’il appartient à procfs. La réouverture par numéro
autorise le lien spécial du noyau, ce qui exclut `RESOLVE_BENEATH` et
`RESOLVE_NO_SYMLINKS` pour cette seule opération. Les recherches dans
l’arborescence surveillée conservent les deux protections. `O_NONBLOCK`
ajoute une précaution contre le blocage sur un tube. La protection contre
les périphériques repose sur la conservation du descripteur initial.

Le scanner vérifie avec `fstat` que le descripteur de lecture désigne un
fichier régulier et que ses identifiants `st_dev` et `st_ino` correspondent
à l’objet inventorié. Il obtient le mode, l’UID, le GID et la taille sur ce
descripteur. Chaque tentative lit au plus la taille initiale par blocs de
64 Kio avec `pread`. Un seul tampon est réutilisé pour tout le parcours.

Après la lecture, le scanner compare la taille, `mtime` et `ctime` aux valeurs
relevées avant la lecture. Il vérifie aussi depuis la racine que le nom
désigne toujours le même objet. Si le fichier change ou si la lecture atteint
la fin prématurément, le calcul repart de zéro, avec trois tentatives au total.
Un remplacement, une instabilité persistante ou un refus de lecture laisse
l’empreinte vide et rend le parcours incomplet. Les autres entrées restent
traitées.

## Entrées disparues et erreurs

Si une entrée ou un de ses parents disparaît lors de l’ouverture sous une
racine ou du contrôle final du nom, `openat2` renvoie `ENOENT`. Le parcours
omet cette entrée sans signaler d’erreur ni marquer le résultat incomplet. Une
suppression ou un renommage en cours de parcours peut donc passer inaperçu,
y compris pour un sous-arbre entier.

Une racine configurée absente à l’ouverture reste une erreur. Dans ce cas,
comme pour un répertoire illisible, le parcours conserve les métadonnées
disponibles, ajoute une erreur avec son chemin et marque `Incomplete`. Il se
poursuit sur les autres entrées et racines. Une entrée absente d’un résultat
incomplet ne suffit pas à conclure à une suppression.

## Limites

Le noyau minimal est Linux 5.6 pour `openat2`. Si cet appel est indisponible
ou bloqué, le parcours signale l’erreur sans recourir à une autre méthode
d’ouverture. Le calcul nécessite un montage procfs de confiance donnant
accès aux descripteurs du processus. Si cet accès échoue, les fichiers
réguliers restent sans empreinte et le parcours est incomplet.

Le parcours ne fournit pas d’instantané atomique. Des renommages ou des
changements de droits restent possibles entre deux opérations. Une écriture
qui ne laisse aucune différence observable de taille, de `mtime` ou de
`ctime` peut échapper au contrôle, de même qu’une modification après la
dernière vérification.

Les points de montage sous une racine sont traversés. Un chemin relatif trop
long pour le noyau produit une erreur. Les résultats sont conservés en mémoire
pour le tri.
