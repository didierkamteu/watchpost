# Parcours des répertoires

`Scan(directories, exclude)` reçoit les chemins absolus normalisés par
`internal/config`. Une exclusion est appliquée avant l’ouverture de l’entrée.
Exclure un répertoire empêche donc la visite de ses descendants.

Le résultat inclut les racines. Les entrées et les erreurs sont triées par
chemin. Le type et les bits de mode Unix (`07777`) sont distincts. La taille
est celle que renvoie `fstat`. Pour un lien, `Target` conserve la cible telle
qu’elle est écrite, même si elle est relative ou inexistante.

## Accès aux entrées

- `openat2` avec `RESOLVE_NO_SYMLINKS` interdit au noyau de suivre un lien
  dans chaque composant du chemin, y compris les parents de la racine.
  Une racine symbolique est refusée.
- Pour chaque descendant, la résolution repart du descripteur de la racine.
  `RESOLVE_BENEATH` impose de rester sous cette racine. Avec `O_PATH` et
  `O_NOFOLLOW`, un lien final est accessible en tant que lien. `readlinkat`
  utilise ce même descripteur avec un chemin vide, sans nouvelle recherche
  par nom.
- Seuls les répertoires sont ouverts en lecture, avec `O_DIRECTORY`.
  Le parcours relève les métadonnées des fichiers ordinaires, tubes, sockets
  et périphériques. Un fichier de mode `0000` peut figurer dans l’inventaire.
  Le parcours ne vérifie pas si le contenu des fichiers est lisible.

## Entrées disparues et erreurs

Si une entrée ou un de ses parents disparaît entre l’énumération et l’ouverture
de l’entrée sous une racine, `openat2` renvoie `ENOENT`. Le parcours omet alors
cette entrée sans signaler d’erreur ni marquer le résultat incomplet. Une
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
d’ouverture.

Le parcours ne fournit pas d’instantané atomique. Des renommages ou des
changements de droits restent possibles entre deux opérations. Les points
de montage sous une racine sont traversés. Un chemin relatif trop long pour
le noyau produit une erreur. Les résultats sont conservés en mémoire pour
le tri.
