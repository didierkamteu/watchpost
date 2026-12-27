# Référence JSON

Depuis la racine du dépôt, créer une référence avec le profil sans privilège.

```sh
go run ./cmd/watchpost baseline --config examples/config.json --out reference.json
```

`--out` désigne le fichier à créer. Il peut différer du chemin `baseline`
figurant dans la configuration. Les deux chemins doivent se trouver hors des
racines surveillées ou être exclus. Le répertoire de sortie doit déjà exister.
La commande renvoie 0 en cas de réussite et 2 en cas d’erreur. Un parcours
incomplet entraîne le refus de la référence et la liste des erreurs sur stderr.

## Format de version 1

Le document contient les champs suivants, dans cet ordre.

| Champ | Contenu |
|---|---|
| `version` | Entier `1`, version du format |
| `created_at` | Date de création en UTC au format RFC 3339 |
| `algorithm` | `sha256` |
| `scope_hash` | Empreinte SHA-256 du périmètre, en hexadécimal minuscule |
| `entries` | Objet indexé par chemin absolu, racines comprises |

Le périmètre est le JSON compact de deux listes, `directories` puis `exclude`.
Les chemins normalisés sont triés dans chaque liste. Les exclusions répétées
ne comptent qu’une fois. Le calcul ignore les durées, le chemin de sortie et
la clé publique. À inventaire et périmètre identiques, seule la date varie.

Chaque entrée contient `type`, `mode`, `uid` et `gid`. Le mode est un entier
décimal représentant les bits Unix `07777`. Pour un fichier régulier, `size`
indique la taille en octets, même si elle vaut zéro, et `sha256` contient
l’empreinte du contenu. Pour un lien symbolique, `target` conserve sa cible
sans la résoudre. Les répertoires et les fichiers spéciaux n’ont que les
quatre champs communs.

Les chemins et les cibles doivent être en UTF-8. Le chargement refuse les
champs inconnus, les doublons, les versions non prises en charge et les
données après le document. Cette référence ne comporte aucune signature.
La validation du format ne garantit pas l’authenticité du contenu.

## Publication sous Linux

Le scanner termine avant toute écriture. Le programme ouvre le répertoire
parent avec `openat2` et refuse les liens symboliques dans le chemin de ce
répertoire. Il écrit le JSON dans un fichier anonyme de mode `0600` créé
avec `O_TMPFILE`, puis synchronise le fichier. Un seul appel à `linkat`
publie le nom définitif. Si le nom existe déjà, même sous forme de lien
symbolique cassé, la publication échoue. Avant publication, la fermeture
du descripteur supprime le fichier anonyme.

Après `linkat`, le programme appelle `fsync` sur le même répertoire parent
pour synchroniser le nouveau nom. Il ouvre ce répertoire en lecture avec
`O_RDONLY | O_DIRECTORY`, car `O_PATH` ne permet pas la synchronisation.
Le compte doit donc pouvoir lire le répertoire. Si cette synchronisation
échoue, la commande renvoie le code 2 et conserve la référence publiée.
Sa persistance après une coupure de courant n’est alors pas garantie.

Le système de fichiers de destination doit accepter `O_TMPFILE` et les liens
physiques. La publication utilise `/proc/self/fd` pour accéder au fichier
anonyme sans capability supplémentaire. Le répertoire parent reste sous la
responsabilité de l’administrateur.
