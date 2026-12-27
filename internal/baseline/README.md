# Référence JSON et signature Ed25519

Depuis la racine du dépôt, créer une référence avec le profil sans privilège.

```sh
go run ./cmd/watchpost baseline --config examples/config.json --out reference.json
```

`--out` désigne le fichier à créer. Il peut différer du chemin `baseline`
figurant dans la configuration. Pour chaque chemin, la référence et sa
signature `.sig` doivent se trouver hors des racines surveillées ou être
exclues. Le répertoire de sortie doit déjà exister.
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
données après le document.

## Clés et signature

Sur une machine de confiance, générer une paire de clés une seule fois.
Après examen et approbation de la référence, signer le fichier sans le
modifier.

```sh
watchpost keygen --out keys
watchpost sign --key keys/private.key reference.json
```

`keygen` accepte un dossier existant ou crée le dernier composant en mode
`0700` si son parent existe. Les clés sont enregistrées au format PEM.

| Fichier | Format | Mode à la création |
|---|---|---|
| `private.key` | Ed25519, PKCS#8 sans chiffrement | `0600` |
| `public.key` | Ed25519, PKIX | `0644` |
| `reference.json.sig` | Signature Ed25519 brute de 64 octets | `0644` |

Conserver la clé privée hors de portée du compte de service. Installer la
clé publique à l’emplacement `public_key` à partir d’une source de confiance.
Protéger aussi son répertoire parent contre le remplacement de la clé.
Le programme refuse tout droit accordé au groupe ou aux autres sur la clé
privée et tout droit d’écriture du groupe ou des autres sur la clé publique.
Les clés et la signature sont lues dans des fichiers réguliers sans suivre
de lien symbolique dans les chemins fournis.

`sign` vérifie le format de la référence avant de signer ses octets exacts.
Toute modification, y compris un changement de fin de ligne, invalide la
signature. La commande ne reçoit pas de configuration et ne vérifie donc
pas le périmètre de la machine sur laquelle elle s’exécute.

Vérifier la signature avec OpenSSL 3 ou une version ultérieure.

```sh
openssl pkeyutl -verify -rawin -pubin -inkey keys/public.key \
  -in reference.json -sigfile reference.json.sig
```

`Load` lit la référence une seule fois en mémoire, vérifie la signature avec
la clé publique fournie, puis analyse les mêmes octets. La signature ne
permet pas de détecter la réinstallation d’une ancienne référence signée.

## Publication sous Linux

Le scanner termine avant l’écriture de la référence. Pour chaque fichier
(référence, clé ou signature), le programme ouvre le répertoire
parent avec `openat2` et refuse les liens symboliques dans le chemin de ce
répertoire. Il écrit les données dans un fichier anonyme de mode `0600`
créé avec `O_TMPFILE`. Il applique le mode final, puis synchronise le fichier.
Un seul appel à `linkat` publie le nom définitif. Si le nom existe déjà, même sous forme de lien
symbolique cassé, la publication échoue. Avant publication, la fermeture
du descripteur supprime le fichier anonyme.

Après `linkat`, le programme appelle `fsync` sur le même répertoire parent
pour synchroniser le nouveau nom. Il ouvre ce répertoire en lecture avec
`O_RDONLY | O_DIRECTORY`, car `O_PATH` ne permet pas la synchronisation.
Le compte doit donc pouvoir lire le répertoire. Si cette synchronisation
échoue, la commande renvoie le code 2 et conserve le fichier publié.
Sa persistance après une coupure de courant n’est alors pas garantie.

La publication est atomique par fichier. Si une des clés existe déjà,
`keygen` refuse la génération. Si une erreur survient entre les deux
publications, la clé privée déjà publiée reste en place. Vérifier alors
l’état du dossier avant toute nouvelle génération.

Le système de fichiers de destination doit accepter `O_TMPFILE` et les liens
physiques. La publication utilise `/proc/self/fd` pour accéder au fichier
anonyme sans capability supplémentaire. Le répertoire parent reste sous la
responsabilité de l’administrateur.
