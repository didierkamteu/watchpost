# Watchpost

Watchpost vérifie à la demande l’intégrité d’une arborescence Linux. La
commande `check` compare l’état des fichiers à une référence JSON signée
avec Ed25519. Elle signale les créations, les suppressions et les changements
de type, de contenu, de mode, d’UID, de GID ou de cible de lien symbolique.
Le parcours est récursif et ne modifie pas les fichiers contrôlés.

## Prérequis

- Linux avec un noyau 5.6 ou ultérieur, l’appel système `openat2` autorisé et
  un montage procfs de confiance donnant accès à `/proc/self/fd`.
- Go 1.27 pour compiler depuis les sources. La version minimale figure
  dans [go.mod](go.mod).
- Droits de lecture sur les fichiers et droits de lecture et de traversée
  sur les répertoires à vérifier.
- Pour créer les clés, la référence et la signature, un système de fichiers
  qui accepte `O_TMPFILE`, les liens physiques et la synchronisation des
  répertoires. Le compte doit pouvoir lire et écrire dans le dossier de sortie.

## Installation

Depuis la racine du dépôt, installer le binaire pour le compte courant.

```sh
git clone https://github.com/didierkamteu/watchpost.git
cd watchpost
GOBIN="$HOME/.local/bin" go install ./cmd/watchpost
export PATH="$HOME/.local/bin:$PATH"
watchpost --version
```

La commande affiche `watchpost v0.1.0`.

**Pour une installation système**, placer la clé publique dans un répertoire
appartenant à `root`, par exemple `/etc/watchpost` en mode `0755`. Installer
`public.key` avec `root` comme propriétaire et le mode `0644`. Indiquer son
chemin absolu dans le champ `public_key` de la configuration. Réserver à
`root` l’écriture de la configuration, de la référence, de sa signature et
de leurs répertoires parents. Accorder au compte de vérification les droits
de lecture nécessaires. Conserver la clé privée sur la machine de signature.

## Démarrage rapide sans privilège

Exécuter les blocs suivants dans le même terminal. Cet essai utilise des
clés temporaires et des données créées par le même utilisateur. Seul le
sous-dossier `donnees` est contrôlé.

```sh
demo=$(mktemp -d /tmp/watchpost.XXXXXXXX)
mkdir "$demo/donnees"
printf 'version initiale\n' > "$demo/donnees/exemple.txt"
cat > "$demo/config.json" <<EOF
{
  "directories": ["$demo/donnees"],
  "exclude": [],
  "baseline": "$demo/reference.json",
  "public_key": "$demo/cles/public.key"
}
EOF
watchpost validate --config "$demo/config.json"
```

Créer la paire de clés et la référence. Examiner la référence avant de la signer.

```sh
watchpost keygen --out "$demo/cles"
watchpost baseline --config "$demo/config.json" --out "$demo/reference.json"
cat "$demo/reference.json"
printf '\n'
```

Signer la référence puis lancer le premier contrôle.

```sh
watchpost sign --key "$demo/cles/private.key" "$demo/reference.json"
watchpost check --config "$demo/config.json"
```

Le résultat attendu est `Vérification conforme.` avec le code de sortie `0`.
Modifier le fichier puis relancer le contrôle.

```sh
printf 'nouvelle version\n' > "$demo/donnees/exemple.txt"
watchpost check --config "$demo/config.json"
```

La ligne du fichier se termine par `modifiée (contenu)`. Le code `1` est
attendu. À la fin de l’essai, supprimer le dossier temporaire et ses clés.

```sh
rm -r -- "${demo:?}"
```

## Interpréter le résultat de `check`

| Code | Signification |
|---|---|
| `0` | Vérification complète et conforme. |
| `1` | Vérification complète avec au moins un écart. |
| `2` | Erreur de commande, de configuration ou d’écriture du rapport, ou vérification incomplète. |
| `3` | Référence, signature ou clé publique refusée, ou périmètre différent. |

Les constats sont triés par chemin sur la sortie standard. Les caractères de
contrôle sont échappés. Les diagnostics vont sur la sortie d’erreur. Le code
`2` prime sur le code `1` même si des écarts sont visibles ailleurs.

## Modèle de sécurité

Créer et approuver la référence à partir d’un état connu. Watchpost calcule
une empreinte SHA-256 par fichier régulier et enregistre la cible des liens
symboliques sans les suivre. Les chemins configurés sont absolus. Si la
référence se trouve dans une racine contrôlée, exclure la référence et son
fichier `.sig` ou le sous-dossier qui les contient.

`sign` valide le format puis signe les octets exacts de la référence.
`check` vérifie la signature avec la clé publique configurée avant d’analyser
ces mêmes octets. Il contrôle ensuite que les racines et les exclusions
correspondent au périmètre signé. Un changement de périmètre exige une
nouvelle référence approuvée et signée.

La clé privée est créée en mode `0600`, au format PEM PKCS#8 sans chiffrement.
Watchpost refuse tout droit du groupe ou des autres sur cette clé et tout
droit d’écriture du groupe ou des autres sur la clé publique. **Il ne vérifie
ni le propriétaire des clés ni les permissions ou le propriétaire de leurs
répertoires parents.** Un utilisateur pouvant remplacer la clé publique peut
faire accepter une autre référence signée avec sa propre clé.

## Limites

- La vérification est ponctuelle. Il n’y a pas de surveillance continue.
  Une modification annulée entre deux contrôles peut passer inaperçue.
  Le parcours ne fournit pas d’instantané atomique.
- Une compromission de `root` et le rejeu d’une ancienne référence signée
  avec sa signature ne sont pas couverts.
- Si un changement de mode rend un fichier illisible, par exemple après
  `chmod 000`, la ligne indique `non vérifiée` sans détailler le changement
  de mode. Le contrôle renvoie `2`.
- Si une racine configurée est supprimée ou devient inaccessible, la mention
  `non vérifiée` apparaît pour cette racine et chacune de ses entrées connues.
  Watchpost renvoie `2` et ne conclut pas à leur suppression. La même règle
  s’applique au contenu d’un sous-dossier illisible.

Voir les [exemples de configuration](examples/README.md), le
[format de la référence](internal/baseline/README.md) et les
[règles de parcours](internal/scanner/README.md).

## Vérification du dépôt

Les tests utilisent `sha256sum` et OpenSSL 3. Le détecteur de courses
nécessite cgo et un compilateur C. Depuis la racine du dépôt, exécuter les
contrôles suivants. La première commande ne doit afficher aucun chemin.

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

## Licence

[Apache-2.0](LICENSE)
