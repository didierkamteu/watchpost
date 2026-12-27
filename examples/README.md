# Configurations de Watchpost

Depuis la racine du dépôt, vérifier les exemples avec les commandes suivantes.

```sh
go run ./cmd/watchpost validate --config examples/config.json
go run ./cmd/watchpost validate --config examples/etc.json
```

La commande lit uniquement le fichier JSON. Elle ne vérifie ni l’existence des
chemins configurés, ni les droits d’accès, ni les liens symboliques. Elle ne
nécessite aucun privilège particulier, y compris pour valider le profil `/etc`.

## Profil sans privilège

`config.json` utilise le répertoire des fuseaux horaires `/usr/share/zoneinfo`,
généralement lisible par tous. Adapter ce chemin si nécessaire et remplacer
`/home/alice` par le répertoire personnel du compte utilisé. Ce profil de test
laisse la clé publique et la référence sous le contrôle du même utilisateur.

## Profil système

`etc.json` couvre `/etc` et exclut `/etc/watchpost`. La référence est placée
dans `/var/lib/watchpost` avec sa signature. Réserver à root l’écriture de la
configuration, de la clé publique, de la référence, de la signature et de
leurs répertoires parents.

Pour la future surveillance des fichiers protégés de `/etc`, ce profil prévoit
un compte de service dédié avec `CAP_DAC_READ_SEARCH`. Cette capacité permet de
contourner les contrôles de lecture des fichiers et de lecture et traversée des
répertoires, y compris hors de `/etc`. Limiter son attribution au service.
Le fichier JSON n’accorde aucun privilège.

## Règles

- `directories`, `baseline` et `public_key` sont obligatoires. Les chemins
  doivent être absolus. Les racines doivent être distinctes et non imbriquées.
  La racine `/` est interdite. Les répertoires `/proc`, `/sys` et `/dev` et leurs
  sous-dossiers sont également interdits comme racines de surveillance.
- `exclude` est facultatif. Chaque exclusion couvre le chemin indiqué et ses
  descendants. Elle ne peut viser ni une racine surveillée ni un de ses parents.
  Une référence dans une racine surveillée doit être exclue avec sa signature.
  Pour `/srv/ref.json`, exclure `/srv/ref.json` et `/srv/ref.json.sig` ou un
  sous-répertoire commun qui les contient.
- Les comparaisons utilisent les chemins normalisés, sans résolution des liens.
- `rescan_interval` vaut `15m` par défaut. Sa valeur minimale est `1s`.
  `debounce` vaut `200ms` par défaut. La valeur `"0s"` désactive le regroupement.
  Les durées sont des chaînes au format de `time.ParseDuration` en Go.
