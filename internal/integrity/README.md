# Vérification ponctuelle

```sh
watchpost check --config /etc/watchpost/config.json
```

La commande utilise les chemins `baseline` et `public_key` de la configuration.
Elle vérifie la signature de la référence, puis compare `scope_hash` à
l’empreinte des racines et exclusions configurées. Le parcours ne commence
que si ces deux contrôles réussissent.

| Code | Résultat |
|---|---|
| 0 | Toutes les entrées sont conformes. |
| 1 | Le parcours est complet et au moins un écart a été détecté. |
| 2 | Erreur de commande, de configuration, de parcours ou d’écriture du rapport. |
| 3 | Chargement de la référence signée refusé ou périmètre différent. |

Les constats sont écrits sur la sortie standard, triés par chemin avant
échappement. Chaque chemin est entre guillemets. Les caractères de contrôle
sont échappés pour conserver une ligne par entrée. Les diagnostics sont
écrits sur la sortie d’erreur.

```text
"/srv/app/ancien"  supprimée
"/srv/app/config"  modifiée (contenu, mode)
```

Une différence de taille ou de SHA-256 indique un changement de contenu
d’un fichier régulier. La cible d’un lien est comparée telle quelle. Le
type, le mode, l’UID et le GID sont contrôlés pour toutes les entrées.

Une erreur du scanner rend le chemin concerné et ses descendants connus
non vérifiés. Une racine absente suit cette règle. Les écarts constatés
ailleurs restent visibles et le code 2 prime sur le code 1. Le parcours ne
fournit pas d’instantané atomique. Un fichier disparu pendant le parcours
peut être signalé comme supprimé s’il figurait dans la référence.
