# pearl-validation

Validation fonctionnelle du vérificateur Rust de [Pearl](https://github.com/pearl-research-labs/pearl). Ce dépôt ne contient aucune copie du code de Pearl. Chaque workflow récupère le dépôt officiel au commit demandé.

## Étape 2 : état initial reproductible

Le workflow [`etape2.yml`](.github/workflows/etape2.yml) se lance à la main depuis l’onglet Actions. Par défaut, il cible le commit `18ef9a0f796bba988ff2ce7220854aa8ae09af6f`, qui correspond au tag `v1.6.3`.

| Job | Origine des commandes | Configuration |
|---|---|---|
| `zk-pow` | `rust_ci.yml`, job « zk-pow Complete Test Suite » | C1 : RUSTFLAGS de la CI |
| `outils` | `rust_ci.yml`, job « Go FFI, pearl-blake3, and Python Tests » | Comme la CI officielle |
| `plonky2` | `plonky2_ci.yml` | Comme la CI officielle |
| `go-zkpow` | `Taskfile.yml`, `build:zk-gobind` puis `test:go` restreint à `node/zkpow` | C2 : compilation de production |

Chaque job s’exécute deux fois, sur deux machines propres : les copies `a` et `b`. Le job `comparaison` confronte ensuite leurs résultats fonctionnels, sans tenir compte des durées.

Deux écarts avec la CI officielle sont volontaires : aucun cache de compilation ni de dépendances n’est utilisé, et chaque commande est journalisée séparément. Les journaux, les relevés d’environnement et les empreintes des fichiers de verrouillage et des caches du vérificateur sont publiés comme artefacts de l’exécution.

## Scripts

- `scripts/etape.sh` exécute une commande, journalise sa sortie et enregistre son code de retour.
- `scripts/environnement.sh` relève la machine, la toolchain, l’état git et les empreintes.
- `scripts/resultats.py` extrait le statut de chaque test des journaux de cargo, de go test et de pytest.
- `scripts/comparer.py` compare les copies `a` et `b` de chaque job.
