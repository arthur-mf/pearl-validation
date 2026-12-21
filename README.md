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

## Étape 3 : mesure de la conformité

Le workflow [`etape3.yml`](.github/workflows/etape3.yml) se lance lui aussi à la main. Il compile l’interface C officielle du vérificateur, `libzk_pow_ffi.a`, dans les deux configurations obligatoires : C1, avec les RUSTFLAGS de la CI officielle, et C2, en compilation de production sans RUSTFLAGS. Il rejoue ensuite le même corpus dans chacune.

Le corpus réunit trois sources :

- les blocs des 12 points de contrôle du mainnet (`etape3/blocs/`), récupérés auprès de l’explorateur public cité par le dépôt officiel ; chaque bloc est authentifié par le recalcul de son identifiant, comparé aux empreintes publiées dans `node/chaincfg/params.go` ;
- les fixtures officielles de `zk-pow` et les altérations reprises des tests officiels ;
- les tests officiels de dérivation des graines et d’éligibilité, avec un recalcul indépendant des vecteurs épinglés à partir des formules du guide V3.

Les résultats attendus sont fixés par `etape3/corpus.py` avant toute exécution du vérificateur. Chaque attendu cite sa source : documentation, point de contrôle ou assertion d’un test officiel. Sans source, l’attendu reste vide et le cas est classé « Indéterminé ».

- `etape3/telecharger_blocs.py` récupère les blocs bruts et écrit leur provenance.
- `etape3/corpus.py` authentifie les blocs, construit les cas et fixe les attendus.
- `etape3/graines.py` recalcule les vecteurs de dérivation avec le paquet Python `blake3`.
- `etape3/harnais.c` appelle les fonctions de l’interface C, cas par cas, et note le code de retour et le message.
- `etape3/matrice.py` confronte les observations aux attendus et produit la matrice de conformité.

## Scripts

- `scripts/etape.sh` exécute une commande, journalise sa sortie et enregistre son code de retour.
- `scripts/environnement.sh` relève la machine, la toolchain, l’état git et les empreintes.
- `scripts/resultats.py` extrait le statut de chaque test des journaux de cargo, de go test et de pytest.
- `scripts/comparer.py` compare les copies `a` et `b` de chaque job.
