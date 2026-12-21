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

## Étape 5 : campagne A — mise en défaut

Les étapes 2 et 3 demandaient si le vérificateur fait ce qui est écrit. La campagne A change de
question : elle cherche des contre-exemples. Le workflow
[`etape5-campagneA.yml`](.github/workflows/etape5-campagneA.yml) se lance à la main, comme les
précédents, et teste le même commit par défaut.

Les attendus ne sont plus des décisions publiées mais des propriétés de sécurité, fixées par
`etape5/generer_cas.py` avant toute exécution du vérificateur : tout certificat intact doit être
accepté (témoin), toute altération d'un certificat accepté doit être rejetée, et aucune entrée ne
doit sortir du contrat de codes de l'interface C (0, 1, 2). Les cas dont le résultat dépend de
détails non documentés sont en observation, sans verdict.

- **A1 — altérations exhaustives** : chaque octet des données publiques et de chaque champ de
  l'en-tête des 12 blocs du mainnet et des fixtures, muté par XOR 0x01, XOR 0xFF ou forçage à 0x00 ;
  altération exhaustive du proof blob du bloc 100 000 (V3), découpée en 4 jobs parallèles.
- **A2 — malleabilité** : octets ajoutés en fin de preuve ou de données publiques, troncatures à
  de nombreuses longueurs, confusion de versions, variantes de `PlainProof` (dont la troncature
  d'un octet, suspecte via `deserialize_compat`), et grosses parts : le header FFI avertit que
  `verify_plain_proof_ffi` ne borne pas `pp_len`.
- **A3 — paramètres limites** : `nbits_override` et nBits d'en-tête invalides (mantisse négative,
  cible nulle, overflow du format compact), `cert_version` inconnues, rang aux frontières du
  plancher de 128 pour `check_rank_penalty`.

Chaque lot tourne en C1 (RUSTFLAGS de la CI, avec `overflow-checks` et `debug-assertions`) et en
C2 (compilation de production) : toute différence de décision entre les deux révèle un
dépassement d'entier ou un comportement dépendant des assertions.

- `etape5/generer_cas.py` génère les cas et leurs attendus, sans exécuter le vérificateur. Il
  réutilise l'authentification des blocs d'`etape3/corpus.py`.
- `etape5/harnais_a.c` applique les mutations en mémoire (aucun fichier par mutation) et isole
  chaque cas dans un processus fils sous Unix : un crash du vérificateur est enregistré et la
  campagne continue. Sous Windows, les cas s'enchaînent sans isolation.
- `etape5/verdict.py` confronte les observations aux attendus : acceptation inattendue, crash,
  code hors contrat et cas non exécuté sont des alertes critiques ; les messages évoquant un panic
  Rust intercepté par le FFI et les écarts de code sont rapportés sans faire échouer le job.

## Étape 5 : campagne B — fuzzing déterministe

Le workflow [`etape5-campagneB.yml`](.github/workflows/etape5-campagneB.yml) complète la campagne
A par des entrées pseudo-aléatoires à **graine fixée** (consignée dans `attendus.json`, PRNG
xorshift64* répliqué à l'identique dans le générateur Python et le harnais C) : mutations composées
de certificats valides (`b1a`, `b1b`), bruit pur de tailles variables (`b2`), mutations concentrées
sur la tête des structures (`b3`). Attendus : rejet, codes 0/1/2, pas de crash ; chaque cas est
borné par un **timeout de 10 s** (détection des dénis de service algorithmiques, enregistré
TIMEOUT). Les mutations sans effet sont filtrées par simulation Python avant génération.

Pour réduire la durée par rapport à la campagne A : les cas sont générés une seule fois (job
`cas`), le vérificateur est compilé une seule fois par configuration (job `build`, artefact avec
bibliothèque et harnais), et les jobs `fuzz` se contentent de télécharger ces artefacts. Le harnais
précharge les fichiers de base une seule fois en mémoire.

## Scripts

- `scripts/etape.sh` exécute une commande, journalise sa sortie et enregistre son code de retour.
- `scripts/environnement.sh` relève la machine, la toolchain, l’état git et les empreintes.
- `scripts/resultats.py` extrait le statut de chaque test des journaux de cargo, de go test et de pytest.
- `scripts/comparer.py` compare les copies `a` et `b` de chaque job.
