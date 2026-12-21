#!/usr/bin/env python3
"""Construit le corpus de l'étape 3 et ses résultats attendus, sans exécuter le vérificateur.

Usage : corpus.py <pearl> <blocs> <travail>
  <pearl>   copie de la révision testée (fixtures officielles et node/chaincfg/params.go)
  <blocs>   blocs bruts du mainnet (<hauteur>.bin), voir telecharger_blocs.py
  <travail> répertoire de sortie

Écrit dans <travail> :
  authentification.json  identifiant recalculé de chaque bloc et point de contrôle publié
  cas.tsv                un cas par ligne, lu par harnais.c
  cas/                   données publiques et preuves de chaque cas
  attendus.json          exigences, cas et attendus, avec la source de chaque attendu

Règle du plan : l'attendu vient d'une source publiée (documentation, point de contrôle,
assertion d'un test officiel), jamais d'une sortie du vérificateur. Faute de source,
l'attendu vaut None et le statut sera « Indéterminé ».
Seule la bibliothèque standard est utilisée.
"""

import hashlib
import json
import pathlib
import re
import struct
import sys

# ---------------------------------------------------------------------------
# Constantes publiées
# ---------------------------------------------------------------------------

MAX_ZK_PROOF_SIZE = 62000  # zk-pow/bindings/go/src/common.rs, node/wire (MaxZKProofSize)
PUBLICDATA_SIZE = 164  # CertificateV1 : PublicData(164) (node/wire/certificate.go)
CIBLE_UN = 0x03000001  # nBits compact d'une cible égale à 1
CIBLE_FACILE = 0x207FFFFF  # nBits de regtest, cible maximale (node/chaincfg/params.go)
HAUTEUR_PENALITE_RANG = 96251  # RankPenaltyForkHeight du mainnet (params.go)

ACCEPTE = [0]
REJETEE = [1]  # « 1: Proof verified but rejected (proof is invalid) »
REJET = [1, 2]  # rejet attendu, code 1 ou 2 non fixé par la documentation
ENTREE_INVALIDE = [2]  # verify_plain_proof_ffi : « 2 = bad input / panic »

# ---------------------------------------------------------------------------
# Exigences recensées
# ---------------------------------------------------------------------------

EXIGENCES = [
    {
        "id": "E01",
        "titre": "Un certificat V1 valide est accepté",
        "source": "Points de contrôle de MainNetParams (node/chaincfg/params.go) ; test officiel "
        "v1_zk_verify_bytes_to_bool (« committed v1 ZK proof must verify »)",
        "interface": "C : verify_zk_proof_v1",
    },
    {
        "id": "E02",
        "titre": "Un certificat V2 valide, dense ou MoE, est accepté",
        "source": "Points de contrôle de MainNetParams ; tests officiels v2_zk_verify_bytes_to_bool et "
        "v2_zk_verify_moe_bytes_to_bool",
        "interface": "C : verify_zk_proof_v2",
    },
    {
        "id": "E03",
        "titre": "Un certificat V3 valide est accepté",
        "source": "Points de contrôle de MainNetParams (blocs postérieurs à SaltedSeedForkHeight = 99 000) ; "
        "docs/salted-seed-fork-upgrade-guide.md",
        "interface": "C : verify_zk_proof_v3",
    },
    {
        "id": "E04",
        "titre": "Une preuve est liée à une seule dérivation : V2 échoue en V3 et inversement",
        "source": "docs/salted-seed-fork-upgrade-guide.md : « A share is bound to one derivation. A share mined "
        "under V2 rules fails V3 verification and vice versa »",
        "interface": "C : verify_zk_proof_v2, verify_zk_proof_v3, verify_plain_proof_ffi",
    },
    {
        "id": "E05",
        "titre": "La preuve est liée à l'en-tête : toute modification de l'en-tête est rejetée",
        "source": "Documentation de IncompleteBlockHeader (« the block header … for which the proof should "
        "apply ») ; documentation de verify_plain_proof_ffi (« the proof commitment is derived from the header "
        "including its nbits »)",
        "interface": "C : verify_zk_proof_v1, _v2, _v3",
    },
    {
        "id": "E06",
        "titre": "Une altération des données publiques est rejetée",
        "source": "Tests officiels v1_zk_verify_bytes_to_bool, v2_zk_verify_bytes_to_bool, "
        "v2_zk_verify_moe_bytes_to_bool (octet 60, dans hash_a, inversé : rejet)",
        "interface": "C : verify_zk_proof_v1, _v2, _v3",
    },
    {
        "id": "E07",
        "titre": "Avec nbits_override, la preuve est jugée contre la cible fournie",
        "source": "Documentation de verify_zk_proof_v2_with_nbits (« the difficulty target is derived from "
        "nbits_override instead of the block header's nbits ») ; VerifyZKProofFFI (node/zkpow/verify.go)",
        "interface": "C : verify_zk_proof_v2_with_nbits, verify_zk_proof_v3_with_nbits",
    },
    {
        "id": "E08",
        "titre": "Une preuve plus longue que MAX_ZK_PROOF_SIZE (62 000 octets) est rejetée",
        "source": "zk-pow/bindings/go/src/common.rs (« Maximum size of a serialized ZK proof blob ») ; "
        "node/wire/certificate.go",
        "interface": "C : verify_zk_proof_v1, _v2, _v3",
    },
    {
        "id": "E09",
        "titre": "Une preuve vide ou tronquée est rejetée",
        "source": "Documentation des codes de retour de verify_zk_proof_v2 (« 1: Proof verified but rejected "
        "(proof is invalid) ») ; ProofData = « Plonky2 proof bytes » (node/wire/certificate.go)",
        "interface": "C : verify_zk_proof_v1, _v3",
    },
    {
        "id": "E10",
        "titre": "Des données publiques de taille invalide sont rejetées",
        "source": "node/wire/certificate.go (CertificateV1 : PublicData(164) ; V2 et V3 : données publiques de "
        "longueur variable, PUBLICDATA_SIZE = 164 pour une preuve dense)",
        "interface": "C : verify_zk_proof_v1, _v2, _v3",
    },
    {
        "id": "E11",
        "titre": "Vérification d'une part (PlainProof) : décisions publiées et éligibilité par version",
        "source": "Documentation de verify_plain_proof_ffi (« MoE requires >= 2 », codes 0, 1 et 2) ; tests "
        "officiels v2_plain_verify_bytes_to_bool, v2_plain_verify_moe_bytes_to_bool, "
        "unknown_cert_versions_rejected, moe_proof_eligible_only_under_v2, int7_proof_not_eligible_at_cert_v4",
        "interface": "C : verify_plain_proof_ffi",
    },
    {
        "id": "E12",
        "titre": "Règle de pénalité de rang",
        "source": "Documentation de check_rank_penalty (codes 0, 1 et 2) ; node/blockchain/validate.go applique "
        "la règle à partir de RankPenaltyForkHeight = 96 251 ; test officiel v2_plain_verify_bytes_to_bool "
        "(rang 64 sous le plancher)",
        "interface": "C : check_rank_penalty",
    },
    {
        "id": "E13",
        "titre": "Dérivation des graines de bruit (dense, Legacy et salée) conforme au guide V3",
        "source": "docs/salted-seed-fork-upgrade-guide.md (sels, bound_a, bound_b, b_noise_seed, a_noise_seed) ; "
        "vecteurs épinglés de zk-pow/src/v2/api/seed.rs",
        "interface": "Rust : tests officiels de v2::api::seed, recalcul indépendant graines.py",
    },
    {
        "id": "E14",
        "titre": "Dérivation des graines de bruit en MoE salé (repli du routage)",
        "source": "docs/salted-seed-fork-upgrade-guide.md, point 4 (« hash_activations = blake3(bound_a || "
        "hash_routing) ») ; vecteur épinglé commitment_hash_pinned_vector_salted_moe",
        "interface": "Rust : test officiel de v2::api::seed, recalcul indépendant graines.py",
    },
    {
        "id": "E15",
        "titre": "Correspondance version de certificat → dérivation (V1, V2, V4 : Legacy ; V3 : salée)",
        "source": "docs/salted-seed-fork-upgrade-guide.md ; node/wire/certificate.go (« the version selects the "
        "salted noise-seed derivation ») ; test officiel seed_derivation_mapping",
        "interface": "Rust : zk_pow::ffi::CertificateVersion",
    },
    {
        "id": "E16",
        "titre": "Éligibilité d'une preuve selon la version de certificat",
        "source": "Documentation de verify_plain_proof_ffi (« MoE requires >= 2 ») ; guide V3 (versions 1, 2 et 3 "
        "acceptées) ; tests officiels de zk_pow::ffi",
        "interface": "Rust : PlainProof::check_cert_version_eligible",
    },
    {
        "id": "E17",
        "titre": "Pile V1 et vérification brute par l'API Rust : décisions publiées",
        "source": "Tests officiels de zk-pow/tests/e2e_fixture_test.rs (vérification uniquement)",
        "interface": "Rust : v1::verify_v1, v1/v2 verify_plain_proof, v2 verify_block",
    },
    {
        "id": "E18",
        "titre": "Certificats V4 (FP8)",
        "source": "node/zkpow/testdata/fp8_zk_proof_{b200,h100}.bin ; tests Go officiels",
        "interface": "C : verify_zk_proof_v4",
        "non_execute": "Facultatif (V4 n'est actif que sur les testnets). Les tests Go officiels qui vérifient "
        "ces fixtures ont réussi à l'étape 2 en C2.",
    },
    {
        "id": "E19",
        "titre": "Conventions de l'interface Python (dispatchers *_for_cert_version, (True, \"Verified\"))",
        "source": "py-pearl-mining/README.md ; guide V3",
        "interface": "Python : pearl_mining",
        "non_execute": "Prévu à l'étape 4 avec la comparaison des interfaces Rust, C et Python.",
    },
    {
        "id": "E20",
        "titre": "Comportements sans référence (observés seulement)",
        "source": "Aucune : cas hors contrat ou non documentés",
        "interface": "C",
    },
    {
        "id": "E21",
        "titre": "Une part (PlainProof) valide est acceptée par verify_plain_proof_ffi, en V2 et en V3",
        "source": "Documentation de verify_plain_proof_ffi (« 0 = accepted ») ; guide V3 "
        "(verify_plain_proof_for_cert_version)",
        "interface": "C : verify_plain_proof_ffi",
        "sans_cas": "Aucune part acceptée n'est publiée : la part dense officielle est sous le plancher de rang, "
        "la part MoE est refusée par la règle dense seulement, et aucune part V3 n'existe dans le dépôt.",
    },
]

# Tests officiels rattachés aux exigences : (exigence, nom libtest, vecteurs recalculés par graines.py)
TESTS = [
    ("E13", "v2::api::seed::tests::seed_salts_match_context_strings", ["SEED_SALT_A", "SEED_SALT_B"]),
    ("E13", "v2::api::seed::tests::commitment_hash_pinned_vectors", ["legacy_a", "legacy_b", "salted_a", "salted_b"]),
    ("E14", "v2::api::seed::tests::commitment_hash_pinned_vector_salted_moe", ["moe_b", "moe_a"]),
    ("E15", "ffi::tests::seed_derivation_mapping", []),
    ("E16", "ffi::tests::min_cert_version_dense_is_v1_moe_is_v2", []),
    ("E16", "ffi::tests::dense_proof_eligible_under_both_versions", []),
    ("E16", "ffi::tests::moe_proof_eligible_only_under_v2", []),
    ("E16", "ffi::tests::both_proof_kinds_eligible_under_v3", []),
    ("E16", "ffi::tests::unknown_cert_versions_rejected", []),
    ("E16", "ffi::tests::int7_proof_not_eligible_at_cert_v4", []),
    ("E17", "v1_zk_verify_bytes_to_bool", []),
    ("E17", "v2_zk_verify_bytes_to_bool", []),
    ("E17", "v2_zk_verify_moe_bytes_to_bool", []),
    ("E17", "v1_plain_verify_bytes_to_bool", []),
    ("E17", "v2_plain_verify_bytes_to_bool", []),
    ("E17", "v2_plain_verify_moe_bytes_to_bool", []),
    ("E17", "v1_plain_verify_rejects_moe", []),
]

# Vecteur dont la référence est ambiguë : le guide écrit hash_activations = blake3(bound_a || hash_routing)
# sans dire comment hash_routing combine la racine de routage et les décalages (routing_offsets).
VECTEURS_AMBIGUS = {
    "moe_a": "Le guide V3 ne précise pas comment hash_routing est formé à partir de la racine de routage et "
    "des routing_offsets : la graine A en MoE ne peut pas être recalculée depuis la seule documentation."
}

# ---------------------------------------------------------------------------
# Blocs du mainnet
# ---------------------------------------------------------------------------


def dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def points_de_controle(params_go: str) -> dict[int, str]:
    debut = params_go.index("var MainNetParams")
    fin = params_go.index("var ", debut + 10)
    return {
        int(h): v for h, v in re.findall(r'\{(\d+), newHashFromStr\("([0-9a-f]{64})"\)\}', params_go[debut:fin])
    }


def decouper_bloc(brut: bytes) -> dict:
    """Bloc = certificat | en-tête (108 octets) | transactions (py-pearl-mining/README.md, « Wire Format »).

    CertificateV1 : Version(4) | BlockHash(32) | PublicData(164) | ProofLen(4) | ProofData
    CertificateV2/V3 : Version(4) | BlockHash(32) | PublicDataLen(4) | PublicData | ProofLen(4) | ProofData
    (node/wire/certificate.go ; guide V3). En-tête : node/wire/blockheader.go.
    """
    p = 0
    (version,) = struct.unpack_from("<I", brut, p)
    p += 4
    if version not in (1, 2, 3):
        raise ValueError(f"version de certificat {version} non prise en charge")
    hachage = brut[p : p + 32]
    p += 32
    if version == 1:
        n_pub = PUBLICDATA_SIZE
    else:
        (n_pub,) = struct.unpack_from("<I", brut, p)
        p += 4
    publique = brut[p : p + n_pub]
    p += n_pub
    (n_preuve,) = struct.unpack_from("<I", brut, p)
    p += 4
    preuve = brut[p : p + n_preuve]
    p += n_preuve
    entete = brut[p : p + 108]
    if len(entete) != 108:
        raise ValueError("bloc tronqué")
    return {"version": version, "hachage": hachage, "publique": publique, "preuve": preuve, "entete": entete}


def entete_ffi(entete: bytes) -> dict:
    """En-tête filaire → IncompleteBlockHeader de l'interface C.

    Conversion documentée dans node/zkpow/verify.go (blockHeaderToC : « PrevBlock and MerkleRoot are
    reversed from wire order to display order ») et dans la documentation de IncompleteBlockHeader
    (« with hash bytes reversed »).
    """
    (version,) = struct.unpack_from("<I", entete, 0)
    horodatage, nbits = struct.unpack_from("<II", entete, 68)
    return {
        "version": version,
        "prev": entete[4:36][::-1],
        "merkle": entete[36:68][::-1],
        "timestamp": horodatage,
        "nbits": nbits,
    }


def charger_blocs(dossier: pathlib.Path, params_go: str) -> tuple[dict, list]:
    controles = points_de_controle(params_go)
    blocs, journal = {}, []
    for h in sorted(controles):
        f = dossier / f"{h}.bin"
        if not f.exists():
            journal.append({"hauteur": h, "present": False})
            continue
        brut = f.read_bytes()
        parties = decouper_bloc(brut)
        identifiant = dsha(parties["entete"])[::-1].hex()
        engagement = dsha(struct.pack("<I", parties["version"]) + parties["publique"])
        entree = {
            "hauteur": h,
            "present": True,
            "sha256_bloc": hashlib.sha256(brut).hexdigest(),
            "version_certificat": parties["version"],
            "identifiant_recalcule": identifiant,
            "point_de_controle": controles[h],
            "authentifie": identifiant == controles[h],
            "hachage_certificat_conforme": parties["hachage"][::-1].hex() == identifiant,
            "engagement_conforme": engagement == parties["entete"][76:108],
            "taille_publique": len(parties["publique"]),
            "taille_preuve": len(parties["preuve"]),
        }
        journal.append(entree)
        if entree["authentifie"] and entree["engagement_conforme"] and entree["hachage_certificat_conforme"]:
            parties["ffi"] = entete_ffi(parties["entete"])
            parties["moe"] = len(parties["publique"]) != PUBLICDATA_SIZE
            blocs[h] = parties
    return blocs, journal


# ---------------------------------------------------------------------------
# Fixtures officielles (zk-pow/tests/e2e_fixture_test.rs)
# ---------------------------------------------------------------------------

ENTETE_FIXTURE = {  # v2_header() et v1_header()
    "version": 0,
    "prev": bytes([1]) * 32,
    "merkle": bytes([2]) * 32,
    "timestamp": 0x66666666,
    "nbits": 0x1D2FFFFF,
}
ENTETE_FIXTURE_MOE = {  # moe_v2_header()
    "version": 0,
    "prev": bytes(32),
    "merkle": b"0123456789abcdef0123456789abcdef",
    "timestamp": 0x66666666,
    "nbits": 0x207FFFFF,
}


def charger_fixtures(pearl: pathlib.Path) -> dict:
    zk = pearl / "zk-pow" / "src"
    v1 = (zk / "v1/fixtures/stark_proof.bin").read_bytes()
    v2 = (zk / "v2/fixtures/v2_stark_proof.bin").read_bytes()
    moe = (zk / "v2/fixtures/v2_stark_proof_moe.bin").read_bytes()
    (n_moe,) = struct.unpack_from("<I", moe, 0)
    return {
        "v1": {"publique": v1[:PUBLICDATA_SIZE], "preuve": v1[PUBLICDATA_SIZE:], "ffi": ENTETE_FIXTURE},
        "v2": {"publique": v2[:PUBLICDATA_SIZE], "preuve": v2[PUBLICDATA_SIZE:], "ffi": ENTETE_FIXTURE},
        "v2moe": {"publique": moe[4 : 4 + n_moe], "preuve": moe[4 + n_moe :], "ffi": ENTETE_FIXTURE_MOE},
        "plain": (zk / "v2/fixtures/v2_plain_proof.bin").read_bytes(),
        "plain_moe": (zk / "v2/fixtures/v2_plain_proof_moe.bin").read_bytes(),
    }


# ---------------------------------------------------------------------------
# Corpus
# ---------------------------------------------------------------------------


class Corpus:
    def __init__(self, travail: pathlib.Path):
        self.travail = travail
        self.dossier = travail / "cas"
        self.dossier.mkdir(parents=True, exist_ok=True)
        self.cas: list[dict] = []
        self.fichiers: dict[str, str] = {}

    def fichier(self, contenu: bytes) -> str:
        """Écrit un fichier par contenu distinct et renvoie son chemin relatif au répertoire de travail."""
        cle = hashlib.sha256(contenu).hexdigest()
        if cle not in self.fichiers:
            nom = f"cas/{cle[:16]}.bin"
            (self.travail / nom).write_bytes(contenu)
            self.fichiers[cle] = nom
        return self.fichiers[cle]

    def ajouter(self, id_, exigence, fonction, entete, publique, preuve, attendu, source, officiel, description,
                arg1=0, arg2=0):
        if any(c["id"] == id_ for c in self.cas):
            raise ValueError(f"identifiant en double : {id_}")
        self.cas.append(
            {
                "id": id_,
                "exigence": exigence,
                "fonction": fonction,
                "entete": None if entete is None else {k: (v.hex() if isinstance(v, bytes) else v) for k, v in entete.items()},
                "publique": None if publique is None else self.fichier(publique),
                "taille_publique": None if publique is None else len(publique),
                "preuve": None if preuve is None else self.fichier(preuve) if preuve else "vide",
                "taille_preuve": None if preuve is None else len(preuve),
                "arg1": arg1,
                "arg2": arg2,
                "attendu": attendu,
                "source_attendu": source,
                "cas_officiel": officiel,
                "description": description,
            }
        )

    def tsv(self) -> str:
        lignes = []
        for c in self.cas:
            e = c["entete"]
            entete = (
                "nul"
                if e is None
                else f"{e['version']}:{e['prev']}:{e['merkle']}:{e['timestamp']}:{e['nbits']}"
            )
            champs = [c["id"], c["fonction"], entete, c["publique"] or "-", c["preuve"] or "-",
                      str(c["arg1"]), str(c["arg2"])]
            lignes.append("\t".join(champs))
        return "\n".join(lignes) + "\n"


def retourner(b: bytes, i: int) -> bytes:
    """Inverse le bit de poids faible de l'octet i (même altération que les tests officiels)."""
    m = bytearray(b)
    m[i] ^= 0x01
    return bytes(m)


def construire(corpus: Corpus, blocs: dict, fx: dict) -> None:
    fonction_zk = {1: "zk1", 2: "zk2", 3: "zk3"}
    pc = "bloc mainnet authentifié par le point de contrôle"

    # E01 à E03 : acceptation des certificats valides
    for h, b in blocs.items():
        v = b["version"]
        exi = {1: "E01", 2: "E02", 3: "E03"}[v]
        nature = "MoE" if b["moe"] else "dense"
        corpus.ajouter(f"{exi}-bloc-{h}", exi, fonction_zk[v], b["ffi"], b["publique"], b["preuve"], ACCEPTE,
                       f"Point de contrôle {h} de MainNetParams : bloc accepté par le consensus",
                       f"Bloc {h}, certificat V{v} {nature} ({pc})",
                       f"Certificat V{v} du bloc {h} vérifié avec la fonction de sa version")
    corpus.ajouter("E01-fixture-v1", "E01", "zk1", fx["v1"]["ffi"], fx["v1"]["publique"], fx["v1"]["preuve"],
                   ACCEPTE, "Test officiel v1_zk_verify_bytes_to_bool : « committed v1 ZK proof must verify »",
                   "zk-pow/src/v1/fixtures/stark_proof.bin", "Fixture V1 officielle avec v1_header()")
    for cle, test in (("v2", "v2_zk_verify_bytes_to_bool"), ("v2moe", "v2_zk_verify_moe_bytes_to_bool")):
        f = fx[cle]
        nom = "v2_stark_proof.bin" if cle == "v2" else "v2_stark_proof_moe.bin"
        corpus.ajouter(f"E02-fixture-{cle}", "E02", "zk2", f["ffi"], f["publique"], f["preuve"], ACCEPTE,
                       f"Test officiel {test} : la preuve publiée doit être vérifiée",
                       f"zk-pow/src/v2/fixtures/{nom}", f"Fixture officielle {nom}")

    # E04 : rejet croisé des dérivations
    for h, b in blocs.items():
        if b["version"] == 3:
            corpus.ajouter(f"E04-v3-en-v2-{h}", "E04", "zk2", b["ffi"], b["publique"], b["preuve"], REJETEE,
                           "Guide V3 : une preuve V3 échoue en vérification V2", f"Bloc {h}, V3 ({pc})",
                           f"Certificat V3 du bloc {h} vérifié avec la dérivation Legacy (verify_zk_proof_v2)")
        elif b["version"] == 2:
            corpus.ajouter(f"E04-v2-en-v3-{h}", "E04", "zk3", b["ffi"], b["publique"], b["preuve"], REJETEE,
                           "Guide V3 : une preuve V2 échoue en vérification V3", f"Bloc {h}, V2 ({pc})",
                           f"Certificat V2 du bloc {h} vérifié avec la dérivation salée (verify_zk_proof_v3)")
    for cle in ("v2", "v2moe"):
        f = fx[cle]
        corpus.ajouter(f"E04-fixture-{cle}-en-v3", "E04", "zk3", f["ffi"], f["publique"], f["preuve"], REJETEE,
                       "Guide V3 : une preuve V2 échoue en vérification V3",
                       f"Fixture officielle {cle} (dérivation Legacy)",
                       "Fixture V2 vérifiée avec la dérivation salée")
    corpus.ajouter("E04-part-v2-en-v3", "E04", "plain", ENTETE_FIXTURE, None, fx["plain"], REJETEE,
                   "Guide V3 : « A share mined under V2 rules fails V3 verification »",
                   "zk-pow/src/v2/fixtures/v2_plain_proof.bin (minée en Legacy)",
                   "Part dense minée en Legacy, vérifiée avec cert_version = 3", arg1=3, arg2=0)

    # E05 : liaison à l'en-tête
    def modifie(e, **chg):
        n = dict(e)
        n.update(chg)
        return n

    if 100000 in blocs:
        b = blocs[100000]
        e = b["ffi"]
        variantes = {
            "version": modifie(e, version=e["version"] + 1),
            "prev": modifie(e, prev=retourner(e["prev"], 0)),
            "merkle": modifie(e, merkle=retourner(e["merkle"], 0)),
            "timestamp": modifie(e, timestamp=e["timestamp"] + 1),
            "nbits-facile": modifie(e, nbits=CIBLE_FACILE),
        }
        for nom, ent in variantes.items():
            corpus.ajouter(f"E05-100000-{nom}", "E05", "zk3", ent, b["publique"], b["preuve"], REJETEE,
                           "La preuve s'applique à l'en-tête fourni ; l'engagement dérive de l'en-tête, nBits compris",
                           f"Bloc 100000, V3 ({pc})", f"En-tête du bloc 100000 modifié : {nom}")
    if 110000 in blocs and 120000 in blocs:
        corpus.ajouter("E05-rejeu-110000-sur-120000", "E05", "zk3", blocs[120000]["ffi"], blocs[110000]["publique"],
                       blocs[110000]["preuve"], REJETEE,
                       "La preuve s'applique à l'en-tête fourni", "Blocs 110000 et 120000, V3",
                       "Certificat du bloc 110000 présenté avec l'en-tête du bloc 120000")
    for h in (60000, 80000, 90000):
        if h in blocs:
            b = blocs[h]
            corpus.ajouter(f"E05-{h}-timestamp", "E05", fonction_zk[b["version"]],
                           modifie(b["ffi"], timestamp=b["ffi"]["timestamp"] + 1), b["publique"], b["preuve"],
                           REJETEE, "La preuve s'applique à l'en-tête fourni",
                           f"Bloc {h}, V{b['version']} ({pc})", f"Horodatage du bloc {h} augmenté d'une seconde")

    # E06 : altération des données publiques (octet 60, comme les tests officiels)
    for cle, fonction, test in (("v1", "zk1", "v1_zk_verify_bytes_to_bool"), ("v2", "zk2", "v2_zk_verify_bytes_to_bool"),
                                ("v2moe", "zk2", "v2_zk_verify_moe_bytes_to_bool")):
        f = fx[cle]
        corpus.ajouter(f"E06-fixture-{cle}", "E06", fonction, f["ffi"], retourner(f["publique"], 60), f["preuve"],
                       REJETEE, f"Test officiel {test} : données publiques altérées rejetées",
                       f"Fixture officielle {cle}", "Octet 60 des données publiques inversé")
    for h in (60000, 80000, 90000, 100000):
        if h in blocs:
            b = blocs[h]
            corpus.ajouter(f"E06-bloc-{h}", "E06", fonction_zk[b["version"]], b["ffi"], retourner(b["publique"], 60),
                           b["preuve"], REJETEE,
                           "Même altération que les tests officiels, appliquée à un certificat accepté par le consensus",
                           f"Bloc {h}, V{b['version']} ({pc})", "Octet 60 des données publiques inversé")

    # E07 : cible substituée
    for h, b in blocs.items():
        if b["version"] not in (2, 3):
            continue
        fonction = "zk2n" if b["version"] == 2 else "zk3n"
        nb = b["ffi"]["nbits"]
        corpus.ajouter(f"E07-{h}-cible-entete", "E07", fonction, b["ffi"], b["publique"], b["preuve"], ACCEPTE,
                       "La cible substituée égale le nBits de l'en-tête : même décision que sans substitution",
                       f"Bloc {h} ({pc})", f"nbits_override = nBits de l'en-tête (0x{nb:08x})", arg1=nb)
        corpus.ajouter(f"E07-{h}-cible-facile", "E07", fonction, b["ffi"], b["publique"], b["preuve"], ACCEPTE,
                       "Une cible plus facile que celle du bloc est atteinte par une preuve qui atteint celle du bloc",
                       f"Bloc {h} ({pc})", f"nbits_override = 0x{CIBLE_FACILE:08x} (cible maximale de regtest)",
                       arg1=CIBLE_FACILE)
        corpus.ajouter(f"E07-{h}-cible-un", "E07", fonction, b["ffi"], b["publique"], b["preuve"], REJETEE,
                       "Une cible égale à 1 ne peut être atteinte par aucune empreinte réaliste (probabilité < 2^-200)",
                       f"Bloc {h} ({pc})", f"nbits_override = 0x{CIBLE_UN:08x} (cible 1)", arg1=CIBLE_UN)

    # E08 à E10 : formats et tailles
    for h in (60000, 80000, 100000):
        if h in blocs:
            b = blocs[h]
            fz = fonction_zk[b["version"]]
            long_ = b["preuve"] + bytes(MAX_ZK_PROOF_SIZE + 1 - len(b["preuve"]))
            corpus.ajouter(f"E08-{h}-62001", "E08", fz, b["ffi"], b["publique"], long_, REJET,
                           "MAX_ZK_PROOF_SIZE = 62 000 octets", f"Bloc {h} ({pc})",
                           "Preuve complétée par des zéros jusqu'à 62 001 octets")
            corpus.ajouter(f"E09-{h}-tronquee", "E09", fz, b["ffi"], b["publique"], b["preuve"][:-1], REJET,
                           "Une preuve tronquée n'est plus une preuve Plonky2 complète", f"Bloc {h} ({pc})",
                           "Dernier octet de la preuve retiré")
    for h in (60000, 100000):
        if h in blocs:
            b = blocs[h]
            corpus.ajouter(f"E09-{h}-vide", "E09", fonction_zk[b["version"]], b["ffi"], b["publique"], b"", REJET,
                           "Une preuve vide est invalide", f"Bloc {h} ({pc})",
                           "proof_blob_len = 0 avec un pointeur valide")
    for h in (60000, 90000, 100000):
        if h in blocs:
            b = blocs[h]
            corpus.ajouter(f"E10-{h}-publique-courte", "E10", fonction_zk[b["version"]], b["ffi"],
                           b["publique"][:-1], b["preuve"], REJET,
                           "Les données publiques doivent être complètes (164 octets en V1 et en V2/V3 dense)",
                           f"Bloc {h} ({pc})", "Dernier octet des données publiques retiré")

    # E11 : vérification d'une part
    plain, plain_moe = fx["plain"], fx["plain_moe"]
    corpus.ajouter("E11-part-dense-v2", "E11", "plain", ENTETE_FIXTURE, None, plain, REJETEE,
                   "Test officiel v2_plain_verify_bytes_to_bool : rejet, rang sous le plancher de pénalité",
                   "v2_plain_proof.bin", "Part dense officielle, cert_version = 2", arg1=2)
    corpus.ajouter("E11-part-dense-v2-alteree", "E11", "plain", ENTETE_FIXTURE, None, retourner(plain, len(plain) - 100),
                   REJET, "Test officiel v2_plain_verify_bytes_to_bool : part altérée rejetée",
                   "v2_plain_proof.bin", "Octet len-100 de la part inversé, cert_version = 2", arg1=2)
    corpus.ajouter("E11-part-moe-v1", "E11", "plain", ENTETE_FIXTURE_MOE, None, plain_moe, REJET,
                   "verify_plain_proof_ffi : « MoE requires >= 2 » ; test moe_proof_eligible_only_under_v2",
                   "v2_plain_proof_moe.bin", "Part MoE officielle, cert_version = 1", arg1=1)
    corpus.ajouter("E11-part-moe-v2", "E11", "plain", ENTETE_FIXTURE_MOE, None, plain_moe, REJETEE,
                   "Test officiel v2_plain_verify_moe_bytes_to_bool : vérification brute réservée au dense",
                   "v2_plain_proof_moe.bin", "Part MoE officielle, cert_version = 2", arg1=2)
    for v in (0, 5, 0xFFFFFFFF):
        corpus.ajouter(f"E11-part-dense-version-{v}", "E11", "plain", ENTETE_FIXTURE, None, plain, REJET,
                       "Test officiel unknown_cert_versions_rejected (versions 0, 5 et u32::MAX)",
                       "v2_plain_proof.bin", f"Part dense, cert_version = {v} inconnue", arg1=v)
    corpus.ajouter("E11-part-dense-version-4", "E11", "plain", ENTETE_FIXTURE, None, plain, REJET,
                   "Test officiel int7_proof_not_eligible_at_cert_v4", "v2_plain_proof.bin",
                   "Part dense Int7, cert_version = 4", arg1=4)
    corpus.ajouter("E11-entete-nul", "E11", "plain", None, None, plain, ENTREE_INVALIDE,
                   "verify_plain_proof_ffi : en-tête nul autorisé par le contrat, « 2 = bad input »",
                   "v2_plain_proof.bin", "block_header = NULL", arg1=2)
    corpus.ajouter("E11-part-vide", "E11", "plain", ENTETE_FIXTURE, None, b"", ENTREE_INVALIDE,
                   "verify_plain_proof_ffi : « 2 = bad input »", "—", "pp_len = 0", arg1=2)

    # E12 : pénalité de rang
    for h, b in blocs.items():
        if b["version"] == 3 and h >= HAUTEUR_PENALITE_RANG:
            corpus.ajouter(f"E12-{h}-regle-satisfaite", "E12", "rang", None, b["publique"], None, ACCEPTE,
                           f"Bloc {h} ≥ 96 251 accepté par le consensus, qui applique la règle (validate.go)",
                           f"Bloc {h}, V3 ({pc})", "Données publiques du bloc avec le nBits de son en-tête",
                           arg1=b["ffi"]["nbits"])
            corpus.ajouter(f"E12-{h}-cible-un", "E12", "rang", None, b["publique"], None, REJETEE,
                           "Une cible égale à 1 ne peut être atteinte, même pénalisée", f"Bloc {h}, V3 ({pc})",
                           "Données publiques du bloc avec nBits = cible 1", arg1=CIBLE_UN)
    corpus.ajouter("E12-fixture-rang-64", "E12", "rang", None, fx["v2"]["publique"], None, REJETEE,
                   "Test officiel v2_plain_verify_bytes_to_bool : rang 64 sous le plancher de pénalité (128)",
                   "v2_stark_proof.bin", "Données publiques de la fixture dense (rang 64)", arg1=ENTETE_FIXTURE["nbits"])
    if 100000 in blocs:
        corpus.ajouter("E12-longueur-invalide", "E12", "rang", None, blocs[100000]["publique"][:100], None, REJET,
                       "Données publiques de taille invalide : la règle ne peut être satisfaite",
                       "Bloc 100000", "public_data_len = 100", arg1=blocs[100000]["ffi"]["nbits"])

    # E20 : comportements observés sans référence
    corpus.ajouter("E20-part-dense-v1", "E20", "plain", ENTETE_FIXTURE, None, plain, None,
                   "Aucune : la pile V1 de l'API Rust accepte cette part (test v1_plain_verify_bytes_to_bool), mais "
                   "la documentation ne dit pas si verify_plain_proof_ffi applique le plancher de rang en V1",
                   "v2_plain_proof.bin", "Part dense officielle, cert_version = 1", arg1=1)
    corpus.ajouter("E20-part-illisible", "E20", "plain", ENTETE_FIXTURE, None, bytes([0xFF]) * 16, None,
                   "Aucune : « 1 = rejected » et « 2 = bad input » peuvent tous deux s'appliquer",
                   "—", "16 octets 0xFF, cert_version = 2", arg1=2)
    if 100000 in blocs:
        corpus.ajouter("E20-zk-entete-nul", "E20", "zk3", None, blocs[100000]["publique"], blocs[100000]["preuve"],
                       None, "Aucune : le contrat de verify_zk_proof_v3 exige des pointeurs valides",
                       "Bloc 100000", "block_header = NULL")


def main() -> None:
    pearl, dossier_blocs, travail = (pathlib.Path(a) for a in sys.argv[1:4])
    travail.mkdir(parents=True, exist_ok=True)
    params = (pearl / "node" / "chaincfg" / "params.go").read_text(encoding="utf-8")
    blocs, journal = charger_blocs(dossier_blocs, params)
    (travail / "authentification.json").write_text(json.dumps(journal, indent=1) + "\n", encoding="utf-8")
    for j in journal:
        etat = "authentifié" if j.get("authentifie") and j.get("engagement_conforme") else "REFUSÉ"
        print(f"bloc {j['hauteur']}: {etat}" + (f", V{j['version_certificat']}" if j.get("present") else " (absent)"))
    if len(blocs) != len(journal):
        sys.exit("au moins un bloc est absent ou non authentifié")

    corpus = Corpus(travail)
    construire(corpus, blocs, charger_fixtures(pearl))
    (travail / "cas.tsv").write_text(corpus.tsv(), encoding="utf-8")
    (travail / "attendus.json").write_text(
        json.dumps(
            {"exigences": EXIGENCES, "tests": TESTS, "vecteurs_ambigus": VECTEURS_AMBIGUS, "cas": corpus.cas},
            indent=1,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    par_exigence: dict[str, int] = {}
    for c in corpus.cas:
        par_exigence[c["exigence"]] = par_exigence.get(c["exigence"], 0) + 1
    print(f"{len(corpus.cas)} cas : " + ", ".join(f"{k} {v}" for k, v in sorted(par_exigence.items())))


if __name__ == "__main__":
    main()
