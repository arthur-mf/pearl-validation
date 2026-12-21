#!/usr/bin/env python3
"""Recalcul indépendant des graines de bruit à partir du seul guide V3.

Source : docs/salted-seed-fork-upgrade-guide.md, étape 3 « implement the new derivation ».
  bound_a = blake3(hash_a || m_le32 || 0^28, key = blake3("pearl/cert-v3/noise-seed/A"))
  bound_b = blake3(hash_b || n_le32 || 0^28, key = blake3("pearl/cert-v3/noise-seed/B"))
  b_noise_seed = blake3(job_key || bound_b) ; a_noise_seed = blake3(b_noise_seed || bound_a)
  MoE : hash_activations = blake3(bound_a || hash_routing) remplace bound_a.
Dérivation Legacy (guide, « exactly as today ») : mêmes chaînes avec les racines brutes.
Aucun code du vérificateur n'est utilisé. Les valeurs épinglées sont recopiées de
zk-pow/src/v2/api/seed.rs (vecteurs publiés) et lues dans le fichier source à l'exécution.

Usage : graines.py <seed.rs> <sortie.json>
"""

import json
import re
import struct
import sys

from blake3 import blake3


def h(data: bytes, key: bytes | None = None) -> bytes:
    return (blake3(data, key=key) if key else blake3(data)).digest()


SEL_A = h(b"pearl/cert-v3/noise-seed/A")
SEL_B = h(b"pearl/cert-v3/noise-seed/B")


def lier(racine: bytes, dim: int, cle: bytes) -> bytes:
    msg = racine + struct.pack("<I", dim) + bytes(28)
    assert len(msg) == 64
    return h(msg, cle)


def graines(job_key, hash_a, hash_b, m, n, sale, hash_routing=None):
    a, b = (lier(hash_a, m, SEL_A), lier(hash_b, n, SEL_B)) if sale else (hash_a, hash_b)
    if hash_routing is not None:
        a = h(a + hash_routing)
    graine_b = h(job_key + b)
    graine_a = h(graine_b + a)
    return graine_b, graine_a


def octets(texte: str) -> bytes:
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", texte))


def tableaux_apres(texte: str, marque: str, nombre: int) -> list[bytes]:
    """Les `nombre` tableaux [ ... ] qui suivent la première occurrence de `marque`."""
    pos = texte.index(marque)
    resultat = []
    for _ in range(nombre):
        debut = texte.index("[", pos)
        fin = texte.index("]", debut)
        resultat.append(octets(texte[debut:fin]))
        pos = fin
    return resultat


def main() -> None:
    src = open(sys.argv[1], encoding="utf-8").read()
    vecteurs = src[src.index("fn commitment_hash_pinned_vectors"):]
    moe = src[src.index("fn commitment_hash_pinned_vector_salted_moe"):]
    publie = {
        "SEED_SALT_A": tableaux_apres(src, "pub const SEED_SALT_A: Hash256 =", 1)[0],
        "SEED_SALT_B": tableaux_apres(src, "pub const SEED_SALT_B: Hash256 =", 1)[0],
    }
    # Dans chaque cas, le premier tableau est la graine B attendue, le second la graine A.
    publie["legacy_b"], publie["legacy_a"] = tableaux_apres(vecteurs, "SeedDerivation::Legacy,", 2)
    publie["salted_b"], publie["salted_a"] = tableaux_apres(vecteurs, "SeedDerivation::Salted,", 2)
    publie["moe_b"] = tableaux_apres(moe, "let expected_b =", 1)[0]
    publie["moe_a"] = tableaux_apres(moe, "let expected_a =", 1)[0]
    for cle, valeur in publie.items():
        if len(valeur) != 32:
            sys.exit(f"vecteur publié {cle} mal extrait ({len(valeur)} octets)")

    job_key, ha, hb = bytes([0x11]) * 32, bytes([0xAA]) * 32, bytes([0xBB]) * 32
    m, n = 192, 320  # PublicProofParams::new_for_tests(m=192, n=320, k=256)
    calc = {
        "SEED_SALT_A": SEL_A,
        "SEED_SALT_B": SEL_B,
    }
    calc["legacy_b"], calc["legacy_a"] = graines(job_key, ha, hb, m, n, sale=False)
    calc["salted_b"], calc["salted_a"] = graines(job_key, ha, hb, m, n, sale=True)
    calc["moe_b"], calc["moe_a"] = graines(job_key, ha, hb, m, n, sale=True, hash_routing=bytes([0xCC]) * 32)

    resultats = {}
    for cle in sorted(calc):
        resultats[cle] = {
            "publie": publie[cle].hex(),
            "recalcule": calc[cle].hex(),
            "egal": publie[cle] == calc[cle],
        }
        print(f"{cle:12s} {'égal' if publie[cle] == calc[cle] else 'DIFFÉRENT'}  {calc[cle].hex()}")
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(resultats, f, indent=1)


if __name__ == "__main__":
    main()
