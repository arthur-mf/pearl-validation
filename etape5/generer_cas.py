#!/usr/bin/env python3
"""Campagne A de l'étape 5 : génération des cas de mise en défaut du vérificateur.

Contrairement à l'étape 3 (conformité à des décisions publiées), la campagne A cherche des
contre-exemples. L'attendu de chaque cas est une propriété de sécurité fixée ici, avant toute
exécution du vérificateur :
  - tout certificat intact doit être accepté (témoin) ;
  - toute altération d'un certificat accepté doit être rejetée (codes 1 ou 2) ;
  - aucune entrée malformée ne doit être acceptée ni faire sortir l'interface de son contrat
    (codes 0, 1, 2) ;
  - les cas dont le résultat dépend de détails non documentés sont en « observation »
    (attendu null) : ils sont rapportés sans verdict.

Usage : generer_cas.py <pearl> <blocs> <travail> <lot> [options]
  <pearl>   copie de la révision testée (fixtures, node/chaincfg/params.go)
  <blocs>   blocs bruts authentifiés du mainnet (<hauteur>.bin), voir etape3/telecharger_blocs.py
  <travail> répertoire de sortie
  <lot>     « rapide » (A1 données publiques et en-têtes, A2 formats, A3 paramètres)
            ou « preuve » (A1 altération exhaustive du proof blob d'un certificat)
Options du lot « preuve » : --hauteur H --quart Q --quarts N (découpage en N intervalles
d'offsets, pour paralléliser l'exécution).

Écrit dans <travail> :
  bases/          fichiers de base (données publiques et preuves de chaque certificat)
  cas.tsv         un cas par ligne, lu par harnais_a.c
  attendus.json   attendu, description et catégorie de chaque cas

Format des colonnes de cas.tsv (séparées par des tabulations) :
  id  fonction  en-tête  spec_publique  spec_preuve  arg1  arg2
  en-tête : « nul » ou version:prev_hex:merkle_hex:timestamp:nbits (comme etape3/harnais.c)
  spec : « - » (absent) ou « base=<fichier> » suivi d'opérations séparées par « ; » :
    xor:<offset>:<octet hex>   inverse des bits de l'octet à l'offset
    set:<offset>:<octet hex>   remplace l'octet à l'offset
    tronque:<longueur>         ne garde que les <longueur> premiers octets
    ajoute:<octets hex>        concatène des octets à la fin
Seule la bibliothèque standard est utilisée. Aucune exécution du vérificateur.
"""

import argparse
import json
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "etape3"))
import corpus  # réutilise l'authentification des blocs et le découpage d'etape3/corpus.py

MAX_ZK_PROOF_SIZE = corpus.MAX_ZK_PROOF_SIZE

ACCEPTE = [0]
REJET = [1, 2]

# Layout de public_data en V2/V3 dense (zk-pow/src/v2/api/proof.rs, PublicProofParams) :
# mining_config(52) | hash_a(32) | hash_b(32) | hash_jackpot(32) | m(4) | n(4) | t_rows(4) | t_cols(4).
# mining_config : common_dim(4) | rank(2) | mma_type(2) | rows_pattern(6) | cols_pattern(6) |
# trailer MoE : e(2) | top_k(2) | zero-padding réservé(28).
CHAMPS_PUBLIQUE_V2 = [
    (0, 4, "common_dim"),
    (4, 6, "rank"),
    (6, 8, "mma_type"),
    (8, 14, "rows_pattern"),
    (14, 20, "cols_pattern"),
    (20, 22, "moe_e"),
    (22, 24, "moe_top_k"),
    (24, 52, "padding_réservé"),
    (52, 84, "hash_a"),
    (84, 116, "hash_b"),
    (116, 148, "hash_jackpot"),
    (148, 152, "m"),
    (152, 156, "n"),
    (156, 160, "t_rows"),
    (160, 164, "t_cols"),
]


def champ_publique(version: int, offset: int) -> str:
    """Nom du champ à l'offset donné, pour documenter les altérations (layout V2/V3 seulement)."""
    if version != 1:
        for debut, fin, nom in CHAMPS_PUBLIQUE_V2:
            if debut <= offset < fin:
                return nom
        if offset >= 164:
            return "champ_MoE"
    return "champ_V1" if version == 1 else "inconnu"


class Generateur:
    def __init__(self, travail: pathlib.Path):
        self.travail = travail
        self.bases = travail / "bases"
        self.bases.mkdir(parents=True, exist_ok=True)
        self.cas: list[dict] = []

    def base(self, nom: str, contenu: bytes) -> str:
        chemin = self.bases / f"{nom}.bin"
        if chemin.exists() and chemin.read_bytes() != contenu:
            raise ValueError(f"base en double avec contenu différent : {nom}")
        chemin.write_bytes(contenu)
        return f"bases/{nom}.bin"

    def ajouter(self, id_, categorie, fonction, entete, spec_pub, spec_preuve, attendu, description,
                arg1=0, arg2=0):
        if any(c["id"] == id_ for c in self.cas):
            raise ValueError(f"identifiant en double : {id_}")
        self.cas.append({
            "id": id_, "categorie": categorie, "fonction": fonction, "entete": entete,
            "spec_pub": spec_pub, "spec_preuve": spec_preuve, "arg1": arg1, "arg2": arg2,
            "attendu": attendu, "description": description,
        })

    def ecrire(self, lot: str) -> None:
        lignes = []
        for c in self.cas:
            champs = [c["id"], c["fonction"], c["entete"], c["spec_pub"], c["spec_preuve"],
                      str(c["arg1"]), str(c["arg2"])]
            lignes.append("\t".join(champs))
        (self.travail / "cas.tsv").write_text("\n".join(lignes) + "\n", encoding="utf-8")
        (self.travail / "attendus.json").write_text(json.dumps({
            "lot": lot,
            "regle": "Campagne A : contre-exemples. Témoin intact = accepté ; toute altération d'un "
                     "certificat accepté = rejet (1 ou 2) ; aucune entrée ne doit sortir du contrat "
                     "(codes 0, 1, 2) ; attendu null = observation sans verdict.",
            "cas": {c["id"]: {k: c[k] for k in ("categorie", "attendu", "description", "fonction")}
                    for c in self.cas},
        }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        par_categorie: dict[str, int] = {}
        for c in self.cas:
            par_categorie[c["categorie"]] = par_categorie.get(c["categorie"], 0) + 1
        print(f"lot {lot} : {len(self.cas)} cas : "
              + ", ".join(f"{k} {v}" for k, v in sorted(par_categorie.items())))


def entete_texte(ffi: dict) -> str:
    return f"{ffi['version']}:{ffi['prev'].hex()}:{ffi['merkle'].hex()}:{ffi['timestamp']}:{ffi['nbits']}"


def muter_entete(ffi: dict, champ: str, offset: int, operation: str) -> dict:
    """Retourne une copie de l'en-tête FFI avec un octet du champ muté (xor01 ou xorff)."""
    n = dict(ffi)
    if champ in ("prev", "merkle"):
        b = bytearray(n[champ])
        b[offset] ^= 0x01 if operation == "xor01" else 0xFF
        n[champ] = bytes(b)
    else:
        largeur = 4
        valeur = n[champ].to_bytes(largeur, "little")
        b = bytearray(valeur)
        b[offset] ^= 0x01 if operation == "xor01" else 0xFF
        n[champ] = int.from_bytes(bytes(b), "little")
    return n


def charger_certificats(pearl: pathlib.Path, dossier_blocs: pathlib.Path):
    """Certificats authentifiés du mainnet et fixtures officielles, avec leurs bases."""
    params = (pearl / "node" / "chaincfg" / "params.go").read_text(encoding="utf-8")
    blocs, journal = corpus.charger_blocs(dossier_blocs, params)
    for j in journal:
        if not (j.get("authentifie") and j.get("engagement_conforme") and j.get("hachage_certificat_conforme")):
            sys.exit(f"bloc {j['hauteur']} absent ou non authentifié : {j}")
    fx = corpus.charger_fixtures(pearl)
    certs = []
    for h, b in sorted(blocs.items()):
        certs.append({
            "nom": f"b{h}", "version": b["version"], "ffi": b["ffi"],
            "pub": b["publique"], "proof": b["preuve"], "moe": b["moe"],
            "origine": f"bloc mainnet {h}, authentifié par le point de contrôle",
        })
    for cle, version, nom in (("v1", 1, "fxv1"), ("v2", 2, "fxv2"), ("v2moe", 2, "fxv2moe")):
        f = fx[cle]
        certs.append({
            "nom": nom, "version": version, "ffi": f["ffi"],
            "pub": f["publique"], "proof": f["preuve"], "moe": cle == "v2moe",
            "origine": f"fixture officielle zk-pow {cle}",
        })
    return certs, fx


FUNCTION_ZK = {1: "zk1", 2: "zk2", 3: "zk3"}


def lot_rapide(g: Generateur, certs: list[dict], fx: dict) -> None:
    for c in certs:
        nom, fz = c["nom"], FUNCTION_ZK[c["version"]]
        pub_base = g.base(f"{nom}.pub", c["pub"])
        proof_base = g.base(f"{nom}.proof", c["proof"])
        entete = entete_texte(c["ffi"])
        c["pub_base"], c["proof_base"], c["entete"] = pub_base, proof_base, entete

        # Témoin : le certificat intact doit être accepté, sinon les altérations ne sont
        # pas interpréables (un rejet pourrait venir d'une base déjà invalide).
        g.ajouter(f"A0-temoin-{nom}", "témoin", fz, entete, f"base={pub_base}", f"base={proof_base}",
                  ACCEPTE, f"Certificat intact ({c['origine']}) : doit être accepté")

        # --- A1 : altération exhaustive des données publiques ---
        for i, octet in enumerate(c["pub"]):
            champ = champ_publique(c["version"], i)
            for op, val in (("xor01", 0x01), ("xorff", 0xFF)):
                g.ajouter(f"A1-pub-{nom}-{op}-{i:05d}", "altération", fz, entete,
                          f"base={pub_base};xor:{i}:{val:02x}", f"base={proof_base}", REJET,
                          f"public_data[{i}] ({champ}) muté par {op}")
            if octet != 0x00:
                g.ajouter(f"A1-pub-{nom}-set00-{i:05d}", "altération", fz, entete,
                          f"base={pub_base};set:{i}:00", f"base={proof_base}", REJET,
                          f"public_data[{i}] ({champ}) forcé à 0x00")

        # --- A1 : altération exhaustive des champs de l'en-tête ---
        for champ, largeur in (("version", 4), ("prev", 32), ("merkle", 32), ("timestamp", 4), ("nbits", 4)):
            for i in range(largeur):
                for op in ("xor01", "xorff"):
                    muté = muter_entete(c["ffi"], champ, i, op)
                    g.ajouter(f"A1-ent-{nom}-{champ}-{op}-{i:02d}", "altération", fz,
                              entete_texte(muté), f"base={pub_base}", f"base={proof_base}", REJET,
                              f"en-tête : octet {i} du champ {champ} muté par {op}")
        for nbits in (0x00000000, 0x01800000, 0xFFFFFFFF, 0x207FFFFF, 0x03000001, 0x01000001):
            if nbits == c["ffi"]["nbits"]:
                continue  # mutation sans effet : ce serait un témoin déguisé, pas une altération
            muté = dict(c["ffi"], nbits=nbits)
            g.ajouter(f"A1-ent-{nom}-nbits-{nbits:08x}", "altération", fz, entete_texte(muté),
                      f"base={pub_base}", f"base={proof_base}", REJET,
                      f"en-tête : nBits remplacé par 0x{nbits:08x} (cible invalide ou modifiée ; "
                      "la preuve est liée à l'en-tête, nBits compris)")

        # --- A2 : malleabilité du proof blob ---
        n = len(c["proof"])
        for suffixe, ops in (("00", ";ajoute:00"), ("ff", ";ajoute:ff"), ("0001", ";ajoute:0001"),
                             ("16x00", ";repete:00:16"), ("100x00", ";repete:00:100")):
            g.ajouter(f"A2-proof-{nom}-trailing-{suffixe}", "malleabilité", fz, entete,
                      f"base={pub_base}", f"base={proof_base}{ops}", REJET,
                      f"proof blob suivi d'octets supplémentaires ({suffixe})")
        if n < MAX_ZK_PROOF_SIZE:
            for taille in (MAX_ZK_PROOF_SIZE, MAX_ZK_PROOF_SIZE + 1):
                g.ajouter(f"A2-proof-{nom}-trailing-{taille}", "malleabilité", fz, entete,
                          f"base={pub_base}", f"base={proof_base};repete:00:{taille - n}", REJET,
                          f"proof blob complété par des zéros jusqu'à {taille} octets "
                          f"({'sous' if taille <= MAX_ZK_PROOF_SIZE else 'au-dessus de'} la limite "
                          "MAX_ZK_PROOF_SIZE)")
        longueurs = sorted({max(0, min(n - 1, x)) for x in
                            (0, 1, 2, 4, 8, 16, 22, 32, 64, 100, 1000, 4096,
                             n // 4, n // 2, n - 1000, n - 100, n - 1)})
        for longueur in longueurs:
            g.ajouter(f"A2-proof-{nom}-tronque-{longueur:05d}", "malleabilité", fz, entete,
                      f"base={pub_base}", f"base={proof_base};tronque:{longueur}", REJET,
                      f"proof blob tronqué à {longueur} octets (original : {n})")

        # --- A2 : malleabilité des données publiques ---
        np = len(c["pub"])
        for longueur in sorted({0, 1, 16, 100, np - 1}):
            g.ajouter(f"A2-pub-{nom}-tronque-{longueur:03d}", "malleabilité", fz, entete,
                      f"base={pub_base};tronque:{longueur}", f"base={proof_base}", REJET,
                      f"public_data tronqué à {longueur} octets (original : {np})")
        for suffixe, ops in (("00", ";ajoute:00"), ("16x00", ";repete:00:16")):
            g.ajouter(f"A2-pub-{nom}-trailing-{suffixe}", "malleabilité", fz, entete,
                      f"base={pub_base}{ops}", f"base={proof_base}", REJET,
                      f"public_data suivi d'octets supplémentaires ({suffixe})")

        # --- A2 : confusion de versions (V2↔V3 documenté par le guide V3 ; V1 en observation) ---
        for f in ("zk1", "zk2", "zk3"):
            if f == fz:
                continue
            version_cible = {"zk1": 1, "zk2": 2, "zk3": 3}[f]
            documente = {c["version"], version_cible} == {2, 3}
            g.ajouter(f"A2-confusion-{nom}-en-{f}", "confusion" if documente else "observation",
                      f, entete, f"base={pub_base}", f"base={proof_base}",
                      REJET if documente else None,
                      f"certificat V{c['version']} présenté à {f} (V{version_cible})"
                      + ("" if documente else " : cas non documenté, observation"))

    # --- A2 : PlainProof (fixtures de parts) ---
    # Aucune part valide acceptée n'est publiée (E21/M10) : la fixture dense est sous le plancher
    # de rang, la fixture MoE est refusée en V2. Toute acceptation d'une variante est donc une alerte.
    for cle, nom in (("plain", "plain"), ("plain_moe", "plainmoe")):
        brut = fx[cle]
        base = g.base(nom, brut)
        n = len(brut)
        entete = entete_texte(corpus.ENTETE_FIXTURE_MOE if cle == "plain_moe" else corpus.ENTETE_FIXTURE)
        temoins = {("plain", 1): (REJET, "E20 : rejeté par l'interface C (plancher de rang), "
                                          "alors que l'API Rust V1 l'accepte"),
                   ("plain", 2): ([1], "E11 : rang 64 sous le plancher de pénalité (128)"),
                   ("plain", 3): ([1], "E04 : part minée en Legacy rejetée en V3"),
                   ("plain_moe", 1): (REJET, "E11 : « MoE requires >= 2 »"),
                   ("plain_moe", 2): ([1], "E11 : preuve MoE refusée (dense seulement)"),
                   ("plain_moe", 3): (None, "Observation : éligibilité MoE en V3 non tranchée par une "
                                            "décision publiée sur cette fixture")}
        for cv in (1, 2, 3):
            attendu, note = temoins[(cle, cv)]
            g.ajouter(f"A2-{nom}-temoin-cv{cv}", "témoin", "plain", entete, "-", f"base={base}",
                      attendu, f"Part {cle} intacte, cert_version={cv}. {note}", arg1=cv)
            variants = [("tronque-1", f";tronque:{n - 1}"), ("tronque-2", f";tronque:{n - 2}"),
                        ("tronque-moitie", f";tronque:{n // 2}"), ("tronque-1o", ";tronque:1"),
                        ("tronque-0", ";tronque:0"), ("trailing-00", ";ajoute:00"),
                        ("trailing-ff", ";ajoute:ff")]
            for off in sorted({0, 1, 2, 3, 4, 5, n - 1, n - 2, n - 100}):
                variants.append((f"xor01-{off:05d}", f";xor:{off}:01"))
            for suffixe, ops in variants:
                g.ajouter(f"A2-{nom}-cv{cv}-{suffixe}", "malleabilité", "plain", entete, "-",
                          f"base={base}{ops}", REJET,
                          f"Part {cle} mutée ({suffixe}), cert_version={cv} : aucune acceptation "
                          "n'est attendue (aucune part valide publiée, E21)", arg1=cv)
            # Le header FFI avertit que verify_plain_proof_ffi ne borne pas pp_len
            # (« arbitrarily large untrusted input causes unbounded work », cap suggéré ~8 Mio).
            # On mesure le comportement sur des entrées plus grandes que la fixture, sans
            # approcher ce cap : rejet attendu, durée enregistrée par le harnais.
            for taille, val in ((65536, "00"), (1048576, "00"), (1048576, "ff")):
                g.ajouter(f"A2-{nom}-cv{cv}-grosse-{val}-{taille}", "robustesse", "plain", entete, "-",
                          f"base={base};repete:{val}:{taille - n}", REJET,
                          f"Part {cle} portée à {taille} octets (0x{val}) : deserialize_compat ne borne "
                          "pas pp_len (avertissement du header FFI) ; rejet attendu, durée observée",
                          arg1=cv)

    # --- A3 : paramètres limites ---
    # nbits_override : valeurs fermes (arithmétique du format compact documentée) et observations.
    CIBLES_OVERRIDE = [
        # Pas de sentinelle 0 dans l'interface C : verify.rs fait nbits_override.unwrap_or(...)
        # avec Some(0), et le nœud Go passe *nbitsOverride tel quel. 0 est donc une cible
        # effective (nulle) : rejet attendu. La note de la fiche de l'étape 1 (« la valeur 0
        # conserve les nBits de l'en-tête ») est contredite par le code Rust et Go.
        (0x00000000, REJET, "override = 0 pris comme cible effective par le FFI (Some(0), pas de "
                            "sentinelle dans verify.rs ni dans node/zkpow/verify.go) : cible nulle, rejet"),
        (0x207FFFFF, ACCEPTE, "cible maximale de regtest, plus facile que celle du bloc (E07)"),
        (0x1D00FFFF, ACCEPTE, "cible ≈2^224, très supérieure à celle du bloc ; E07 accepte plus grand"),
        (0x03000001, [1], "cible 1, inatteignable (E07)"),
        (0x02008000, [1], "cible 128, inatteignable"),
        (0x04000001, [1], "cible 256, inatteignable"),
        (0x07000001, [1], "cible 2^32, très inférieure à celle du bloc"),
        (0x0D000001, [1], "cible 2^80, très inférieure à celle du bloc"),
        (0x01800000, REJET, "mantisse négative (bit 0x00800000) : cible invalide"),
        (0x20FFFFFF, REJET, "mantisse négative (bit 0x00800000) : cible invalide"),
        (0x01000001, REJET, "cible nulle (mantisse avalée par le décalage)"),
        (0x01003456, REJET, "cible nulle (mantisse avalée par le décalage)"),
        (0x21000000, REJET, "mantisse nulle : cible nulle"),
        (0xFFFFFFFF, REJET, "exposant 255 : overflow du format compact"),
        (0xFF000000, REJET, "exposant 255 et mantisse nulle"),
        (0x22000001, None, "observation : exposant 34, limite du format compact, non documenté"),
        (0x23000001, None, "observation : exposant 35, overflow du format compact, non documenté"),
    ]
    for c in certs:
        if c["version"] not in (2, 3) or c["nom"] not in ("b80000", "b100000", "b110000", "b120000"):
            continue
        fz = "zk2n" if c["version"] == 2 else "zk3n"
        for nbits, attendu, note in CIBLES_OVERRIDE:
            g.ajouter(f"A3-override-{c['nom']}-{nbits:08x}", "paramètre" if attendu is not None else "observation",
                      fz, c["entete"], f"base={c['pub_base']}", f"base={c['proof_base']}", attendu,
                      f"nbits_override = 0x{nbits:08x} : {note}", arg1=nbits)

    # cert_version inconnues sur la part dense
    plain_base = f"bases/plain.bin"
    entete_fixture = entete_texte(corpus.ENTETE_FIXTURE)
    for cv in (6, 7, 100, 0x80000000):
        g.ajouter(f"A3-plain-cv{cv}", "paramètre", "plain", entete_fixture, "-", f"base={plain_base}",
                  REJET, f"cert_version = {cv} inconnue (test officiel unknown_cert_versions_rejected)",
                  arg1=cv)

    # check_rank_penalty : cible et rang aux limites
    for c in certs:
        if c["nom"] not in ("b100000", "b110000", "b120000", "fxv2"):
            continue
        nbits_bloc = c["ffi"]["nbits"]
        rang_original = struct.unpack_from("<H", c["pub"], 4)[0]
        plancher_atteint = rang_original >= 128
        g.ajouter(f"A3-rang-{c['nom']}-temoin", "témoin", "rang", "nul", f"base={c['pub_base']}", "-",
                  ACCEPTE if plancher_atteint else [1],
                  f"Règle de pénalité avec le nBits du bloc (rang original {rang_original})", arg1=nbits_bloc)
        for nbits, attendu, note in (
            (0x03000001, [1], "cible 1 (E12)"),
            (0x207FFFFF, ACCEPTE if plancher_atteint else [1],
             "cible maximale de regtest : règle satisfaite si le rang atteint le plancher, "
             "sinon rejet par le plancher (indépendant de la cible)"),
            (0x01800000, REJET, "cible négative : invalide"),
            (0xFFFFFFFF, REJET, "overflow du format compact"),
            (0x00000000, None, "observation : nBits nul, comportement non documenté pour cette fonction"),
        ):
            g.ajouter(f"A3-rang-{c['nom']}-nbits-{nbits:08x}",
                      "paramètre" if attendu is not None else "observation", "rang", "nul",
                      f"base={c['pub_base']}", "-", attendu, f"check_rank_penalty, nBits = 0x{nbits:08x} : {note}",
                      arg1=nbits)
        for rang in (0, 1, 64, 127, 128, 129, 255, 256, 1024, 65535):
            if rang == rang_original:
                continue
            ops = f";set:4:{rang & 0xFF:02x};set:5:{rang >> 8:02x}"
            sous_plancher = rang < 128
            g.ajouter(f"A3-rang-{c['nom']}-rang-{rang:05d}",
                      "paramètre" if sous_plancher else "observation", "rang", "nul",
                      f"base={c['pub_base']}{ops}", "-", [1] if sous_plancher else None,
                      f"Rang forcé à {rang} (original {rang_original})"
                      + (", sous le plancher documenté de 128" if sous_plancher else
                         " : observation, le hash_jackpot ne correspond plus à ce rang ; "
                         "teste les débordements du calcul de pénalité"),
                      arg1=nbits_bloc)


def lot_preuve(g: Generateur, certs: list[dict], hauteur: int, quart: int, quarts: int) -> None:
    c = next((x for x in certs if x["nom"] == f"b{hauteur}"), None)
    if c is None:
        sys.exit(f"certificat b{hauteur} introuvable")
    nom, fz = c["nom"], FUNCTION_ZK[c["version"]]
    pub_base = g.base(f"{nom}.pub", c["pub"])
    proof_base = g.base(f"{nom}.proof", c["proof"])
    entete = entete_texte(c["ffi"])
    n = len(c["proof"])
    debut = n * (quart - 1) // quarts
    fin = n * quart // quarts
    if quart == 1:
        g.ajouter(f"A0-temoin-{nom}", "témoin", fz, entete, f"base={pub_base}", f"base={proof_base}",
                  ACCEPTE, f"Certificat intact ({c['origine']}) : doit être accepté")
    for i in range(debut, fin):
        octet = c["proof"][i]
        for op, val in (("xor01", 0x01), ("xorff", 0xFF)):
            g.ajouter(f"A1-proof-{nom}-{op}-{i:05d}", "altération", fz, entete,
                      f"base={pub_base}", f"base={proof_base};xor:{i}:{val:02x}", REJET,
                      f"proof blob : octet {i} muté par {op}")
        if octet != 0x00:
            g.ajouter(f"A1-proof-{nom}-set00-{i:05d}", "altération", fz, entete,
                      f"base={pub_base}", f"base={proof_base};set:{i}:00", REJET,
                      f"proof blob : octet {i} forcé à 0x00")
    print(f"preuve de {nom} : {n} octets, quart {quart}/{quarts} = offsets [{debut}, {fin})")


def main() -> None:
    analyseur = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    analyseur.add_argument("pearl", type=pathlib.Path)
    analyseur.add_argument("blocs", type=pathlib.Path)
    analyseur.add_argument("travail", type=pathlib.Path)
    analyseur.add_argument("lot", choices=["rapide", "preuve"])
    analyseur.add_argument("--hauteur", type=int, default=100000)
    analyseur.add_argument("--quart", type=int, default=1)
    analyseur.add_argument("--quarts", type=int, default=4)
    args = analyseur.parse_args()
    args.travail.mkdir(parents=True, exist_ok=True)

    certs, fx = charger_certificats(args.pearl, args.blocs)
    g = Generateur(args.travail)
    if args.lot == "rapide":
        lot_rapide(g, certs, fx)
        g.ecrire("rapide")
    else:
        lot_preuve(g, certs, args.hauteur, args.quart, args.quarts)
        g.ecrire(f"preuve{args.hauteur}q{args.quart}")


if __name__ == "__main__":
    main()
