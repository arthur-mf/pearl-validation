#!/usr/bin/env python3
"""Verdict de la campagne A : confronte les observations du harnais aux attendus fixés par
egenerer_cas.py, sans exécuter le vérificateur.

Usage :
  verdict.py cas <attendus.json> <observe.tsv> <rapport.md> <rapport.json>
  verdict.py synthese <dossier_des_artefacts> <rapport.md>

Catégories de résultat :
  conforme               code observé dans l'attendu
  ACCEPTATION INATTENDUE code 0 alors que l'acceptation n'était pas attendue (alerte critique)
  CRASH                  processus tué par un signal pendant le cas (alerte critique)
  CODE HORS CONTRAT      code en dehors de {0, 1, 2} (alerte critique)
  ERREUR HARNAIS         erreur de la chaîne de test elle-même, à corriger (alerte critique)
  ÉCART DE CODE          code dans {0, 1, 2} mais différent de l'attendu (rapporté, sans échec)
  PANIC INTERCEPTÉ       message évoquant un panic Rust attrapé par le FFI (rapporté, sans échec)
  NON EXÉCUTÉ            cas absent des observations (alerte critique)
  observation            attendu null : rapporté sans verdict

Le code de sortie vaut 1 si au moins une alerte critique est présente, 0 sinon.
Seule la bibliothèque standard est utilisée.
"""

import json
import pathlib
import sys

# Tout panic intercepté par le catch_unwind du FFI est écrit dans error_msg_out avec un préfixe
# contenant « panic: » : « panic: … » (verify_plain_proof_ffi, v2/plain.rs), « Internal panic: … »
# (verify.rs, v1.rs), « V4 mining panic: … » (v4/mine.rs). Ce marqueur est exact : les rejets
# propres (« rejected: routing entry … out of range … ») ne le contiennent pas. Un panic non
# intercepté tuerait le processus fils et serait détecté comme CRASH par le harnais, pas ici.
MARQUEURS_PANIC = ("panic:",)

# « PANIC INTERCEPTÉ » fait échouer le verdict (alerte de robustesse : une entrée non trusted ne
# doit pas atteindre un panic, même intercepté par le catch_unwind du FFI) ; sa sévérité reste
# moindre qu'une acceptation invalide ou qu'un crash, et le rapport le liste à part.
CRITIQUES = ("ACCEPTATION INATTENDUE", "CRASH", "TIMEOUT", "CODE HORS CONTRAT", "ERREUR HARNAIS",
             "NON EXÉCUTÉ", "PANIC INTERCEPTÉ")


def est_panic(message: str) -> bool:
    m = message.lower()
    return any(marqueur in m for marqueur in MARQUEURS_PANIC)


def analyser_cas(attendus: dict, observations: dict) -> dict:
    resultats = {}
    for id_, cas in attendus.items():
        attendu = cas["attendu"]
        obs = observations.get(id_)
        if obs is None:
            resultats[id_] = {"categorie": cas["categorie"], "statut": "NON EXÉCUTÉ",
                              "attendu": attendu, "observé": None, "message": "",
                              "description": cas["description"]}
            continue
        code, message = obs["code"], obs["message"]
        entree = {"categorie": cas["categorie"], "attendu": attendu, "observé": code,
                  "message": message, "description": cas["description"]}
        if code == "CRASH":
            entree["statut"] = "CRASH"
        elif code == "TIMEOUT":
            entree["statut"] = "TIMEOUT"
        elif code == "ERREUR":
            entree["statut"] = "ERREUR HARNAIS"
        elif attendu is None:
            entree["statut"] = "observation"
        else:
            try:
                code_int = int(code)
            except ValueError:
                entree["statut"] = "CODE HORS CONTRAT"
            else:
                if code_int not in (0, 1, 2):
                    entree["statut"] = "CODE HORS CONTRAT"
                elif code_int == 0 and 0 not in attendu:
                    entree["statut"] = "ACCEPTATION INATTENDUE"
                elif code_int in attendu:
                    entree["statut"] = "PANIC INTERCEPTÉ" if est_panic(message) else "conforme"
                else:
                    entree["statut"] = "ÉCART DE CODE"
        if entree["statut"] == "conforme" and est_panic(message):
            entree["statut"] = "PANIC INTERCEPTÉ"
        resultats[id_] = entree
    return resultats


def lire_observations(chemin: pathlib.Path) -> dict:
    observations = {}
    lignes = chemin.read_text(encoding="utf-8").splitlines()
    for ligne in lignes[1:]:
        if not ligne:
            continue
        morceaux = ligne.split("\t", 3)
        if len(morceaux) != 4:
            continue
        id_, code, _duree, message = morceaux
        observations[id_] = {"code": code, "message": message}
    return observations


def commande_cas(args: list[str]) -> int:
    attendus_path, observe_path, md_path, json_path = (pathlib.Path(a) for a in args)
    attendus = json.loads(attendus_path.read_text(encoding="utf-8"))["cas"]
    observations = lire_observations(observe_path) if observe_path.exists() else {}
    resultats = analyser_cas(attendus, observations)

    comptes: dict[str, int] = {}
    for r in resultats.values():
        comptes[r["statut"]] = comptes.get(r["statut"], 0) + 1
    alertes = {id_: r for id_, r in resultats.items() if r["statut"] in CRITIQUES}
    paniques = {id_: r for id_, r in resultats.items() if r["statut"] == "PANIC INTERCEPTÉ"}
    ecarts = {id_: r for id_, r in resultats.items() if r["statut"] == "ÉCART DE CODE"}
    observations_libres = {id_: r for id_, r in resultats.items() if r["statut"] == "observation"}

    lignes = [
        f"# Verdict de campagne — {json_path.stem}",
        "",
        f"Cas : {len(resultats)}. " + ", ".join(f"{k} : {v}" for k, v in sorted(comptes.items())),
        "",
    ]
    if alertes:
        lignes += [f"## Alertes critiques ({len(alertes)})", "",
                   "| Id | Statut | Attendu | Observé | Message | Description |",
                   "|---|---|---|---|---|---|"]
        for id_, r in alertes.items():
            lignes.append(f"| {id_} | {r['statut']} | {r['attendu']} | {r['observé']} | "
                          f"{r['message'][:120]} | {r['description'][:120]} |")
        lignes.append("")
    if paniques:
        lignes += [f"## Panics interceptés par le FFI ({len(paniques)})", "",
                   "| Id | Code | Message |", "|---|---|---|"]
        for id_, r in paniques.items():
            lignes.append(f"| {id_} | {r['observé']} | {r['message'][:160]} |")
        lignes.append("")
    if ecarts:
        lignes += [f"## Écarts de code ({len(ecarts)})", "",
                   "| Id | Attendu | Observé | Message |", "|---|---|---|---|"]
        for id_, r in ecarts.items():
            lignes.append(f"| {id_} | {r['attendu']} | {r['observé']} | {r['message'][:120]} |")
        lignes.append("")
    if observations_libres:
        groupes: dict[tuple, int] = {}
        for r in observations_libres.values():
            groupes[(str(r["observé"]), r["message"][:80])] = groupes.get((str(r["observé"]), r["message"][:80]), 0) + 1
        lignes += [f"## Observations sans verdict ({len(observations_libres)})", "",
                   "| Code | Message (tronqué) | Nombre |", "|---|---|---|"]
        for (code, message), n in sorted(groupes.items(), key=lambda x: -x[1]):
            lignes.append(f"| {code} | {message} | {n} |")
        lignes.append("")
    if not alertes and not paniques and not ecarts:
        lignes += ["Aucune alerte, aucun panic intercepté, aucun écart de code.", ""]

    md_path.write_text("\n".join(lignes), encoding="utf-8")
    json_path.write_text(json.dumps({
        "comptes": comptes,
        "alertes": alertes,
        "paniques": list(paniques),
        "ecarts": list(ecarts),
    }, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(resultats)} cas : " + ", ".join(f"{k} {v}" for k, v in sorted(comptes.items())))
    return 1 if alertes else 0


def commande_synthese(args: list[str]) -> int:
    dossier, md_path = pathlib.Path(args[0]), pathlib.Path(args[1])
    rapports = sorted(dossier.glob("*/rapport.json"))
    if not rapports:
        print("aucun rapport trouvé", file=sys.stderr)
        return 1
    total_comptes: dict[str, int] = {}
    toutes_alertes = {}
    toutes_paniques = []
    lignes = ["# Synthèse de la campagne A", ""]
    for rapport in rapports:
        nom = rapport.parent.name
        data = json.loads(rapport.read_text(encoding="utf-8"))
        comptes = data["comptes"]
        for k, v in comptes.items():
            total_comptes[k] = total_comptes.get(k, 0) + v
        alertes = data["alertes"]
        for id_, r in alertes.items():
            toutes_alertes[f"{nom}/{id_}"] = r
        toutes_paniques += [f"{nom}/{id_}" for id_ in data["paniques"]]
        lignes.append(f"- **{nom}** : " + ", ".join(f"{k} {v}" for k, v in sorted(comptes.items())))
    lignes += ["", f"## Total : " + ", ".join(f"{k} {v}" for k, v in sorted(total_comptes.items())), ""]
    if toutes_alertes:
        lignes += [f"## Alertes critiques ({len(toutes_alertes)})", "",
                   "| Cas | Statut | Attendu | Observé | Message |", "|---|---|---|---|---|"]
        for id_, r in toutes_alertes.items():
            lignes.append(f"| {id_} | {r['statut']} | {r['attendu']} | {r['observé']} | "
                          f"{r['message'][:120]} |")
        lignes.append("")
    if toutes_paniques:
        lignes += [f"## Panics interceptés ({len(toutes_paniques)})", ""]
        lignes += [f"- {p}" for p in toutes_paniques[:200]]
        lignes.append("")
    if not toutes_alertes:
        lignes += ["Aucune alerte critique sur l'ensemble des lots.", ""]
    md_path.write_text("\n".join(lignes), encoding="utf-8")
    print(f"Synthèse : {len(rapports)} rapports, {len(toutes_alertes)} alertes critiques, "
          f"{len(toutes_paniques)} panics interceptés")
    return 1 if toutes_alertes else 0


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] not in ("cas", "synthese"):
        sys.exit(__doc__)
    if sys.argv[1] == "cas" and len(sys.argv) == 6:
        sys.exit(commande_cas(sys.argv[2:6]))
    if sys.argv[1] == "synthese" and len(sys.argv) == 4:
        sys.exit(commande_synthese(sys.argv[2:4]))
    sys.exit(__doc__)


if __name__ == "__main__":
    main()
