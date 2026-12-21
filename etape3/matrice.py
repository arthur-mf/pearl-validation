#!/usr/bin/env python3
"""Matrice de conformité de l'étape 3.

Usage :
  matrice.py config <C1|C2> <travail> <journaux>
      Confronte observe.tsv (harnais C) et les journaux des tests officiels aux attendus de
      attendus.json et graines.json. Écrit <journaux>/matrice-<config>.json et .md.
  matrice.py synthese <sortie> <matrice-C1.json> <matrice-C2.json> ...
      Réunit les configurations dans <sortie>/matrice.md et <sortie>/matrice.json.

Statuts du plan : Conforme, Écart, Indéterminé, Non exécuté. Un test ignoré ou absent compte
comme « Non exécuté », jamais comme une réussite.
"""

import json
import pathlib
import re
import sys

CONFORME, ECART, INDETERMINE, NON_EXECUTE = "Conforme", "Écart", "Indéterminé", "Non exécuté"
ORDRE = [ECART, NON_EXECUTE, INDETERMINE, CONFORME]  # priorité pour le statut d'une ligne
CONFIGURATIONS = {
    "C1": "Linux x86_64, RUSTFLAGS de la CI officielle",
    "C2": "Linux x86_64, cargo build --release sans RUSTFLAGS (production)",
    "C3": "Windows x86_64, x86_64-pc-windows-gnu",
    "C4": "Windows x86_64, x86_64-pc-windows-msvc (non officielle)",
}
TEST_LIBTEST = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)\b")


def libelle_codes(codes):
    if codes is None:
        return "aucune référence"
    noms = {0: "0 (acceptée)", 1: "1 (rejetée)", 2: "2 (entrée invalide ou erreur)"}
    if codes == [1, 2]:
        return "rejet, code 1 ou 2"
    return " ou ".join(noms.get(c, str(c)) for c in codes)


def lire_observations(chemin: pathlib.Path) -> dict:
    obs = {}
    if not chemin.exists():
        return obs
    lignes = chemin.read_text(encoding="utf-8").splitlines()
    for ligne in lignes[1:]:
        id_, code, duree, message = (ligne.split("\t") + ["", "", "", ""])[:4]
        obs[id_] = {"code": int(code), "duree_ms": float(duree), "message": message}
    return obs


def lire_tests(journaux: pathlib.Path) -> dict:
    """Statut libtest de chaque test, d'après les journaux 07-* et 08-* des tests officiels."""
    resultats = {}
    for f in sorted(journaux.glob("0[78]-*.log")):
        for ligne in f.read_text(encoding="utf-8", errors="replace").splitlines():
            m = TEST_LIBTEST.match(ligne.strip())
            if m:
                resultats[m.group(1)] = {"statut": m.group(2), "journal": f.name}
    return resultats


def statut_ligne(statuts):
    for s in ORDRE:
        if s in statuts:
            return s
    return NON_EXECUTE


def config(nom: str, travail: pathlib.Path, journaux: pathlib.Path) -> None:
    ref = json.loads((travail / "attendus.json").read_text(encoding="utf-8"))
    graines_f = travail / "graines.json"
    graines = json.loads(graines_f.read_text(encoding="utf-8")) if graines_f.exists() else {}
    obs = lire_observations(travail / "observe.tsv")
    tests = lire_tests(journaux)

    elements = []  # cas du harnais et tests officiels, chacun avec son statut
    for c in ref["cas"]:
        o = obs.get(c["id"])
        if c["attendu"] is None:
            statut = INDETERMINE
        elif o is None:
            statut = NON_EXECUTE
        else:
            statut = CONFORME if o["code"] in c["attendu"] else ECART
        elements.append(
            {
                "id": c["id"],
                "exigence": c["exigence"],
                "nature": "cas",
                "description": c["description"],
                "cas_officiel": c["cas_officiel"],
                "attendu": libelle_codes(c["attendu"]),
                "source_attendu": c["source_attendu"],
                "observe": None if o is None else o["code"],
                "message": None if o is None else o["message"],
                "duree_ms": None if o is None else o["duree_ms"],
                "statut": statut,
                "journal": "observe.tsv, 06-harnais.log",
            }
        )
    for exigence, test, vecteurs in ref["tests"]:
        t = tests.get(test)
        observe = t["statut"] if t else "absent"
        journal = t["journal"] if t else "—"
        if not vecteurs:
            statut = {"ok": CONFORME, "FAILED": ECART}.get(observe, NON_EXECUTE)
            elements.append(
                {
                    "id": test,
                    "exigence": exigence,
                    "nature": "test officiel",
                    "description": f"Test officiel {test}",
                    "cas_officiel": test,
                    "attendu": "réussite (assertions publiées du test)",
                    "source_attendu": "Assertions du test officiel",
                    "observe": observe,
                    "message": None,
                    "duree_ms": None,
                    "statut": statut,
                    "journal": journal,
                }
            )
            continue
        for v in vecteurs:
            g = graines.get(v)
            if v in ref["vecteurs_ambigus"]:
                statut, source = INDETERMINE, ref["vecteurs_ambigus"][v]
            elif g is None:
                statut, source = NON_EXECUTE, "graines.py non exécuté"
            elif observe == "FAILED" or (observe == "ok" and not g["egal"]):
                statut, source = ECART, "Recalcul indépendant (graines.py) depuis le guide V3"
            elif observe == "ok":
                statut, source = CONFORME, "Recalcul indépendant (graines.py) depuis le guide V3"
            else:
                statut, source = NON_EXECUTE, "Recalcul indépendant (graines.py) depuis le guide V3"
            elements.append(
                {
                    "id": f"{test} [{v}]",
                    "exigence": exigence,
                    "nature": "vecteur",
                    "description": f"Vecteur épinglé {v}",
                    "cas_officiel": f"seed.rs, {v}",
                    "attendu": f"{g['recalcule'][:16]}… (recalcul {'égal' if g['egal'] else 'différent'} à la "
                    f"valeur publiée)" if g else "—",
                    "source_attendu": source,
                    "observe": observe,
                    "message": None,
                    "duree_ms": None,
                    "statut": statut,
                    "journal": f"{journal}, graines.json",
                }
            )

    lignes = []
    for e in ref["exigences"]:
        elems = [x for x in elements if x["exigence"] == e["id"]]
        if e.get("non_execute"):
            statut = NON_EXECUTE
        elif e.get("sans_cas"):
            statut = INDETERMINE
        else:
            statut = statut_ligne({x["statut"] for x in elems}) if elems else NON_EXECUTE
        compte = {s: sum(1 for x in elems if x["statut"] == s) for s in ORDRE}
        lignes.append({**e, "configuration": nom, "statut": statut, "compte": compte, "elements": len(elems)})

    resultat = {"configuration": nom, "description": CONFIGURATIONS[nom], "lignes": lignes, "elements": elements}
    (journaux / f"matrice-{nom}.json").write_text(json.dumps(resultat, indent=1, ensure_ascii=False) + "\n",
                                                  encoding="utf-8")
    md = rendu([resultat])
    (journaux / f"matrice-{nom}.md").write_text(md, encoding="utf-8")
    print(md)


def resume_compte(compte: dict) -> str:
    return ", ".join(f"{n} {s.lower()}" for s, n in compte.items() if n)


def references(elements: list[dict]) -> str:
    blocs = sorted({int(h) for x in elements for h in re.findall(r"Bloc (\d+)", x["cas_officiel"])})
    fixtures = sorted({f for x in elements for f in re.findall(r"([\w]+\.bin)", x["cas_officiel"])})
    tests = sorted({x["cas_officiel"] for x in elements if x["nature"] == "test officiel"})
    parties = []
    if blocs:
        parties.append("blocs " + ", ".join(f"{h:,}".replace(",", " ") for h in blocs))
    if fixtures:
        parties.append(", ".join(fixtures))
    if tests:
        parties.append(", ".join(tests))
    if any(x["nature"] == "vecteur" for x in elements):
        parties.append("vecteurs épinglés de seed.rs")
    return " ; ".join(parties) or "—"


def rendu(resultats: list[dict]) -> str:
    out = []
    configs = [r["configuration"] for r in resultats]
    out.append(f"## Matrice de conformité ({', '.join(configs)})\n")
    out.append("| Exigence et source | Cas officiel | Configuration | Attendu | Observé | Statut | Journal |")
    out.append("|---|---|---|---|---|---|---|")
    ids = [e["id"] for e in resultats[0]["lignes"]]
    for id_ in ids:
        for r in resultats:
            ligne = next(x for x in r["lignes"] if x["id"] == id_)
            elems = [x for x in r["elements"] if x["exigence"] == id_]
            if ligne.get("non_execute") or ligne.get("sans_cas"):
                attendu, observe, journal = "—", ligne.get("non_execute") or ligne["sans_cas"], "—"
            else:
                attendus = sorted({x["attendu"] for x in elems if x["nature"] == "cas"})
                attendu = "; ".join(attendus) if attendus else "réussite des tests officiels"
                observe = resume_compte(ligne["compte"]) + f" sur {ligne['elements']}"
                journal = f"journaux-etape3-{r['configuration']}"
            out.append(
                f"| **{id_}** {ligne['titre']}. *Source : {ligne['source']}* | {references(elems)} | "
                f"{r['configuration']} | {attendu} | {observe} | {ligne['statut']} | {journal} |"
            )
    out.append("")
    out.append("### Effectifs par statut\n")
    out.append("| Configuration | Exigences | " + " | ".join(ORDRE[::-1]) + " | Cas et tests | "
               + " | ".join(ORDRE[::-1]) + " |")
    out.append("|---|---|" + "---|" * 4 + "---|" + "---|" * 4)
    for r in resultats:
        ce = {s: sum(1 for l in r["lignes"] if l["statut"] == s) for s in ORDRE}
        cc = {s: sum(1 for x in r["elements"] if x["statut"] == s) for s in ORDRE}
        out.append(
            f"| {r['configuration']} | {len(r['lignes'])} | " + " | ".join(str(ce[s]) for s in ORDRE[::-1])
            + f" | {len(r['elements'])} | " + " | ".join(str(cc[s]) for s in ORDRE[::-1]) + " |"
        )
    out.append("")
    out.append("### Détail des cas\n")
    tete = "| Id | Exigence | Description | Attendu | " + " | ".join(f"Observé {c}" for c in configs) + " | " + \
        " | ".join(f"Statut {c}" for c in configs) + f" | Message ({configs[0]}) |"
    out.append(tete)
    out.append("|---" * (5 + 2 * len(configs)) + "|")
    for x in resultats[0]["elements"]:
        autres = [next((y for y in r["elements"] if y["id"] == x["id"]), None) for r in resultats]
        obs = " | ".join("—" if a is None or a["observe"] is None else str(a["observe"]) for a in autres)
        sts = " | ".join("—" if a is None else a["statut"] for a in autres)
        message = (x["message"] or "").replace("|", "\\|")
        out.append(f"| {x['id']} | {x['exigence']} | {x['description']} | {x['attendu']} | {obs} | {sts} | {message} |")
    if len(resultats) > 1:
        out.append("")
        out.append("### Décisions différentes entre configurations\n")
        diff = []
        for x in resultats[0]["elements"]:
            valeurs = [next((y["observe"] for y in r["elements"] if y["id"] == x["id"]), None) for r in resultats]
            if len(set(map(str, valeurs))) > 1:
                diff.append(f"- {x['id']} : " + ", ".join(f"{c} = {v}" for c, v in zip(configs, valeurs)))
        out.extend(diff or ["Aucune : chaque cas et chaque test donne le même résultat dans toutes les configurations."])
    return "\n".join(out) + "\n"


def synthese(sortie: pathlib.Path, fichiers: list[str]) -> None:
    resultats = [json.loads(pathlib.Path(f).read_text(encoding="utf-8")) for f in fichiers]
    resultats.sort(key=lambda r: r["configuration"])
    sortie.mkdir(parents=True, exist_ok=True)
    md = rendu(resultats)
    md += "\n### Configurations non exécutées à l'étape 3\n\n"
    for c in ("C3", "C4"):
        md += f"- {c} ({CONFIGURATIONS[c]}) : Non exécuté pour toutes les exigences, prévu à l'étape 4.\n"
    (sortie / "matrice.md").write_text(md, encoding="utf-8")
    (sortie / "matrice.json").write_text(json.dumps(resultats, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(md)


def main() -> None:
    if sys.argv[1] == "config":
        config(sys.argv[2], pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]))
    elif sys.argv[1] == "synthese":
        synthese(pathlib.Path(sys.argv[2]), sys.argv[3:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
