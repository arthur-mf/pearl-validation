#!/usr/bin/env python3
"""Compare les résultats fonctionnels des copies A et B de chaque job.

Usage : comparer.py <resultats.json> [<resultats.json> ...]
Affiche un rapport Markdown et écrit comparaison.json dans le répertoire courant.
Les durées et les dates sont exclues de la comparaison.
"""

import json
import pathlib
import sys
from collections import defaultdict

FAITS_COMPARES = ("image", "os", "nproc", "rustc_zk_pow", "cargo_zk_pow", "pearl_head")


def cle_suite(s: dict) -> str:
    return f"{s['etape']} · {s['suite']}"


def comparer_job(job: str, copies: dict, paire: tuple = ("a", "b")) -> dict:
    a, b = copies.get(paire[0]), copies.get(paire[1])
    if not a or not b:
        return {"job": job, "verdict": "incomplet", "manque": [c for c in paire if c not in copies]}

    ecarts = []

    for phase in ("avant", "apres"):
        for cle in FAITS_COMPARES + ("git_status_lignes", "verrous_modifies"):
            va, vb = a["faits"][phase].get(cle), b["faits"][phase].get(cle)
            if va != vb:
                ecarts.append({"type": "fait", "phase": phase, "cle": cle, "a": va, "b": vb})

    codes_a = {e["etape"]: e["code"] for e in a["etapes"]}
    codes_b = {e["etape"]: e["code"] for e in b["etapes"]}
    for etape in sorted(set(codes_a) | set(codes_b)):
        if codes_a.get(etape) != codes_b.get(etape):
            ecarts.append({"type": "code", "etape": etape, "a": codes_a.get(etape), "b": codes_b.get(etape)})

    suites_a = {cle_suite(s): s for s in a["suites"]}
    suites_b = {cle_suite(s): s for s in b["suites"]}
    for nom in sorted(set(suites_a) | set(suites_b)):
        sa, sb = suites_a.get(nom), suites_b.get(nom)
        if not sa or not sb:
            ecarts.append({"type": "suite absente", "suite": nom, "a": bool(sa), "b": bool(sb)})
            continue
        ra = {k: v for k, v in (sa["resume"] or {}).items()}
        rb = {k: v for k, v in (sb["resume"] or {}).items()}
        if ra != rb:
            ecarts.append({"type": "resume", "suite": nom, "a": ra, "b": rb})
        for test in sorted(set(sa["tests"]) | set(sb["tests"])):
            ta, tb = sa["tests"].get(test), sb["tests"].get(test)
            if (ta or {}).get("statut") != (tb or {}).get("statut"):
                ecarts.append({"type": "test", "suite": nom, "test": test, "a": ta, "b": tb})

    emp_a, emp_b = a["empreintes"]["apres"], b["empreintes"]["apres"]
    empreintes = {}
    for fichier in sorted(set(emp_a) | set(emp_b)):
        identique = emp_a.get(fichier) == emp_b.get(fichier)
        empreintes[fichier] = {"identique": identique, "a": emp_a.get(fichier), "b": emp_b.get(fichier)}

    totaux = {}
    for copie, r in ((paire[0], a), (paire[1], b)):
        t = {"reussis": 0, "echecs": 0, "ignores": 0}
        for s in r["suites"]:
            for k in t:
                t[k] += (s["resume"] or {}).get(k, 0)
        t["etapes_en_echec"] = [e["etape"] for e in r["etapes"] if e["code"] != 0]
        totaux[copie] = t

    return {
        "job": job,
        "paire": list(paire),
        "verdict": "identique" if not ecarts else "ecarts",
        "totaux": totaux,
        "ecarts": ecarts,
        "empreintes": empreintes,
        "faits": {paire[0]: a["faits"]["apres"], paire[1]: b["faits"]["apres"]},
    }


def main() -> None:
    args = sys.argv[1:]
    paire = ("a", "b")
    if args and args[0].startswith("--paire="):
        paire = tuple(args.pop(0).split("=", 1)[1].split(","))
    par_job: dict = defaultdict(dict)
    for chemin in args:
        r = json.loads(pathlib.Path(chemin).read_text(encoding="utf-8"))
        par_job[r["job"]][r["copie"]] = r

    rapport = [comparer_job(job, copies, paire) for job, copies in sorted(par_job.items())]
    pathlib.Path("comparaison.json").write_text(json.dumps(rapport, indent=1, ensure_ascii=False), encoding="utf-8")

    x, y = paire
    print(f"# Comparaison des copies {x} et {y}\n")
    print(f"| Job | Verdict | {x} : réussis / échecs / ignorés | {y} : réussis / échecs / ignorés | Étapes en échec ({x} ; {y}) |")
    print("|---|---|---|---|---|")
    for j in rapport:
        if j["verdict"] == "incomplet":
            print(f"| {j['job']} | incomplet, copie manquante : {', '.join(j['manque'])} | | | |")
            continue
        ta, tb = j["totaux"][x], j["totaux"][y]
        print(
            f"| {j['job']} | {j['verdict']} | {ta['reussis']} / {ta['echecs']} / {ta['ignores']} | "
            f"{tb['reussis']} / {tb['echecs']} / {tb['ignores']} | "
            f"{', '.join(ta['etapes_en_echec']) or 'aucune'} ; {', '.join(tb['etapes_en_echec']) or 'aucune'} |"
        )
    for j in rapport:
        if j["verdict"] == "incomplet":
            continue
        print(f"\n## {j['job']}\n")
        f = j["faits"][x]
        print(f"Toolchain : `{f.get('rustc_zk_pow')}` · image `{f.get('image')}` · révision `{f.get('pearl_head')}`\n")
        if j["empreintes"]:
            print("| Fichier | Empreintes A et B |")
            print("|---|---|")
            for fichier, e in j["empreintes"].items():
                etat = "identiques" if e["identique"] else f"différentes : {str(e['a'])[:12]} / {str(e['b'])[:12]}"
                print(f"| `{fichier}` | {etat} |")
        if j["ecarts"]:
            print("\nÉcarts :\n")
            for e in j["ecarts"][:50]:
                print(f"- {json.dumps(e, ensure_ascii=False)}")
            if len(j["ecarts"]) > 50:
                print(f"- … {len(j['ecarts']) - 50} autres écarts dans comparaison.json")
        else:
            print("\nAucun écart fonctionnel entre les deux copies.")


if __name__ == "__main__":
    main()
