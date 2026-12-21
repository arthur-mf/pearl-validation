#!/usr/bin/env python3
"""Extrait les résultats fonctionnels des journaux d'une exécution.

Usage : resultats.py <répertoire des journaux> <job> <copie>
Écrit <répertoire>/resultats.json et affiche un résumé.

Sources lues :
- <étape>.log : sorties de cargo test (libtest) et de go test -v ;
- <étape>.code.json : code de retour et durée de chaque étape ;
- pytest.xml : rapport JUnit de pytest ;
- faits-<phase>.txt et empreintes-<phase>.txt : environnement et empreintes.
"""

import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
RUNNING = re.compile(r"^\s*Running (.+?) \((.+)\)\s*$")
BINAIRE = re.compile(r"-[0-9a-f]{16}(\.exe)?$")
DOCTESTS = re.compile(r"^\s*Doc-tests (\S+)\s*$")
TEST_LINE = re.compile(r"^test (.+?) \.\.\. (ok|FAILED|ignored(?:, .*)?)\s*$")
TEST_START = re.compile(r"^test (.+?) \.\.\. ?(.*)$")
STATUS_ONLY = re.compile(r"^(ok|FAILED|ignored(?:, .*)?)\s*$")
RESULT = re.compile(
    r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out"
)
GO_TEST = re.compile(r"^\s*--- (PASS|FAIL|SKIP): (\S+)")
GO_PKG = re.compile(r"^(ok|FAIL|---|\?)\s+(\S+)\s")
PYTEST_RESUME = re.compile(r"^=+ (.*?) in [0-9.]+s.*=+$")


def statut(brut: str) -> dict:
    if brut == "ok" or brut == "PASS":
        return {"statut": "reussi"}
    if brut in ("FAILED", "FAIL"):
        return {"statut": "echec"}
    if brut == "SKIP":
        return {"statut": "ignore"}
    motif = brut.split(", ", 1)[1] if ", " in brut else None
    return {"statut": "ignore", "motif": motif}


def lire_cargo(etape: str, lignes: list[str]) -> list[dict]:
    suites: list[dict] = []
    vus: dict = {}
    courante = None
    en_attente = None
    for ligne in lignes:
        m = RUNNING.match(ligne)
        d = DOCTESTS.match(ligne)
        if m or d:
            if m:
                binaire = BINAIRE.sub("", pathlib.PurePosixPath(m.group(2)).name)
                nom = f"{binaire}: {m.group(1)}"
            else:
                nom = f"Doc-tests {d.group(1)}"
            vus[nom] = vus.get(nom, 0) + 1
            if vus[nom] > 1:
                nom = f"{nom} #{vus[nom]}"
            courante = {"etape": etape, "suite": nom, "tests": {}, "resume": None}
            suites.append(courante)
            en_attente = None
            continue
        if courante is None:
            continue
        m = TEST_LINE.match(ligne)
        if m:
            courante["tests"][m.group(1)] = statut(m.group(2))
            en_attente = None
            continue
        m = TEST_START.match(ligne)
        if m and not RESULT.match(ligne):
            en_attente = m.group(1)
            continue
        m = STATUS_ONLY.match(ligne)
        if m and en_attente:
            courante["tests"][en_attente] = statut(m.group(1))
            en_attente = None
            continue
        m = RESULT.match(ligne)
        if m:
            courante["resume"] = {
                "resultat": m.group(1),
                "reussis": int(m.group(2)),
                "echecs": int(m.group(3)),
                "ignores": int(m.group(4)),
                "mesures": int(m.group(5)),
                "filtres": int(m.group(6)),
            }
    return suites


def lire_go(etape: str, lignes: list[str]) -> list[dict]:
    tests: dict = {}
    paquets: dict = {}
    for ligne in lignes:
        m = GO_TEST.match(ligne)
        if m:
            tests[m.group(2)] = statut(m.group(1))
            continue
        m = GO_PKG.match(ligne)
        if m and "/" in m.group(2):
            paquets[m.group(2)] = m.group(1)
    if not tests and not paquets:
        return []
    compte = {s: sum(1 for t in tests.values() if t["statut"] == s) for s in ("reussi", "echec", "ignore")}
    return [
        {
            "etape": etape,
            "suite": "go test " + " ".join(sorted(paquets)),
            "tests": tests,
            "resume": {
                "resultat": "ok" if paquets and all(v == "ok" for v in paquets.values()) else "FAILED",
                "reussis": compte["reussi"],
                "echecs": compte["echec"],
                "ignores": compte["ignore"],
            },
        }
    ]


def lire_pytest(chemin: pathlib.Path) -> list[dict]:
    racine = ET.parse(chemin).getroot()
    tests: dict = {}
    for cas in racine.iter("testcase"):
        nom = f"{cas.get('classname')}::{cas.get('name')}"
        if cas.find("failure") is not None or cas.find("error") is not None:
            tests[nom] = {"statut": "echec"}
        elif (saut := cas.find("skipped")) is not None:
            tests[nom] = {"statut": "ignore", "motif": saut.get("message")}
        else:
            tests[nom] = {"statut": "reussi"}
    compte = {s: sum(1 for t in tests.values() if t["statut"] == s) for s in ("reussi", "echec", "ignore")}
    return [
        {
            "etape": chemin.stem,
            "suite": "pytest py-pearl-mining/tests",
            "tests": tests,
            "resume": {
                "resultat": "ok" if compte["echec"] == 0 else "FAILED",
                "reussis": compte["reussi"],
                "echecs": compte["echec"],
                "ignores": compte["ignore"],
            },
        }
    ]


def lire_resume_pytest(etape: str, lignes: list[str]) -> list[dict]:
    """Résumé seul, pour un journal pytest sans rapport JUnit (journaux officiels)."""
    for ligne in reversed(lignes):
        m = PYTEST_RESUME.match(ligne.strip())
        if m:
            compte = {k: 0 for k in ("passed", "failed", "skipped", "error")}
            for n, k in re.findall(r"(\d+) (passed|failed|skipped|errors?)", m.group(1)):
                compte["error" if k.startswith("error") else k] += int(n)
            return [
                {
                    "etape": "pytest",
                    "suite": "pytest py-pearl-mining/tests",
                    "tests": {},
                    "resume": {
                        "resultat": "ok" if compte["failed"] + compte["error"] == 0 else "FAILED",
                        "reussis": compte["passed"],
                        "echecs": compte["failed"] + compte["error"],
                        "ignores": compte["skipped"],
                    },
                }
            ]
    return []


def lire_cles(chemin: pathlib.Path) -> dict:
    if not chemin.exists():
        return {}
    cles = {}
    for ligne in chemin.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in ligne:
            cle, valeur = ligne.split("=", 1)
            cles[cle.strip()] = valeur.strip()
    return cles


def lire_empreintes(chemin: pathlib.Path) -> dict:
    if not chemin.exists():
        return {}
    empreintes = {}
    for ligne in chemin.read_text(encoding="utf-8", errors="replace").splitlines():
        parties = ligne.split(maxsplit=1)
        if len(parties) == 2 and re.fullmatch(r"[0-9a-f]{64}", parties[0]):
            empreintes[parties[1].lstrip("*").removeprefix("./")] = parties[0]
    return empreintes


def main() -> None:
    dossier = pathlib.Path(sys.argv[1])
    job, copie = sys.argv[2], sys.argv[3]

    etapes = []
    for f in sorted(dossier.glob("*.code.json")):
        etapes.append(json.loads(f.read_text(encoding="utf-8")))

    suites: list[dict] = []
    rapports_junit = sorted(dossier.glob("*.xml"))
    for log in sorted(dossier.glob("*.log")):
        lignes = [ANSI.sub("", l).rstrip("\r") for l in log.read_text(encoding="utf-8", errors="replace").splitlines()]
        if any(GO_TEST.match(l) for l in lignes):
            suites += lire_go(log.stem, lignes)
            continue
        trouvees = lire_cargo(log.stem, lignes)
        if not trouvees and not rapports_junit:
            trouvees = lire_resume_pytest(log.stem, lignes)
        suites += trouvees
    for xml in rapports_junit:
        suites += lire_pytest(xml)

    resultat = {
        "job": job,
        "copie": copie,
        "etapes": etapes,
        "suites": suites,
        "faits": {"avant": lire_cles(dossier / "faits-avant.txt"), "apres": lire_cles(dossier / "faits-apres.txt")},
        "empreintes": {
            "avant": lire_empreintes(dossier / "empreintes-avant.txt"),
            "apres": lire_empreintes(dossier / "empreintes-apres.txt"),
        },
    }
    (dossier / "resultats.json").write_text(json.dumps(resultat, indent=1, ensure_ascii=False), encoding="utf-8")

    print(f"{job} copie {copie}")
    for e in etapes:
        print(f"  étape {e['etape']}: code {e['code']}, {e['duree_s']} s")
    for s in suites:
        r = s["resume"] or {}
        print(
            f"  {s['etape']} · {s['suite']}: {r.get('reussis', '?')} réussis, "
            f"{r.get('echecs', '?')} échecs, {r.get('ignores', '?')} ignorés ({len(s['tests'])} lignes lues)"
        )


if __name__ == "__main__":
    main()
