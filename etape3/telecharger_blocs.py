#!/usr/bin/env python3
"""Récupère les blocs bruts des points de contrôle du mainnet auprès d'un Blockbook public.

Usage :
  telecharger_blocs.py <params.go> <sortie> [--json <répertoire>]

Sans --json, interroge https://blockbook.pearlnetwork.net (adresse citée dans le dépôt officiel)
pour chaque hauteur des points de contrôle de MainNetParams. Avec --json, relit des réponses
{"hex": ...} déjà téléchargées sous le nom <hauteur>.json.
Écrit <sortie>/<hauteur>.bin et <sortie>/provenance.json.

L'explorateur n'est pas une source de confiance : corpus.py authentifie chaque bloc en
recalculant son identifiant et en le comparant au point de contrôle publié.
"""

import datetime
import hashlib
import json
import pathlib
import re
import sys
import time
import urllib.request

BLOCKBOOK = "https://blockbook.pearlnetwork.net"


def hauteurs(params_go: str) -> list[int]:
    debut = params_go.index("var MainNetParams")
    fin = params_go.index("var ", debut + 10)
    return [int(h) for h in re.findall(r'\{(\d+), newHashFromStr\("[0-9a-f]{64}"\)\}', params_go[debut:fin])]


def main() -> None:
    params = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
    sortie = pathlib.Path(sys.argv[2])
    source_json = pathlib.Path(sys.argv[sys.argv.index("--json") + 1]) if "--json" in sys.argv else None
    sortie.mkdir(parents=True, exist_ok=True)
    provenance = {"source": f"{BLOCKBOOK}/api/v2/rawblock/<hauteur>", "blocs": {}}
    for h in hauteurs(params):
        if source_json:
            f = source_json / f"{h}.json"
            texte = f.read_text(encoding="utf-8")
            date = datetime.datetime.fromtimestamp(f.stat().st_mtime, datetime.UTC).isoformat(timespec="seconds")
        else:
            with urllib.request.urlopen(f"{BLOCKBOOK}/api/v2/rawblock/{h}", timeout=120) as r:
                texte = r.read().decode("utf-8")
            date = datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")
            time.sleep(1)
        brut = bytes.fromhex(json.loads(texte)["hex"])
        (sortie / f"{h}.bin").write_bytes(brut)
        provenance["blocs"][str(h)] = {
            "recupere_le": date,
            "octets": len(brut),
            "sha256": hashlib.sha256(brut).hexdigest(),
        }
        print(f"{h}: {len(brut)} octets")
    (sortie / "provenance.json").write_text(json.dumps(provenance, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
