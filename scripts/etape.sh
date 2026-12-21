#!/usr/bin/env bash
# Exécute une commande dans un répertoire, journalise sa sortie et son code de retour.
# Usage : etape.sh <nom> <répertoire> <commande> [arguments...]
# Écrit $LOGS/<nom>.log et $LOGS/<nom>.code.json, puis renvoie le code de la commande.
set -u

nom=$1
dir=$2
shift 2
logs=${LOGS:?LOGS non défini}
mkdir -p "$logs"
log="$logs/$nom.log"

debut=$(date -u +%s)
{
  echo "# étape : $nom"
  echo "# répertoire : $dir"
  echo "# commande : $*"
  echo "# RUSTFLAGS : ${RUSTFLAGS-(non défini)}"
  echo "# début : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$log"

( cd "$dir" && "$@" ) 2>&1 | tee -a "$log"
code=${PIPESTATUS[0]}

fin=$(date -u +%s)
echo "# fin : $(date -u +%Y-%m-%dT%H:%M:%SZ) · durée $((fin - debut)) s · code $code" >> "$log"
printf '{"etape": "%s", "code": %d, "duree_s": %d}\n' "$nom" "$code" "$((fin - debut))" > "$logs/$nom.code.json"
exit "$code"
