#!/usr/bin/env bash
# Relève l'environnement, l'état git de Pearl et les empreintes des fichiers sensibles.
# Usage : environnement.sh <phase> <répertoire pearl>
# Écrit $LOGS/environnement-<phase>.txt, $LOGS/faits-<phase>.txt et $LOGS/empreintes-<phase>.txt.
set -u

phase=$1
pearl=$(cd "$2" && pwd)
logs=${LOGS:?LOGS non défini}
mkdir -p "$logs"
env_txt="$logs/environnement-$phase.txt"
faits="$logs/faits-$phase.txt"
empreintes="$logs/empreintes-$phase.txt"

section() { echo; echo "== $1"; }

{
  section "date"; date -u +%Y-%m-%dT%H:%M:%SZ
  section "exécution"
  echo "run_id=${GITHUB_RUN_ID-} attempt=${GITHUB_RUN_ATTEMPT-} job=${GITHUB_JOB-} workflow_sha=${GITHUB_SHA-}"
  section "image"
  echo "ImageOS=${ImageOS-} ImageVersion=${ImageVersion-}"
  uname -a
  grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
  section "matériel"
  echo "nproc=$(nproc)"
  free -b
  df -B1 --output=source,size,avail "$pearl"
  section "outils"
  rustup --version 2>&1
  rustup show 2>&1
  rustc -Vv
  cargo -Vv
  echo "-- résolution dans zk-pow (rust-toolchain.toml)"
  (cd "$pearl/zk-pow" && rustc -V && cargo -V)
  command -v go >/dev/null && go version
  command -v uv >/dev/null && uv --version
  python3 --version
  gcc --version | head -1
  section "variables"
  env | grep -E '^(RUSTFLAGS|CARGO_|RUSTUP_|CGO_|GORACE|GOFLAGS)' | sort
  section "révision"
  git -C "$pearl" rev-parse HEAD
  git -C "$pearl" submodule status 2>&1
  section "état git (fichiers suivis modifiés ou non suivis, hors .gitignore)"
  git -C "$pearl" status --porcelain
  section "diff des fichiers de verrouillage"
  git -C "$pearl" diff --stat -- '*Cargo.lock' 'uv.lock' 'go.sum'
} > "$env_txt" 2>&1

{
  echo "phase=$phase"
  echo "image=${ImageOS-} ${ImageVersion-}"
  echo "os=$(grep -E '^PRETTY_NAME=' /etc/os-release | cut -d= -f2 | tr -d '"')"
  echo "nproc=$(nproc)"
  echo "memoire_octets=$(free -b | awk '/^Mem:/ {print $2}')"
  echo "rustc_zk_pow=$(cd "$pearl/zk-pow" && rustc -V)"
  echo "cargo_zk_pow=$(cd "$pearl/zk-pow" && cargo -V)"
  echo "pearl_head=$(git -C "$pearl" rev-parse HEAD)"
  echo "git_status_lignes=$(git -C "$pearl" status --porcelain | wc -l)"
  echo "verrous_modifies=$(git -C "$pearl" diff --name-only -- '*Cargo.lock' 'uv.lock' 'go.sum' | tr '\n' ' ')"
} > "$faits" 2>&1

{
  cd "$pearl"
  git ls-files '*Cargo.lock' 'uv.lock' 'go.sum' | xargs -r sha256sum
  find zk-pow/src -name '*_cache.bin' -type f -print0 | sort -z | xargs -0 -r sha256sum
  find . -path '*/target/*' -name 'libzk_pow_ffi.a' -type f -print0 2>/dev/null | sort -z | xargs -0 -r sha256sum
} > "$empreintes" 2>&1

cat "$faits"
