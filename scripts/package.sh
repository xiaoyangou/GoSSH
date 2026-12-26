#!/usr/bin/env bash
set -euo pipefail
umask 022
repo=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
out=${1:-"$repo/../dist"}
mkdir -p -- "$out"
out=$(CDPATH= cd -- "$out" && pwd -P)
[[ "$out/" != "$repo/"* ]] || { echo 'Choose an output directory outside the source tree.' >&2; exit 2; }
cd -- "$repo"
unset VERSION COMMIT
bash scripts/build.sh
python3 scripts/package.py "$out"
python3 tests/verify_release.py "$out"
