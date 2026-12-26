#!/usr/bin/env bash
set -euo pipefail
repo=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$repo"
task_go=${GO:-go}
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
mkdir -p tests/results tests/reports
"$task_go" version
"$task_go" test -mod=vendor -count=1 -json ./... > tests/results/go-test-final.json
"$task_go" test -mod=vendor -race -count=1 -timeout=180s -json ./... > tests/results/go-race-final.json
"$task_go" vet -mod=vendor ./... > tests/results/go-vet-final.log 2>&1
bash tests/install-stage.sh > tests/reports/install-stage.log 2>&1
printf '%s\n' 'PASS: Go tests, race, vet and isolated installer lifecycle. Review JSON skips separately.'
printf '%s\n' 'See tests/README.md for the browser and retention checks.'
