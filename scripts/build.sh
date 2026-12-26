#!/usr/bin/env bash
# Reproducible offline build: install the Go version named in go.mod first.
set -euo pipefail
repo=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$repo"
task_go=${GO:-go}
version=${VERSION:-$(tr -d '\r\n' < VERSION)}
commit=${COMMIT:-}
if [[ -z "$commit" ]]; then
  if [[ -f COMMIT ]]; then commit=$(tr -d '\r\n' < COMMIT)
  elif git rev-parse --verify HEAD >/dev/null 2>&1; then commit=$(git rev-parse HEAD)
  else commit=unversioned-source; fi
fi
[[ "$version" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]{0,79}$ && "$commit" =~ ^[0-9A-Za-z._+-]{1,128}$ ]] || { printf '%s\n' 'Invalid version/commit build metadata.' >&2; exit 2; }
[[ -f vendor/modules.txt ]] || { printf '%s\n' 'Missing vendored Go dependencies. Run go mod vendor in the online development environment before packaging.' >&2; exit 1; }
export GOTOOLCHAIN=local
export GOPROXY=off
export GOSUMDB=off
"$task_go" version
export CGO_ENABLED=0
export GOOS=linux
for arch in amd64 arm64; do
  mkdir -p "bin/linux-$arch"
  for binary in cloudssh cloudsshctl; do
    GOARCH=$arch GOAMD64=v1 GOARM64=v8.0 "$task_go" build -mod=vendor -trimpath -buildvcs=false \
      -ldflags "-s -w -buildid= -X main.version=$version -X main.commit=$commit" \
      -o "bin/linux-$arch/$binary" "./cmd/$binary"
  done
done
printf '%s\n' 'Built static Linux amd64 and arm64 binaries from vendored source.'
