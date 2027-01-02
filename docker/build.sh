#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "$(uname -m)" in
  x86_64|amd64) arch=amd64; sum=6758bdfca3059c617433311d9102c950efdaeb95e5b46883eead652188d16dca ;;
  aarch64|arm64) arch=arm64; sum=d994513e9a127cc6255841a9cf9f7825fda8e3b8f5774e2d493e14192d41b60e ;;
  *) echo "Requires Linux amd64 or arm64" >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
name=GoSSH-1.0.6-linux-$arch
curl --fail --silent --show-error --location --proto '=https' --retry 3 \
  "https://github.com/xiaoyangou/GoSSH/releases/download/v1.0.6/$name.tar.gz" -o "$work/package"
printf '%s  %s\n' "$sum" "$work/package" | sha256sum -c -
tar -xzf "$work/package" -C "$work"
(cd "$work/$name" && sha256sum --quiet -c SHA256SUMS)
docker build --platform "linux/$arch" -t gossh:1.0.6 -f Dockerfile "$work/$name"
