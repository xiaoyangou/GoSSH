#!/usr/bin/env bash
set -euo pipefail
stage_root=""
while (($#)); do
  case "$1" in
    --root) stage_root=${2:?missing staging root}; shift 2 ;;
    -h|--help) printf '%s\n' 'Usage: uninstall.sh [--root /absolute/staging-root]' 'Removes managed executables and service. Config, keys, data, backups and service account are always retained.'; exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done
if [[ -n "$stage_root" ]]; then
  [[ "$stage_root" = /* && "$stage_root" != / ]] || exit 2
  stage_root=$(CDPATH= cd -- "$stage_root" && pwd -P)
  [[ "$stage_root" != / ]] || exit 2
else
  [[ $(id -u) == 0 ]] || { printf '%s\n' 'Run as root.' >&2; exit 1; }
fi
source "$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/lib-service.sh"
prefix="$stage_root/opt/cloudssh"
require_directory_path() {
  local checked="$1"
  [[ "$checked" == /* && ( -z "$stage_root" || "$checked" == "$stage_root" || "$checked" == "$stage_root/"* ) ]] || exit 1
  while [[ "$checked" != / && "$checked" != "$stage_root" ]]; do
    [[ ! -L "$checked" ]] || { printf 'Refusing symlink directory component: %s\n' "$checked" >&2; exit 1; }
    [[ ! -e "$checked" || -d "$checked" ]] || { printf 'Expected a directory component: %s\n' "$checked" >&2; exit 1; }
    checked=$(dirname -- "$checked")
  done
}
for directory in "$prefix" "$stage_root/usr/local/bin" "$units"; do
  require_directory_path "$directory"
done
[[ ! -L "$prefix/INSTALL_MANAGED" && ( ! -e "$prefix/INSTALL_MANAGED" || -f "$prefix/INSTALL_MANAGED" ) ]] || {
  printf '%s\n' 'Refusing symlink or nonregular installation marker.' >&2; exit 1;
}
[[ -f "$prefix/INSTALL_MANAGED" ]] || { printf '%s\n' 'No managed installation; nothing removed.'; exit 0; }
if [[ -z "$stage_root" ]]; then
  gossh_init disable
fi
for binary in cloudssh cloudsshctl; do
  link="$stage_root/usr/local/bin/$binary"
  if [[ -L "$link" && $(readlink "$link") == "/opt/cloudssh/current/$binary" ]]; then rm -- "$link"; fi
done
for alias in gossh gosshctl; do
  link="$stage_root/usr/local/bin/$alias"
  target="/opt/cloudssh/current/cloud${alias#go}"
  if [[ -L "$link" && $(readlink "$link") == "$target" ]]; then rm -- "$link"; fi
done
rm -f -- "$unit"
rm -rf -- "$prefix"
if [[ -z "$stage_root" ]]; then gossh_init reload; fi
printf '%s\n' 'Removed managed executables/service. Preserved /etc/cloudssh, /var/lib/cloudssh, /var/backups/cloudssh and the cloudssh account.'
