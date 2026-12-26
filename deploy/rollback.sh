#!/usr/bin/env bash
set -euo pipefail
umask 077
stage_root=""
version=""
while (($#)); do
  case "$1" in
    --root) stage_root=${2:?missing staging root}; shift 2 ;;
    --version) version=${2:?missing version}; shift 2 ;;
    -h|--help) printf '%s\n' 'Usage: rollback.sh [--version VERSION] [--root /absolute/staging-root]' 'Switches binaries/unit only. Data-schema restoration is a separate explicit operation.'; exit 0 ;;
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
require_regular_metadata() {
  [[ ! -L "$1" && ( ! -e "$1" || -f "$1" ) ]] || {
    printf 'Refusing symlink or nonregular managed file: %s\n' "$1" >&2; exit 1;
  }
}
for directory in "$prefix/releases" "$stage_root/etc/cloudssh/secrets" "$stage_root/var/lib/cloudssh" "$stage_root/var/backups/cloudssh" "$units"; do
  require_directory_path "$directory"
done
for metadata in "$prefix/INSTALL_MANAGED" "$prefix/PREVIOUS_RELEASE" "$stage_root/etc/cloudssh/config.json" "$unit"; do
  require_regular_metadata "$metadata"
done
[[ -f "$prefix/INSTALL_MANAGED" ]] || { printf '%s\n' 'No managed installation.' >&2; exit 1; }
if [[ -n "$version" ]]; then
  [[ "$version" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]{0,79}$ ]] || exit 2
  target="/opt/cloudssh/releases/$version"
else
  target=$(cat "$prefix/PREVIOUS_RELEASE")
fi
[[ "$target" =~ ^/opt/cloudssh/releases/[0-9A-Za-z][0-9A-Za-z._+-]{0,79}$ ]] || { printf '%s\n' 'Previous release is missing or invalid.' >&2; exit 1; }
current=$(readlink "$prefix/current")
[[ "$current" =~ ^/opt/cloudssh/releases/[0-9A-Za-z][0-9A-Za-z._+-]{0,79}$ ]] || { printf '%s\n' 'Current release pointer is invalid.' >&2; exit 1; }
for release in "$target" "$current"; do
  require_directory_path "$stage_root$release"
  for metadata in cloudssh cloudsshctl cloudssh.service; do
    require_regular_metadata "$stage_root$release/$metadata"
  done
done
[[ -x "$stage_root$target/cloudssh" && -f "$stage_root$target/cloudssh.service" ]] || { printf '%s\n' 'Previous release is missing or invalid.' >&2; exit 1; }
was_active=0
switched=0
restore_previous() {
  local code=$?
  if ((code != 0)) && [[ -z "$stage_root" ]]; then
    gossh_init stop || true
    if ((switched)) && [[ "$current" == /opt/cloudssh/releases/* && -d "$current" ]]; then
      ln -s -- "$current" "$prefix/.failed-rollback-$$"
      mv -Tf -- "$prefix/.failed-rollback-$$" "$prefix/current"
      install -m "$unit_mode" "$current/cloudssh.service" "$unit"
      gossh_init reload || true
    fi
    if ((was_active)); then gossh_init start || true; fi
  fi
  exit "$code"
}
trap restore_previous EXIT
if [[ -z "$stage_root" ]]; then
  if gossh_init active; then was_active=1; gossh_init stop; fi
  mkdir -p /var/backups/cloudssh
  chmod 0700 /var/backups/cloudssh
  archive="/var/backups/cloudssh/pre-rollback-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz"
  "$prefix/current/cloudssh" backup -config /etc/cloudssh/config.json -output "$archive"
  chmod 0600 "$archive"
  "$target/cloudssh" check -config /etc/cloudssh/config.json -listen
fi
ln -s -- "$target" "$prefix/.rollback-$$"
mv -Tf -- "$prefix/.rollback-$$" "$prefix/current"
switched=1
install -m "$unit_mode" "$stage_root$target/cloudssh.service" "$unit"
printf '%s\n' "$current" > "$prefix/PREVIOUS_RELEASE"
if [[ -z "$stage_root" ]]; then
  gossh_init reload
  if ((was_active)); then gossh_init start; sleep 1; gossh_init active; fi
fi
trap - EXIT
printf 'Activated %s. Data was not overwritten.\n' "$target"
