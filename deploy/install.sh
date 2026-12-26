#!/usr/bin/env bash
# Native installation only. No firewall, SSH-server or production-host changes
# beyond the explicitly installed GoSSH paths are performed.
set -euo pipefail
umask 077

bundle=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
stage_root=""
no_start=0
arch=""
while (($#)); do
  case "$1" in
    --root) stage_root=${2:?--root requires an absolute staging directory}; shift 2 ;;
    --no-start) no_start=1; shift ;;
    --arch) arch=${2:?--arch requires amd64 or arm64}; shift 2 ;;
    -h|--help)
      printf '%s\n' 'Usage: install.sh [--no-start] [--root /absolute/staging-root] [--arch amd64|arm64]' 'A nonempty --root stages files only; no accounts, service changes, sockets or host configuration are touched.'
      exit 0 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done
if [[ -n "$stage_root" ]]; then
  [[ "$stage_root" = /* && "$stage_root" != / ]] || { printf '%s\n' '--root must be an absolute directory other than /' >&2; exit 2; }
  mkdir -p -- "$stage_root"
  stage_root=$(CDPATH= cd -- "$stage_root" && pwd -P)
  [[ "$stage_root" != / ]] || exit 2
  no_start=1
else
  [[ $(id -u) == 0 ]] || { printf '%s\n' 'Run native installation as root, or use --root for isolated staging.' >&2; exit 1; }
fi
source "$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/lib-service.sh"
if [[ -z "$stage_root" && -n "$arch" ]]; then
  case "$(uname -m):$arch" in
    x86_64:amd64|aarch64:arm64|arm64:arm64) : ;;
    *) echo 'Archive architecture does not match this host.' >&2; exit 2 ;;
  esac
fi
if [[ -z "$arch" ]]; then
  case $(uname -m) in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) printf '%s\n' 'Unsupported architecture (need Linux amd64/arm64).' >&2; exit 1 ;; esac
fi
[[ "$arch" == amd64 || "$arch" == arm64 ]] || { printf '%s\n' 'Invalid architecture.' >&2; exit 2; }
version=$(tr -d '\r\n' < "$bundle/VERSION")
[[ "$version" =~ ^[0-9A-Za-z][0-9A-Za-z._+-]{0,79}$ ]] || { printf '%s\n' 'Invalid VERSION.' >&2; exit 1; }
for item in "bin/linux-$arch/cloudssh" "bin/linux-$arch/cloudsshctl" "$unit_src" config/config.example.json; do
  [[ -f "$bundle/$item" ]] || { printf 'Missing bundle file: %s\n' "$item" >&2; exit 1; }
done
if [[ -z "$stage_root" && ! -f "$bundle/SHA256SUMS" ]]; then
  echo 'Install from a verified binary release archive with SHA256SUMS.' >&2; exit 1
fi
if [[ -f "$bundle/SHA256SUMS" ]]; then
  (cd -- "$bundle" && sha256sum -c SHA256SUMS >/dev/null) || { printf '%s\n' 'Bundle integrity check failed.' >&2; exit 1; }
fi
prefix="$stage_root/opt/cloudssh"
configuration="$stage_root/etc/cloudssh"
data="$stage_root/var/lib/cloudssh"
backup_dir="$stage_root/var/backups/cloudssh"
links="$stage_root/usr/local/bin"
# Inspect every existing component before any managed-directory mutation.
# An intermediate symlink can otherwise escape an isolated --root directory.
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
for directory in "$prefix/releases/$version" "$configuration/secrets" "$data" "$backup_dir" "$units" "$links"; do
  require_directory_path "$directory"
done
for metadata in "$prefix/INSTALL_MANAGED" "$prefix/PREVIOUS_RELEASE" "$configuration/config.json" "$unit"; do
  require_regular_metadata "$metadata"
done
if [[ ! -f "$prefix/INSTALL_MANAGED" ]]; then
  if [[ -d "$prefix" && -n "$(ls -A -- "$prefix")" ]]; then
    echo 'Refusing to take ownership of an unmanaged /opt/cloudssh directory.' >&2; exit 1
  fi
  for item in "$prefix/current" "$links/cloudssh" "$links/cloudsshctl" "$unit"; do
    [[ ! -e "$item" && ! -L "$item" ]] || { printf 'Refusing to replace unmanaged path: %s\n' "$item" >&2; exit 1; }
  done
fi
for binary in cloudssh cloudsshctl; do
  entry="$links/$binary"
  if [[ -e "$entry" || -L "$entry" ]]; then
    [[ -L "$entry" && $(readlink "$entry") == "/opt/cloudssh/current/$binary" ]] || {
      printf 'Refusing to replace an unrelated executable entry: %s\n' "$entry" >&2; exit 1;
    }
  fi
done
# Give the public commands their GoSSH names without replacing other tools.
for alias in gossh gosshctl; do
  entry="$links/$alias"
  target="/opt/cloudssh/current/cloud${alias#go}"
  if [[ -e "$entry" || -L "$entry" ]]; then
    [[ -L "$entry" && $(readlink "$entry") == "$target" ]] || {
      printf 'Refusing to replace an unrelated executable entry: %s\n' "$entry" >&2; exit 1;
    }
  fi
done
old_target=""
if [[ -L "$prefix/current" ]]; then
  old_target=$(readlink "$prefix/current")
  [[ "$old_target" =~ ^/opt/cloudssh/releases/[0-9A-Za-z][0-9A-Za-z._+-]{0,79}$ ]] || {
    printf '%s\n' 'Current release pointer is outside the managed release directory.' >&2; exit 1;
  }
  require_directory_path "$stage_root$old_target"
  for metadata in cloudssh cloudsshctl cloudssh.service; do
    require_regular_metadata "$stage_root$old_target/$metadata"
  done
fi
# A version is immutable. Reject a conflicting build before touching a running service.
if [[ -d "$prefix/releases/$version" ]]; then
  existing="$prefix/releases/$version"
  for f in cloudssh cloudsshctl cloudssh.service VERSION; do require_regular_metadata "$existing/$f"; done
  cmp -s "$bundle/bin/linux-$arch/cloudssh" "$existing/cloudssh" &&
    cmp -s "$bundle/bin/linux-$arch/cloudsshctl" "$existing/cloudsshctl" &&
    cmp -s "$bundle/$unit_src" "$existing/cloudssh.service" || {
      echo 'A different immutable build already uses this version.' >&2; exit 1;
    }
fi
mkdir -p -- "$prefix/releases" "$links" "$units" "$configuration" "$configuration/secrets" "$data" "$backup_dir"
chmod 0755 "$prefix" "$prefix/releases" "$links"
chmod 0750 "$configuration"
chmod 0700 "$configuration/secrets" "$data" "$backup_dir"

if [[ -z "$stage_root" ]]; then
  gossh_account
  chown root:cloudssh "$configuration"
  chown cloudssh:cloudssh "$configuration/secrets" "$data"
  chown root:root "$backup_dir" "$prefix" "$prefix/releases"
fi

was_active=0
pointer_switched=0
if [[ -z "$stage_root" && -n "$old_target" ]] && gossh_init active; then
  was_active=1
  gossh_init stop
fi
restore_service() {
  local code=$?
  if ((code != 0)) && [[ -z "$stage_root" ]]; then
    if ((pointer_switched)) && [[ -n "$old_target" && "$old_target" == /opt/cloudssh/releases/* && -d "$old_target" ]]; then
      ln -s -- "$old_target" "$prefix/.failed-$$"
      mv -Tf -- "$prefix/.failed-$$" "$prefix/current"
      install -m "$unit_mode" "$old_target/cloudssh.service" "$unit"
      gossh_init reload || true
    fi
    if ((was_active)); then gossh_init start || true; fi
  fi
  exit "$code"
}
trap restore_service EXIT

backup_path=""
if [[ -n "$old_target" && -f "$configuration/config.json" && ( -n "$stage_root" || -f "$data/cloudssh.db" || -f "$configuration/secrets/master.key" || "$was_active" == 1 ) ]]; then
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  backup_path="$backup_dir/pre-upgrade-$stamp-$$.tar.gz"
  if [[ -n "$stage_root" ]]; then
    tar -C "$stage_root" -czf "$backup_path" etc/cloudssh var/lib/cloudssh
  else
    "$prefix/current/cloudssh" backup -config "$configuration/config.json" -output "$backup_path"
  fi
  chmod 0600 "$backup_path"
  printf '%s\n' "$old_target" > "$backup_path.previous-release"
  chmod 0600 "$backup_path.previous-release"
fi

release="$prefix/releases/$version"
if [[ ! -e "$release" ]]; then
  temporary="$prefix/releases/.install-$version-$$"
  mkdir -m 0755 -- "$temporary"
  install -m 0755 "$bundle/bin/linux-$arch/cloudssh" "$temporary/cloudssh"
  install -m 0755 "$bundle/bin/linux-$arch/cloudsshctl" "$temporary/cloudsshctl"
  install -m 0644 "$bundle/$unit_src" "$temporary/cloudssh.service"
  install -m 0644 "$bundle/VERSION" "$temporary/VERSION"
  for file in COMMIT LICENSE NOTICE README.md CHANGELOG.md; do
    if [[ -f "$bundle/$file" ]]; then install -m 0644 "$bundle/$file" "$temporary/$file"; fi
  done
  if [[ -d "$bundle/LICENSES" ]]; then cp -R "$bundle/LICENSES" "$temporary/LICENSES"; chmod -R a+rX "$temporary/LICENSES"; fi
  if [[ -d "$bundle/docs" ]]; then cp -R "$bundle/docs" "$temporary/docs"; chmod -R a+rX "$temporary/docs"; fi
  mv -- "$temporary" "$release"
fi
if [[ ! -f "$configuration/config.json" ]]; then
  install -m 0640 "$bundle/config/config.example.json" "$configuration/config.json"
fi
if [[ -z "$stage_root" ]]; then
  chown root:cloudssh "$configuration/config.json"
  chmod 0640 "$configuration/config.json"
  "$release/cloudssh" check -config "$configuration/config.json" -listen
fi
if [[ -n "$old_target" && "$old_target" != "/opt/cloudssh/releases/$version" ]]; then
  printf '%s\n' "$old_target" > "$prefix/PREVIOUS_RELEASE"
fi
install -m "$unit_mode" "$release/cloudssh.service" "$unit"
ln -s -- "/opt/cloudssh/releases/$version" "$prefix/.current-$$"
mv -Tf -- "$prefix/.current-$$" "$prefix/current"
pointer_switched=1
ln -sfn -- /opt/cloudssh/current/cloudssh "$links/cloudssh"
ln -sfn -- /opt/cloudssh/current/cloudsshctl "$links/cloudsshctl"
ln -sfn -- /opt/cloudssh/current/cloudssh "$links/gossh"
ln -sfn -- /opt/cloudssh/current/cloudsshctl "$links/gosshctl"
printf '%s\n' 'Managed by the GoSSH native installer.' > "$prefix/INSTALL_MANAGED"
chmod 0644 "$prefix/INSTALL_MANAGED"
if [[ -z "$stage_root" ]]; then
  gossh_init reload
  if [[ ! -f "$data/cloudssh.db" && -z "$old_target" ]]; then
    no_start=1
    printf '%s\n' 'First install: initialize with gossh init as cloudssh, then enable and start the service.'
  else
    gossh_init enable
  fi
  if ((no_start == 0)); then
    if ! gossh_init start || ! sleep 1 || ! gossh_init active; then
      printf '%s\n' 'New service failed to start. Restoring the previous release pointer where available.' >&2
      gossh_init stop || true
      exit 1
    fi
  fi
else
  printf '%s\n' 'Staging completed: service/account/port/start checks were NOT RUN.'
fi
trap - EXIT
printf 'Installed GoSSH %s for linux-%s.\n' "$version" "$arch"
[[ -z "$backup_path" ]] || printf 'Pre-upgrade backup: %s\n' "$backup_path"
printf '%s\n' 'Configure the HTTPS origin, initialize the administrator locally, then enable and start the cloudssh service. Existing data and config were preserved.'
