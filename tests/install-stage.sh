#!/usr/bin/env bash
# Isolated filesystem lifecycle test. Does not modify /etc, users or systemd.
set -euo pipefail
repo=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
bundle="$temporary/bundle"
root="$temporary/root"
mkdir -p "$bundle/bin/linux-amd64" "$bundle/bin/linux-arm64" "$bundle/config" "$bundle/docs" "$root/var/lib/cloudssh" "$root/etc/cloudssh/secrets"
cp -R "$repo/deploy" "$bundle/deploy"
cp "$repo/config/config.example.json" "$bundle/config/config.example.json"
for arch in amd64 arm64; do
  printf '#!/bin/sh\nexit 0\n' > "$bundle/bin/linux-$arch/cloudssh"
  cp "$bundle/bin/linux-$arch/cloudssh" "$bundle/bin/linux-$arch/cloudsshctl"
  chmod 0755 "$bundle/bin/linux-$arch/"*
done
printf '%s\n' '1.0.0-test' > "$bundle/VERSION"
printf '%s\n' 'keep-data-sentinel' > "$root/var/lib/cloudssh/keep.txt"
printf '%s\n' 'test-only-secret-sentinel' > "$root/etc/cloudssh/secrets/master.key"
chmod 0600 "$root/etc/cloudssh/secrets/master.key"

"$bundle/deploy/install.sh" --root "$root" --arch amd64
[[ $(readlink "$root/opt/cloudssh/current") == /opt/cloudssh/releases/1.0.0-test ]]
[[ $(readlink "$root/usr/local/bin/cloudssh") == /opt/cloudssh/current/cloudssh ]]
[[ $(readlink "$root/usr/local/bin/gossh") == /opt/cloudssh/current/cloudssh ]]
[[ $(readlink "$root/usr/local/bin/gosshctl") == /opt/cloudssh/current/cloudsshctl ]]
[[ $(stat -c %a "$root/var/lib/cloudssh") == 700 ]]
[[ $(stat -c %a "$root/etc/cloudssh/secrets") == 700 ]]
[[ $(stat -c %a "$root/etc/cloudssh/config.json") == 640 ]]
cmp "$bundle/config/config.example.json" "$root/etc/cloudssh/config.json"
config_before=$(sha256sum "$root/etc/cloudssh/config.json")
"$bundle/deploy/install.sh" --root "$root" --arch amd64
[[ $(sha256sum "$root/etc/cloudssh/config.json") == "$config_before" ]]
printf '%s\n' 'PASS first install, permissions, idempotence and data preservation'

printf '%s\n' '1.0.1-test' > "$bundle/VERSION"
printf '#!/bin/sh\nexit 1\n' > "$bundle/bin/linux-amd64/cloudssh"
"$bundle/deploy/install.sh" --root "$root" --arch amd64
[[ $(readlink "$root/opt/cloudssh/current") == /opt/cloudssh/releases/1.0.1-test ]]
[[ $(cat "$root/opt/cloudssh/PREVIOUS_RELEASE") == /opt/cloudssh/releases/1.0.0-test ]]
[[ $(sha256sum "$root/etc/cloudssh/config.json") == "$config_before" ]]
archive=$(find "$root/var/backups/cloudssh" -name '*.tar.gz' -type f | head -1)
[[ -n "$archive" && $(stat -c %a "$archive") == 600 ]]
tar -tzf "$archive" | grep -q 'etc/cloudssh/secrets/master.key'
tar -tzf "$archive" | grep -q 'var/lib/cloudssh/keep.txt'
printf '%s\n' 'PASS upgrade, backup content/mode and original configuration preservation'

"$bundle/deploy/rollback.sh" --root "$root"
[[ $(readlink "$root/opt/cloudssh/current") == /opt/cloudssh/releases/1.0.0-test ]]
[[ $(cat "$root/var/lib/cloudssh/keep.txt") == keep-data-sentinel ]]
printf '%s\n' 'PASS binary/unit rollback without data overwrite'

"$bundle/deploy/uninstall.sh" --root "$root"
[[ ! -e "$root/opt/cloudssh" && ! -L "$root/usr/local/bin/cloudssh" && ! -e "$root/etc/systemd/system/cloudssh.service" ]]
[[ -f "$root/etc/cloudssh/config.json" && -f "$root/etc/cloudssh/secrets/master.key" && -f "$root/var/lib/cloudssh/keep.txt" && -f "$archive" ]]
"$bundle/deploy/uninstall.sh" --root "$root"
printf '%s\n' 'PASS idempotent uninstall retains configuration, key, database directory and backups'

"$bundle/deploy/install.sh" --root "$root" --arch arm64
[[ -f "$root/opt/cloudssh/releases/1.0.1-test/cloudssh" ]]
if "$bundle/deploy/install.sh" --root "$temporary/badarch" --arch riscv64 >/dev/null 2>&1; then exit 1; fi
printf '%s\n' 'PASS arm64 install selection and unsupported architecture rejection'

printf '#!/bin/sh\nexit 8\n' > "$bundle/bin/linux-arm64/cloudssh"
if "$bundle/deploy/install.sh" --root "$root" --arch arm64 >/dev/null 2>&1; then exit 1; fi
printf '%s\n' 'PASS immutable same-version binary replacement rejection'

mkdir -p "$temporary/unmanaged/usr/local/bin"
printf '%s\n' keep > "$temporary/unmanaged/usr/local/bin/cloudssh"
if "$bundle/deploy/install.sh" --root "$temporary/unmanaged" >/dev/null 2>&1; then exit 1; fi
[[ $(cat "$temporary/unmanaged/usr/local/bin/cloudssh") == keep ]]
printf '%s\n' 'PASS unmanaged executable conflict rejection'

mkdir -p "$temporary/symlink/var/lib"
ln -s "$temporary/root/var/lib/cloudssh" "$temporary/symlink/var/lib/cloudssh"
if "$bundle/deploy/install.sh" --root "$temporary/symlink" >/dev/null 2>&1; then exit 1; fi
printf '%s\n' 'PASS symlink data-directory escape rejection'

expect_symlink_rejection() {
  local action="$1" protected_root="$2"
  shift 2
  if "$bundle/deploy/$action.sh" --root "$protected_root" "$@" > "$temporary/symlink-rejection.log" 2>&1; then
    printf 'FAIL %s accepted a symlink escape\n' "$action" >&2; exit 1
  fi
  grep -qi symlink "$temporary/symlink-rejection.log" || {
    cat "$temporary/symlink-rejection.log" >&2; exit 1;
  }
}
for ancestor in opt etc/systemd usr/local; do
  label=$(printf '%s' "$ancestor" | tr / -)
  protected_root="$temporary/ancestor-$label"
  outside="$temporary/external-$label"
  "$bundle/deploy/install.sh" --root "$protected_root" --arch amd64 >/dev/null
  mv -- "$protected_root/$ancestor" "$outside"
  ln -s -- "$outside" "$protected_root/$ancestor"
  before=$(tar -C "$outside" -cf - . | sha256sum)
  expect_symlink_rejection install "$protected_root" --arch amd64
  if [[ "$ancestor" != usr/local ]]; then
    expect_symlink_rejection rollback "$protected_root" --version 1.0.1-test
  fi
  expect_symlink_rejection uninstall "$protected_root"
  [[ $(tar -C "$outside" -cf - . | sha256sum) == "$before" ]]
done
printf '%s\n' 'PASS intermediate symlink rejection for install/rollback/uninstall; external trees unchanged'

for metadata in marker previous config; do
  protected_root="$temporary/metadata-$metadata"
  outside="$temporary/external-metadata-$metadata"
  "$bundle/deploy/install.sh" --root "$protected_root" --arch amd64 >/dev/null
  case "$metadata" in
    marker) managed_file="$protected_root/opt/cloudssh/INSTALL_MANAGED" ;;
    previous)
      managed_file="$protected_root/opt/cloudssh/PREVIOUS_RELEASE"
      printf '%s\n' /opt/cloudssh/releases/1.0.1-test > "$managed_file" ;;
    config) managed_file="$protected_root/etc/cloudssh/config.json" ;;
  esac
  mv -- "$managed_file" "$outside"
  ln -s -- "$outside" "$managed_file"
  before=$(sha256sum "$outside")
  before_mode=$(stat -c %a "$outside")
  expect_symlink_rejection install "$protected_root" --arch amd64
  expect_symlink_rejection rollback "$protected_root" --version 1.0.1-test
  if [[ "$metadata" == marker ]]; then
    expect_symlink_rejection uninstall "$protected_root"
  fi
  [[ $(sha256sum "$outside") == "$before" && $(stat -c %a "$outside") == "$before_mode" ]]
done
printf '%s\n' 'PASS managed metadata symlink rejection; external content and permissions unchanged'
mkdir -p "$temporary/existing/opt/cloudssh"
printf '%s\n' preserve > "$temporary/existing/opt/cloudssh/local-file"
if "$bundle/deploy/install.sh" --root "$temporary/existing" --arch amd64 >/dev/null 2>&1; then exit 1; fi
[[ $(cat "$temporary/existing/opt/cloudssh/local-file") == preserve ]]
printf '%s\n' 'PASS unmanaged release directory preserved'
GOSSH_STAGE_INIT=openrc "$bundle/deploy/install.sh" --root "$temporary/openrc" --arch arm64 >/dev/null
test -x "$temporary/openrc/etc/init.d/cloudssh"
cmp "$bundle/deploy/openrc/cloudssh" "$temporary/openrc/etc/init.d/cloudssh"
GOSSH_STAGE_INIT=openrc "$bundle/deploy/uninstall.sh" --root "$temporary/openrc" >/dev/null
test ! -e "$temporary/openrc/etc/init.d/cloudssh"
printf '%s\n' 'PASS OpenRC installation and removal in staged root' 
