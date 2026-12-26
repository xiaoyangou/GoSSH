# Shared service manager adapter, sourced by install, rollback and uninstall.
# Test roots must never probe or operate the host's init system.
if [[ -n "$stage_root" ]]; then
  init_kind=${GOSSH_STAGE_INIT:-systemd}
elif [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null; then
  init_kind=systemd
elif [[ -d /run/openrc ]] && command -v rc-service >/dev/null && command -v rc-update >/dev/null; then
  init_kind=openrc
else
  printf '%s\n' 'A running Linux systemd or Alpine OpenRC host is required. Use --root for offline staging.' >&2
  exit 1
fi
case "$init_kind" in
  systemd) units="$stage_root/etc/systemd/system"; unit_name=cloudssh.service; unit_mode=0644; unit_src=deploy/cloudssh.service ;;
  openrc) units="$stage_root/etc/init.d"; unit_name=cloudssh; unit_mode=0755; unit_src=deploy/openrc/cloudssh ;;
  *) printf '%s\n' 'Invalid staging init system.' >&2; exit 2 ;;
esac
unit="$units/$unit_name"
# The immutable release uses the same internal slot for either init template.
gossh_init() {
  [[ -z "$stage_root" ]] || return 1
  if [[ "$init_kind" == systemd ]]; then
    case "$1" in
      active) systemctl is-active --quiet cloudssh.service ;;
      reload) systemctl daemon-reload ;;
      disable) systemctl disable --now cloudssh.service ;;
      start|stop|enable) systemctl "$1" cloudssh.service ;;
      *) return 2 ;;
    esac
  else
    case "$1" in
      active) rc-service cloudssh status >/dev/null 2>&1 ;;
      reload) : ;;
      enable) [[ -L /etc/runlevels/default/cloudssh ]] || rc-update add cloudssh default ;;
      disable)
        if gossh_init active; then rc-service cloudssh stop; fi
        if [[ -L /etc/runlevels/default/cloudssh ]]; then rc-update del cloudssh default; fi ;;
      start|stop) rc-service cloudssh "$1" ;;
      *) return 2 ;;
    esac
  fi
}
gossh_account() {
  if [[ "$init_kind" == openrc ]]; then
    getent group cloudssh >/dev/null || addgroup -S cloudssh
    id cloudssh >/dev/null 2>&1 || adduser -S -D -H -G cloudssh -h /var/lib/cloudssh -s /sbin/nologin cloudssh
  else
    getent group cloudssh >/dev/null || groupadd --system cloudssh
    local nologin=/usr/sbin/nologin
    [[ -x "$nologin" ]] || nologin=/sbin/nologin
    id cloudssh >/dev/null 2>&1 || useradd --system --gid cloudssh --home-dir /var/lib/cloudssh --shell "$nologin" cloudssh
  fi
  [[ $(id -u cloudssh) != 0 && $(id -gn cloudssh) == cloudssh ]] || {
    printf '%s\n' 'Expected a dedicated non-root cloudssh account and group.' >&2; exit 1;
  }
}
