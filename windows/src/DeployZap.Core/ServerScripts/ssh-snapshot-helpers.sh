DZ_SSH_STATE_ROOT="/root/deployzap/ssh-migration"
DZ_SSH_LOCK_KIND=""

dz_ensure_ssh_state_root() {
  if [ -L /root/deployzap ] || [ -L "$DZ_SSH_STATE_ROOT" ]; then
    echo "ERROR: SSH migration state path is a symlink" >&2
    return 1
  fi
  mkdir -p /root/deployzap "$DZ_SSH_STATE_ROOT" || return 1
  chmod 700 /root/deployzap "$DZ_SSH_STATE_ROOT" || return 1
}

dz_ssh_acquire_lock() {
  [ "${DZ_SSH_LOCK_HELD:-0}" -eq 1 ] && return 0
  dz_ensure_ssh_state_root || return 1
  if [ -L "$DZ_SSH_STATE_ROOT/lock" ] || [ -L "$DZ_SSH_STATE_ROOT/lock.d" ]; then
    echo "ERROR: SSH migration lock path is a symlink" >&2
    return 1
  fi
  if command -v flock >/dev/null 2>&1; then
    exec 9>"$DZ_SSH_STATE_ROOT/lock" || return 1
    flock -w 30 9 || { echo "ERROR: timed out acquiring SSH migration lock" >&2; return 1; }
    DZ_SSH_LOCK_KIND="flock"
  else
    local waited=0
    while ! mkdir "$DZ_SSH_STATE_ROOT/lock.d" 2>/dev/null; do
      waited=$((waited + 1))
      [ "$waited" -lt 300 ] || { echo "ERROR: timed out acquiring SSH migration lock" >&2; return 1; }
      sleep 0.1
    done
    DZ_SSH_LOCK_KIND="mkdir"
  fi
  DZ_SSH_LOCK_HELD=1
}

dz_ssh_release_lock() {
  if [ "$DZ_SSH_LOCK_KIND" = "flock" ]; then
    flock -u 9 2>/dev/null || true
    { exec 9>&-; } 2>/dev/null || true
  elif [ "$DZ_SSH_LOCK_KIND" = "mkdir" ]; then
    rmdir "$DZ_SSH_STATE_ROOT/lock.d" 2>/dev/null || true
  fi
  DZ_SSH_LOCK_KIND=""
  DZ_SSH_LOCK_HELD=0
}

dz_write_state_file() {
  local target="$1"
  local val="$2"
  local tmp
  tmp=$(mktemp "${target}.tmp.XXXXXX")
  printf '%s\n' "$val" > "$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$target"
}

dz_read_snap_field() {
  local dir="$1"
  local key="$2"
  [ -f "$dir/meta.env" ] && [ ! -L "$dir/meta.env" ] || return 0
  grep -E "^${key}=" "$dir/meta.env" 2>/dev/null | tail -n1 | cut -d'=' -f2- || true
}

# Reads listening TCP sockets once; returns 1 (with diagnostics) if `ss` fails so callers never
# mistake a read failure for a closed port. Ports are then checked against the same snapshot.
dz_ss_snapshot() {
  DZ_SS_OUT=""
  if ! DZ_SS_OUT=$(ss -H -tln 2>/dev/null); then
    DZ_SS_OUT=""
    echo "ERROR: failed to read listening sockets (ss)" >&2
    echo "DZ_SS_READ_FAILED=1" >&2
    return 1
  fi
}

dz_ss_has_port() {
  grep -Eq ":${1}([[:space:]]|$)" <<< "$DZ_SS_OUT"
}

dz_has_legacy_ssh_migration() {
  if [ -e /tmp/dz-ssh-active-snap ] || [ -L /tmp/dz-ssh-active-snap ]; then
    return 0
  fi
  if command -v systemctl >/dev/null 2>&1; then
    local wd_units
    wd_units=$(systemctl list-units --plain --all --no-legend 'deployzap-ssh-wd-*' 2>/dev/null || true)
    if grep -q 'deployzap-ssh-wd-' <<< "$wd_units"; then
      return 0
    fi
  fi
  return 1
}

dz_has_any_orphan_snap_dir() {
  local d
  for d in "$DZ_SSH_STATE_ROOT"/snap.*; do
    [ -d "$d" ] && return 0
  done
  return 1
}

dz_write_ssh_snap_meta() {
  cat > "$SNAP_DIR/meta.env" <<DZ_META_EOF
MIG_ID=${MIG_ID}
PHASE=${PHASE:-dual_listen}
OLD_PORT=${OLD_PORT}
NEW_PORT=${NEW_PORT}
USE_SSH_SOCKET=${USE_SSH_SOCKET}
HAD_SSHD_CONFIG=${HAD_SSHD_CONFIG}
HAD_DZ_PORT_CONF=${HAD_DZ_PORT_CONF}
HAD_SOCKET_OVERRIDE=${HAD_SOCKET_OVERRIDE}
UFW_ADDED=${UFW_ADDED}
DZ_META_EOF
  chmod 600 "$SNAP_DIR/meta.env"
}

dz_load_active_ssh_snap() {
  SNAP_DIR=""
  MIG_ID=""
  [ -d "$DZ_SSH_STATE_ROOT" ] && [ ! -L "$DZ_SSH_STATE_ROOT" ] || return 1
  [ -f "$DZ_SSH_STATE_ROOT/active" ] && [ ! -L "$DZ_SSH_STATE_ROOT/active" ] || return 1
  local cand_id
  cand_id=$(tr -d '\r\n' < "$DZ_SSH_STATE_ROOT/active" 2>/dev/null || true)
  case "$cand_id" in
    snap.*) ;;
    *) return 1 ;;
  esac
  if ! grep -Eq '^snap\.[A-Za-z0-9]+$' <<< "$cand_id"; then
    return 1
  fi
  local cand_dir="${DZ_SSH_STATE_ROOT}/${cand_id}"
  [ -d "$cand_dir" ] && [ ! -L "$cand_dir" ] || return 1
  [ -f "$cand_dir/meta.env" ] && [ ! -L "$cand_dir/meta.env" ] || return 1
  [ -x "$cand_dir/restore.sh" ] && [ ! -L "$cand_dir/restore.sh" ] || return 1
  SNAP_DIR="$cand_dir"
  MIG_ID="$cand_id"
  return 0
}

dz_disarm_ssh_watchdog() {
  local snap="${1:-}"
  [ -n "$snap" ] || return 0
  rm -f "$snap/watchdog.armed" 2>/dev/null || true
  if [ -f "$snap/watchdog.unit" ] && command -v systemctl >/dev/null 2>&1; then
    local wd_unit
    wd_unit=$(cat "$snap/watchdog.unit" 2>/dev/null || true)
    if [ -n "$wd_unit" ]; then
      systemctl stop "${wd_unit}.timer" "${wd_unit}.service" "$wd_unit" >/dev/null 2>&1 || true
      systemctl reset-failed "${wd_unit}.timer" "${wd_unit}.service" "$wd_unit" >/dev/null 2>&1 || true
    fi
    rm -f "$snap/watchdog.unit" 2>/dev/null || true
  fi
  if [ -f "$snap/watchdog.pid" ]; then
    local wd_pid
    wd_pid=$(cat "$snap/watchdog.pid" 2>/dev/null || true)
    if [ -n "$wd_pid" ]; then
      kill "$wd_pid" >/dev/null 2>&1 || true
    fi
    rm -f "$snap/watchdog.pid" 2>/dev/null || true
  fi
}

dz_clear_active_snap_pointer() {
  local expected_id="${1:-}"
  if [ -f "$DZ_SSH_STATE_ROOT/active" ] && [ ! -L "$DZ_SSH_STATE_ROOT/active" ]; then
    local cur_id
    cur_id=$(tr -d '\r\n' < "$DZ_SSH_STATE_ROOT/active" 2>/dev/null || true)
    if [ -z "$expected_id" ] || [ "$cur_id" = "$expected_id" ] || [ "${DZ_SSH_STATE_ROOT}/${cur_id}" = "$expected_id" ]; then
      rm -f "$DZ_SSH_STATE_ROOT/active" 2>/dev/null || true
    fi
  fi
}

dz_create_ssh_snapshot() {
  dz_ensure_ssh_state_root
  SNAP_DIR=$(mktemp -d "${DZ_SSH_STATE_ROOT}/snap.XXXXXX")
  MIG_ID=$(basename "$SNAP_DIR")
  PHASE="${PHASE:-dual_listen}"
  chmod 700 "$SNAP_DIR"
  mkdir -p "$SNAP_DIR/sshd_config.d"
  HAD_SSHD_CONFIG=0
  if [ -f /etc/ssh/sshd_config ]; then
    HAD_SSHD_CONFIG=1
    cp -a /etc/ssh/sshd_config "$SNAP_DIR/sshd_config"
  fi
  HAD_DZ_PORT_CONF=0
  [ -f /etc/ssh/sshd_config.d/99-deployzap-port.conf ] && HAD_DZ_PORT_CONF=1
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [ -e "$f" ] || continue
    cp -a "$f" "$SNAP_DIR/sshd_config.d/"
  done
  HAD_SOCKET_OVERRIDE=0
  if [ -f /etc/systemd/system/ssh.socket.d/override.conf ]; then
    HAD_SOCKET_OVERRIDE=1
    cp -a /etc/systemd/system/ssh.socket.d/override.conf "$SNAP_DIR/override.conf"
  fi
  dz_write_ssh_snap_meta
  cat > "$SNAP_DIR/restore.sh" <<'DZ_RESTORE_EOF'
#!/usr/bin/env bash
set +e
SNAP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
STATE_ROOT=$(dirname -- "$SNAP_DIR")
MIG_ID=$(basename -- "$SNAP_DIR")

RB_LOCK_KIND=""
if [ "${DZ_SSH_CALLER_LOCK_HELD:-0}" -ne 1 ]; then
  if command -v flock >/dev/null 2>&1; then
    exec 9>"$STATE_ROOT/lock"
    flock -w 30 9 || exit 1
    RB_LOCK_KIND="flock"
  else
    _w=0
    while ! mkdir "$STATE_ROOT/lock.d" 2>/dev/null; do
      _w=$((_w + 1))
      [ "$_w" -lt 300 ] || exit 1
      sleep 0.1
    done
    RB_LOCK_KIND="mkdir"
  fi
fi
rb_unlock() {
  if [ "$RB_LOCK_KIND" = "flock" ]; then
    flock -u 9 2>/dev/null || true
    { exec 9>&-; } 2>/dev/null || true
  elif [ "$RB_LOCK_KIND" = "mkdir" ]; then
    rmdir "$STATE_ROOT/lock.d" 2>/dev/null || true
  fi
}
trap rb_unlock EXIT

if [ ! -f "$SNAP_DIR/meta.env" ]; then
  echo "ERROR: missing snapshot metadata in ${SNAP_DIR}" >&2
  echo "DZ_SSH_ROLLBACK_FAILED=${SNAP_DIR}" >&2
  exit 1
fi
read_meta() {
  grep -E "^${1}=" "$SNAP_DIR/meta.env" 2>/dev/null | tail -n1 | cut -d'=' -f2- || true
}
PHASE=$(read_meta PHASE)
OLD_PORT=$(read_meta OLD_PORT)
NEW_PORT=$(read_meta NEW_PORT)
USE_SSH_SOCKET=$(read_meta USE_SSH_SOCKET)
HAD_SSHD_CONFIG=$(read_meta HAD_SSHD_CONFIG)
HAD_DZ_PORT_CONF=$(read_meta HAD_DZ_PORT_CONF)
HAD_SOCKET_OVERRIDE=$(read_meta HAD_SOCKET_OVERRIDE)
UFW_ADDED=$(read_meta UFW_ADDED)

if [ "${PHASE:-}" = "confirmed" ]; then
  exit 0
fi
if [ "${PHASE:-}" = "rolled_back" ]; then
  echo "DZ_SSH_ALREADY_ROLLED_BACK=${OLD_PORT}"
  exit 0
fi

RB_OK=1
RB_REASON=""
if [ "${USE_SSH_SOCKET:-0}" -eq 1 ]; then
  journalctl -u ssh.socket -n 10 --no-pager >&2 2>/dev/null || true
fi

if [ "${HAD_SSHD_CONFIG:-0}" -eq 1 ] && [ -f "$SNAP_DIR/sshd_config" ]; then
  cp -a "$SNAP_DIR/sshd_config" /etc/ssh/sshd_config || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore sshd_config failed"; }
fi
for f in "$SNAP_DIR"/sshd_config.d/*.conf; do
  [ -e "$f" ] || continue
  cp -a "$f" "/etc/ssh/sshd_config.d/$(basename "$f")" || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore sshd_config.d failed"; }
done
if [ "${HAD_DZ_PORT_CONF:-0}" -eq 0 ]; then
  rm -f /etc/ssh/sshd_config.d/99-deployzap-port.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }remove 99-deployzap-port.conf failed"; }
fi
if [ "${HAD_SOCKET_OVERRIDE:-0}" -eq 1 ] && [ -f "$SNAP_DIR/override.conf" ]; then
  mkdir -p /etc/systemd/system/ssh.socket.d && cp -a "$SNAP_DIR/override.conf" /etc/systemd/system/ssh.socket.d/override.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore override.conf failed"; }
else
  rm -f /etc/systemd/system/ssh.socket.d/override.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }remove override.conf failed"; }
fi

if [ "${UFW_ADDED:-0}" -eq 1 ] && command -v ufw >/dev/null 2>&1; then
  ufw --force delete limit "${NEW_PORT}/tcp" >/dev/null 2>&1 || true
fi

mkdir -p /run/sshd && chmod 0755 /run/sshd
if ! SSHD_RB_ERR=$(sshd -t 2>&1); then
  RB_OK=0
  RB_REASON="${RB_REASON:+$RB_REASON; }sshd -t failed after restore: ${SSHD_RB_ERR}"
fi

if [ "${USE_SSH_SOCKET:-0}" -eq 1 ]; then
  if ! systemctl daemon-reload >/dev/null 2>&1; then
    RB_OK=0
    RB_REASON="${RB_REASON:+$RB_REASON; }systemctl daemon-reload failed"
  fi
  if ! systemctl stop ssh.socket ssh.service >/dev/null 2>&1; then
    RB_OK=0
    RB_REASON="${RB_REASON:+$RB_REASON; }systemctl stop ssh.socket ssh.service failed"
  fi
  systemctl reset-failed ssh.socket ssh.service >/dev/null 2>&1 || true
  if ! systemctl start ssh.socket >/dev/null 2>&1; then
    RB_OK=0
    RB_REASON="${RB_REASON:+$RB_REASON; }systemctl start ssh.socket failed"
  fi
else
  if ! (systemctl restart ssh.service >/dev/null 2>&1 || systemctl restart sshd.service >/dev/null 2>&1 || service ssh restart >/dev/null 2>&1); then
    RB_OK=0
    RB_REASON="${RB_REASON:+$RB_REASON; }ssh service restart failed"
  fi
fi

sleep 1
if ! SS_RB_OUT=$(ss -H -tln 2>/dev/null); then
  RB_OK=0
  RB_REASON="${RB_REASON:+$RB_REASON; }failed to read listening sockets (ss)"
elif ! grep -Eq ":${OLD_PORT}([[:space:]]|$)" <<< "$SS_RB_OUT"; then
  RB_OK=0
  RB_REASON="${RB_REASON:+$RB_REASON; }old port ${OLD_PORT} not listening after rollback"
fi

if [ "$RB_OK" -eq 1 ]; then
  ACTIVE_ID=""
  if [ -f "$STATE_ROOT/active" ] && [ ! -L "$STATE_ROOT/active" ]; then
    ACTIVE_ID=$(tr -d '\r\n' < "$STATE_ROOT/active" 2>/dev/null || true)
  fi
  if [ "$ACTIVE_ID" = "$MIG_ID" ]; then
    rm -f "$STATE_ROOT/active"
  fi
  rm -rf "$SNAP_DIR"
  echo "DZ_SSH_RESTORED=${OLD_PORT}"
  exit 0
else
  echo "ERROR: SSH rollback failed (${RB_REASON}); snapshot preserved at ${SNAP_DIR}" >&2
  echo "DZ_SSH_ROLLBACK_FAILED=${SNAP_DIR}" >&2
  exit 1
fi
DZ_RESTORE_EOF
  chmod 700 "$SNAP_DIR/restore.sh"
  dz_write_state_file "$DZ_SSH_STATE_ROOT/active" "$MIG_ID"
}
