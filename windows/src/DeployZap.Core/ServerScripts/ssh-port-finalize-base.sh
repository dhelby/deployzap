set -euo pipefail
REQ_NEW_PORT=__NEW_PORT__
REQ_OLD_PORT=__OLD_PORT_OR_EMPTY__
NEW_PORT="$REQ_NEW_PORT"
OLD_PORT="$REQ_OLD_PORT"
WATCHDOG_SECONDS=__WATCHDOG_SECONDS__
__SSH_SNAPSHOT_HELPERS__

dz_ssh_acquire_lock
trap dz_ssh_release_lock EXIT

USE_SSH_SOCKET=0
if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket); then
  USE_SSH_SOCKET=1
fi

SNAP_DIR=""
MIG_ID=""
if dz_load_active_ssh_snap; then
  SNAP_PHASE=$(dz_read_snap_field "$SNAP_DIR" PHASE)
  SNAP_OLD=$(dz_read_snap_field "$SNAP_DIR" OLD_PORT)
  SNAP_NEW=$(dz_read_snap_field "$SNAP_DIR" NEW_PORT)
  if [ "$SNAP_NEW" != "$REQ_NEW_PORT" ]; then
    echo "ERROR: active SSH migration targets port ${SNAP_NEW}, expected ${REQ_NEW_PORT}" >&2
    exit 1
  fi
  if [ -n "$REQ_OLD_PORT" ] && [ -n "$SNAP_OLD" ] && [ "$SNAP_OLD" != "$REQ_OLD_PORT" ]; then
    echo "ERROR: active SSH migration old port ${SNAP_OLD} does not match expected ${REQ_OLD_PORT}" >&2
    exit 1
  fi
  if [ "$SNAP_PHASE" != "dual_listen" ] && [ "$SNAP_PHASE" != "finalizing" ]; then
    echo "ERROR: cannot finalize SSH migration from phase '${SNAP_PHASE:-unknown}'" >&2
    exit 1
  fi
  OLD_PORT="$SNAP_OLD"
  NEW_PORT="$REQ_NEW_PORT"
  USE_SSH_SOCKET=$(dz_read_snap_field "$SNAP_DIR" USE_SSH_SOCKET)
  [ -n "$USE_SSH_SOCKET" ] || USE_SSH_SOCKET=0
  HAD_SSHD_CONFIG=$(dz_read_snap_field "$SNAP_DIR" HAD_SSHD_CONFIG)
  HAD_DZ_PORT_CONF=$(dz_read_snap_field "$SNAP_DIR" HAD_DZ_PORT_CONF)
  HAD_SOCKET_OVERRIDE=$(dz_read_snap_field "$SNAP_DIR" HAD_SOCKET_OVERRIDE)
  UFW_ADDED=$(dz_read_snap_field "$SNAP_DIR" UFW_ADDED)
  [ -n "$UFW_ADDED" ] || UFW_ADDED=0
else
  if dz_has_legacy_ssh_migration || dz_has_any_orphan_snap_dir; then
    echo "ERROR: legacy or orphan SSH migration snapshot exists without active pointer; refusing finalize" >&2
    exit 1
  fi
fi

if [ -z "$SNAP_DIR" ] && [ -n "$OLD_PORT" ] && [ "$OLD_PORT" != "$NEW_PORT" ]; then
  UFW_ADDED=0
  PHASE="finalizing"
  dz_create_ssh_snapshot
elif [ -n "$SNAP_DIR" ]; then
  PHASE="finalizing"
  dz_write_ssh_snap_meta
fi

if [ -n "$SNAP_DIR" ] && [ -x "$SNAP_DIR/restore.sh" ] && [ "$WATCHDOG_SECONDS" -gt 0 ]; then
  OLD_WD_UNIT=""
  OLD_WD_PID=""
  HAD_PREV_WD=0
  if [ -f "$SNAP_DIR/watchdog.unit" ] && [ ! -L "$SNAP_DIR/watchdog.unit" ]; then
    OLD_WD_UNIT=$(tr -d '\r\n' < "$SNAP_DIR/watchdog.unit" 2>/dev/null || true)
    [ -n "$OLD_WD_UNIT" ] && HAD_PREV_WD=1
  fi
  if [ -f "$SNAP_DIR/watchdog.pid" ] && [ ! -L "$SNAP_DIR/watchdog.pid" ]; then
    OLD_WD_PID=$(tr -d '\r\n' < "$SNAP_DIR/watchdog.pid" 2>/dev/null || true)
    [ -n "$OLD_WD_PID" ] && HAD_PREV_WD=1
  fi
  [ -f "$SNAP_DIR/watchdog.armed" ] && HAD_PREV_WD=1

  dz_write_state_file "$SNAP_DIR/watchdog.armed" "1"
  WD_SH_TMP=$(mktemp "$SNAP_DIR/.watchdog.sh.tmp.XXXXXX")
  cat > "$WD_SH_TMP" <<'DZ_WD_EOF'
#!/usr/bin/env bash
set +e
unset DZ_SSH_LOCK_HELD DZ_SSH_CALLER_LOCK_HELD
exec 9>&- 2>/dev/null || true
SNAP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WAIT_SEC="${1:-45}"
SLEEP_PID=""
trap '[ -n "$SLEEP_PID" ] && kill "$SLEEP_PID" >/dev/null 2>&1 || true; exit 0' TERM INT
[ -f "$SNAP_DIR/watchdog.armed" ] || exit 0
if [ "$WAIT_SEC" -gt 0 ] 2>/dev/null; then
  sleep "$WAIT_SEC" &
  SLEEP_PID=$!
  [ -f "$SNAP_DIR/watchdog.armed" ] || { kill "$SLEEP_PID" >/dev/null 2>&1 || true; exit 0; }
  wait "$SLEEP_PID" 2>/dev/null || true
fi
[ -f "$SNAP_DIR/watchdog.armed" ] || exit 0
exec /bin/bash "$SNAP_DIR/restore.sh" >/dev/null 2>&1
DZ_WD_EOF
  chmod 700 "$WD_SH_TMP"
  mv -f "$WD_SH_TMP" "$SNAP_DIR/watchdog.sh"

  WD_ARMED_OK=0
  NEW_WD_UNIT=""
  NEW_WD_PID=""
  if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    WD_UNIT="deployzap-ssh-wd-$$-$(date +%s)-${RANDOM}"
    if systemd-run --quiet --unit="$WD_UNIT" --on-active="${WATCHDOG_SECONDS}s" --timer-property=AccuracySec=1s /bin/bash "$SNAP_DIR/watchdog.sh" 0 >/dev/null 2>&1 </dev/null; then
      NEW_WD_UNIT="$WD_UNIT"
      WD_ARMED_OK=1
    fi
  fi
  if [ "$WD_ARMED_OK" -eq 0 ]; then
    nohup /bin/bash "$SNAP_DIR/watchdog.sh" "$WATCHDOG_SECONDS" >/dev/null 2>&1 </dev/null 9>&- &
    WD_PID=$!
    if [ -n "$WD_PID" ] && (kill -0 "$WD_PID" 2>/dev/null || [ ! -f "$SNAP_DIR/watchdog.armed" ]); then
      NEW_WD_PID="$WD_PID"
      WD_ARMED_OK=1
    fi
  fi
  if [ "$WD_ARMED_OK" -ne 1 ]; then
    echo "ERROR: failed to arm SSH rollback watchdog before closing old port" >&2
    if [ "$HAD_PREV_WD" -eq 0 ]; then
      rm -f "$SNAP_DIR/watchdog.armed" 2>/dev/null || true
    fi
    exit 1
  fi

  cancel_new_wd() {
    if [ -n "$NEW_WD_UNIT" ] && command -v systemctl >/dev/null 2>&1; then
      systemctl stop "${NEW_WD_UNIT}.timer" "${NEW_WD_UNIT}.service" "$NEW_WD_UNIT" >/dev/null 2>&1 || true
      systemctl reset-failed "${NEW_WD_UNIT}.timer" "${NEW_WD_UNIT}.service" "$NEW_WD_UNIT" >/dev/null 2>&1 || true
    fi
    if [ -n "$NEW_WD_PID" ]; then
      kill -TERM "$NEW_WD_PID" >/dev/null 2>&1 || true
      sleep 0.1
      kill -KILL "$NEW_WD_PID" >/dev/null 2>&1 || true
    fi
  }

  # Guaranteed replacement of any prior watchdog (e.g. repeated finalize from phase=finalizing)
  if [ -n "$OLD_WD_UNIT" ] && [ "$OLD_WD_UNIT" != "$NEW_WD_UNIT" ]; then
    if ! command -v systemctl >/dev/null 2>&1; then
      echo "ERROR: systemctl unavailable to replace previous SSH watchdog unit ${OLD_WD_UNIT}" >&2
      cancel_new_wd
      exit 1
    fi
    systemctl stop "${OLD_WD_UNIT}.timer" "${OLD_WD_UNIT}.service" "$OLD_WD_UNIT" >/dev/null 2>&1 || true
    systemctl reset-failed "${OLD_WD_UNIT}.timer" "${OLD_WD_UNIT}.service" "$OLD_WD_UNIT" >/dev/null 2>&1 || true
    if ! OLD_WD_CHECK=$(systemctl list-units --plain --all --no-legend "${OLD_WD_UNIT}*" 2>/dev/null) || awk -v u="$OLD_WD_UNIT" '{for(i=1;i<=NF;i++) if ($i==u || $i==u".timer" || $i==u".service") {found=1; exit 0}} END {exit(found ? 0 : 1)}' <<< "$OLD_WD_CHECK"; then
      echo "ERROR: failed to replace previous SSH watchdog unit ${OLD_WD_UNIT}" >&2
      cancel_new_wd
      exit 1
    fi
  fi
  if [ -n "$OLD_WD_PID" ] && [ "$OLD_WD_PID" != "$NEW_WD_PID" ]; then
    if kill -0 "$OLD_WD_PID" 2>/dev/null; then
      OLD_WD_CMD=""
      if command -v ps >/dev/null 2>&1; then
        OLD_WD_CMD=$(ps -p "$OLD_WD_PID" -o args= 2>/dev/null || true)
      fi
      if [ -z "$OLD_WD_CMD" ] || [[ "$OLD_WD_CMD" == *watchdog.sh* ]] || [[ "$OLD_WD_CMD" == *"$SNAP_DIR"* ]]; then
        kill -TERM "$OLD_WD_PID" >/dev/null 2>&1 || true
        _kw=0
        while [ "$_kw" -lt 10 ] && kill -0 "$OLD_WD_PID" 2>/dev/null; do
          sleep 0.1
          _kw=$((_kw + 1))
        done
        if kill -0 "$OLD_WD_PID" 2>/dev/null; then
          kill -KILL "$OLD_WD_PID" >/dev/null 2>&1 || true
          _kw=0
          while [ "$_kw" -lt 5 ] && kill -0 "$OLD_WD_PID" 2>/dev/null; do
            sleep 0.1
            _kw=$((_kw + 1))
          done
        fi
        if kill -0 "$OLD_WD_PID" 2>/dev/null; then
          echo "ERROR: failed to stop previous SSH watchdog pid ${OLD_WD_PID}" >&2
          cancel_new_wd
          exit 1
        fi
      fi
    fi
  fi

  if [ -n "$NEW_WD_UNIT" ]; then
    dz_write_state_file "$SNAP_DIR/watchdog.unit" "$NEW_WD_UNIT"
    rm -f "$SNAP_DIR/watchdog.pid" 2>/dev/null || true
  elif [ -n "$NEW_WD_PID" ]; then
    dz_write_state_file "$SNAP_DIR/watchdog.pid" "$NEW_WD_PID"
    rm -f "$SNAP_DIR/watchdog.unit" 2>/dev/null || true
  fi
fi

FINALIZE_RB_STARTED=0
rollback_finalize() {
  if [ "${FINALIZE_RB_STARTED:-0}" -eq 1 ]; then
    return 0
  fi
  FINALIZE_RB_STARTED=1
  trap - ERR
  set +e
  if [ -n "$SNAP_DIR" ] && [ -x "$SNAP_DIR/restore.sh" ]; then
    dz_disarm_ssh_watchdog "$SNAP_DIR"
    if DZ_SSH_CALLER_LOCK_HELD=1 bash "$SNAP_DIR/restore.sh"; then
      echo "DZ_SSH_FINALIZE_ROLLED_BACK=${OLD_PORT}" >&2
    fi
  fi
  return 1
}
trap 'rollback_finalize || true; exit 1' ERR

mkdir -p /etc/ssh/sshd_config.d
if [ -f /etc/ssh/sshd_config ]; then
  [ -f /etc/ssh/sshd_config.deployzap.bak ] || cp /etc/ssh/sshd_config /etc/ssh/sshd_config.deployzap.bak
  sed -i -E 's/^[[:space:]]*Port[[:space:]]+/#Port /g' /etc/ssh/sshd_config
fi
for f in /etc/ssh/sshd_config.d/*.conf; do
  [ -e "$f" ] || continue
  [ "$f" = "/etc/ssh/sshd_config.d/99-deployzap-port.conf" ] && continue
  sed -i -E 's/^[[:space:]]*Port[[:space:]]+/#Port /g' "$f" || true
done
mkdir -p /etc/ssh/sshd_config.d
printf 'AddressFamily inet\nPort %s\n' "$NEW_PORT" > /etc/ssh/sshd_config.d/99-deployzap-port.conf
mkdir -p /run/sshd && chmod 0755 /run/sshd
sshd -t

if [ "$USE_SSH_SOCKET" -eq 1 ]; then
  mkdir -p /etc/systemd/system/ssh.socket.d
  cat > /etc/systemd/system/ssh.socket.d/override.conf <<EOF
[Socket]
ListenStream=
ListenStream=0.0.0.0:${NEW_PORT}
EOF
  systemctl daemon-reload
  systemctl stop ssh.socket ssh.service
  systemctl reset-failed ssh.socket ssh.service >/dev/null 2>&1 || true
  systemctl start ssh.socket
else
  systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service 2>/dev/null || service ssh restart
fi

sleep 1
if ! dz_ss_snapshot; then
  rollback_finalize || true
  exit 1
fi
if ! dz_ss_has_port "${NEW_PORT}"; then
  echo "ERROR: sshd is not listening on port ${NEW_PORT}" >&2
  rollback_finalize || true
  exit 1
fi
if [ -n "$OLD_PORT" ] && [ "$OLD_PORT" != "$NEW_PORT" ] && dz_ss_has_port "${OLD_PORT}"; then
  echo "ERROR: sshd still listening on old port ${OLD_PORT}" >&2
  rollback_finalize || true
  exit 1
fi
trap - ERR
