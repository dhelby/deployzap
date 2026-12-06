set -euo pipefail
OLD_PORT=__OLD_PORT__
NEW_PORT=__NEW_PORT__
__SSH_SNAPSHOT_HELPERS__

dz_ssh_acquire_lock
trap dz_ssh_release_lock EXIT

if dz_has_legacy_ssh_migration; then
  echo "ERROR: legacy unfinished SSH migration or watchdog detected; resolve before starting a new migration" >&2
  echo "DZ_SSH_LEGACY_MIGRATION=1" >&2
  exit 1
fi

SNAP_DIR=""
MIG_ID=""
REUSING_SNAP=0
if dz_load_active_ssh_snap; then
  CUR_PHASE=$(dz_read_snap_field "$SNAP_DIR" PHASE)
  CUR_OLD=$(dz_read_snap_field "$SNAP_DIR" OLD_PORT)
  CUR_NEW=$(dz_read_snap_field "$SNAP_DIR" NEW_PORT)
  if [ "$CUR_PHASE" != "confirmed" ] && [ "$CUR_PHASE" != "rolled_back" ]; then
    if [ "$CUR_OLD" != "$OLD_PORT" ] || [ "$CUR_NEW" != "$NEW_PORT" ] || [ "$CUR_PHASE" != "dual_listen" ]; then
      echo "ERROR: active SSH migration (${CUR_OLD:-?}->${CUR_NEW:-?}, phase=${CUR_PHASE:-?}) blocks starting (${OLD_PORT}->${NEW_PORT})" >&2
      exit 1
    fi
    REUSING_SNAP=1
  fi
elif dz_has_any_orphan_snap_dir; then
  echo "ERROR: orphan SSH migration snapshot exists without active pointer; resolve before starting a new migration" >&2
  exit 1
fi

# Fail fast BEFORE modifying any SSH or systemd config if newPort is already bound by an unrelated service
if [ "$REUSING_SNAP" -eq 0 ] && ! dz_ss_snapshot; then
  echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
  exit 1
fi
if [ "$REUSING_SNAP" -eq 0 ] && dz_ss_has_port "${NEW_PORT}"; then
  echo "ERROR: Port ${NEW_PORT} is already in use" >&2
  echo "DZ_SSH_PORT_IN_USE=${NEW_PORT}" >&2
  exit 1
fi

if [ "$REUSING_SNAP" -eq 1 ]; then
  USE_SSH_SOCKET=$(dz_read_snap_field "$SNAP_DIR" USE_SSH_SOCKET)
  HAD_SSHD_CONFIG=$(dz_read_snap_field "$SNAP_DIR" HAD_SSHD_CONFIG)
  HAD_DZ_PORT_CONF=$(dz_read_snap_field "$SNAP_DIR" HAD_DZ_PORT_CONF)
  HAD_SOCKET_OVERRIDE=$(dz_read_snap_field "$SNAP_DIR" HAD_SOCKET_OVERRIDE)
  UFW_ADDED=$(dz_read_snap_field "$SNAP_DIR" UFW_ADDED)
  PHASE="dual_listen"
else
  # Capture activation mode before any edits so rollback uses the exact original mode
  USE_SSH_SOCKET=0
  if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket); then
    USE_SSH_SOCKET=1
  fi
  UFW_ADDED=0
  PHASE="dual_listen"
  dz_create_ssh_snapshot
fi

ROLLBACK_STARTED=0
rollback_dual_listen() {
  if [ "${ROLLBACK_STARTED:-0}" -eq 1 ]; then
    return 0
  fi
  ROLLBACK_STARTED=1
  trap - ERR
  set +e
  if DZ_SSH_CALLER_LOCK_HELD=1 bash "$SNAP_DIR/restore.sh"; then
    echo "DZ_SSH_DUAL_ROLLED_BACK=${OLD_PORT}" >&2
    return 0
  else
    return 1
  fi
}
trap 'rollback_dual_listen || true; exit 1' ERR

__UFW_AUDIT_FUNCTIONS__

abort_dual_precheck() {
  trap - ERR
  if [ "$REUSING_SNAP" -eq 0 ]; then
    dz_clear_active_snap_pointer "$MIG_ID"
    rm -rf "$SNAP_DIR" 2>/dev/null || true
  fi
  exit 1
}

# Ensure new port is not blocked by an existing UFW policy and allow it before dual-listen
if command -v ufw >/dev/null 2>&1; then
  if ! UFW_STATUS_RAW=$(ufw status 2>&1); then
    echo "ERROR: Failed to read UFW status: ${UFW_STATUS_RAW}" >&2
    echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
    echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
    abort_dual_precheck
  fi
  if grep -qi "Status: active" <<< "$UFW_STATUS_RAW"; then
    if ! CURRENT_UFW=$(ufw status numbered); then
      echo "ERROR: Failed to read numbered UFW rules" >&2
      echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
      echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
      abort_dual_precheck
    fi
    if ! load_ufw_unified_rules numbered "$CURRENT_UFW" || ! check_ufw_unified_policy "${NEW_PORT}" "tcp" 0; then
      echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
      abort_dual_precheck
    fi
    if [ "$UFW_PORT_ALREADY_ALLOWED" -ne 1 ]; then
      if ! check_ufw_unified_no_exact_deny "${NEW_PORT}" "tcp"; then
        echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
        abort_dual_precheck
      fi
      UFW_ADDED=1
      dz_write_ssh_snap_meta
      ufw limit "${NEW_PORT}/tcp" comment "SSH Rate Limit"
    fi
  fi
fi

# 1. Configure sshd to listen on BOTH oldPort and newPort temporarily & 2. Restart ssh.socket / sshd (IPv4-only)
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
printf 'AddressFamily inet\nPort %s\nPort %s\n' "$OLD_PORT" "$NEW_PORT" > /etc/ssh/sshd_config.d/99-deployzap-port.conf
mkdir -p /run/sshd && chmod 0755 /run/sshd
sshd -t

if [ "$USE_SSH_SOCKET" -eq 1 ]; then
  mkdir -p /etc/systemd/system/ssh.socket.d
  cat > /etc/systemd/system/ssh.socket.d/override.conf <<EOF
[Socket]
ListenStream=
ListenStream=0.0.0.0:${OLD_PORT}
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
  rollback_dual_listen || true
  exit 1
fi
if ! dz_ss_has_port "${OLD_PORT}"; then
  echo "ERROR: sshd lost old port ${OLD_PORT}" >&2
  rollback_dual_listen || true
  exit 1
fi
if ! dz_ss_has_port "${NEW_PORT}"; then
  echo "ERROR: sshd is not listening on port ${NEW_PORT}" >&2
  rollback_dual_listen || true
  exit 1
fi
trap - ERR
echo "DZ_SSH_SNAP_DIR=${SNAP_DIR}"
echo "DZ_SSH_DUAL_LISTENING=${OLD_PORT},${NEW_PORT}"
