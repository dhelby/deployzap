set -euo pipefail
OLD_PORT=__OLD_PORT__
NEW_PORT=__NEW_PORT__
__SSH_SNAPSHOT_HELPERS__

dz_ssh_acquire_lock
trap dz_ssh_release_lock EXIT

if dz_load_active_ssh_snap; then
  SNAP_PHASE=$(dz_read_snap_field "$SNAP_DIR" PHASE)
  SNAP_OLD=$(dz_read_snap_field "$SNAP_DIR" OLD_PORT)
  SNAP_NEW=$(dz_read_snap_field "$SNAP_DIR" NEW_PORT)
  if [ "$SNAP_OLD" != "$OLD_PORT" ] || [ "$SNAP_NEW" != "$NEW_PORT" ]; then
    echo "ERROR: active SSH migration (${SNAP_OLD:-?}->${SNAP_NEW:-?}) does not match rollback target (${OLD_PORT}->${NEW_PORT})" >&2
    exit 1
  fi
  if [ "$SNAP_PHASE" = "rolled_back" ]; then
    echo "DZ_SSH_ALREADY_ROLLED_BACK=${OLD_PORT}"
    exit 0
  fi
  dz_disarm_ssh_watchdog "$SNAP_DIR"
  if DZ_SSH_CALLER_LOCK_HELD=1 bash "$SNAP_DIR/restore.sh"; then
    echo "DZ_SSH_PORT_ROLLED_BACK=${OLD_PORT}"
    exit 0
  else
    exit 1
  fi
fi

if dz_has_any_orphan_snap_dir || dz_has_legacy_ssh_migration; then
  echo "ERROR: orphan or legacy SSH migration snapshot exists without active pointer; refusing blind rollback" >&2
  exit 1
fi

if ! dz_ss_snapshot; then
  echo "ERROR: cannot read SSH listeners; refusing blind rollback without snapshot" >&2
  exit 1
fi
if dz_ss_has_port "${OLD_PORT}" && ! dz_ss_has_port "${NEW_PORT}"; then
  echo "DZ_SSH_ALREADY_ROLLED_BACK=${OLD_PORT}"
  exit 0
fi

mkdir -p /etc/ssh/sshd_config.d
printf 'AddressFamily inet\nPort %s\n' "$OLD_PORT" > /etc/ssh/sshd_config.d/99-deployzap-port.conf
mkdir -p /run/sshd && chmod 0755 /run/sshd
sshd -t

if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket); then
  mkdir -p /etc/systemd/system/ssh.socket.d
  cat > /etc/systemd/system/ssh.socket.d/override.conf <<EOF
[Socket]
ListenStream=
ListenStream=0.0.0.0:${OLD_PORT}
EOF
  systemctl daemon-reload
  systemctl stop ssh.socket ssh.service
  systemctl reset-failed ssh.socket ssh.service >/dev/null 2>&1 || true
  systemctl start ssh.socket
else
  systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service 2>/dev/null || service ssh restart
fi

sleep 1
{ dz_ss_snapshot && dz_ss_has_port "${OLD_PORT}"; } || { echo "ERROR: sshd rollback failed for port ${OLD_PORT}" >&2; exit 1; }
echo "DZ_SSH_PORT_ROLLED_BACK=${OLD_PORT}"
