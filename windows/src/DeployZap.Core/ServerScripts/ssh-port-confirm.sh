set -euo pipefail
NEW_PORT=__NEW_PORT__
OLD_PORT=__OLD_PORT_OR_EMPTY__
__SSH_SNAPSHOT_HELPERS__
__UFW_AUDIT_FUNCTIONS__

dz_ssh_acquire_lock
trap dz_ssh_release_lock EXIT

SNAP_DIR=""
MIG_ID=""
CHECK_OLD_PORT="$OLD_PORT"
CONFIRMED_PAIR=""
if dz_load_active_ssh_snap; then
  SNAP_PHASE=$(dz_read_snap_field "$SNAP_DIR" PHASE)
  SNAP_OLD=$(dz_read_snap_field "$SNAP_DIR" OLD_PORT)
  SNAP_NEW=$(dz_read_snap_field "$SNAP_DIR" NEW_PORT)
  if [ "$SNAP_NEW" != "$NEW_PORT" ]; then
    echo "ERROR: active SSH migration targets port ${SNAP_NEW}, expected ${NEW_PORT}" >&2
    exit 1
  fi
  if [ -n "$OLD_PORT" ] && [ -n "$SNAP_OLD" ] && [ "$SNAP_OLD" != "$OLD_PORT" ]; then
    echo "ERROR: active SSH migration old port ${SNAP_OLD} does not match expected ${OLD_PORT}" >&2
    exit 1
  fi
  if [ -z "$CHECK_OLD_PORT" ]; then
    CHECK_OLD_PORT="$SNAP_OLD"
  fi
  if [ "$SNAP_PHASE" != "awaiting_confirm" ]; then
    echo "ERROR: SSH migration phase is '${SNAP_PHASE:-unknown}', expected 'awaiting_confirm'" >&2
    exit 1
  fi
  USE_SSH_SOCKET=$(dz_read_snap_field "$SNAP_DIR" USE_SSH_SOCKET)
  HAD_SSHD_CONFIG=$(dz_read_snap_field "$SNAP_DIR" HAD_SSHD_CONFIG)
  HAD_DZ_PORT_CONF=$(dz_read_snap_field "$SNAP_DIR" HAD_DZ_PORT_CONF)
  HAD_SOCKET_OVERRIDE=$(dz_read_snap_field "$SNAP_DIR" HAD_SOCKET_OVERRIDE)
  UFW_ADDED=$(dz_read_snap_field "$SNAP_DIR" UFW_ADDED)
  OLD_PORT="${SNAP_OLD:-$CHECK_OLD_PORT}"
  CONFIRMED_PAIR="${CHECK_OLD_PORT}:${NEW_PORT}"
else
  if dz_has_any_orphan_snap_dir || dz_has_legacy_ssh_migration; then
    echo "ERROR: orphan or legacy SSH migration snapshot exists without active pointer; refusing confirm" >&2
    exit 1
  fi
  LAST_CONF=""
  if [ -f "$DZ_SSH_STATE_ROOT/last_confirmed" ] && [ ! -L "$DZ_SSH_STATE_ROOT/last_confirmed" ]; then
    LAST_CONF=$(tr -d '\r\n' < "$DZ_SSH_STATE_ROOT/last_confirmed" 2>/dev/null || true)
  fi
  EXPECTED_CONF="${CHECK_OLD_PORT}:${NEW_PORT}"
  if [ -z "$LAST_CONF" ] || { [ "$LAST_CONF" != "$EXPECTED_CONF" ] && [ -n "$CHECK_OLD_PORT" -o "${LAST_CONF##*:}" != "$NEW_PORT" ]; }; then
    echo "ERROR: no active awaiting_confirm SSH migration or prior confirmation for port ${NEW_PORT}" >&2
    exit 1
  fi
  CONFIRMED_PAIR="$LAST_CONF"
fi

if ! dz_ss_snapshot; then
  echo "ERROR: cannot verify SSH listeners during confirm; watchdog and snapshot kept for rollback" >&2
  exit 1
fi
if ! dz_ss_has_port "${NEW_PORT}"; then
  echo "ERROR: sshd is not listening on port ${NEW_PORT}" >&2
  exit 1
fi
if [ -n "$CHECK_OLD_PORT" ] && [ "$CHECK_OLD_PORT" != "$NEW_PORT" ]; then
  if dz_ss_has_port "${CHECK_OLD_PORT}"; then
    echo "ERROR: old SSH port ${CHECK_OLD_PORT} is still open during confirm" >&2
    exit 1
  fi
fi

# Verify UFW status & new-port access BEFORE disarming watchdog or removing snapshot
if command -v ufw >/dev/null 2>&1; then
  if ! UFW_ST_RAW=$(ufw status 2>&1); then
    echo "ERROR: Failed to read UFW status before confirm: ${UFW_ST_RAW}" >&2
    echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
    exit 1
  fi
  if grep -qi "Status: active" <<< "$UFW_ST_RAW"; then
    if ! PRE_UFW=$(ufw status numbered); then
      echo "ERROR: Failed to read numbered UFW rules before confirm" >&2
      echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
      exit 1
    fi
    load_ufw_unified_rules numbered "$PRE_UFW" || exit 1
    check_ufw_unified_policy "${NEW_PORT}" "tcp" 0 || exit 1
    if [ "$UFW_PORT_ALREADY_ALLOWED" -ne 1 ]; then
      check_ufw_unified_no_exact_deny "${NEW_PORT}" "tcp" || exit 1
      ufw limit "${NEW_PORT}/tcp" comment "SSH Rate Limit"
    fi
  fi
fi

if [ -n "$SNAP_DIR" ]; then
  PHASE="confirmed"
  dz_write_ssh_snap_meta
  dz_write_state_file "$DZ_SSH_STATE_ROOT/last_confirmed" "$CONFIRMED_PAIR"
  dz_disarm_ssh_watchdog "$SNAP_DIR"
  dz_clear_active_snap_pointer "$MIG_ID"
  rm -rf "$SNAP_DIR"
fi
echo "DZ_SSH_PORT_CONFIRMED=${NEW_PORT}"
dz_ssh_release_lock
trap - EXIT
