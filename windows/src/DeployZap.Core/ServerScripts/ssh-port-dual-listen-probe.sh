set -euo pipefail
OLD_PORT=__OLD_PORT__
REQ_NEW_PORT=__REQ_NEW_PORT_QUOTED__
__SSH_SNAPSHOT_HELPERS__

if ! dz_ssh_acquire_lock; then
  echo "DZ_SSH_MIG_STATE=error"
  echo "DZ_SSH_MIG_PHASE=lock_error"
  echo "DZ_SSH_WATCHDOG_ARMED=0"
  echo "DZ_SSH_LEGACY_MIGRATION=0"
  echo "DZ_SSH_READ_ERROR=1"
  echo "DZ_SSH_READ_ERROR_REASON=lock_acquire_failed"
  exit 1
fi
trap dz_ssh_release_lock EXIT

OLD_OPEN=0
READ_ERR=0
READ_REASON=""
add_read_err() {
  READ_ERR=1
  READ_REASON="${READ_REASON:+$READ_REASON;}$1"
}

if ! SS_OUT=$(ss -H -tln 2>/dev/null); then
  add_read_err "ss_read_failed"
elif grep -Eq ":${OLD_PORT}([[:space:]]|$)" <<< "$SS_OUT"; then
  OLD_OPEN=1
fi
if [ -e /etc/ssh/sshd_config.d/99-deployzap-port.conf ]; then
  if ! PORT_CONF_OUT=$(cat /etc/ssh/sshd_config.d/99-deployzap-port.conf 2>/dev/null); then
    add_read_err "sshd_port_conf_read_failed"
  elif grep -Eq "^[[:space:]]*Port[[:space:]]+${OLD_PORT}([[:space:]]|$)" <<< "$PORT_CONF_OUT"; then
    OLD_OPEN=1
  fi
fi
if [ -e /etc/systemd/system/ssh.socket.d/override.conf ]; then
  if ! OVERRIDE_OUT=$(cat /etc/systemd/system/ssh.socket.d/override.conf 2>/dev/null); then
    add_read_err "socket_override_read_failed"
  elif grep -Eq "ListenStream=(.*:)?${OLD_PORT}([[:space:]]|$)" <<< "$OVERRIDE_OUT"; then
    OLD_OPEN=1
  fi
fi

MIG_STATE="error"
MIG_PHASE="none"
WD_ARMED=0
LEGACY_MIG=0
ACTIVE_VALID=0
ACTIVE_SNAP_DIR=""

if [ -e /tmp/dz-ssh-active-snap ] || [ -L /tmp/dz-ssh-active-snap ]; then
  LEGACY_MIG=1
fi

if [ -e "$DZ_SSH_STATE_ROOT/active" ] || [ -L "$DZ_SSH_STATE_ROOT/active" ]; then
  if [ ! -f "$DZ_SSH_STATE_ROOT/active" ] || [ -L "$DZ_SSH_STATE_ROOT/active" ]; then
    add_read_err "invalid_active_pointer"
  elif ! RAW_ACTIVE=$(cat "$DZ_SSH_STATE_ROOT/active" 2>/dev/null); then
    add_read_err "active_read_failed"
  else
    ACTIVE_ID=$(printf '%s' "$RAW_ACTIVE" | tr -d '\r\n')
    if ! grep -Eq '^snap\.[A-Za-z0-9]+$' <<< "$ACTIVE_ID"; then
      add_read_err "corrupt_active_id"
    else
      CAND_DIR="${DZ_SSH_STATE_ROOT}/${ACTIVE_ID}"
      if [ ! -d "$CAND_DIR" ] || [ -L "$CAND_DIR" ] || [ ! -f "$CAND_DIR/meta.env" ] || [ -L "$CAND_DIR/meta.env" ] || [ ! -x "$CAND_DIR/restore.sh" ] || [ -L "$CAND_DIR/restore.sh" ]; then
        add_read_err "corrupt_active_snapshot"
      elif ! META_CONTENT=$(cat "$CAND_DIR/meta.env" 2>/dev/null); then
        add_read_err "meta_read_failed"
      else
        SNAP_PHASE=$(grep -E '^PHASE=' <<< "$META_CONTENT" | tail -n1 | cut -d'=' -f2- || true)
        SNAP_OLD=$(grep -E '^OLD_PORT=' <<< "$META_CONTENT" | tail -n1 | cut -d'=' -f2- || true)
        SNAP_NEW=$(grep -E '^NEW_PORT=' <<< "$META_CONTENT" | tail -n1 | cut -d'=' -f2- || true)
        case "$SNAP_PHASE" in
          dual_listen|finalizing|awaiting_confirm)
            ACTIVE_VALID=1
            ACTIVE_SNAP_DIR="$CAND_DIR"
            MIG_PHASE="$SNAP_PHASE"
            ;;
          confirmed|rolled_back)
            add_read_err "uncleaned_terminal_snapshot"
            ;;
          *)
            add_read_err "invalid_snap_phase"
            ;;
        esac
        if [ "$ACTIVE_VALID" -eq 1 ]; then
          if [ "$SNAP_OLD" != "$OLD_PORT" ]; then
            add_read_err "snap_old_port_mismatch"
          fi
          if [ -n "$REQ_NEW_PORT" ] && [ "$SNAP_NEW" != "$REQ_NEW_PORT" ]; then
            add_read_err "snap_new_port_mismatch"
          fi
          [ -f "$CAND_DIR/watchdog.armed" ] && WD_ARMED=1
        fi
      fi
    fi
  fi
fi

# Unconditionally inspect ALL snap.* entries so a corrupt active file never hides an orphan/armed snapshot.
ORPHAN_SNAP=0
ORPHAN_ARMED=0
for _od in "$DZ_SSH_STATE_ROOT"/snap.*; do
  [ -e "$_od" ] || [ -L "$_od" ] || continue
  if [ "$ACTIVE_VALID" -eq 1 ] && [ "$_od" = "$ACTIVE_SNAP_DIR" ]; then
    continue
  fi
  ORPHAN_SNAP=1
  if [ -d "$_od" ] && [ ! -L "$_od" ] && [ -f "$_od/watchdog.armed" ]; then
    ORPHAN_ARMED=1
    WD_ARMED=1
  fi
done

EXPECTED_WD_UNIT=""
if [ "$ACTIVE_VALID" -eq 1 ] && [ -f "$ACTIVE_SNAP_DIR/watchdog.unit" ] && [ ! -L "$ACTIVE_SNAP_DIR/watchdog.unit" ]; then
  EXPECTED_WD_UNIT=$(tr -d '\r\n' < "$ACTIVE_SNAP_DIR/watchdog.unit" 2>/dev/null || true)
fi
if command -v systemctl >/dev/null 2>&1; then
  if WD_UNITS_OUT=$(systemctl list-units --plain --all --no-legend 'deployzap-ssh-wd-*' 2>/dev/null); then
    while IFS= read -r _uline; do
      [ -n "$_uline" ] || continue
      _uname=$(awk '{for(i=1;i<=NF;i++) if ($i ~ /^deployzap-ssh-wd-/) { print $i; exit }}' <<< "$_uline")
      [ -n "$_uname" ] || continue
      case "$_uname" in
        deployzap-ssh-wd-*)
          if [ -n "$EXPECTED_WD_UNIT" ] && { [ "$_uname" = "${EXPECTED_WD_UNIT}.timer" ] || [ "$_uname" = "${EXPECTED_WD_UNIT}.service" ] || [ "$_uname" = "$EXPECTED_WD_UNIT" ]; }; then
            WD_ARMED=1
          else
            LEGACY_MIG=1
            WD_ARMED=1
          fi
          ;;
      esac
    done <<< "$WD_UNITS_OUT"
  elif [ -d /run/systemd/system ]; then
    add_read_err "systemctl_units_read_failed"
  fi
fi

if [ -e "$DZ_SSH_STATE_ROOT/last_confirmed" ] || [ -L "$DZ_SSH_STATE_ROOT/last_confirmed" ]; then
  if [ ! -f "$DZ_SSH_STATE_ROOT/last_confirmed" ] || [ -L "$DZ_SSH_STATE_ROOT/last_confirmed" ]; then
    add_read_err "invalid_last_confirmed"
  elif ! LAST_CONF_RAW=$(cat "$DZ_SSH_STATE_ROOT/last_confirmed" 2>/dev/null); then
    add_read_err "last_confirmed_read_failed"
  else
    LAST_CONF=$(printf '%s' "$LAST_CONF_RAW" | tr -d '\r\n')
  fi
else
  LAST_CONF=""
fi

if [ "$ORPHAN_ARMED" -eq 1 ]; then
  MIG_STATE="error"
  MIG_PHASE="orphan_armed"
elif [ "$ORPHAN_SNAP" -eq 1 ]; then
  MIG_STATE="error"
  MIG_PHASE="orphan"
elif [ "$READ_ERR" -eq 1 ]; then
  MIG_STATE="error"
  MIG_PHASE="state_error"
elif [ "$LEGACY_MIG" -eq 1 ]; then
  MIG_STATE="error"
  MIG_PHASE="legacy"
elif [ "$ACTIVE_VALID" -eq 1 ]; then
  MIG_STATE="active"
elif [ "$OLD_OPEN" -eq 1 ]; then
  MIG_STATE="active"
  MIG_PHASE="dual_listen"
else
  MIG_STATE="completed"
  if [ -n "$LAST_CONF" ] && { { [ -n "$REQ_NEW_PORT" ] && [ "$LAST_CONF" = "${OLD_PORT}:${REQ_NEW_PORT}" ]; } || { [ -z "$REQ_NEW_PORT" ] && [ "${LAST_CONF%%:*}" = "$OLD_PORT" ]; }; }; then
    MIG_PHASE="confirmed"
  else
    MIG_PHASE="none"
  fi
fi

echo "DZ_OK"
echo "DZ_OLD_SSH_PORT_OPEN=${OLD_OPEN}"
echo "DZ_SSH_MIG_STATE=${MIG_STATE}"
echo "DZ_SSH_MIG_PHASE=${MIG_PHASE}"
echo "DZ_SSH_WATCHDOG_ARMED=${WD_ARMED}"
echo "DZ_SSH_LEGACY_MIGRATION=${LEGACY_MIG}"
echo "DZ_SSH_READ_ERROR=${READ_ERR}"
if [ -n "$READ_REASON" ]; then
  echo "DZ_SSH_READ_ERROR_REASON=${READ_REASON}"
fi
