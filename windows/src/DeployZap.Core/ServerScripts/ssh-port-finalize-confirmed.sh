if [ -n "$SNAP_DIR" ]; then
  PHASE="confirmed"
  dz_write_ssh_snap_meta
  dz_write_state_file "$DZ_SSH_STATE_ROOT/last_confirmed" "${OLD_PORT}:${NEW_PORT}"
  dz_disarm_ssh_watchdog "$SNAP_DIR"
  dz_clear_active_snap_pointer "$MIG_ID"
  rm -rf "$SNAP_DIR"
fi
