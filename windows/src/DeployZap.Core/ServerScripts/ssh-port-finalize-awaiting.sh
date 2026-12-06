if [ -n "$SNAP_DIR" ]; then
  PHASE="awaiting_confirm"
  dz_write_ssh_snap_meta
fi
