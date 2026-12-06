if [ "${#REQ_FILES[@]}" -gt 0 ] || find "$BACKUP_STAGE" -type f 2>/dev/null | grep -q .; then
  BACKUP="/root/awg_thirdparty_backup_$(date +%F_%H-%M-%S).tar.gz"
  umask 077
  if ! tar -czf "$BACKUP" -C "$BACKUP_STAGE" .; then
    echo 'ERROR: Failed to create backup archive before cleanup; aborting without deleting configs.' >&2
    rm -f "$BACKUP" 2>/dev/null || true
    exit 1
  fi
  if ! LISTING=$(tar -tzf "$BACKUP" 2>/dev/null); then
    echo 'ERROR: Backup archive verification failed (tar -tzf failed); aborting without deleting configs.' >&2
    rm -f "$BACKUP" 2>/dev/null || true
    exit 1
  fi
  if [ ! -s "$BACKUP" ] || [ -z "$LISTING" ]; then
    echo 'ERROR: Backup archive is empty; aborting without deleting configs.' >&2
    rm -f "$BACKUP" 2>/dev/null || true
    exit 1
  fi
  NORM_LISTING=$(printf '%s\n' "$LISTING" | sed 's|^\./||')
  for rel in "${REQ_FILES[@]+${REQ_FILES[@]}}"; do
    if ! printf '%s\n' "$NORM_LISTING" | grep -Fxq "$rel"; then
      echo "ERROR: Backup archive missing required file '$rel'; aborting without deleting configs." >&2
      rm -f "$BACKUP" 2>/dev/null || true
      exit 1
    fi
  done
  chmod 600 "$BACKUP"
  echo "[DeployZap] Verified backup saved: $BACKUP"
fi
