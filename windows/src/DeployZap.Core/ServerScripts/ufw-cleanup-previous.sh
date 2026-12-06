# Remove stale rule for migrated non-standard previous SSH port (__PREVIOUS_SSH_PORT__/tcp)
if ! SS_PREV_OUT=$(ss -H -tln 2>/dev/null); then
  echo "ERROR: failed to read listening sockets (ss) before UFW cleanup" >&2
  echo "DZ_SS_READ_FAILED=1" >&2
  exit 1
fi
if ! grep -Eq ":__PREVIOUS_SSH_PORT__([[:space:]]|$)" <<< "$SS_PREV_OUT"; then
  if grep -qE '^\[[[:space:]]*[0-9]+\][[:space:]]+__PREVIOUS_SSH_PORT__(\/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$CURRENT_UFW"; then
    ufw --force delete limit "__PREVIOUS_SSH_PORT__/tcp" >/dev/null 2>&1 || true
    ufw --force delete allow "__PREVIOUS_SSH_PORT__/tcp" >/dev/null 2>&1 || true
    ufw --force delete limit "__PREVIOUS_SSH_PORT__" >/dev/null 2>&1 || true
    ufw --force delete allow "__PREVIOUS_SSH_PORT__" >/dev/null 2>&1 || true

    while true; do
      if ! SWEEP_PREV_UFW=$(ufw status numbered); then
        echo "ERROR: Failed to read numbered UFW rules during cleanup" >&2
        echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
        exit 1
      fi
      NUM=$(awk '/^\[[[:space:]]*[0-9]+\][[:space:]]+__PREVIOUS_SSH_PORT__(\/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\[[[:space:]]*/, ""); sub(/\].*$/, ""); n=$0+0; if (n > max) max=n } END { if (max > 0) print max }' <<< "$SWEEP_PREV_UFW")
      [ -n "$NUM" ] || break
      ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
    done
    UFW_CHANGED=1
  fi
fi
