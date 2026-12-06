if ! SS_PREV_VER_OUT=$(ss -H -tln 2>/dev/null); then
  echo "ERROR: failed to read listening sockets (ss) during UFW verification" >&2
  echo "DZ_SS_READ_FAILED=1" >&2
  exit 1
fi
if ! grep -Eq ":__PREVIOUS_SSH_PORT__([[:space:]]|$)" <<< "$SS_PREV_VER_OUT"; then
  if grep -qE '^\[[[:space:]]*[0-9]+\][[:space:]]+__PREVIOUS_SSH_PORT__(\/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$STATUS_OUT"; then
    echo "ERROR: stale previous SSH port __PREVIOUS_SSH_PORT__/tcp rule remains in UFW" >&2
    exit 1
  fi
  echo "DZ_UFW_PREV_PORT_REMOVED=1"
fi
