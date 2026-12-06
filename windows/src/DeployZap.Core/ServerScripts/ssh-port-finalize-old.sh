OLD_PORT=__OLD_PORT__
if command -v ufw >/dev/null 2>&1; then
  if ! UFW_ST_RAW=$(ufw status 2>&1); then
    echo "ERROR: Failed to read UFW status before cleanup: ${UFW_ST_RAW}" >&2
    echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
    exit 1
  fi
  if ! SS_PRUNE_OUT=$(ss -H -tln 2>/dev/null); then
    echo "ERROR: failed to read listening sockets (ss) before UFW cleanup" >&2
    echo "DZ_SS_READ_FAILED=1" >&2
    exit 1
  fi
  if grep -qi "Status: active" <<< "$UFW_ST_RAW" && ! grep -Eq ":${OLD_PORT}([[:space:]]|$)" <<< "$SS_PRUNE_OUT"; then
    __UFW_AUDIT_FUNCTIONS__
    if ! PRE_UFW=$(ufw status numbered); then
      echo "ERROR: Failed to read numbered UFW rules before cleanup" >&2
      echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
      exit 1
    fi
    load_ufw_unified_rules numbered "$PRE_UFW" || exit 1
    check_ufw_unified_policy "${NEW_PORT}" "tcp" 0 || exit 1
    if [ "$UFW_PORT_ALREADY_ALLOWED" -ne 1 ]; then
      check_ufw_unified_no_exact_deny "${NEW_PORT}" "tcp" || exit 1
      ufw limit "${NEW_PORT}/tcp" comment "SSH Rate Limit"
    fi

    ufw --force delete limit "${OLD_PORT}/tcp" 2>/dev/null || true
    ufw --force delete allow "${OLD_PORT}/tcp" 2>/dev/null || true
    ufw --force delete limit "${OLD_PORT}" 2>/dev/null || true
    ufw --force delete allow "${OLD_PORT}" 2>/dev/null || true
    while true; do
      if ! SWEEP_UFW=$(ufw status numbered); then
        echo "ERROR: Failed to read numbered UFW rules during cleanup" >&2
        echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
        exit 1
      fi
      NUM=$(awk '/^\[[[:space:]]*[0-9]+\][[:space:]]+__OLD_PORT__(\/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\[[[:space:]]*/, ""); sub(/\].*$/, ""); n=$0+0; if (n > max) max=n } END { if (max > 0) print max }' <<< "$SWEEP_UFW")
      [ -n "$NUM" ] || break
      ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
    done
    if [ "$OLD_PORT" -eq 22 ]; then
      if ! CUR_CLEAN_UFW=$(ufw status numbered); then
        echo "ERROR: Failed to read numbered UFW rules before OpenSSH cleanup" >&2
        echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
        exit 1
      fi
      load_ufw_unified_rules numbered "$CUR_CLEAN_UFW" || exit 1
      DEL_OS_NUMS=$(list_deletable_openssh_rule_numbers "${NEW_PORT}" "" | sort -rn || true)
      if [ -n "$DEL_OS_NUMS" ]; then
        for NUM in $DEL_OS_NUMS; do
          ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
        done
      fi
    fi
    ufw reload >/dev/null 2>&1 || true
    if ! FINAL_UFW=$(ufw status numbered); then
      echo "ERROR: Failed to read final UFW rules after cleanup" >&2
      echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
      exit 1
    fi
    if grep -qE '^\[[[:space:]]*[0-9]+\][[:space:]]+__OLD_PORT__(\/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$FINAL_UFW"; then
      echo "ERROR: stale SSH port __OLD_PORT__/tcp rule remains in UFW" >&2
      exit 1
    fi
    load_ufw_unified_rules numbered "$FINAL_UFW" || exit 1
    if [ "$OLD_PORT" -eq 22 ]; then
      OS_FIN_AUDIT=$(audit_ufw_openssh_port22 "${NEW_PORT}" "")
      if [ "$OS_FIN_AUDIT" = "STALE_DELETABLE" ]; then
        echo "ERROR: stale OpenSSH rule remains in UFW" >&2
        exit 1
      fi
    fi
    check_ufw_unified_policy "${NEW_PORT}" "tcp" 1 || exit 1
    echo "DZ_UFW_OLD_PORT_PRUNED=1"
  fi
fi
