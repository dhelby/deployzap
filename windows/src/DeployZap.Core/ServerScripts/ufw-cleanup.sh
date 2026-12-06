set -euo pipefail
SSH_PORT=__ACTIVE_SSH_PORT__
AWG_PORT=__AWG_PORT__

if ! command -v ufw >/dev/null 2>&1; then
  echo "ERROR: ufw is not installed" >&2
  exit 1
fi

__UFW_AUDIT_FUNCTIONS__

if ! UFW_STATUS_RAW=$(ufw status 2>&1); then
  echo "ERROR: Failed to read UFW status: ${UFW_STATUS_RAW}" >&2
  echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
  exit 1
fi

UFW_CHANGED=0
WAS_UFW_ACTIVE=0
if grep -qi "Status: active" <<< "$UFW_STATUS_RAW"; then
  WAS_UFW_ACTIVE=1
  if ! CURRENT_UFW=$(ufw status numbered); then
    echo "ERROR: Failed to read numbered UFW rules" >&2
    echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
    exit 1
  fi

  # Fail closed before calling ufw allow/limit (which would silently overwrite a conflicting DENY rule)
  load_ufw_unified_rules numbered "$CURRENT_UFW" || exit 1
  check_ufw_unified_policy "${SSH_PORT}" "tcp" 0 || exit 1
  SSH_ALREADY_ALLOWED="$UFW_PORT_ALREADY_ALLOWED"
  check_ufw_unified_policy "${AWG_PORT}" "udp" 0 || exit 1
  AWG_ALREADY_ALLOWED="$UFW_PORT_ALREADY_ALLOWED"

  # Ensure desired SSH and AWG ports are allowed before pruning, without calling allow/limit if already covered or exact-blocked
  if [ "$SSH_ALREADY_ALLOWED" -ne 1 ]; then
    check_ufw_unified_no_exact_deny "${SSH_PORT}" "tcp" || exit 1
    ufw limit "${SSH_PORT}/tcp" comment "SSH Rate Limit"
    UFW_CHANGED=1
  fi
  if [ "$AWG_ALREADY_ALLOWED" -ne 1 ]; then
    check_ufw_unified_no_exact_deny "${AWG_PORT}" "udp" || exit 1
    ufw allow "${AWG_PORT}/udp" comment "AmneziaWG VPN"
    UFW_CHANGED=1
  fi
else
  if ! ADDED_UFW=$(ufw show added); then
    echo "ERROR: Failed to read saved UFW rules" >&2
    echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
    exit 1
  fi
  load_ufw_unified_rules added "$ADDED_UFW" || exit 1
  check_ufw_unified_policy "${SSH_PORT}" "tcp" 0 || exit 1
  SSH_ALREADY_ALLOWED="$UFW_PORT_ALREADY_ALLOWED"
  check_ufw_unified_policy "${AWG_PORT}" "udp" 0 || exit 1
  AWG_ALREADY_ALLOWED="$UFW_PORT_ALREADY_ALLOWED"

  if [ "$SSH_ALREADY_ALLOWED" -ne 1 ]; then
    check_ufw_unified_no_exact_deny "${SSH_PORT}" "tcp" || exit 1
    ufw limit "${SSH_PORT}/tcp" comment "SSH Rate Limit"
  fi
  if [ "$AWG_ALREADY_ALLOWED" -ne 1 ]; then
    check_ufw_unified_no_exact_deny "${AWG_PORT}" "udp" || exit 1
    ufw allow "${AWG_PORT}/udp" comment "AmneziaWG VPN"
  fi
  ufw --force enable
  if ! CURRENT_UFW=$(ufw status numbered); then
    echo "ERROR: Failed to read numbered UFW rules after enable" >&2
    echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
    exit 1
  fi
fi

# Remove explicit port 22 rules and only those OpenSSH rules proven to carry only port 22 / already-covered ports
if [ "$SSH_PORT" -ne 22 ]; then
  if grep -qE '^\[[[:space:]]*[0-9]+\][[:space:]]+22(\/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$CURRENT_UFW"; then
    ufw --force delete allow 22/tcp >/dev/null 2>&1 || true
    ufw --force delete limit 22/tcp >/dev/null 2>&1 || true
    ufw --force delete allow 22 >/dev/null 2>&1 || true
    ufw --force delete limit 22 >/dev/null 2>&1 || true

    # Sweep any remaining numbered rules targeting port 22 (reverse order keeps indices stable)
    while true; do
      if ! SWEEP_P22_UFW=$(ufw status numbered); then
        echo "ERROR: Failed to read numbered UFW rules during cleanup" >&2
        echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
        exit 1
      fi
      NUM=$(awk '/^\[[[:space:]]*[0-9]+\][[:space:]]+22(\/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\[[[:space:]]*/, ""); sub(/\].*$/, ""); n=$0+0; if (n > max) max=n } END { if (max > 0) print max }' <<< "$SWEEP_P22_UFW")
      [ -n "$NUM" ] || break
      ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
    done
    UFW_CHANGED=1
  fi
  if ! CUR_STAGE5_UFW=$(ufw status numbered); then
    echo "ERROR: Failed to read numbered UFW rules before OpenSSH cleanup" >&2
    echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
    exit 1
  fi
  load_ufw_unified_rules numbered "$CUR_STAGE5_UFW" || exit 1
  DEL_STAGE5_OS=$(list_deletable_openssh_rule_numbers "${SSH_PORT}" "${AWG_PORT}" | sort -rn || true)
  if [ -n "$DEL_STAGE5_OS" ]; then
    for NUM in $DEL_STAGE5_OS; do
      ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
    done
    UFW_CHANGED=1
  fi
fi
__PREVIOUS_CLEANUP_BLOCK__
if [ "$WAS_UFW_ACTIVE" -eq 0 ]; then
  if [ "$UFW_CHANGED" -eq 1 ]; then
    ufw reload
  fi
elif ! UFW_POST_ST=$(ufw status 2>/dev/null) || ! grep -qi "Status: active" <<< "$UFW_POST_ST"; then
  ufw --force enable
  UFW_CHANGED=1
elif [ "$UFW_CHANGED" -eq 1 ]; then
  ufw reload
fi

if ! STATUS_OUT=$(ufw status numbered); then
  echo "ERROR: Failed to read final UFW rules" >&2
  echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
  exit 1
fi
printf '%s\n' "$STATUS_OUT"

UFW_FIN_ST=$(ufw status 2>/dev/null || true)
grep -qi "Status: active" <<< "$UFW_FIN_ST" || { echo "ERROR: UFW is not active" >&2; exit 1; }

load_ufw_unified_rules numbered "$STATUS_OUT" || exit 1
check_ufw_unified_policy "${SSH_PORT}" "tcp" 1 || exit 1
check_ufw_unified_policy "${AWG_PORT}" "udp" 1 || exit 1

if [ "$SSH_PORT" -ne 22 ]; then
  if grep -qE '^\[[[:space:]]*[0-9]+\][[:space:]]+22(\/tcp)?([[:space:]]+\(v6\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$STATUS_OUT"; then
    echo "ERROR: stale port 22 rule remains in UFW" >&2
    exit 1
  fi
  OS_STAGE5_AUDIT=$(audit_ufw_openssh_port22 "${SSH_PORT}" "${AWG_PORT}")
  case "$OS_STAGE5_AUDIT" in
    STALE_DELETABLE)
      echo "ERROR: stale port 22 rule remains in UFW" >&2
      exit 1
      ;;
    UNCONFIRMED)
      echo "WARNING: OpenSSH rule remains in UFW and compiled user.rules ports could not be verified as free of port 22" >&2
      echo "DZ_UFW_PORT22_REMOVED=0"
      ;;
    CONFIRMED)
      echo "DZ_UFW_PORT22_REMOVED=1"
      ;;
  esac
else
  echo "DZ_UFW_PORT22_REMOVED=0"
fi
__PREVIOUS_VERIFY_BLOCK__
echo "DZ_UFW_CLEANED=1"
        
