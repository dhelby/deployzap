set -euo pipefail
SERVER_CONF="/etc/amnezia/amneziawg/awg0.conf"
PENDING_BUNDLED_FILE="/root/deployzap/pending_bundled_remove_pubkeys"
if [ -L /root/deployzap ] || [ -L "$PENDING_BUNDLED_FILE" ]; then
  echo "ERROR: pending bundled remove path is a symlink" >&2
  exit 1
fi
mkdir -p /root/deployzap && chmod 700 /root/deployzap

extract_bundled_pubkeys() {
  for name in my_laptop my_phone; do
    if [ -s "/root/awg/${name}.conf" ]; then
      PRIV=$(awk '/^[[:space:]]*PrivateKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); print v; exit}' "/root/awg/${name}.conf" 2>/dev/null || true)
      if [ -n "$PRIV" ] && command -v awg >/dev/null 2>&1; then
        printf '%s\n' "$PRIV" | awg pubkey 2>/dev/null || true
      elif [ -n "$PRIV" ] && command -v wg >/dev/null 2>&1; then
        printf '%s\n' "$PRIV" | wg pubkey 2>/dev/null || true
      fi
    fi
  done
  if [ -f "$SERVER_CONF" ]; then
    awk '
      /^\[Interface\]/ { flush(); in_peer=0; next }
      /^\[Peer\]/ { flush(); in_peer=1; next }
      /^#[[:space:]]*BEGIN_PEER[[:space:]]+(my_laptop|my_phone)[[:space:]]*$/ {
        if (!in_peer) { flush(); pre_match=1 } else { blk_match=1 }
        next
      }
      /^#_Name[[:space:]]*=[[:space:]]*(my_laptop|my_phone)[[:space:]]*$/ { blk_match=1; next }
      in_peer && /^[[:space:]]*PublicKey[[:space:]]*=/ {
        v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); blk_pub=v; next
      }
      END { flush() }
      function flush() {
        if (in_peer && (pre_match || blk_match) && blk_pub != "") print blk_pub
        blk_pub=""; blk_match=0
        if (!in_peer) pre_match=0
      }
    ' "$SERVER_CONF" 2>/dev/null || true
  fi
}

NEW_BUNDLED_PUBS=$(extract_bundled_pubkeys | sort -u || true)
if [ -n "$NEW_BUNDLED_PUBS" ]; then
  umask 077
  PEND_TMP=$(mktemp /root/deployzap/.bundled_remove.tmp.XXXXXX)
  if [ -f "$PENDING_BUNDLED_FILE" ]; then
    cat "$PENDING_BUNDLED_FILE" > "$PEND_TMP" 2>/dev/null || true
    printf '\n' >> "$PEND_TMP"
  fi
  printf '%s\n' "$NEW_BUNDLED_PUBS" >> "$PEND_TMP"
  awk 'NF' "$PEND_TMP" | sort -u > "${PEND_TMP}.u"
  chmod 600 "${PEND_TMP}.u"
  mv -f "${PEND_TMP}.u" "$PENDING_BUNDLED_FILE"
  rm -f "$PEND_TMP" 2>/dev/null || true
fi

TO_REMOVE=()
for name in my_laptop my_phone; do
  if [ -f "/root/awg/${name}.conf" ] || grep -qE "^(# BEGIN_PEER[[:space:]]+${name}|#_Name[[:space:]]*=[[:space:]]*${name})[[:space:]]*$" "$SERVER_CONF" 2>/dev/null; then
    TO_REMOVE+=("$name")
  fi
done
if [ "${#TO_REMOVE[@]}" -gt 0 ]; then
  REM_RC=0
  REM_OUT=$(AWG_STRICT_CONFIRM=1 bash /root/awg/manage_amneziawg.sh remove "${TO_REMOVE[@]}" --yes --no-color --json 2>&1) || REM_RC=$?
  printf '%s\n' "$REM_OUT"
  if [ "$REM_RC" -ne 0 ]; then
    exit "$REM_RC"
  fi
  if grep -Eq '"applied"[[:space:]]*:[[:space:]]*false' <<< "$REM_OUT"; then
    echo "ERROR: bundled profile removal reported applied=false" >&2
    exit 1
  fi
fi
for name in my_laptop my_phone; do
  if [ -f "/root/awg/${name}.conf" ] || grep -qE "^(# BEGIN_PEER[[:space:]]+${name}|#_Name[[:space:]]*=[[:space:]]*${name})[[:space:]]*$" "$SERVER_CONF" 2>/dev/null; then
    echo "ERROR: bundled profile ${name} still exists after removal" >&2
    exit 1
  fi
done
if [ -s "$PENDING_BUNDLED_FILE" ]; then
  if [ -L "$PENDING_BUNDLED_FILE" ]; then
    echo "ERROR: pending bundled remove file is a symlink" >&2
    exit 1
  fi
  LIVE_PEERS=""
  if command -v ip >/dev/null 2>&1; then
    if ! IP_OUT=$(ip link show awg0 2>&1); then
      echo "ERROR: failed to verify live awg0 interface for pending bundled peers: ${IP_OUT}" >&2
      exit 1
    fi
  fi
  if command -v awg >/dev/null 2>&1; then
    if ! LIVE_PEERS=$(awg show awg0 peers 2>&1); then
      echo "ERROR: failed to read live awg0 peers via awg: ${LIVE_PEERS}" >&2
      exit 1
    fi
  elif command -v wg >/dev/null 2>&1; then
    if ! LIVE_PEERS=$(wg show awg0 peers 2>&1); then
      echo "ERROR: failed to read live awg0 peers via wg: ${LIVE_PEERS}" >&2
      exit 1
    fi
  else
    echo "ERROR: neither awg nor wg is available to verify live awg0 peers" >&2
    exit 1
  fi
  if [ -n "$LIVE_PEERS" ]; then
    while IFS= read -r bpub || [ -n "$bpub" ]; do
      bpub=$(printf '%s' "$bpub" | tr -d '\r')
      [ -n "$bpub" ] || continue
      if grep -Fxq "$bpub" <<< "$LIVE_PEERS"; then
        echo "ERROR: bundled peer ${bpub} still present on live awg0 interface" >&2
        exit 1
      fi
    done < "$PENDING_BUNDLED_FILE"
  fi
  rm -f "$PENDING_BUNDLED_FILE" 2>/dev/null || true
fi
echo "DZ_BUNDLED_REMOVED=1"
