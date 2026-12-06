set -euo pipefail
SERVER_CONF="/etc/amnezia/amneziawg/awg0.conf"
MANAGED_FILE="/root/deployzap/managed_clients"
LIVE_PEERS=""
HAS_LIVE_CHECK=0
if command -v awg >/dev/null 2>&1; then
  HAS_LIVE_CHECK=1
  LIVE_PEERS=$(awg show awg0 peers 2>/dev/null || true)
elif command -v wg >/dev/null 2>&1; then
  HAS_LIVE_CHECK=1
  LIVE_PEERS=$(wg show awg0 peers 2>/dev/null || true)
fi
MANAGED_BUNDLE_NAMES=""
for name in __QUOTED_NAMES__; do
  CONF_FILE="/root/awg/${name}.conf"
  HAS_CONF=0
  IS_PEER=0
  HAS_PSK=0
  IS_MANAGED=0
  PUB=""
  if [ -s "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ]; then
    HAS_CONF=1
    if grep -Eq '^[[:space:]]*PresharedKey[[:space:]]*=[[:space:]]*[^[:space:]]+' "$CONF_FILE"; then
      HAS_PSK=1
    fi
    if [ -f "$SERVER_CONF" ]; then
      PRIV=$(awk '/^[[:space:]]*PrivateKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); print v; exit}' "$CONF_FILE" 2>/dev/null || true)
      if [ -n "$PRIV" ] && command -v awg >/dev/null 2>&1; then
        PUB=$(printf '%s\n' "$PRIV" | awg pubkey 2>/dev/null || true)
      elif [ -n "$PRIV" ] && command -v wg >/dev/null 2>&1; then
        PUB=$(printf '%s\n' "$PRIV" | wg pubkey 2>/dev/null || true)
      fi
      if [ -n "$PUB" ] && awk -v pub="$PUB" '/^[[:space:]]*PublicKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); if (v == pub) { found=1; exit 0 }} END { exit(found ? 0 : 1) }' "$SERVER_CONF"; then
        if [ "$HAS_LIVE_CHECK" -eq 0 ] || grep -Fxq "$PUB" <<< "$LIVE_PEERS"; then
          IS_PEER=1
        fi
      fi
    fi
  fi
  if [ -n "$PUB" ] && [ ! -L /root/deployzap ] && [ -f "$MANAGED_FILE" ] && [ ! -L "$MANAGED_FILE" ]; then
    if grep -Fxq "${name}|${PUB}" "$MANAGED_FILE" 2>/dev/null; then
      IS_MANAGED=1
    fi
  fi
  if [ "$IS_MANAGED" -eq 1 ]; then
    MANAGED_BUNDLE_NAMES="${MANAGED_BUNDLE_NAMES}|${name}|"
  fi
  printf 'DZ_CLIENT_STATUS:%s:CONF=%s:PEER=%s:PSK=%s:MANAGED=%s\n' "$name" "$HAS_CONF" "$IS_PEER" "$HAS_PSK" "$IS_MANAGED"
done
echo '===DZ_BUNDLE_START==='
for name in __QUOTED_NAMES__; do
  case "$MANAGED_BUNDLE_NAMES" in
    *"|${name}|"*) ;;
    *) continue ;;
  esac
  for ext in conf png vpnuri vpnuri.png; do
    f="/root/awg/${name}.${ext}"
    if [ -f "$f" ] && [ ! -L "$f" ]; then
      printf '===DZ_BEGIN:%s:%s===\n' "$name" "$ext"
      base64 "$f"
      printf '\n===DZ_END:%s:%s===\n' "$name" "$ext"
    fi
  done
done
