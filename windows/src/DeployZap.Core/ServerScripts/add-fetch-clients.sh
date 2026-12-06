set -euo pipefail
SERVER_CONF="/etc/amnezia/amneziawg/awg0.conf"
MANAGED_FILE="/root/deployzap/managed_clients"
umask 077
if [ -L /root/deployzap ] || [ -L "$MANAGED_FILE" ]; then
  echo "ERROR: managed_clients path is a symlink" >&2
  exit 1
fi
mkdir -p /root/deployzap && chmod 700 /root/deployzap
touch "$MANAGED_FILE" && chmod 600 "$MANAGED_FILE"

ADD_STDOUT_FILE=$(mktemp /root/deployzap/.add_stdout.tmp.XXXXXX)
ADD_STDERR_FILE=$(mktemp /root/deployzap/.add_stderr.tmp.XXXXXX)
MAN_TMP=""
cleanup_add_tmp() {
  rm -f "$ADD_STDOUT_FILE" "$ADD_STDERR_FILE" ${MAN_TMP:+"$MAN_TMP"} 2>/dev/null || true
}
trap cleanup_add_tmp EXIT

# Ignore SIGHUP while creating clients and committing confirmed pubkeys so an SSH drop
# during bundle streaming does not prevent recording verified status=created clients.
trap '' HUP

ADD_RC=0
bash /root/awg/manage_amneziawg.sh add __QUOTED_NAMES__ __PSK_FLAG__ --no-color --json >"$ADD_STDOUT_FILE" 2>"$ADD_STDERR_FILE" || ADD_RC=$?

extract_created_clients() {
  local json_file="$1"
  shift
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$json_file" "$@" <<'DZ_PY_EOF'
import json, sys

path = sys.argv[1]
allowed = set(sys.argv[2:])
with open(path, "r", encoding="utf-8", errors="replace") as f:
    raw = f.read()

def extract(obj):
    if not isinstance(obj, dict):
        return None
    res = obj.get("results")
    if not isinstance(res, list):
        return None
    out = []
    for item in res:
        if not isinstance(item, dict):
            continue
        name = item.get("name")
        status = item.get("status")
        if isinstance(name, str) and name in allowed and status == "created":
            out.append(name)
    return out

dec = json.JSONDecoder()
candidates = []
pos = 0
while True:
    idx = raw.find("{", pos)
    if idx < 0:
        break
    try:
        obj, end = dec.raw_decode(raw, idx)
        res = extract(obj)
        if res is not None:
            candidates.append(res)
        pos = end
    except Exception:
        pos = idx + 1

found = candidates[-1] if candidates else []
seen = set()
for n in found:
    if n not in seen:
        seen.add(n)
        print(n)
DZ_PY_EOF
  else
    awk '
      { buf = buf $0 "\n" }
      END {
        if (!match(buf, /"results"[[:space:]]*:[[:space:]]*\[/)) exit 0
        s = substr(buf, RSTART + RLENGTH)
        len = length(s)
        in_str = 0; esc = 0; obj_depth = 0; arr_depth = 1; obj = ""
        for (i = 1; i <= len; i++) {
          c = substr(s, i, 1)
          if (obj_depth > 0) obj = obj c
          if (in_str) {
            if (esc) { esc = 0 }
            else if (c == "\\") { esc = 1 }
            else if (c == "\"") { in_str = 0 }
            continue
          }
          if (c == "\"") { in_str = 1; continue }
          if (c == "[") { arr_depth++; continue }
          if (c == "]") {
            arr_depth--
            if (arr_depth == 0) break
            continue
          }
          if (c == "{") {
            if (obj_depth == 0) obj = "{"
            obj_depth++
            continue
          }
          if (c == "}") {
            obj_depth--
            if (obj_depth == 0) {
              if (obj ~ /"status"[[:space:]]*:[[:space:]]*"created"/) {
                if (match(obj, /"name"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
                  seg = substr(obj, RSTART, RLENGTH)
                  sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", seg)
                  sub(/"$/, "", seg)
                  if (seg != "" && !seen[seg]++) print seg
                }
              }
              obj = ""
            }
            continue
          }
        }
      }
    ' "$json_file"
  fi
}

REQ_NAMES_SET="|"
for _rn in __QUOTED_NAMES__; do
  REQ_NAMES_SET="${REQ_NAMES_SET}${_rn}|"
done

CREATED_NAMES=$(extract_created_clients "$ADD_STDOUT_FILE" __QUOTED_NAMES__ 2>/dev/null || true)
CONFIRMED_CREATED_SET="|"
if [ -n "$CREATED_NAMES" ]; then
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    case "$REQ_NAMES_SET" in
      *"|${name}|"*) ;;
      *) continue ;;
    esac
    CONF_FILE="/root/awg/${name}.conf"
    if [ -s "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ]; then
      PRIV=$(awk '/^[[:space:]]*PrivateKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); print v; exit}' "$CONF_FILE" 2>/dev/null || true)
      PUB=""
      if [ -n "$PRIV" ] && command -v awg >/dev/null 2>&1; then
        PUB=$(printf '%s\n' "$PRIV" | awg pubkey 2>/dev/null || true)
      elif [ -n "$PRIV" ] && command -v wg >/dev/null 2>&1; then
        PUB=$(printf '%s\n' "$PRIV" | wg pubkey 2>/dev/null || true)
      fi
      if [ -n "$PUB" ] && [ -f "$SERVER_CONF" ] && [ ! -L "$SERVER_CONF" ] && awk -v pub="$PUB" '/^[[:space:]]*PublicKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); if (v == pub) { found=1; exit 0 }} END { exit(found ? 0 : 1) }' "$SERVER_CONF"; then
        MAN_TMP=$(mktemp /root/deployzap/.managed.tmp.XXXXXX)
        awk -v n="$name" -F'|' '$1 != n { print }' "$MANAGED_FILE" > "$MAN_TMP" 2>/dev/null || true
        printf '%s|%s\n' "$name" "$PUB" >> "$MAN_TMP"
        chmod 600 "$MAN_TMP"
        mv -f "$MAN_TMP" "$MANAGED_FILE"
        MAN_TMP=""
        CONFIRMED_CREATED_SET="${CONFIRMED_CREATED_SET}${name}|"
      fi
    fi
  done <<< "$CREATED_NAMES"
fi
rm -f /root/deployzap/pending_add_clients 2>/dev/null || true

trap - HUP

[ -s "$ADD_STDOUT_FILE" ] && cat "$ADD_STDOUT_FILE"
[ -s "$ADD_STDERR_FILE" ] && cat "$ADD_STDERR_FILE" >&2

if [ "$ADD_RC" -ne 0 ]; then
  exit "$ADD_RC"
fi

for name in __QUOTED_NAMES__; do
  case "$CONFIRMED_CREATED_SET" in
    *"|${name}|"*) ;;
    *)
      echo "ERROR: client '${name}' was not confirmed as status=created with a matching server peer key" >&2
      exit 1
      ;;
  esac
done

echo '===DZ_BUNDLE_START==='
for name in __QUOTED_NAMES__; do
  for ext in conf png vpnuri vpnuri.png; do
    f="/root/awg/${name}.${ext}"
    if [ -f "$f" ] && [ ! -L "$f" ]; then
      printf '===DZ_BEGIN:%s:%s===\n' "$name" "$ext"
      base64 "$f"
      printf '\n===DZ_END:%s:%s===\n' "$name" "$ext"
    fi
  done
done
