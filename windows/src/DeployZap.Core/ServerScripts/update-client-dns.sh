set -euo pipefail
CFG="/root/awg/awgsetup_cfg.init"
[ -f "$CFG" ] || { echo "ERROR: $CFG not found" >&2; exit 1; }
DZ_DNS=__NORMALIZED_DNS_QUOTED__
TMP=$(mktemp /root/awg/.awgsetup_cfg.tmp.XXXXXX)
trap 'rm -f "$TMP"' EXIT
awk -v dns="$DZ_DNS" '
  BEGIN { updated = 0 }
  /^export CLIENT_DNS=/ {
    print "export CLIENT_DNS=\x27" dns "\x27"
    updated = 1
    next
  }
  { print }
  END {
    if (!updated) {
      print "export CLIENT_DNS=\x27" dns "\x27"
    }
  }
' "$CFG" > "$TMP"
chmod 600 "$TMP"
mv "$TMP" "$CFG"
trap - EXIT
grep -Fxq "export CLIENT_DNS='${DZ_DNS}'" "$CFG"
echo "DZ_DNS_UPDATED=1"
        
