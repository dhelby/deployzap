set -euo pipefail
mkdir -p /root/deployzap
PENDING="/root/deployzap/install_amneziawg.sh.pending"
SIG="/root/deployzap/install_amneziawg.sh.minisig"
rm -f "$PENDING" "$SIG"
curl --retry 4 --retry-delay 3 --retry-connrefused --connect-timeout 20 --max-time 120 -fLs -o "$PENDING" __INSTALLER_URL_QUOTED__
curl --retry 4 --retry-delay 3 --retry-connrefused --connect-timeout 20 --max-time 120 -fLs -o "$SIG" __MINISIG_URL_QUOTED__
if command -v b2sum >/dev/null 2>&1; then
  B2HEX=$(b2sum "$PENDING" | awk '{print $1}')
elif command -v python3 >/dev/null 2>&1; then
  B2HEX=$(python3 -c 'import hashlib,sys; print(hashlib.blake2b(open(sys.argv[1],"rb").read(), digest_size=64).hexdigest())' "$PENDING")
else
  echo "ERROR: neither b2sum nor python3 available to hash installer" >&2
  rm -f "$PENDING" "$SIG"
  exit 1
fi
head -n 60 "$PENDING" | grep -E 'SCRIPT_VERSION=' || true
printf 'DZ_INSTALLER_B2SUM=%s\n' "$B2HEX"
echo '===DZ_MINISIG_BEGIN==='
cat "$SIG"
echo ''
echo '===DZ_MINISIG_END==='
        
