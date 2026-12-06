set -euo pipefail
SCRIPT="/root/deployzap/install_amneziawg.sh"
test -x "$SCRIPT"

# 1. Verified backup of configs, keys & setup_state BEFORE invoking --uninstall
BACKUP_STAGE=$(mktemp -d /tmp/dz-bivlked-backup.XXXXXX)
chmod 700 "$BACKUP_STAGE"
trap 'rm -rf "$BACKUP_STAGE"' EXIT
for d in /etc/amnezia/amneziawg /root/awg; do
  if [ -d "$d" ]; then
    mkdir -p "${BACKUP_STAGE}${d%/*}"
    cp -a "$d" "${BACKUP_STAGE}${d}"
  fi
done

REQ_FILES=()
HAS_KEY=0
CONFS_FOUND=0
while IFS= read -r -d '' f; do
  CONFS_FOUND=1
  if [ ! -s "$f" ]; then
    echo "ERROR: Empty VPN config file $(basename "$f"); aborting --uninstall without deleting configs." >&2
    exit 1
  fi
  if grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]+' "$f"; then
    HAS_KEY=1
  fi
  REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
done < <(find "$BACKUP_STAGE" -type f -name '*.conf' -print0 2>/dev/null || true)

while IFS= read -r -d '' f; do
  if [ ! -s "$f" ] || ! grep -q '[^[:space:]]' "$f"; then
    echo "ERROR: Empty key file $(basename "$f"); aborting --uninstall without deleting configs." >&2
    exit 1
  fi
  HAS_KEY=1
  REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
done < <(find "$BACKUP_STAGE" -type f -iname '*key*' -print0 2>/dev/null || true)

while IFS= read -r -d '' f; do
  if [ ! -s "$f" ]; then
    echo "ERROR: Empty clientsTable file; aborting --uninstall without deleting configs." >&2
    exit 1
  fi
  REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
done < <(find "$BACKUP_STAGE" -type f -name 'clientsTable' -print0 2>/dev/null || true)

if [ "$CONFS_FOUND" -eq 1 ] && [ "$HAS_KEY" -eq 0 ]; then
  echo "ERROR: VPN config found without non-empty PrivateKey or key file; aborting --uninstall without deleting configs." >&2
  exit 1
fi

if [ -e "$BACKUP_STAGE/root/awg/setup_state" ]; then
  if [ ! -s "$BACKUP_STAGE/root/awg/setup_state" ]; then
    echo "ERROR: Empty /root/awg/setup_state; aborting --uninstall without deleting state." >&2
    exit 1
  fi
  REQ_FILES+=("root/awg/setup_state")
fi

if [ "${#REQ_FILES[@]}" -gt 0 ] || find "$BACKUP_STAGE" -type f 2>/dev/null | grep -q .; then
  BACKUP="/root/awg_bivlked_backup_$(date +%F_%H-%M-%S).tar.gz"
  umask 077
  if ! tar -czf "$BACKUP" -C "$BACKUP_STAGE" .; then
    echo 'ERROR: Failed to create backup archive; aborting without deleting configs.' >&2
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

echo "[DeployZap] Running verified install_amneziawg.sh --uninstall --yes --no-color..."
bash "$SCRIPT" --uninstall --yes --no-color

# Ensure no stale awg0 interface or /root/awg state remains
if ip link show awg0 >/dev/null 2>&1; then
  ip link set dev awg0 down 2>/dev/null || true
  ip link delete dev awg0 2>/dev/null || true
fi
rm -rf /root/awg 2>/dev/null || true
echo "DZ_CLEANUP_SCRIPT_DONE=1"
        
