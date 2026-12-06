#!/usr/bin/env bash
set -euo pipefail

echo '[DeployZap] Starting on-the-fly cleanup of third-party AmneziaWG installation...'

# 1. Verified safety backup of host and Docker AmneziaWG configs/keys before deleting anything
BACKUP_STAGE=$(mktemp -d /tmp/dz-awg-backup.XXXXXX)
chmod 700 "$BACKUP_STAGE"
trap 'rm -rf "$BACKUP_STAGE"' EXIT
REQ_FILES=()
HOST_CONFS=0
HOST_HAS_KEY=0
if [ -d /etc/amnezia/amneziawg ]; then
  mkdir -p "$BACKUP_STAGE/host/etc/amnezia"
  cp -a /etc/amnezia/amneziawg "$BACKUP_STAGE/host/etc/amnezia/amneziawg"
fi
if [ -f /etc/wireguard/awg0.conf ]; then
  mkdir -p "$BACKUP_STAGE/host/etc/wireguard"
  cp -a /etc/wireguard/awg0.conf "$BACKUP_STAGE/host/etc/wireguard/awg0.conf"
fi
while IFS= read -r -d '' f; do
  HOST_CONFS=1
  if [ ! -s "$f" ]; then
    echo "ERROR: Empty host VPN config file $(basename "$f"); aborting without deleting configs." >&2
    exit 1
  fi
  if grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]+' "$f"; then
    HOST_HAS_KEY=1
  fi
  REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
done < <(find "$BACKUP_STAGE/host" -type f -name '*.conf' -print0 2>/dev/null || true)
while IFS= read -r -d '' f; do
  if [ ! -s "$f" ] || ! grep -q '[^[:space:]]' "$f"; then
    echo "ERROR: Empty host key file $(basename "$f"); aborting without deleting configs." >&2
    exit 1
  fi
  HOST_HAS_KEY=1
  REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
done < <(find "$BACKUP_STAGE/host" -type f -iname '*key*' -print0 2>/dev/null || true)
while IFS= read -r -d '' f; do
  if [ ! -s "$f" ]; then
    echo "ERROR: Empty host clientsTable; aborting without deleting configs." >&2
    exit 1
  fi
  REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
done < <(find "$BACKUP_STAGE/host" -type f -name 'clientsTable' -print0 2>/dev/null || true)
if [ "$HOST_CONFS" -eq 1 ] && [ "$HOST_HAS_KEY" -eq 0 ]; then
  echo 'ERROR: Host VPN config found without non-empty PrivateKey or key file; aborting without deleting configs.' >&2
  exit 1
fi
