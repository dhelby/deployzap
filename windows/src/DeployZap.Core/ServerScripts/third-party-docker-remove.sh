
# 2. Stop and remove AmneziaWG Docker containers using the exact verified IDs
if command -v docker >/dev/null 2>&1 && [ "${#AWG_CONTAINERS[@]}" -gt 0 ]; then
  for entry in "${AWG_CONTAINERS[@]}"; do
    cid="${entry%% *}"
    cname="${entry#* }"
    echo "[DeployZap] Removing Docker container: $cname ($cid)"
    docker rm -f "$cid" >/dev/null 2>&1 || true
  done
  IMAGES=$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -iE 'amnezia-awg' || true)
  for img in $IMAGES; do
    docker rmi -f "$img" >/dev/null 2>&1 || true
  done
fi
