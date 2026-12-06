AWG_CONTAINERS=()
if command -v docker >/dev/null 2>&1; then
  if ! DOCKER_PS_OUT=$(docker ps -a --format '{{.ID}} {{.Names}}'); then
    echo 'ERROR: Failed to list Docker containers; aborting without deleting configs.' >&2
    exit 1
  fi
  while IFS=' ' read -r cid cname; do
    [ -n "$cid" ] || continue
    case "$cname" in
      *[Aa][Mm][Nn][Ee][Zz][Ii][Aa]-[Aa][Ww][Gg]*)
        AWG_CONTAINERS+=("${cid} ${cname}")
        ;;
    esac
  done <<EOF
$DOCKER_PS_OUT
EOF
  copy_docker_path_if_present() {
    local cid="$1"
    local cname="$2"
    local cpath="$3"
    local dst="$4"
    local err_out=""
    if err_out=$(docker cp "${cid}:${cpath}" "$dst" 2>&1); then
      return 0
    fi
    if printf '%s\n' "$err_out" | grep -qiE '(Could not find the file|No such container:path|lstat .*no such file or directory)' && [ ! -e "$dst" ]; then
      return 0
    fi
    echo "ERROR: Failed to back up '${cpath}' from Docker container '${cname}' (${cid}): ${err_out}. Aborting without deleting configs or containers." >&2
    return 1
  }
  for entry in "${AWG_CONTAINERS[@]+${AWG_CONTAINERS[@]}}"; do
    cid="${entry%% *}"
    cname="${entry#* }"
    safe_cname=$(printf '%s' "$cname" | tr -c 'A-Za-z0-9._-' '_')
    C_STAGE="$BACKUP_STAGE/docker/${safe_cname}_${cid:0:12}"
    mkdir -p "$C_STAGE"
    copy_docker_path_if_present "$cid" "$cname" "/opt/amnezia" "$C_STAGE/opt_amnezia" || exit 1
    copy_docker_path_if_present "$cid" "$cname" "/etc/amnezia" "$C_STAGE/etc_amnezia" || exit 1
    copy_docker_path_if_present "$cid" "$cname" "/etc/wireguard" "$C_STAGE/etc_wireguard" || exit 1
    C_HAS_CONF=0
    C_HAS_KEY=0
    while IFS= read -r -d '' f; do
      if [ ! -s "$f" ]; then
        echo "ERROR: Container '${cname}' backup contains an empty VPN config file ($(basename "$f")). Aborting without deleting configs or containers. If '${cname}' is an empty or broken container from an aborted setup, verify it contains no needed VPN data, remove it manually, and retry cleanup." >&2
        exit 1
      fi
      C_HAS_CONF=1
      if grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]+' "$f"; then
        C_HAS_KEY=1
      fi
      REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
    done < <(find "$C_STAGE" -type f -name '*.conf' -print0 2>/dev/null || true)
    while IFS= read -r -d '' f; do
      if [ ! -s "$f" ] || ! grep -q '[^[:space:]]' "$f"; then
        echo "ERROR: Container '${cname}' backup contains an empty key file ($(basename "$f")). Aborting without deleting configs or containers. If '${cname}' is an empty or broken container from an aborted setup, verify it contains no needed VPN data, remove it manually, and retry cleanup." >&2
        exit 1
      fi
      C_HAS_KEY=1
      REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
    done < <(find "$C_STAGE" -type f -iname '*key*' -print0 2>/dev/null || true)
    while IFS= read -r -d '' f; do
      if [ ! -s "$f" ]; then
        echo "ERROR: Container '${cname}' backup contains an empty clientsTable file. Aborting without deleting configs or containers. If '${cname}' is an empty or broken container from an aborted setup, verify it contains no needed VPN data, remove it manually, and retry cleanup." >&2
        exit 1
      fi
      REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
    done < <(find "$C_STAGE" -type f -name 'clientsTable' -print0 2>/dev/null || true)
    if [ "$C_HAS_CONF" -eq 0 ] || [ "$C_HAS_KEY" -eq 0 ]; then
      echo "ERROR: Container '${cname}' backup is missing a non-empty VPN config or key material. Aborting without deleting configs or containers. If '${cname}' is an empty or broken container from an aborted setup, verify it contains no needed VPN data, remove it manually, and retry cleanup." >&2
      exit 1
    fi
  done
fi
