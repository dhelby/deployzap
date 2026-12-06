set -e
OS_ID=""
OS_VER=""
OS_PRETTY=""
if [ -r /etc/os-release ]; then
  . /etc/os-release
  OS_ID="${ID:-}"
  OS_VER="${VERSION_ID:-}"
  OS_PRETTY="${PRETTY_NAME:-}"
fi
printf 'DZ_OS_ID=%s\n' "$OS_ID"
printf 'DZ_OS_VERSION=%s\n' "$OS_VER"
printf 'DZ_OS_PRETTY=%s\n' "$OS_PRETTY"
printf 'DZ_KERNEL=%s\n' "$(uname -r)"
printf 'DZ_ARCH=%s\n' "$(uname -m)"
printf 'DZ_UID=%s\n' "$(id -u)"
printf 'DZ_SSH_CLIENT=%s\n' "${SSH_CLIENT:-}"

# --- Previous AmneziaWG / awg0 installation probe ---
HAS_AWG0_IF=0
if [ -e /sys/class/net/awg0 ] || ip link show awg0 >/dev/null 2>&1 || ls -d /sys/class/net/awg* >/dev/null 2>&1; then HAS_AWG0_IF=1; fi

HAS_AWG_CONF=0
if [ -e /etc/amnezia/amneziawg/awg0.conf ] || ls /etc/amnezia/amneziawg/*.conf >/dev/null 2>&1; then HAS_AWG_CONF=1; fi

HAS_AWG_SVC=0
if systemctl is-active --quiet awg-quick@awg0 2>/dev/null || systemctl is-enabled --quiet awg-quick@awg0 2>/dev/null || [ -n "$(systemctl list-unit-files --no-legend 'awg-quick@*' 2>/dev/null || true)" ]; then HAS_AWG_SVC=1; fi

AWG_TUNNELS=""
add_tunnel_name() {
  case ",$AWG_TUNNELS," in
    *",$1,"*) ;;
    *) AWG_TUNNELS="${AWG_TUNNELS:+${AWG_TUNNELS},}$1" ;;
  esac
}
for f in /etc/amnezia/amneziawg/*.conf; do
  [ -e "$f" ] || continue
  t=$(basename "$f" .conf)
  [ -n "$t" ] && add_tunnel_name "$t"
done
for d in /sys/class/net/awg*; do
  [ -e "$d" ] || continue
  t=$(basename "$d")
  [ -n "$t" ] && add_tunnel_name "$t"
done

HAS_BIV_INIT=0
BIV_PROTO=""
if [ -e /root/awg/awgsetup_cfg.init ]; then
  HAS_BIV_INIT=1
  BIV_PROTO=$(grep -E '^(export[[:space:]]+)?AWG_PROTOCOL=' /root/awg/awgsetup_cfg.init 2>/dev/null | head -n1 | cut -d'=' -f2 | tr -d "'\"[:space:]" || true)
fi

HAS_BIV_MANAGE=0
BIV_VER=""
if [ -e /root/awg/manage_amneziawg.sh ] || [ -e /root/awg/awg_common.sh ]; then
  HAS_BIV_MANAGE=1
  BIV_VER=$(grep -E '^(AWG_COMMON_VERSION|SCRIPT_VERSION)=' /root/awg/awg_common.sh /root/awg/manage_amneziawg.sh 2>/dev/null | head -n1 | cut -d'=' -f2 | tr -d "'\"[:space:]" || true)
fi

BIV_STATE=""
if [ -f /root/awg/setup_state ]; then
  BIV_STATE=$(tr -dc '0-9' < /root/awg/setup_state 2>/dev/null | head -c 4 || true)
fi

HAS_BIV_HELPERS=0
if [ -e /usr/local/sbin/amneziawg-ensure-module ] || [ -e /etc/systemd/system/amneziawg-ensure-module.service ] || [ -e /usr/local/sbin/amneziawg-ipopts-guard ] || [ -e /root/awg/server_private.key ]; then
  HAS_BIV_HELPERS=1
fi

for p in /root/deployzap/install_amneziawg.sh /root/install_amneziawg.sh /root/awg/install_amneziawg.sh; do
  if [ -f "$p" ]; then
    if [ -z "$BIV_VER" ]; then
      BIV_VER=$(grep -E '^SCRIPT_VERSION=' "$p" 2>/dev/null | head -n1 | cut -d'=' -f2 | tr -d "'\"[:space:]" || true)
    fi
  fi
done

HAS_KMOD=0
if [ -d /sys/module/amneziawg ] || (lsmod 2>/dev/null | grep -q '^amneziawg[[:space:]]'); then HAS_KMOD=1; fi

HAS_PKGS=0
if dpkg-query -W -f='${Status}\n' amneziawg-dkms amneziawg-tools 2>/dev/null | grep -q 'install ok installed'; then HAS_PKGS=1; fi

HAS_DOCKER_AWG=0
if command -v docker >/dev/null 2>&1 && (docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qiE 'amnezia-awg'); then HAS_DOCKER_AWG=1; fi

HAS_DZ_INSTALLER=0
if [ -x /root/deployzap/install_amneziawg.sh ]; then HAS_DZ_INSTALLER=1; fi

printf 'DZ_AWG_IF=%s\n' "$HAS_AWG0_IF"
printf 'DZ_AWG_CONF=%s\n' "$HAS_AWG_CONF"
printf 'DZ_AWG_SVC=%s\n' "$HAS_AWG_SVC"
printf 'DZ_BIV_INIT=%s\n' "$HAS_BIV_INIT"
printf 'DZ_BIV_MANAGE=%s\n' "$HAS_BIV_MANAGE"
printf 'DZ_BIV_STATE=%s\n' "$BIV_STATE"
printf 'DZ_BIV_HELPERS=%s\n' "$HAS_BIV_HELPERS"
printf 'DZ_BIV_VER=%s\n' "$BIV_VER"
printf 'DZ_BIV_PROTO=%s\n' "$BIV_PROTO"
printf 'DZ_AWG_KMOD=%s\n' "$HAS_KMOD"
printf 'DZ_AWG_PKGS=%s\n' "$HAS_PKGS"
printf 'DZ_AWG_DOCKER=%s\n' "$HAS_DOCKER_AWG"
printf 'DZ_AWG_TUNNELS=%s\n' "$AWG_TUNNELS"
printf 'DZ_INSTALLER_PRESENT=%s\n' "$HAS_DZ_INSTALLER"
        
