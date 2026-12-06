set -euo pipefail
printf 'DZ_INSTALL_MANAGE=%s
' "$([ -f /root/awg/manage_amneziawg.sh ] && echo 1 || echo 0)"
printf 'DZ_INSTALL_CONF=%s
' "$([ -s /etc/amnezia/amneziawg/awg0.conf ] && echo 1 || echo 0)"
printf 'DZ_INSTALL_SVC=%s
' "$(systemctl is-active --quiet awg-quick@awg0 2>/dev/null && echo 1 || echo 0)"
printf 'DZ_INSTALL_IFACE=%s
' "$(ip link show awg0 >/dev/null 2>&1 && echo 1 || echo 0)"
        
