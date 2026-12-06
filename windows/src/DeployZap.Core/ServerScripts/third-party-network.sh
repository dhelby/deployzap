
# 4. Clean UFW rules for old AWG ports/interfaces (preserving SSH rules)
IFACES="awg0"
for f in /etc/amnezia/amneziawg/*.conf; do
  [ -e "$f" ] || continue
  t=$(basename "$f" .conf)
  case " $IFACES " in *" $t "*) ;; *) IFACES="$IFACES $t" ;; esac
done
for d in /sys/class/net/awg*; do
  [ -e "$d" ] || continue
  t=$(basename "$d")
  case " $IFACES " in *" $t "*) ;; *) IFACES="$IFACES $t" ;; esac
done
if command -v ufw >/dev/null 2>&1; then
  OLD_PORTS=$(awk -F'=' '/^[[:space:]]*ListenPort[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); print $2 }' /etc/amnezia/amneziawg/*.conf 2>/dev/null | sort -u || true)
  for p in $OLD_PORTS; do
    ufw --force delete allow "${p}/udp" 2>/dev/null || true
  done
  MAIN_NIC=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1); exit}' || true)
  for iface in $IFACES; do
    if [ -n "$MAIN_NIC" ]; then
      ufw route delete allow in on "$iface" out on "$MAIN_NIC" 2>/dev/null || true
    fi
    ufw route delete allow in on "$iface" 2>/dev/null || true
  done
fi

# 5. Tear down awg0 and all detected awg* interfaces & stale iptables rules
if command -v awg-quick >/dev/null 2>&1; then
  for iface in $IFACES; do
    [ -f "/etc/amnezia/amneziawg/${iface}.conf" ] && awg-quick down "$iface" 2>/dev/null || true
  done
fi
for iface in $IFACES; do
  if ip link show "$iface" >/dev/null 2>&1; then
    ip link set dev "$iface" down 2>/dev/null || true
    ip link delete dev "$iface" 2>/dev/null || true
  fi
  while iptables -D FORWARD -i "$iface" -o "$iface" -j DROP 2>/dev/null; do :; done
  while ip6tables -D FORWARD -i "$iface" -o "$iface" -j DROP 2>/dev/null; do :; done
done
if ip link show awg0 >/dev/null 2>&1; then
  ip link delete dev awg0 2>/dev/null || true
fi
rm -rf /etc/amnezia/amneziawg /etc/wireguard/awg0.conf 2>/dev/null || true
rmdir /etc/amnezia 2>/dev/null || true
