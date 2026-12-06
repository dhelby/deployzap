
# 3. Stop and disable awg-quick / exact AmneziaWG helper systemd services
systemctl stop awg-quick@awg0 2>/dev/null || true
systemctl disable awg-quick@awg0 2>/dev/null || true
for unit in $(systemctl list-unit-files --no-legend 'awg-quick@*' 2>/dev/null | awk '{print $1}' || true); do
  systemctl stop "$unit" 2>/dev/null || true
  systemctl disable "$unit" 2>/dev/null || true
done
for helper_unit in amneziawg-ensure-module.service amneziawg-ipopts-guard.service; do
  systemctl stop "$helper_unit" 2>/dev/null || true
  systemctl disable "$helper_unit" 2>/dev/null || true
done
rm -f /etc/systemd/system/amneziawg-ensure-module.service /etc/systemd/system/amneziawg-ipopts-guard.service 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
