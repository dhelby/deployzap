
# 6. Unload amneziawg kernel module, purge AmneziaWG packages & DKMS
modprobe -r amneziawg 2>/dev/null || rmmod amneziawg 2>/dev/null || true
for pkg in amneziawg amneziawg-dkms amneziawg-tools; do
  apt-mark unhold "$pkg" >/dev/null 2>&1 || true
done
KMOD_PKGS=$(dpkg-query -W -f='${Package}\n' 'amneziawg-kmod-*' 2>/dev/null || true)
for kp in $KMOD_PKGS; do
  apt-mark unhold "$kp" >/dev/null 2>&1 || true
done
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y amneziawg amneziawg-dkms amneziawg-tools $KMOD_PKGS 2>/dev/null || true
if command -v dkms >/dev/null 2>&1; then
  for dv in $(dkms status 2>/dev/null | awk -F'[,/ ]+' '/^amneziawg[,/]/{print $2}' | sort -u || true); do
    dkms remove -m amneziawg -v "$dv" --all >/dev/null 2>&1 || true
  done
fi
rm -rf /var/lib/dkms/amneziawg* /usr/src/amneziawg-* /etc/modules-load.d/amneziawg* 2>/dev/null || true
find /lib/modules -name 'amneziawg.ko*' -delete 2>/dev/null || true
command -v depmod >/dev/null 2>&1 && depmod -a >/dev/null 2>&1 || true
rm -f /etc/apt/sources.list.d/amnezia-ppa.sources /etc/apt/sources.list.d/amnezia-ppa.list /etc/apt/sources.list.d/amnezia-ubuntu-ppa-*.list /etc/apt/sources.list.d/amnezia-ubuntu-ppa-*.sources /etc/apt/keyrings/amnezia-ppa.gpg 2>/dev/null || true
