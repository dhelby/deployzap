set -euo pipefail
__APT_PATCH_FUNCTIONS__
rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf 2>/dev/null || true
if dz_is_apt_patched; then
  rm -f /etc/apt/apt.conf.d/99-deployzap-resilience.conf 2>/dev/null || true
else
  mkdir -p /etc/apt/apt.conf.d
  if [ ! -s /etc/apt/apt.conf.d/99-deployzap-resilience.conf ] || ! grep -q 'Acquire::Retries "0";' /etc/apt/apt.conf.d/99-deployzap-resilience.conf 2>/dev/null; then
    dz_write_apt_resilience_dropin
  fi
  echo "DZ_APT_RETRIES_LOCKED_UNPATCHED=1"
fi
if ! command -v fail2ban-client >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true update -qq
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true install -y -qq fail2ban
fi

# Remove conflicting base script drop-in (maxretry=5, bantime=1h) so jail.local takes full effect
if [ -f /etc/fail2ban/jail.d/amneziawg.conf ]; then
  mv /etc/fail2ban/jail.d/amneziawg.conf /etc/fail2ban/jail.d/amneziawg.conf.disabled
fi

cat > /etc/fail2ban/jail.local <<'__DELIMITER__'
__JAIL_LOCAL_CONTENT__
__DELIMITER__
chmod 644 /etc/fail2ban/jail.local

systemctl enable fail2ban >/dev/null 2>&1 || true
systemctl restart fail2ban
sleep 1
fail2ban-client status sshd
echo "DZ_F2B_MAXRETRY=$(fail2ban-client get sshd maxretry 2>/dev/null || echo unknown)"
echo "DZ_F2B_BANTIME=$(fail2ban-client get sshd bantime 2>/dev/null || echo unknown)"
echo "DZ_F2B_FINDTIME=$(fail2ban-client get sshd findtime 2>/dev/null || echo unknown)"
echo "DZ_F2B_ACTIVE=1"
        
