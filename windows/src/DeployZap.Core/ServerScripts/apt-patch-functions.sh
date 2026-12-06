dz_write_apt_resilience_dropin() {
  cat > /etc/apt/apt.conf.d/99-deployzap-resilience.conf <<'DZ_APT_EOF'
Acquire::Retries "0";
Acquire::http::Timeout "60";
Acquire::https::Timeout "60";
Acquire::http::Pipeline-Depth "0";
Acquire::https::Pipeline-Depth "0";
DPkg::Lock::Timeout "300";
DZ_APT_EOF
  if [ -n "$(ip -4 route show default 2>/dev/null || true)" ]; then
    printf 'Acquire::ForceIPv4 "true";\n' >> /etc/apt/apt.conf.d/99-deployzap-resilience.conf
  fi
}

dz_is_apt_patched() {
  DZ_APT_VER="$(dpkg-query -W -f='${Version}' apt 2>/dev/null || true)"
  DZ_OS_VER=""
  if [ -r /etc/os-release ]; then
    DZ_OS_VER="$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")"
  fi
  DZ_APT_MIN=""
  case "$DZ_OS_VER" in
    24.04) DZ_APT_MIN="2.8.4ubuntu0.1" ;;
    26.04) DZ_APT_MIN="3.2.1ubuntu0.1" ;;
  esac
  if [ -z "$DZ_APT_MIN" ] || [ -z "$DZ_APT_VER" ] || ! dpkg --compare-versions "$DZ_APT_VER" ge "$DZ_APT_MIN"; then
    return 1
  fi
  return 0
}
