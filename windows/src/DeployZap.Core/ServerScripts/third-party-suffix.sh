
# 7. Clean residual AmneziaWG runtime files
rm -rf /var/lib/amneziawg /run/amneziawg /etc/sysctl.d/99-amneziawg-*.conf /etc/logrotate.d/amneziawg* 2>/dev/null || true
echo '[DeployZap] Third-party AmneziaWG cleanup finished.'
echo 'DZ_CLEANUP_SCRIPT_DONE=1'
