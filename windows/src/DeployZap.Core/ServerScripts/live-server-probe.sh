set -euo pipefail
SSH_PORT=__ACTIVE_SSH_PORT__
__UFW_AUDIT_FUNCTIONS__
ADDR=$(awk -F'=' '/^[[:space:]]*Address[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); split($2, a, ","); print a[1]; exit }' /etc/amnezia/amneziawg/awg0.conf 2>/dev/null || echo '')
PORT=$(awk -F'=' '/^[[:space:]]*ListenPort[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); print $2; exit }' /etc/amnezia/amneziawg/awg0.conf 2>/dev/null || echo '')
PROTO=$(awk -F'=' '/^export AWG_PROTOCOL=/ { gsub(/["\047[:space:]]/, "", $2); print $2; exit }' /root/awg/awgsetup_cfg.init 2>/dev/null || echo '')
UFW_ACTIVE=0
UFW_PORT22_PRESENT=0
UFW_STATUS_OK=1
if command -v ufw >/dev/null 2>&1; then
  if ! LIVE_UFW_STATUS=$(ufw status 2>/dev/null); then
    UFW_STATUS_OK=0
    UFW_PORT22_PRESENT=1
  elif grep -qi "Status: active" <<< "$LIVE_UFW_STATUS"; then
    UFW_ACTIVE=1
    if LIVE_UFW_OUT=$(ufw status numbered 2>/dev/null) && load_ufw_unified_rules numbered "$LIVE_UFW_OUT" 2>/dev/null; then
      UNVERIFIED_ALLOW_APPS=$(awk -F'|' '$3=="in" && ($2=="allow" || $2=="limit") && $8!="" && $10=="0" && $9=="" && !seen[$8]++ { print $8 }' <<< "$UFW_UNIFIED_RULES" || true)
      if [ -n "$UNVERIFIED_ALLOW_APPS" ]; then
        while IFS= read -r APP_NAME; do
          [ -n "$APP_NAME" ] || continue
          APP_PORTS=$(extract_ufw_app_info_ports "$APP_NAME" 2>/dev/null || true)
          if [ -n "$APP_PORTS" ]; then
            UFW_UNIFIED_RULES=$(awk -F'|' -v OFS='|' -v aname="$APP_NAME" -v ap="$APP_PORTS" '
              NF >= 11 {
                if ($8 == aname && $10 == "0" && $9 == "") $9 = ap
                print
              }
            ' <<< "$UFW_UNIFIED_RULES")
          fi
        done <<< "$UNVERIFIED_ALLOW_APPS"
      fi
      PORT22_RES=$(awk -F'|' '
__UFW_AWK_PORT_MATCHERS__
        BEGIN { hit = 0 }
        NF >= 11 {
          act = $2; dir = $3; app = $8; ports = $9; verified = ($10 + 0)
          if (dir != "in") next
          if (act != "allow" && act != "limit") next
          if (spec_list_matches(ports, 22, "tcp")) { hit = 1; exit }
          if (app != "" && ports == "" && verified == 0) { hit = 1; exit }
        }
        END { print hit }
      ' <<< "$UFW_UNIFIED_RULES")
      [ "$PORT22_RES" = "1" ] && UFW_PORT22_PRESENT=1
    else
      UFW_STATUS_OK=0
      UFW_PORT22_PRESENT=1
    fi
  fi
fi
F2B_ACTIVE=0
if command -v fail2ban-client >/dev/null 2>&1 && fail2ban-client status sshd >/dev/null 2>&1; then
  F2B_ACTIVE=1
fi
echo "DZ_AWG_ADDR=${ADDR}"
echo "DZ_AWG_PORT=${PORT}"
echo "DZ_AWG_PROTO=${PROTO}"
echo "DZ_CUR_SSH_CLIENT=${SSH_CLIENT:-}"
echo "DZ_UFW_ACTIVE=${UFW_ACTIVE}"
echo "DZ_UFW_STATUS_OK=${UFW_STATUS_OK}"
echo "DZ_UFW_PORT22_PRESENT=${UFW_PORT22_PRESENT}"
echo "DZ_F2B_ACTIVE=${F2B_ACTIVE}"
