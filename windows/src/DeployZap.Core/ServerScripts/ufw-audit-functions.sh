HOST_IPV4_IFACES=""
HOST_IPV4_ADDRS=""
detect_host_ipv4_network() {
  if [ "${DZ_HOST_IPV4_IFACES+x}" = "x" ]; then
    HOST_IPV4_IFACES="${DZ_HOST_IPV4_IFACES}"
  else
    HOST_IPV4_IFACES=""
    if command -v ip >/dev/null 2>&1; then
      local DEF_IFACES=""
      DEF_IFACES=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}' || true)
      if [ -n "${SSH_CONNECTION:-}" ]; then
        local SSH_SRV_IP=""
        SSH_SRV_IP=$(printf '%s\n' "$SSH_CONNECTION" | awk '{print $3}')
        case "$SSH_SRV_IP" in
          *.*.*.*)
            local SSH_IFACE=""
            SSH_IFACE=$(ip -4 -o addr show 2>/dev/null | awk -v ip="$SSH_SRV_IP" '{split($4,a,"/"); if(a[1]==ip) print $2}' || true)
            DEF_IFACES="${DEF_IFACES} ${SSH_IFACE}"
            ;;
        esac
      fi
      HOST_IPV4_IFACES=$(printf '%s\n' "$DEF_IFACES" | tr ' \t\n' '\n' | awk 'NF && !seen[$0]++ { out = (out == "" ? $0 : out " " $0) } END { print out }')
    fi
  fi

  if [ "${DZ_HOST_IPV4_ADDRS+x}" = "x" ]; then
    HOST_IPV4_ADDRS="${DZ_HOST_IPV4_ADDRS}"
  else
    HOST_IPV4_ADDRS=""
    local ALL_ADDRS=""
    if [ -n "${SSH_CONNECTION:-}" ]; then
      local SSH_SRV_IP2=""
      SSH_SRV_IP2=$(printf '%s\n' "$SSH_CONNECTION" | awk '{print $3}')
      case "$SSH_SRV_IP2" in
        *.*.*.*) ALL_ADDRS="${ALL_ADDRS} ${SSH_SRV_IP2}" ;;
      esac
    fi
    if command -v ip >/dev/null 2>&1; then
      local GLOBAL_ADDRS=""
      GLOBAL_ADDRS=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}' || true)
      ALL_ADDRS="${ALL_ADDRS} ${GLOBAL_ADDRS}"
    fi
    HOST_IPV4_ADDRS=$(printf '%s\n' "$ALL_ADDRS" | tr ' \t\n' '\n' | awk 'NF && !seen[$0]++ { out = (out == "" ? $0 : out " " $0) } END { print out }')
  fi
}

parse_ufw_compiled_app_tuples() {
  local RULES_FILE="$1"
  [ -r "$RULES_FILE" ] || return 0
  awk '
    function flush_tuple(   spec) {
      if (!in_tuple) return
      if (t_app != "" && t_dir == "in") {
        spec = ""
        if (t_dport != "" && t_dport != "any") {
          spec = t_dport
          gsub(/\|/, ";", spec)
          if (t_proto != "" && t_proto != "any" && spec !~ /\/(tcp|udp)$/) {
            spec = spec "/" t_proto
          }
        } else if (ipt_specs != "") {
          spec = ipt_specs
        } else {
          spec = (t_proto != "" && t_proto != "any") ? ("Anywhere/" t_proto) : "Anywhere"
        }
        print t_act "|" t_app "|" t_iface "|" t_dst "|" t_src "|" t_src_filter "|" spec
      }
      in_tuple = 0
    }
    BEGIN { in_tuple = 0 }
    /^### tuple ### / {
      flush_tuple()
      act = $4
      sub(/_log(-all)?$/, "", act)
      if (act !~ /^(allow|limit|deny|reject)$/) { in_tuple = 0; next }
      t_act = act
      t_proto = $5
      t_dport = $6
      t_dst = ($7 == "" || $7 == "0.0.0.0/0" || $7 == "::/0" || $7 == "Anywhere") ? "any" : $7
      t_src_filter = ($8 != "" && $8 != "any") ? 1 : 0
      t_src = ($9 == "" || $9 == "0.0.0.0/0" || $9 == "::/0" || $9 == "Anywhere") ? "any" : $9
      t_app = ""
      t_dir = "in"
      t_iface = ""
      ipt_specs = ""
      delete seen_ipt
      app_cnt = 0
      split("", app_tok)
      for (i = 10; i <= NF; i++) {
        tok = $i
        if (tok == "log" || tok == "log-all" || tok ~ /^comment=/) continue
        if (tok == "out" || tok ~ /^out_/) { t_dir = "out"; continue }
        if (tok ~ /^in_.*!/) { t_dir = "fwd"; continue }
        if (tok ~ /^in_/) { t_dir = "in"; t_iface = substr(tok, 4); continue }
        if (tok == "in") { t_dir = "in"; continue }
        if (tok ~ /^sapp_/) { t_src_filter = 1; continue }
        if (tok ~ /^dapp_/) {
          tok = substr(tok, 6)
          gsub(/%20/, " ", tok)
          t_app = tok
          continue
        }
        app_cnt++
        app_tok[app_cnt] = tok
      }
      if (t_app == "" && app_cnt >= 1) {
        if (app_tok[1] != "-") {
          tok = app_tok[1]
          gsub(/%20/, " ", tok)
          t_app = tok
        }
        if (app_cnt >= 2 && app_tok[2] != "-") {
          t_src_filter = 1
        }
      }
      in_tuple = 1
      next
    }
    in_tuple == 1 && /^-A ufw6?-user-input[[:space:]]/ {
      ip_p = ""
      ip_dp = ""
      for (i = 1; i <= NF; i++) {
        if ($i == "-p" && i < NF) { ip_p = $(i + 1) }
        if (($i == "--dport" || $i == "--dports") && i < NF) { ip_dp = $(i + 1) }
      }
      if (ip_dp != "") {
        cand = (ip_p != "" && ip_p != "any" && ip_dp !~ /\/(tcp|udp)$/) ? (ip_dp "/" ip_p) : ip_dp
        if (!seen_ipt[cand]++) {
          ipt_specs = (ipt_specs == "" ? cand : ipt_specs ";" cand)
        }
      }
      next
    }
    /^(COMMIT|###|[[:space:]]*$)/ { flush_tuple(); next }
    END { flush_tuple() }
  ' "$RULES_FILE"
}

extract_ufw_app_info_ports() {
  local APP_NAME="$1"
  local APP_INFO=""
  APP_INFO=$(ufw app info "$APP_NAME" 2>/dev/null) || return 1
  printf '%s\n' "$APP_INFO" | awk '
    /^Ports?:[[:space:]]*/ {
      in_ports = 1
      line = $0
      sub(/^Ports?:[[:space:]]*/, "", line)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      if (line != "") out = (out == "" ? line : out ";" line)
      next
    }
    in_ports == 1 {
      if ($0 ~ /^[[:space:]]+[^[:space:]]/) {
        line = $0
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
        if (line != "") out = (out == "" ? line : out ";" line)
        next
      }
      in_ports = 0
    }
    END { print out }
  '
}

UFW_UNIFIED_RULES=""
UFW_PORT_ALREADY_ALLOWED=0
load_ufw_unified_rules() {
  local MODE="$1"
  local RAW_IN="$2"
  detect_host_ipv4_network
  local OS_V4_TUPLES=""
  local OS_V6_TUPLES=""
  OS_V4_TUPLES=$(parse_ufw_compiled_app_tuples "${DZ_UFW_USER_RULES:-/etc/ufw/user.rules}" | tr '\n' '@')
  OS_V6_TUPLES=$(parse_ufw_compiled_app_tuples "${DZ_UFW_USER6_RULES:-/etc/ufw/user6.rules}" | tr '\n' '@')

  UFW_UNIFIED_RULES=$(printf '%s\n' "$RAW_IN" | awk -v mode="$MODE" -v v4t="$OS_V4_TUPLES" -v v6t="$OS_V6_TUPLES" -v sq="'" '
    function init_tuples(str, prefix,   lines, n, i, f) {
      n = split(str, lines, "@")
      if (prefix == "v4") v4_cnt = 0; else v6_cnt = 0
      for (i = 1; i <= n; i++) {
        if (lines[i] == "") continue
        split(lines[i], f, "|")
        if (prefix == "v4") {
          v4_cnt++
          v4_act[v4_cnt] = f[1]; v4_app[v4_cnt] = f[2]; v4_if[v4_cnt] = f[3]; v4_dst[v4_cnt] = f[4]
          v4_src[v4_cnt] = f[5]; v4_sf[v4_cnt] = f[6]; v4_ports[v4_cnt] = f[7]; v4_used[v4_cnt] = 0
        } else {
          v6_cnt++
          v6_act[v6_cnt] = f[1]; v6_app[v6_cnt] = f[2]; v6_if[v6_cnt] = f[3]; v6_dst[v6_cnt] = f[4]
          v6_src[v6_cnt] = f[5]; v6_sf[v6_cnt] = f[6]; v6_ports[v6_cnt] = f[7]; v6_used[v6_cnt] = 0
        }
      }
    }
    function match_tuple(fam, act, app, iface, dst, src, sf,   k, res) {
      res = ""
      if (fam == "v6") {
        for (k = 1; k <= v6_cnt; k++) {
          if (!v6_used[k] && v6_act[k] == act && v6_app[k] == app && v6_if[k] == iface && v6_dst[k] == dst && v6_src[k] == src && v6_sf[k] == sf) {
            v6_used[k] = 1
            res = (res == "" ? v6_ports[k] : res ";" v6_ports[k])
          }
        }
        return res
      }
      for (k = 1; k <= v4_cnt; k++) {
        if (!v4_used[k] && v4_act[k] == act && v4_app[k] == app && v4_if[k] == iface && v4_dst[k] == dst && v4_src[k] == src && v4_sf[k] == sf) {
          v4_used[k] = 1
          res = (res == "" ? v4_ports[k] : res ";" v4_ports[k])
        }
      }
      return res
    }
    function norm_addr(a) {
      if (a == "" || a == "any" || a == "Anywhere" || a == "0.0.0.0/0" || a == "::/0") return "any"
      return a
    }
    function is_addr_token(t) {
      if (t == "Anywhere" || t == "any") return 1
      if (t ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) return 1
      if (index(t, ":") > 0 && t !~ /^[0-9]+:[0-9]+(\/(tcp|udp))?$/) return 1
      return 0
    }
    function is_port_spec_literal(s) {
      if (s == "Anywhere" || s == "any" || s ~ /^Anywhere\/(tcp|udp)$/) return 1
      if (s ~ /^[0-9]+(:[0-9]+)?(\/(tcp|udp))?(,[0-9]+(:[0-9]+)?(\/(tcp|udp))?)*$/) return 1
      return 0
    }
    function split_shell_tokens(s, arr,   len, i, c, q, cur, in_tok, n) {
      split("", arr)
      len = length(s)
      q = ""; cur = ""; in_tok = 0; n = 0
      for (i = 1; i <= len; i++) {
        c = substr(s, i, 1)
        if (q != "") {
          if (c == q) { q = "" }
          else { cur = cur c }
        } else if (c == sq || c == "\"") {
          q = c
          in_tok = 1
        } else if (c ~ /[[:space:]]/) {
          if (in_tok) {
            n++
            arr[n] = cur
            cur = ""
            in_tok = 0
          }
        } else {
          cur = cur c
          in_tok = 1
        }
      }
      if (in_tok) {
        n++
        arr[n] = cur
      }
      return n
    }
    BEGIN {
      init_tuples(v4t, "v4")
      init_tuples(v6t, "v6")
      rnum = 0
    }
    mode == "numbered" && /^\[[[:space:]]*[0-9]+\]/ {
      line = $0
      num = line
      sub(/^\[[[:space:]]*/, "", num)
      sub(/\].*$/, "", num)
      rest = line
      sub(/^\[[[:space:]]*[0-9]+\][[:space:]]*/, "", rest)
      is_v6 = (rest ~ /\(v6\)/) ? 1 : 0
      if (match(rest, /[[:space:]]+(ALLOW|LIMIT|DENY|REJECT)[[:space:]]+(IN|OUT|FWD)[[:space:]]*/)) {
        to_part = substr(rest, 1, RSTART - 1)
        act_dir = substr(rest, RSTART, RLENGTH)
        from_part = substr(rest, RSTART + RLENGTH)
      } else {
        next
      }
      gsub(/\(v6\)/, "", to_part)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", to_part)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", act_dir)
      sub(/[[:space:]]+#.*$/, "", from_part)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", from_part)
      sub(/[[:space:]]+\(log(-all)?\)$/, "", from_part)
      gsub(/\(v6\)/, "", from_part)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", from_part)

      act = tolower(act_dir)
      dir = "in"
      if (act_dir ~ / OUT$/) dir = "out"
      else if (act_dir ~ / FWD$/) dir = "fwd"
      sub(/[[:space:]]+(in|out|fwd)$/, "", act)

      iface = ""
      if (match(to_part, /[[:space:]]+on[[:space:]]+[^[:space:]]+$/)) {
        iface = substr(to_part, RSTART, RLENGTH)
        sub(/^[[:space:]]+on[[:space:]]+/, "", iface)
        to_part = substr(to_part, 1, RSTART - 1)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", to_part)
      }

      tn = split(to_part, tt, /[[:space:]]+/)
      dst = "any"
      port_spec = ""
      if (tn >= 2 && is_addr_token(tt[1])) {
        dst = norm_addr(tt[1])
        port_spec = to_part
        sub(/^[^[:space:]]+[[:space:]]+/, "", port_spec)
        gsub(/[[:space:]]+/, " ", port_spec)
      } else if (tn >= 2) {
        dst = "any"
        port_spec = to_part
        gsub(/[[:space:]]+/, " ", port_spec)
      } else if (tn == 1) {
        if (is_addr_token(tt[1])) {
          dst = norm_addr(tt[1])
          port_spec = "Anywhere"
        } else {
          port_spec = tt[1]
        }
      } else {
        next
      }

      src = norm_addr(from_part)
      fam = (is_v6 == 1 || index(dst, ":") > 0 || index(src, ":") > 0) ? "v6" : "v4"
      if (port_spec == "any") port_spec = "Anywhere"

      app = ""
      ports = port_spec
      verified = 1
      if (!is_port_spec_literal(port_spec)) {
        app = port_spec
        if (dir == "in") {
          mports = match_tuple(fam, act, app, iface, dst, src, 0)
          if (mports != "") {
            ports = mports
            verified = 1
          } else {
            ports = ""
            verified = 0
          }
        }
      }
      print num "|" act "|" dir "|" iface "|" dst "|" src "|0|" app "|" ports "|" verified "|" fam
      next
    }
    mode == "added" && /^[[:space:]]*ufw[[:space:]]+/ {
      line = $0
      sub(/^[[:space:]]*ufw[[:space:]]+/, "", line)
      sub(/[[:space:]]+comment[[:space:]]+.*/, "", line)
      sub(/[[:space:]]+#.*$/, "", line)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      if (line ~ /^route[[:space:]]+/) next
      if (match(line, /^(allow|limit|deny|reject)[[:space:]]+/)) {
        rnum++
        act = substr(line, 1, RLENGTH)
        gsub(/[[:space:]]+$/, "", act)
        rest = substr(line, RLENGTH + 1)
      } else {
        next
      }

      dir = "in"
      iface = ""
      if (match(rest, /^(in|out)([[:space:]]+|$)/)) {
        dir = substr(rest, 1, RLENGTH)
        gsub(/[[:space:]]+$/, "", dir)
        rest = substr(rest, RLENGTH + 1)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
        if (match(rest, /^on[[:space:]]+[^[:space:]]+([[:space:]]+|$)/)) {
          iface = substr(rest, 1, RLENGTH)
          sub(/^on[[:space:]]+/, "", iface)
          gsub(/[[:space:]]+$/, "", iface)
          rest = substr(rest, RLENGTH + 1)
          gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
        }
      }
      if (dir != "in") next

      if (match(rest, /^(log-all|log)([[:space:]]+|$)/)) {
        rest = substr(rest, RLENGTH + 1)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", rest)
      }

      if (rest == "") {
        print rnum "|" act "|in|" iface "|any|any|0||Anywhere|1|both"
        next
      }

      n = split_shell_tokens(rest, tok)
      if (n == 1) {
        target = tok[1]
        if (target == "any") target = "Anywhere"
        app = ""
        ports = target
        verified = 1
        if (!is_port_spec_literal(target)) {
          app = target
          mports = match_tuple("both", act, app, iface, "any", "any", 0)
          if (mports != "") {
            ports = mports
            verified = 1
          } else {
            ports = ""
            verified = 0
          }
        }
        print rnum "|" act "|in|" iface "|any|any|0|" app "|" ports "|" verified "|both"
        next
      }

      from_val = "any"
      to_val = "any"
      src_port = ""
      src_app = ""
      dst_port = ""
      dst_app = ""
      proto_val = ""
      saw_clause = 0
      section = "dst"
      i = 1
      while (i <= n) {
        k = tok[i]
        if (k == "from" && i < n) {
          saw_clause = 1; section = "from"; i++; from_val = tok[i]
        } else if (k == "to" && i < n) {
          saw_clause = 1; section = "to"; i++; to_val = tok[i]
        } else if (k == "port" && i < n) {
          saw_clause = 1; i++
          if (section == "from") src_port = tok[i]; else dst_port = tok[i]
        } else if (k == "app" && i < n) {
          saw_clause = 1; i++
          if (section == "from") src_app = tok[i]; else dst_app = tok[i]
        } else if (k == "proto" && i < n) {
          saw_clause = 1; i++; proto_val = tok[i]
        }
        i++
      }
      if (saw_clause == 0) next

      if (index(from_val, ":") > 0 || index(to_val, ":") > 0) {
        fam = "v6"
      } else if (from_val ~ /^[0-9]+\.[0-9]+/ || to_val ~ /^[0-9]+\.[0-9]+/) {
        fam = "v4"
      } else {
        fam = "both"
      }
      src = norm_addr(from_val)
      dst = norm_addr(to_val)
      sf = (src_port != "" || src_app != "") ? 1 : 0

      app = ""
      verified = 1
      if (dst_app != "") {
        app = dst_app
        mports = match_tuple(fam, act, app, iface, dst, src, sf)
        if (mports != "") {
          ports = mports
          verified = 1
        } else {
          ports = ""
          verified = 0
        }
      } else if (dst_port != "") {
        ports = (proto_val != "" && proto_val != "any") ? (dst_port "/" proto_val) : dst_port
      } else {
        ports = (proto_val != "" && proto_val != "any") ? ("Anywhere/" proto_val) : "Anywhere"
      }
      print rnum "|" act "|in|" iface "|" dst "|" src "|" sf "|" app "|" ports "|" verified "|" fam
    }
  ')

  if printf '%s\n' "$UFW_UNIFIED_RULES" | awk -F'|' '$3=="in" && $8=="OpenSSH" && $10=="0" { found=1; exit } END { exit(found ? 0 : 1) }'; then
    local PROFILE_PORTS=""
    if ! PROFILE_PORTS=$(extract_ufw_app_info_ports "OpenSSH"); then
      echo "ERROR: Failed to read UFW application profile 'OpenSSH'" >&2
      echo "DZ_UFW_PROFILE_READ_FAILED=OpenSSH" >&2
      return 1
    fi
    if [ -z "$PROFILE_PORTS" ]; then
      echo "ERROR: UFW application profile 'OpenSSH' reported no ports" >&2
      echo "DZ_UFW_PROFILE_READ_FAILED=OpenSSH" >&2
      return 1
    fi
    UFW_UNIFIED_RULES=$(printf '%s\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v OFS='|' -v pp="$PROFILE_PORTS" '
      NF >= 11 {
        if ($8 == "OpenSSH" && $10 == "0") $9 = pp
        print
      }
    ')
  fi

  local UNVERIFIED_BLOCK_APPS=""
  UNVERIFIED_BLOCK_APPS=$(printf '%s\n' "$UFW_UNIFIED_RULES" | awk -F'|' '$3=="in" && ($2=="deny" || $2=="reject") && $8!="" && $8!="OpenSSH" && $10=="0" && !seen[$8]++ { print $8 }' || true)
  if [ -n "$UNVERIFIED_BLOCK_APPS" ]; then
    while IFS= read -r APP_NAME; do
      [ -n "$APP_NAME" ] || continue
      local APP_PORTS=""
      APP_PORTS=$(extract_ufw_app_info_ports "$APP_NAME" || true)
      if [ -n "$APP_PORTS" ]; then
        UFW_UNIFIED_RULES=$(printf '%s\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v OFS='|' -v aname="$APP_NAME" -v ap="$APP_PORTS" '
          NF >= 11 {
            if ($8 == aname && $10 == "0") $9 = ap
            print
          }
        ')
      fi
    done <<< "$UNVERIFIED_BLOCK_APPS"
  fi
  return 0
}

check_ufw_unified_policy() {
  local P="$1"
  local PROTO="$2"
  local REQUIRE_ALLOW="${3:-1}"
  local CHECK_RES=""
  UFW_PORT_ALREADY_ALLOWED=0
  CHECK_RES=$(printf '%s\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v p="$P" -v proto="$PROTO" -v host_ifaces="$HOST_IPV4_IFACES" -v host_ipv4s="$HOST_IPV4_ADDRS" '
__UFW_AWK_PORT_MATCHERS__
    BEGIN { v4_allow = 0; v6_allow = 0; conflict = ""; unverified_block = ""; unverified_app = "" }
    NF >= 11 {
      idx = $1; act = $2; dir = $3; iface = $4; dst = $5; src = $6; sf = ($7 + 0); app = $8; ports = $9; verified = ($10 + 0); fam = $11
      if (dir != "in" || src != "any" || sf != 0) next
      is_allow = (act == "allow" || act == "limit") ? 1 : 0
      is_block = (act == "deny" || act == "reject") ? 1 : 0

      # Never count app-profile, interface-scoped, or dst-scoped rules as sufficient global ALLOW coverage.
      allow_counted = (is_allow && iface == "" && dst == "any" && app == "" && spec_list_matches(ports, p, proto)) ? 1 : 0
      if (allow_counted) {
        if (fam == "v4" || fam == "both") v4_allow = 1
        if (fam == "v6" || fam == "both") v6_allow = 1
        next
      }

      if (is_block && (fam == "v4" || fam == "both") && v4_allow == 0) {
        if (iface_blocks_ipv4(iface, host_ifaces) && dst_blocks_ipv4(dst, host_ipv4s)) {
          if (spec_list_matches(ports, p, proto)) {
            conflict = idx
            exit
          }
          if (app != "" && verified == 0 && unverified_block == "") {
            unverified_block = idx
            unverified_app = app
          }
        }
      }
      if (is_block && (fam == "v6" || fam == "both") && v6_allow == 0 && iface == "" && dst == "any") {
        if (spec_list_matches(ports, p, proto)) {
          conflict = idx
          exit
        }
      }
    }
    END {
      if (conflict != "") { print "CONFLICT=" conflict }
      else if (unverified_block != "") { print "UNVERIFIED_APP_BLOCK=" unverified_block "|" unverified_app }
      else if (v4_allow == 1) { print "ALLOWED" }
      else { print "MISSING_V4" }
    }
  ')
  case "$CHECK_RES" in
    CONFLICT=*)
      local CNUM="${CHECK_RES#CONFLICT=}"
      echo "ERROR: UFW rule #${CNUM} blocks ${P}/${PROTO} before allow rule" >&2
      echo "DZ_UFW_CONFLICT_RULE=${CNUM}:${P}/${PROTO}" >&2
      return 1
      ;;
    UNVERIFIED_APP_BLOCK=*)
      local UAPP="${CHECK_RES#*|}"
      echo "ERROR: Cannot verify compiled ports for blocking ${UAPP} UFW rule" >&2
      echo "DZ_UFW_PROFILE_READ_FAILED=${UAPP}" >&2
      return 1
      ;;
    ALLOWED)
      UFW_PORT_ALREADY_ALLOWED=1
      ;;
    MISSING_V4)
      if [ "$REQUIRE_ALLOW" -eq 1 ]; then
        echo "ERROR: Active ALLOW/LIMIT IN rule for ${P}/${PROTO} missing from UFW" >&2
        return 1
      fi
      ;;
  esac
  return 0
}

check_ufw_unified_no_exact_deny() {
  local P="$1"
  local PROTO="$2"
  local CHECK_RES=""
  CHECK_RES=$(printf '%s\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v p="$P" -v proto="$PROTO" -v host_ifaces="$HOST_IPV4_IFACES" -v host_ipv4s="$HOST_IPV4_ADDRS" '
__UFW_AWK_PORT_MATCHERS__
    BEGIN { conflict = ""; unverified_block = ""; unverified_app = "" }
    NF >= 11 {
      idx = $1; act = $2; dir = $3; iface = $4; dst = $5; src = $6; sf = ($7 + 0); app = $8; ports = $9; verified = ($10 + 0); fam = $11
      if (dir != "in" || (act != "deny" && act != "reject") || src != "any" || sf != 0) next
      v4_applies = ((fam == "v4" || fam == "both") && iface_blocks_ipv4(iface, host_ifaces) && dst_blocks_ipv4(dst, host_ipv4s)) ? 1 : 0
      v6_applies = ((fam == "v6" || fam == "both") && iface == "" && dst == "any") ? 1 : 0
      if (!v4_applies && !v6_applies) next
      if (spec_list_matches(ports, p, proto)) {
        conflict = idx
        exit
      }
      if (v4_applies && app != "" && verified == 0 && unverified_block == "") {
        unverified_block = idx
        unverified_app = app
      }
    }
    END {
      if (conflict != "") { print "CONFLICT=" conflict }
      else if (unverified_block != "") { print "UNVERIFIED_APP_BLOCK=" unverified_block "|" unverified_app }
    }
  ')
  case "$CHECK_RES" in
    CONFLICT=*)
      local CNUM="${CHECK_RES#CONFLICT=}"
      echo "ERROR: UFW rule #${CNUM} blocks ${P}/${PROTO} and would be overwritten" >&2
      echo "DZ_UFW_CONFLICT_RULE=${CNUM}:${P}/${PROTO}" >&2
      return 1
      ;;
    UNVERIFIED_APP_BLOCK=*)
      local UAPP="${CHECK_RES#*|}"
      echo "ERROR: Cannot verify compiled ports for blocking ${UAPP} UFW rule" >&2
      echo "DZ_UFW_PROFILE_READ_FAILED=${UAPP}" >&2
      return 1
      ;;
  esac
  return 0
}

list_deletable_openssh_rule_numbers() {
  local SSH_P="${1:-}"
  local AWG_P="${2:-}"
  printf '%s\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v ssh_p="$SSH_P" -v awg_p="$AWG_P" '
__UFW_AWK_PORT_MATCHERS__
    NF >= 11 {
      idx = $1; act = $2; dir = $3; app = $8; ports = $9; verified = ($10 + 0)
      if (dir != "in" || (act != "allow" && act != "limit") || app != "OpenSSH" || verified != 1) next
      if (classify_openssh_allow_ports(ports, ssh_p, awg_p) == "DELETE_SAFE") {
        print idx
      }
    }
  '
}

audit_ufw_openssh_port22() {
  local SSH_P="${1:-}"
  local AWG_P="${2:-}"
  printf '%s\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v ssh_p="$SSH_P" -v awg_p="$AWG_P" '
__UFW_AWK_PORT_MATCHERS__
    BEGIN { stale_del = 0; unconfirmed = 0 }
    NF >= 11 {
      act = $2; dir = $3; app = $8; ports = $9; verified = ($10 + 0); fam = $11
      if (dir != "in" || (act != "allow" && act != "limit") || app != "OpenSSH") next
      if (verified == 1) {
        cls = classify_openssh_allow_ports(ports, ssh_p, awg_p)
        if (cls == "DELETE_SAFE") { stale_del = 1; exit }
        if (cls == "KEEP_AMBIGUOUS") { unconfirmed = 1 }
      } else if (fam != "v6") {
        unconfirmed = 1
      }
    }
    END {
      if (stale_del) print "STALE_DELETABLE"
      else if (unconfirmed) print "UNCONFIRMED"
      else print "CONFIRMED"
    }
  '
}
        
