function token_matches(tok, p_num,   c_idx, a, b) {
  if (tok == "") return 0
  if (tok == p_num "") return 1
  if (tok ~ /^[0-9]+:[0-9]+$/) {
    c_idx = index(tok, ":")
    a = substr(tok, 1, c_idx - 1) + 0
    b = substr(tok, c_idx + 1) + 0
    return (p_num >= a && p_num <= b) ? 1 : 0
  }
  return 0
}
function spec_matches(spec, p, proto,   s, sl_idx, sproto, n, arr, i, item, p_num) {
  s = spec
  gsub(/^[[:space:]]+|[[:space:]]+$/, "", s)
  if (s == "") return 0
  if (s == "Anywhere") return 1
  if (s ~ /^Anywhere\/(tcp|udp)$/) {
    return (substr(s, 10) == proto) ? 1 : 0
  }
  if (s ~ /[[:space:]]/) return 0
  if (s !~ /\/[^,]+,/ && s ~ /\/(tcp|udp)$/) {
    sl_idx = length(s) - 3
    if (substr(s, sl_idx, 1) == "/") {
      sproto = substr(s, sl_idx + 1)
      s = substr(s, 1, sl_idx - 1)
      if (sproto != proto) return 0
    }
  } else {
    sl_idx = index(s, "/")
    if (sl_idx > 0 && index(s, ",") == 0) {
      sproto = substr(s, sl_idx + 1)
      s = substr(s, 1, sl_idx - 1)
      if (sproto != "" && sproto != proto) return 0
    }
  }
  p_num = p + 0
  n = split(s, arr, ",")
  for (i = 1; i <= n; i++) {
    item = arr[i]
    sl_idx = index(item, "/")
    if (sl_idx > 0) {
      sproto = substr(item, sl_idx + 1)
      item = substr(item, 1, sl_idx - 1)
      if (sproto != "" && sproto != proto) continue
    }
    if (token_matches(item, p_num)) return 1
  }
  return 0
}
function spec_list_matches(spec_list, p, proto,   m, arr, j) {
  if (spec_list == "") return 0
  m = split(spec_list, arr, /[;|]/)
  for (j = 1; j <= m; j++) {
    if (spec_matches(arr[j], p, proto)) return 1
  }
  return 0
}
function to_matches(to_spec, p, proto, os_ports) {
  if (to_spec == "OpenSSH") {
    return spec_list_matches(os_ports, p, proto)
  }
  return spec_matches(to_spec, p, proto)
}
function ipv4_to_int(ip,   parts, n, i, v, acc) {
  n = split(ip, parts, ".")
  if (n != 4) return -1
  acc = 0
  for (i = 1; i <= 4; i++) {
    if (parts[i] !~ /^[0-9]+$/) return -1
    v = parts[i] + 0
    if (v < 0 || v > 255) return -1
    acc = acc * 256 + v
  }
  return acc
}
function ipv4_in_cidr(ip, cidr,   sl, net, plen, ip_n, net_n, div, k) {
  sl = index(cidr, "/")
  if (sl == 0) {
    ip_n = ipv4_to_int(ip)
    net_n = ipv4_to_int(cidr)
    return (ip_n >= 0 && net_n >= 0 && ip_n == net_n) ? 1 : 0
  }
  net = substr(cidr, 1, sl - 1)
  plen = substr(cidr, sl + 1)
  if (plen !~ /^[0-9]+$/) return 1
  plen = plen + 0
  if (plen < 0 || plen > 32) return 1
  if (plen == 0) return 1
  ip_n = ipv4_to_int(ip)
  net_n = ipv4_to_int(net)
  if (ip_n < 0 || net_n < 0) return 1
  div = 1
  for (k = 0; k < (32 - plen); k++) div = div * 2
  return (int(ip_n / div) == int(net_n / div)) ? 1 : 0
}
function iface_blocks_ipv4(iface, host_ifaces,   n, arr, i, pfx, plen) {
  if (iface == "" || iface == "+") return 1
  if (host_ifaces == "") return 1
  n = split(host_ifaces, arr, /[ ,;|]+/)
  if (substr(iface, length(iface), 1) == "+") {
    pfx = substr(iface, 1, length(iface) - 1)
    plen = length(pfx)
    for (i = 1; i <= n; i++) {
      if (arr[i] != "" && substr(arr[i], 1, plen) == pfx) return 1
    }
    return 0
  }
  for (i = 1; i <= n; i++) {
    if (arr[i] == iface) return 1
  }
  return 0
}
function dst_blocks_ipv4(dst, host_ipv4s,   n, arr, i) {
  if (dst == "" || dst == "any" || dst == "Anywhere" || dst == "0.0.0.0/0") return 1
  if (index(dst, ":") > 0) return 0
  if (dst ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/) {
    if (host_ipv4s == "") return 1
    n = split(host_ipv4s, arr, /[ ,;|]+/)
    for (i = 1; i <= n; i++) {
      if (arr[i] != "" && ipv4_in_cidr(arr[i], dst)) return 1
    }
    return 0
  }
  return 1
}
function classify_openssh_allow_ports(spec_list, ssh_p, awg_p,   m, segs, j, seg, sl_idx, seg_proto, n, arr, i, item, ip, has_22, has_other, is_22, is_covered) {
  if (spec_list == "") return "KEEP_AMBIGUOUS"
  has_22 = 0
  has_other = 0
  m = split(spec_list, segs, /[;|]/)
  for (j = 1; j <= m; j++) {
    seg = segs[j]
    gsub(/^[[:space:]]+|[[:space:]]+$/, "", seg)
    if (seg == "") continue
    if (seg == "Anywhere" || seg ~ /^Anywhere\/(tcp|udp)$/) {
      has_22 = 1
      has_other = 1
      continue
    }
    seg_proto = ""
    if (seg !~ /\/[^,]+,/ && seg ~ /\/(tcp|udp)$/) {
      sl_idx = length(seg) - 3
      if (substr(seg, sl_idx, 1) == "/") {
        seg_proto = substr(seg, sl_idx + 1)
        seg = substr(seg, 1, sl_idx - 1)
      }
    } else {
      sl_idx = index(seg, "/")
      if (sl_idx > 0 && index(seg, ",") == 0) {
        seg_proto = substr(seg, sl_idx + 1)
        seg = substr(seg, 1, sl_idx - 1)
      }
    }
    n = split(seg, arr, ",")
    for (i = 1; i <= n; i++) {
      item = arr[i]
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", item)
      if (item == "") continue
      ip = seg_proto
      sl_idx = index(item, "/")
      if (sl_idx > 0) {
        ip = substr(item, sl_idx + 1)
        item = substr(item, 1, sl_idx - 1)
      }
      is_22 = ((ip == "" || ip == "tcp") && token_matches(item, 22)) ? 1 : 0
      if (is_22) has_22 = 1
      is_covered = ((item == "22" && ip == "tcp") || (ssh_p != "" && item == ssh_p && ip == "tcp") || (awg_p != "" && item == awg_p && ip == "udp")) ? 1 : 0
      if (!is_covered) has_other = 1
    }
  }
  if (!has_22) return "NO_22"
  if (!has_other) return "DELETE_SAFE"
  return "KEEP_AMBIGUOUS"
}
        
