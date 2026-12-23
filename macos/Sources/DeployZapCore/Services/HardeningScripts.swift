import Foundation

public enum HardeningScripts {
    /// Safely wraps any string for POSIX sh single-quoted arguments.
    public static func shellQuote(_ value: String) -> String {
        let escaped = value.replacingOccurrences(of: "'", with: "'\"'\"'")
        return "'\(escaped)'"
    }

    /// Strips ANSI CSI color/formatting escape sequences (e.g. `\u{1B}[0;32m`) from remote terminal output.
    public static func stripANSICodes(_ input: String) -> String {
        input.replacingOccurrences(of: "\u{001B}\\[[0-9;?]*[ -/]*[@-~]", with: "", options: .regularExpression)
    }

    /// Creates all requested client profiles, records ONLY DeployZap-confirmed `name|pubkey` identities
    /// (verified via per-client `"status":"created"` in `manage_amneziawg.sh add --json` output and matching
    /// server peer key in `awg0.conf`) in `/root/deployzap/managed_clients`, and streams their exported artifacts
    /// (`conf`, `png`, `vpnuri`, `vpnuri.png`) in a single SSH connection.
    public static func buildAddAndFetchClientsScript(clientNames: [String], disablePSK: Bool) -> String {
        let quotedNames = clientNames.map(shellQuote).joined(separator: " ")
        let pskFlag = disablePSK ? "--no-psk" : "--psk"
        return """
        set -euo pipefail
        SERVER_CONF="/etc/amnezia/amneziawg/awg0.conf"
        MANAGED_FILE="/root/deployzap/managed_clients"
        umask 077
        if [ -L /root/deployzap ] || [ -L "$MANAGED_FILE" ]; then
          echo "ERROR: managed_clients path is a symlink" >&2
          exit 1
        fi
        mkdir -p /root/deployzap && chmod 700 /root/deployzap
        touch "$MANAGED_FILE" && chmod 600 "$MANAGED_FILE"

        ADD_STDOUT_FILE=$(mktemp /root/deployzap/.add_stdout.tmp.XXXXXX)
        ADD_STDERR_FILE=$(mktemp /root/deployzap/.add_stderr.tmp.XXXXXX)
        MAN_TMP=""
        cleanup_add_tmp() {
          rm -f "$ADD_STDOUT_FILE" "$ADD_STDERR_FILE" ${MAN_TMP:+"$MAN_TMP"} 2>/dev/null || true
        }
        trap cleanup_add_tmp EXIT

        # Ignore SIGHUP while creating clients and committing confirmed pubkeys so an SSH drop
        # during bundle streaming does not prevent recording verified status=created clients.
        trap '' HUP

        ADD_RC=0
        bash /root/awg/manage_amneziawg.sh add \(quotedNames) \(pskFlag) --no-color --json >"$ADD_STDOUT_FILE" 2>"$ADD_STDERR_FILE" || ADD_RC=$?

        extract_created_clients() {
          local json_file="$1"
          shift
          if command -v python3 >/dev/null 2>&1; then
            python3 - "$json_file" "$@" <<'DZ_PY_EOF'
        import json, sys

        path = sys.argv[1]
        allowed = set(sys.argv[2:])
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()

        def extract(obj):
            if not isinstance(obj, dict):
                return None
            res = obj.get("results")
            if not isinstance(res, list):
                return None
            out = []
            for item in res:
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                status = item.get("status")
                if isinstance(name, str) and name in allowed and status == "created":
                    out.append(name)
            return out

        dec = json.JSONDecoder()
        candidates = []
        pos = 0
        while True:
            idx = raw.find("{", pos)
            if idx < 0:
                break
            try:
                obj, end = dec.raw_decode(raw, idx)
                res = extract(obj)
                if res is not None:
                    candidates.append(res)
                pos = end
            except Exception:
                pos = idx + 1

        found = candidates[-1] if candidates else []
        seen = set()
        for n in found:
            if n not in seen:
                seen.add(n)
                print(n)
        DZ_PY_EOF
          else
            awk '
              { buf = buf $0 "\\n" }
              END {
                if (!match(buf, /"results"[[:space:]]*:[[:space:]]*\\[/)) exit 0
                s = substr(buf, RSTART + RLENGTH)
                len = length(s)
                in_str = 0; esc = 0; obj_depth = 0; arr_depth = 1; obj = ""
                for (i = 1; i <= len; i++) {
                  c = substr(s, i, 1)
                  if (obj_depth > 0) obj = obj c
                  if (in_str) {
                    if (esc) { esc = 0 }
                    else if (c == "\\\\") { esc = 1 }
                    else if (c == "\\"") { in_str = 0 }
                    continue
                  }
                  if (c == "\\"") { in_str = 1; continue }
                  if (c == "[") { arr_depth++; continue }
                  if (c == "]") {
                    arr_depth--
                    if (arr_depth == 0) break
                    continue
                  }
                  if (c == "{") {
                    if (obj_depth == 0) obj = "{"
                    obj_depth++
                    continue
                  }
                  if (c == "}") {
                    obj_depth--
                    if (obj_depth == 0) {
                      if (obj ~ /"status"[[:space:]]*:[[:space:]]*"created"/) {
                        if (match(obj, /"name"[[:space:]]*:[[:space:]]*"[^"]+"/)) {
                          seg = substr(obj, RSTART, RLENGTH)
                          sub(/^"name"[[:space:]]*:[[:space:]]*"/, "", seg)
                          sub(/"$/, "", seg)
                          if (seg != "" && !seen[seg]++) print seg
                        }
                      }
                      obj = ""
                    }
                    continue
                  }
                }
              }
            ' "$json_file"
          fi
        }

        REQ_NAMES_SET="|"
        for _rn in \(quotedNames); do
          REQ_NAMES_SET="${REQ_NAMES_SET}${_rn}|"
        done

        CREATED_NAMES=$(extract_created_clients "$ADD_STDOUT_FILE" \(quotedNames) 2>/dev/null || true)
        CONFIRMED_CREATED_SET="|"
        if [ -n "$CREATED_NAMES" ]; then
          while IFS= read -r name; do
            [ -n "$name" ] || continue
            case "$REQ_NAMES_SET" in
              *"|${name}|"*) ;;
              *) continue ;;
            esac
            CONF_FILE="/root/awg/${name}.conf"
            if [ -s "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ]; then
              PRIV=$(awk '/^[[:space:]]*PrivateKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); print v; exit}' "$CONF_FILE" 2>/dev/null || true)
              PUB=""
              if [ -n "$PRIV" ] && command -v awg >/dev/null 2>&1; then
                PUB=$(printf '%s\\n' "$PRIV" | awg pubkey 2>/dev/null || true)
              elif [ -n "$PRIV" ] && command -v wg >/dev/null 2>&1; then
                PUB=$(printf '%s\\n' "$PRIV" | wg pubkey 2>/dev/null || true)
              fi
              if [ -n "$PUB" ] && [ -f "$SERVER_CONF" ] && [ ! -L "$SERVER_CONF" ] && awk -v pub="$PUB" '/^[[:space:]]*PublicKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); if (v == pub) { found=1; exit 0 }} END { exit(found ? 0 : 1) }' "$SERVER_CONF"; then
                MAN_TMP=$(mktemp /root/deployzap/.managed.tmp.XXXXXX)
                awk -v n="$name" -F'|' '$1 != n { print }' "$MANAGED_FILE" > "$MAN_TMP" 2>/dev/null || true
                printf '%s|%s\\n' "$name" "$PUB" >> "$MAN_TMP"
                chmod 600 "$MAN_TMP"
                mv -f "$MAN_TMP" "$MANAGED_FILE"
                MAN_TMP=""
                CONFIRMED_CREATED_SET="${CONFIRMED_CREATED_SET}${name}|"
              fi
            fi
          done <<< "$CREATED_NAMES"
        fi
        rm -f /root/deployzap/pending_add_clients 2>/dev/null || true

        trap - HUP

        [ -s "$ADD_STDOUT_FILE" ] && cat "$ADD_STDOUT_FILE"
        [ -s "$ADD_STDERR_FILE" ] && cat "$ADD_STDERR_FILE" >&2

        if [ "$ADD_RC" -ne 0 ]; then
          exit "$ADD_RC"
        fi

        for name in \(quotedNames); do
          case "$CONFIRMED_CREATED_SET" in
            *"|${name}|"*) ;;
            *)
              echo "ERROR: client '${name}' was not confirmed as status=created with a matching server peer key" >&2
              exit 1
              ;;
          esac
        done

        echo '===DZ_BUNDLE_START==='
        for name in \(quotedNames); do
          for ext in conf png vpnuri vpnuri.png; do
            f="/root/awg/${name}.${ext}"
            if [ -f "$f" ] && [ ! -L "$f" ]; then
              printf '===DZ_BEGIN:%s:%s===\\n' "$name" "$ext"
              base64 "$f"
              printf '\\n===DZ_END:%s:%s===\\n' "$name" "$ext"
            fi
          done
        done
        """
    }

    public struct RemoteClientStatus: Equatable, Sendable {
        public let hasConf: Bool
        public let isServerPeer: Bool
        public let hasPSK: Bool
        /// `true` ONLY when `name|pubkey` matches `/root/deployzap/managed_clients`,
        /// `false` when foreign, unconfirmed, or key-replaced, `nil` only if omitted by mock output.
        public let isManaged: Bool?

        public init(hasConf: Bool, isServerPeer: Bool, hasPSK: Bool, isManaged: Bool? = nil) {
            self.hasConf = hasConf
            self.isServerPeer = isServerPeer
            self.hasPSK = hasPSK
            self.isManaged = isManaged
        }
    }

    /// Read-only verification script used after an ambiguous SSH drop (exit 255), mixed/exists retry, or resumed Stage 6 export.
    /// Checks each client's `.conf`, matching peer presence in BOTH `awg0.conf` and live `awg0` interface peers,
    /// `PresharedKey` status, and strict `name|pubkey` ownership in `/root/deployzap/managed_clients`
    /// (never trusting unconfirmed planned names) before streaming files ONLY for managed clients.
    public static func buildVerifyAndFetchClientsScript(clientNames: [String]) -> String {
        let quotedNames = clientNames.map(shellQuote).joined(separator: " ")
        return """
        set -euo pipefail
        SERVER_CONF="/etc/amnezia/amneziawg/awg0.conf"
        MANAGED_FILE="/root/deployzap/managed_clients"
        LIVE_PEERS=""
        HAS_LIVE_CHECK=0
        if command -v awg >/dev/null 2>&1; then
          HAS_LIVE_CHECK=1
          LIVE_PEERS=$(awg show awg0 peers 2>/dev/null || true)
        elif command -v wg >/dev/null 2>&1; then
          HAS_LIVE_CHECK=1
          LIVE_PEERS=$(wg show awg0 peers 2>/dev/null || true)
        fi
        MANAGED_BUNDLE_NAMES=""
        for name in \(quotedNames); do
          CONF_FILE="/root/awg/${name}.conf"
          HAS_CONF=0
          IS_PEER=0
          HAS_PSK=0
          IS_MANAGED=0
          PUB=""
          if [ -s "$CONF_FILE" ] && [ ! -L "$CONF_FILE" ]; then
            HAS_CONF=1
            if grep -Eq '^[[:space:]]*PresharedKey[[:space:]]*=[[:space:]]*[^[:space:]]+' "$CONF_FILE"; then
              HAS_PSK=1
            fi
            if [ -f "$SERVER_CONF" ]; then
              PRIV=$(awk '/^[[:space:]]*PrivateKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); print v; exit}' "$CONF_FILE" 2>/dev/null || true)
              if [ -n "$PRIV" ] && command -v awg >/dev/null 2>&1; then
                PUB=$(printf '%s\\n' "$PRIV" | awg pubkey 2>/dev/null || true)
              elif [ -n "$PRIV" ] && command -v wg >/dev/null 2>&1; then
                PUB=$(printf '%s\\n' "$PRIV" | wg pubkey 2>/dev/null || true)
              fi
              if [ -n "$PUB" ] && awk -v pub="$PUB" '/^[[:space:]]*PublicKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); if (v == pub) { found=1; exit 0 }} END { exit(found ? 0 : 1) }' "$SERVER_CONF"; then
                if [ "$HAS_LIVE_CHECK" -eq 0 ] || grep -Fxq "$PUB" <<< "$LIVE_PEERS"; then
                  IS_PEER=1
                fi
              fi
            fi
          fi
          if [ -n "$PUB" ] && [ ! -L /root/deployzap ] && [ -f "$MANAGED_FILE" ] && [ ! -L "$MANAGED_FILE" ]; then
            if grep -Fxq "${name}|${PUB}" "$MANAGED_FILE" 2>/dev/null; then
              IS_MANAGED=1
            fi
          fi
          if [ "$IS_MANAGED" -eq 1 ]; then
            MANAGED_BUNDLE_NAMES="${MANAGED_BUNDLE_NAMES}|${name}|"
          fi
          printf 'DZ_CLIENT_STATUS:%s:CONF=%s:PEER=%s:PSK=%s:MANAGED=%s\\n' "$name" "$HAS_CONF" "$IS_PEER" "$HAS_PSK" "$IS_MANAGED"
        done
        echo '===DZ_BUNDLE_START==='
        for name in \(quotedNames); do
          case "$MANAGED_BUNDLE_NAMES" in
            *"|${name}|"*) ;;
            *) continue ;;
          esac
          for ext in conf png vpnuri vpnuri.png; do
            f="/root/awg/${name}.${ext}"
            if [ -f "$f" ] && [ ! -L "$f" ]; then
              printf '===DZ_BEGIN:%s:%s===\\n' "$name" "$ext"
              base64 "$f"
              printf '\\n===DZ_END:%s:%s===\\n' "$name" "$ext"
            fi
          done
        done
        """
    }

    public static func parseClientStatusOutput(_ output: String) -> [String: RemoteClientStatus] {
        var statuses: [String: RemoteClientStatus] = [:]
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.hasPrefix("DZ_CLIENT_STATUS:") else { continue }
            let parts = line.split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count >= 5 else { continue }
            let name = String(parts[1])
            var hasConf = false
            var isPeer = false
            var hasPSK = false
            var isManaged: Bool? = nil
            for token in parts.dropFirst(2) {
                if token == "CONF=1" { hasConf = true }
                else if token == "PEER=1" { isPeer = true }
                else if token == "PSK=1" { hasPSK = true }
                else if token == "MANAGED=1" { isManaged = true }
                else if token == "MANAGED=0" { isManaged = false }
            }
            statuses[name] = RemoteClientStatus(hasConf: hasConf, isServerPeer: isPeer, hasPSK: hasPSK, isManaged: isManaged)
        }
        return statuses
    }

    /// Parses output from `buildClientBundleFetchScript` into `[clientName: [extension: Data]]`.
    public static func parseClientBundleOutput(_ output: String) -> [String: [String: Data]] {
        var result: [String: [String: Data]] = [:]
        var currentName: String?
        var currentExt: String?
        var base64Chunks: [String] = []

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("===DZ_BEGIN:") && line.hasSuffix("===") {
                let inner = String(line.dropFirst("===DZ_BEGIN:".count).dropLast("===".count))
                if let colon = inner.firstIndex(of: ":") {
                    currentName = String(inner[..<colon])
                    currentExt = String(inner[inner.index(after: colon)...])
                    base64Chunks = []
                }
            } else if line.hasPrefix("===DZ_END:") && line.hasSuffix("===") {
                if let name = currentName, let ext = currentExt {
                    let joined = base64Chunks.joined()
                    if let decoded = Data(base64Encoded: joined, options: .ignoreUnknownCharacters) {
                        result[name, default: [:]][ext] = decoded
                    }
                }
                currentName = nil
                currentExt = nil
                base64Chunks = []
            } else if currentName != nil {
                base64Chunks.append(line)
            }
        }
        return result
    }

    /// Normalizes a host CIDR such as `10.9.9.1/24` into canonical network CIDR `10.9.9.0/24`.
    public static func normalizeToNetworkCIDR(_ input: String) -> String {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "/")
        guard parts.count == 2,
              let prefix = Int(parts[1]),
              (0...32).contains(prefix) else {
            return trimmed
        }
        let octets = parts[0].split(separator: ".").compactMap { UInt32($0) }
        guard octets.count == 4, octets.allSatisfy({ $0 <= 255 }) else {
            return trimmed
        }
        let ipInt: UInt32 = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
        let mask: UInt32 = prefix == 0 ? 0 : (UInt32.max << (32 - prefix))
        let network = ipInt & mask
        let a = (network >> 24) & 0xFF
        let b = (network >> 16) & 0xFF
        let c = (network >> 8) & 0xFF
        let d = network & 0xFF
        return "\(a).\(b).\(c).\(d)/\(prefix)"
    }

    /// Extracts a clean IPv4 address from `$SSH_CLIENT` (e.g. `91.198.174.192 54122 22` or `::ffff:91.198.174.192 ...`).
    public static func extractIPv4FromSSHClient(_ raw: String) -> String {
        let firstToken = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(whereSeparator: \.isWhitespace)
            .first
            .map(String.init) ?? ""

        let stripped: String
        if firstToken.lowercased().hasPrefix("::ffff:") {
            stripped = String(firstToken.dropFirst(7))
        } else {
            stripped = firstToken
        }

        let octets = stripped.split(separator: ".").compactMap { Int($0) }
        guard octets.count == 4, octets.allSatisfy({ (0...255).contains($0) }) else {
            return ""
        }
        return stripped
    }

    /// Script executed during Step 1 check & Stage 0 preflight to inspect OS, kernel, arch, caller IPv4,
    /// and any previous AmneziaWG (`bivlked` installer or third-party `awg0`) remnants on the VPS.
    public static func buildInspectionScript() -> String {
        """
        set -e
        OS_ID=""
        OS_VER=""
        OS_PRETTY=""
        if [ -r /etc/os-release ]; then
          . /etc/os-release
          OS_ID="${ID:-}"
          OS_VER="${VERSION_ID:-}"
          OS_PRETTY="${PRETTY_NAME:-}"
        fi
        printf 'DZ_OS_ID=%s\\n' "$OS_ID"
        printf 'DZ_OS_VERSION=%s\\n' "$OS_VER"
        printf 'DZ_OS_PRETTY=%s\\n' "$OS_PRETTY"
        printf 'DZ_KERNEL=%s\\n' "$(uname -r)"
        printf 'DZ_ARCH=%s\\n' "$(uname -m)"
        printf 'DZ_UID=%s\\n' "$(id -u)"
        printf 'DZ_SSH_CLIENT=%s\\n' "${SSH_CLIENT:-}"

        # --- Previous AmneziaWG / awg0 installation probe ---
        HAS_AWG0_IF=0
        if [ -e /sys/class/net/awg0 ] || ip link show awg0 >/dev/null 2>&1 || ls -d /sys/class/net/awg* >/dev/null 2>&1; then HAS_AWG0_IF=1; fi

        HAS_AWG_CONF=0
        if [ -e /etc/amnezia/amneziawg/awg0.conf ] || ls /etc/amnezia/amneziawg/*.conf >/dev/null 2>&1; then HAS_AWG_CONF=1; fi

        HAS_AWG_SVC=0
        if systemctl is-active --quiet awg-quick@awg0 2>/dev/null || systemctl is-enabled --quiet awg-quick@awg0 2>/dev/null || [ -n "$(systemctl list-unit-files --no-legend 'awg-quick@*' 2>/dev/null || true)" ]; then HAS_AWG_SVC=1; fi

        AWG_TUNNELS=""
        add_tunnel_name() {
          case ",$AWG_TUNNELS," in
            *",$1,"*) ;;
            *) AWG_TUNNELS="${AWG_TUNNELS:+${AWG_TUNNELS},}$1" ;;
          esac
        }
        for f in /etc/amnezia/amneziawg/*.conf; do
          [ -e "$f" ] || continue
          t=$(basename "$f" .conf)
          [ -n "$t" ] && add_tunnel_name "$t"
        done
        for d in /sys/class/net/awg*; do
          [ -e "$d" ] || continue
          t=$(basename "$d")
          [ -n "$t" ] && add_tunnel_name "$t"
        done

        HAS_BIV_INIT=0
        BIV_PROTO=""
        if [ -e /root/awg/awgsetup_cfg.init ]; then
          HAS_BIV_INIT=1
          BIV_PROTO=$(grep -E '^(export[[:space:]]+)?AWG_PROTOCOL=' /root/awg/awgsetup_cfg.init 2>/dev/null | head -n1 | cut -d'=' -f2 | tr -d "'\\"[:space:]" || true)
        fi

        HAS_BIV_MANAGE=0
        BIV_VER=""
        if [ -e /root/awg/manage_amneziawg.sh ] || [ -e /root/awg/awg_common.sh ]; then
          HAS_BIV_MANAGE=1
          BIV_VER=$(grep -E '^(AWG_COMMON_VERSION|SCRIPT_VERSION)=' /root/awg/awg_common.sh /root/awg/manage_amneziawg.sh 2>/dev/null | head -n1 | cut -d'=' -f2 | tr -d "'\\"[:space:]" || true)
        fi

        BIV_STATE=""
        if [ -f /root/awg/setup_state ]; then
          BIV_STATE=$(tr -dc '0-9' < /root/awg/setup_state 2>/dev/null | head -c 4 || true)
        fi

        HAS_BIV_HELPERS=0
        if [ -e /usr/local/sbin/amneziawg-ensure-module ] || [ -e /etc/systemd/system/amneziawg-ensure-module.service ] || [ -e /usr/local/sbin/amneziawg-ipopts-guard ] || [ -e /root/awg/server_private.key ]; then
          HAS_BIV_HELPERS=1
        fi

        for p in /root/deployzap/install_amneziawg.sh /root/install_amneziawg.sh /root/awg/install_amneziawg.sh; do
          if [ -f "$p" ]; then
            if [ -z "$BIV_VER" ]; then
              BIV_VER=$(grep -E '^SCRIPT_VERSION=' "$p" 2>/dev/null | head -n1 | cut -d'=' -f2 | tr -d "'\\"[:space:]" || true)
            fi
          fi
        done

        HAS_KMOD=0
        if [ -d /sys/module/amneziawg ] || (lsmod 2>/dev/null | grep -q '^amneziawg[[:space:]]'); then HAS_KMOD=1; fi

        HAS_PKGS=0
        if dpkg-query -W -f='${Status}\\n' amneziawg-dkms amneziawg-tools 2>/dev/null | grep -q 'install ok installed'; then HAS_PKGS=1; fi

        HAS_DOCKER_AWG=0
        if command -v docker >/dev/null 2>&1 && (docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qiE 'amnezia-awg'); then HAS_DOCKER_AWG=1; fi

        HAS_DZ_INSTALLER=0
        if [ -x /root/deployzap/install_amneziawg.sh ]; then HAS_DZ_INSTALLER=1; fi

        printf 'DZ_AWG_IF=%s\\n' "$HAS_AWG0_IF"
        printf 'DZ_AWG_CONF=%s\\n' "$HAS_AWG_CONF"
        printf 'DZ_AWG_SVC=%s\\n' "$HAS_AWG_SVC"
        printf 'DZ_BIV_INIT=%s\\n' "$HAS_BIV_INIT"
        printf 'DZ_BIV_MANAGE=%s\\n' "$HAS_BIV_MANAGE"
        printf 'DZ_BIV_STATE=%s\\n' "$BIV_STATE"
        printf 'DZ_BIV_HELPERS=%s\\n' "$HAS_BIV_HELPERS"
        printf 'DZ_BIV_VER=%s\\n' "$BIV_VER"
        printf 'DZ_BIV_PROTO=%s\\n' "$BIV_PROTO"
        printf 'DZ_AWG_KMOD=%s\\n' "$HAS_KMOD"
        printf 'DZ_AWG_PKGS=%s\\n' "$HAS_PKGS"
        printf 'DZ_AWG_DOCKER=%s\\n' "$HAS_DOCKER_AWG"
        printf 'DZ_AWG_TUNNELS=%s\\n' "$AWG_TUNNELS"
        printf 'DZ_INSTALLER_PRESENT=%s\\n' "$HAS_DZ_INSTALLER"
        printf 'DZ_INSPECT_DONE=1\\n'
        """
    }

    public static func parseInspectionOutput(_ output: String) -> ServerInspection {
        var values: [String: String] = [:]
        for line in output.split(whereSeparator: \.isNewline) {
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
            let val = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            values[key] = val
        }
        let ipv4 = extractIPv4FromSSHClient(values["DZ_SSH_CLIENT"] ?? "")
        let uid = values["DZ_UID"].flatMap { Int($0) }
        let isRoot = (uid == 0)
        let osID = values["DZ_OS_ID"] ?? ""
        let osVersion = values["DZ_OS_VERSION"] ?? ""
        let requiredFlags = [
            "DZ_AWG_IF", "DZ_AWG_CONF", "DZ_AWG_SVC",
            "DZ_BIV_INIT", "DZ_BIV_MANAGE", "DZ_BIV_HELPERS",
            "DZ_AWG_KMOD", "DZ_AWG_PKGS", "DZ_AWG_DOCKER", "DZ_INSTALLER_PRESENT"
        ]
        let hasMandatoryFlags = requiredFlags.allSatisfy { key in
            values[key] == "0" || values[key] == "1"
        }
        let isComplete = (values["DZ_INSPECT_DONE"] == "1")
            && uid != nil
            && !osID.isEmpty
            && !osVersion.isEmpty
            && hasMandatoryFlags
        let existing = parseExistingInstallation(values)
        return ServerInspection(
            osID: osID.isEmpty ? "unknown" : osID,
            osVersion: osVersion.isEmpty ? "unknown" : osVersion,
            osPrettyName: values["DZ_OS_PRETTY"] ?? "Linux",
            kernel: values["DZ_KERNEL"] ?? "unknown",
            arch: values["DZ_ARCH"] ?? "unknown",
            clientPublicIPv4: ipv4,
            isRootUser: isRoot,
            isComplete: isComplete,
            existingInstallation: existing
        )
    }

    private static func parseExistingInstallation(_ values: [String: String]) -> ExistingInstallationReport {
        func flag(_ key: String) -> Bool { values[key] == "1" }

        var artifacts: [DetectedAWGArtifact] = []
        if flag("DZ_AWG_IF") { artifacts.append(.interfaceAwg0) }
        if flag("DZ_AWG_CONF") { artifacts.append(.serverConf) }
        if flag("DZ_AWG_SVC") { artifacts.append(.systemdService) }
        if flag("DZ_BIV_INIT") { artifacts.append(.bivlkedConfig) }
        if flag("DZ_BIV_MANAGE") { artifacts.append(.bivlkedManageScript) }

        let setupState = Int(values["DZ_BIV_STATE"] ?? "")
        if let st = setupState, st > 0 {
            artifacts.append(.bivlkedSetupState)
        }

        if flag("DZ_BIV_HELPERS") { artifacts.append(.bivlkedHelpers) }
        if flag("DZ_AWG_KMOD") { artifacts.append(.kernelModule) }
        if flag("DZ_AWG_PKGS") { artifacts.append(.amneziaPackages) }
        if flag("DZ_AWG_DOCKER") { artifacts.append(.dockerContainer) }

        let rawVer = (values["DZ_BIV_VER"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let version: String? = rawVer.isEmpty ? nil : rawVer
        let rawProto = (values["DZ_BIV_PROTO"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let proto: String? = rawProto.isEmpty ? nil : rawProto
        var seenTunnels = Set<String>()
        let detectedTunnels: [String] = (values["DZ_AWG_TUNNELS"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && seenTunnels.insert($0).inserted }

        let hasBivlkedMarker = artifacts.contains(.bivlkedConfig)
            || artifacts.contains(.bivlkedManageScript)
            || artifacts.contains(.bivlkedHelpers)
            || artifacts.contains(.bivlkedSetupState)

        let hasLiveTrace = artifacts.contains(.interfaceAwg0) || artifacts.contains(.serverConf)

        let kind: ExistingInstallationKind
        if artifacts.isEmpty {
            kind = .clean
        } else if hasBivlkedMarker {
            if let st = setupState, (1...6).contains(st), !hasLiveTrace {
                kind = .bivlkedIncomplete
            } else {
                kind = .bivlkedInstaller
            }
        } else {
            kind = .thirdPartyAWG
        }

        return ExistingInstallationReport(
            kind: kind,
            artifacts: artifacts,
            detectedVersion: version,
            detectedProtocol: proto,
            setupState: setupState,
            detectedTunnels: detectedTunnels,
            hasDeployZapInstaller: (values["DZ_INSTALLER_PRESENT"] ?? "0") == "1"
        )
    }

    public static let defaultInstallerURL = "https://github.com/bivlked/amneziawg-installer/releases/latest/download/install_amneziawg.sh"
    public static let defaultInstallerMinisigURL = "https://github.com/bivlked/amneziawg-installer/releases/latest/download/install_amneziawg.sh.minisig"

    /// Downloads `install_amneziawg.sh` and its detached `.minisig` signature into a pending path
    /// and prints its BLAKE2b-512 digest + signature block so DeployZap can cryptographically verify
    /// publisher authorship on macOS before granting execute permission or running as root.
    public static func buildInstallerDownloadAndHashScript(
        installerURL: String = defaultInstallerURL,
        minisigURL: String = defaultInstallerMinisigURL
    ) -> String {
        """
        set -euo pipefail
        mkdir -p /root/deployzap
        PENDING="/root/deployzap/install_amneziawg.sh.pending"
        SIG="/root/deployzap/install_amneziawg.sh.minisig"
        rm -f "$PENDING" "$SIG"
        curl -4 --retry 4 --retry-delay 3 --retry-connrefused --connect-timeout 20 --max-time 120 -fLs -o "$PENDING" \(shellQuote(installerURL))
        curl -4 --retry 4 --retry-delay 3 --retry-connrefused --connect-timeout 20 --max-time 120 -fLs -o "$SIG" \(shellQuote(minisigURL))
        if command -v b2sum >/dev/null 2>&1; then
          B2HEX=$(b2sum "$PENDING" | awk '{print $1}')
        elif command -v python3 >/dev/null 2>&1; then
          B2HEX=$(python3 -c 'import hashlib,sys; print(hashlib.blake2b(open(sys.argv[1],"rb").read(), digest_size=64).hexdigest())' "$PENDING")
        else
          echo "ERROR: neither b2sum nor python3 available to hash installer" >&2
          rm -f "$PENDING" "$SIG"
          exit 1
        fi
        head -n 60 "$PENDING" | grep -E 'SCRIPT_VERSION=' || true
        printf 'DZ_INSTALLER_B2SUM=%s\\n' "$B2HEX"
        echo '===DZ_MINISIG_BEGIN==='
        cat "$SIG"
        echo ''
        echo '===DZ_MINISIG_END==='
        """
    }

    public static func parseInstallerHashAndMinisig(_ output: String) -> (blake2b512Hex: String, minisigText: String)? {
        var b2Hex = ""
        var inSig = false
        var sigLines: [String] = []
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("DZ_INSTALLER_B2SUM=") {
                b2Hex = String(line.dropFirst("DZ_INSTALLER_B2SUM=".count)).trimmingCharacters(in: .whitespaces)
            } else if line == "===DZ_MINISIG_BEGIN===" {
                inSig = true
                sigLines = []
            } else if line == "===DZ_MINISIG_END===" {
                inSig = false
            } else if inSig, !line.isEmpty {
                sigLines.append(line)
            }
        }
        guard !b2Hex.isEmpty, !sigLines.isEmpty else { return nil }
        return (b2Hex, sigLines.joined(separator: "\n"))
    }

    public static func parseInstallerScriptVersion(_ output: String) -> String? {
        for rawLine in output.split(whereSeparator: \.isNewline) {
            var line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("readonly ") {
                line = String(line.dropFirst("readonly ".count)).trimmingCharacters(in: .whitespaces)
            } else if line.hasPrefix("export ") {
                line = String(line.dropFirst("export ".count)).trimmingCharacters(in: .whitespaces)
            }
            guard line.hasPrefix("SCRIPT_VERSION=") else { continue }
            var value = String(line.dropFirst("SCRIPT_VERSION=".count)).trimmingCharacters(in: .whitespaces)
            if let hashIdx = value.firstIndex(of: "#") {
                value = String(value[..<hashIdx]).trimmingCharacters(in: .whitespaces)
            }
            if ((value.hasPrefix("\"") && value.hasSuffix("\"")) || (value.hasPrefix("'") && value.hasSuffix("'"))),
               value.count >= 2 {
                value = String(value.dropFirst().dropLast())
            }
            value = value.trimmingCharacters(in: .whitespaces)
            if !value.isEmpty {
                return value
            }
        }
        return nil
    }

    /// Parses semantic `vX.Y.Z` version from a Minisign-authenticated trusted comment
    /// (e.g., `"amneziawg-installer v6.4.0 install_amneziawg.sh"` -> `(6, 4, 0)`).
    public static func parseInstallerTrustedCommentVersion(_ trustedComment: String) -> (major: Int, minor: Int, patch: Int)? {
        for token in trustedComment.split(whereSeparator: \.isWhitespace) {
            let str = String(token)
            guard str.hasPrefix("v") else { continue }
            let parts = str.dropFirst().split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 3,
                  let maj = Int(parts[0]),
                  let min = Int(parts[1]),
                  let pat = Int(parts[2]) else {
                continue
            }
            return (maj, min, pat)
        }
        return nil
    }

    public static let minimumInstallerVersion: (major: Int, minor: Int, patch: Int) = (6, 3, 11)

    public static func isInstallerVersionAtLeast(
        _ version: (major: Int, minor: Int, patch: Int),
        minimum: (major: Int, minor: Int, patch: Int)
    ) -> Bool {
        if version.major != minimum.major { return version.major > minimum.major }
        if version.minor != minimum.minor { return version.minor > minimum.minor }
        return version.patch >= minimum.patch
    }

    /// Validates that the Minisign-authenticated trusted comment carries a semantic version
    /// at or above `minimum`. Returns `nil` when valid, or `.installerUnsupportedVersion`.
    public static func validateInstallerMinimumVersion(
        trustedComment: String,
        fallbackScriptVersion: String?,
        minimum: (major: Int, minor: Int, patch: Int) = minimumInstallerVersion
    ) -> UserFacingError? {
        guard let parsedVer = parseInstallerTrustedCommentVersion(trustedComment),
              isInstallerVersionAtLeast(parsedVer, minimum: minimum) else {
            let reported = parseInstallerTrustedCommentVersion(trustedComment)
                .map { "\($0.major).\($0.minor).\($0.patch)" } ?? fallbackScriptVersion
            return .installerUnsupportedVersion(version: reported)
        }
        return nil
    }

    /// Runs official `bivlked/amneziawg-installer --uninstall --yes` after creating and verifying
    /// a mandatory DeployZap backup archive as defense-in-depth (since `v6.3.13`, upstream
    /// `--uninstall --yes` also aborts with exit code 1 if its own backup fails).
    public static func buildBivlkedUninstallScript(promotePendingFirst: Bool = false) -> String {
        let promoteLines = promotePendingFirst ? """
        mv /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh
        chmod +x /root/deployzap/install_amneziawg.sh
        """ : ""
        return """
        set -euo pipefail
        \(promoteLines)
        SCRIPT="/root/deployzap/install_amneziawg.sh"
        test -x "$SCRIPT"

        # 1. Verified backup of configs, keys & setup_state BEFORE invoking --uninstall
        BACKUP_STAGE=$(mktemp -d /tmp/dz-bivlked-backup.XXXXXX)
        chmod 700 "$BACKUP_STAGE"
        trap 'rm -rf "$BACKUP_STAGE"' EXIT
        for d in /etc/amnezia/amneziawg /root/awg; do
          if [ -d "$d" ]; then
            mkdir -p "${BACKUP_STAGE}${d%/*}"
            cp -a "$d" "${BACKUP_STAGE}${d}"
          fi
        done

        REQ_FILES=()
        HAS_KEY=0
        CONFS_FOUND=0
        while IFS= read -r -d '' f; do
          CONFS_FOUND=1
          if [ ! -s "$f" ]; then
            echo "ERROR: Empty VPN config file $(basename "$f"); aborting --uninstall without deleting configs." >&2
            exit 1
          fi
          if grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]+' "$f"; then
            HAS_KEY=1
          fi
          REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
        done < <(find "$BACKUP_STAGE" -type f -name '*.conf' -print0 2>/dev/null || true)

        while IFS= read -r -d '' f; do
          if [ ! -s "$f" ] || ! grep -q '[^[:space:]]' "$f"; then
            echo "ERROR: Empty key file $(basename "$f"); aborting --uninstall without deleting configs." >&2
            exit 1
          fi
          HAS_KEY=1
          REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
        done < <(find "$BACKUP_STAGE" -type f -iname '*key*' -print0 2>/dev/null || true)

        while IFS= read -r -d '' f; do
          if [ ! -s "$f" ]; then
            echo "ERROR: Empty clientsTable file; aborting --uninstall without deleting configs." >&2
            exit 1
          fi
          REQ_FILES+=("${f#"$BACKUP_STAGE"/}")
        done < <(find "$BACKUP_STAGE" -type f -name 'clientsTable' -print0 2>/dev/null || true)

        if [ "$CONFS_FOUND" -eq 1 ] && [ "$HAS_KEY" -eq 0 ]; then
          echo "ERROR: VPN config found without non-empty PrivateKey or key file; aborting --uninstall without deleting configs." >&2
          exit 1
        fi

        if [ -e "$BACKUP_STAGE/root/awg/setup_state" ]; then
          if [ ! -s "$BACKUP_STAGE/root/awg/setup_state" ]; then
            echo "ERROR: Empty /root/awg/setup_state; aborting --uninstall without deleting state." >&2
            exit 1
          fi
          REQ_FILES+=("root/awg/setup_state")
        fi

        HAS_ANY_STAGED_FILE=0
        if [ "${#REQ_FILES[@]}" -gt 0 ]; then
          HAS_ANY_STAGED_FILE=1
        else
          if ! FIND_FIRST=$(find "$BACKUP_STAGE" -type f -print -quit 2>/dev/null); then
            echo "ERROR: Failed to scan backup staging directory; aborting without deleting configs." >&2
            exit 1
          fi
          [ -n "$FIND_FIRST" ] && HAS_ANY_STAGED_FILE=1
        fi
        if [ "$HAS_ANY_STAGED_FILE" -eq 1 ]; then
          BACKUP="/root/awg_bivlked_backup_$(date +%F_%H-%M-%S).tar.gz"
          umask 077
          if ! tar -czf "$BACKUP" -C "$BACKUP_STAGE" .; then
            echo 'ERROR: Failed to create backup archive; aborting without deleting configs.' >&2
            rm -f "$BACKUP" 2>/dev/null || true
            exit 1
          fi
          if ! LISTING=$(tar -tzf "$BACKUP" 2>/dev/null); then
            echo 'ERROR: Backup archive verification failed (tar -tzf failed); aborting without deleting configs.' >&2
            rm -f "$BACKUP" 2>/dev/null || true
            exit 1
          fi
          if [ ! -s "$BACKUP" ] || [ -z "$LISTING" ]; then
            echo 'ERROR: Backup archive is empty; aborting without deleting configs.' >&2
            rm -f "$BACKUP" 2>/dev/null || true
            exit 1
          fi
          NORM_LISTING=$(printf '%s\\n' "$LISTING" | sed 's|^\\./||')
          for rel in "${REQ_FILES[@]+${REQ_FILES[@]}}"; do
            if ! grep -Fxq "$rel" <<< "$NORM_LISTING"; then
              echo "ERROR: Backup archive missing required file '$rel'; aborting without deleting configs." >&2
              rm -f "$BACKUP" 2>/dev/null || true
              exit 1
            fi
          done
          chmod 600 "$BACKUP"
          echo "[DeployZap] Verified backup saved: $BACKUP"
        fi

        echo "[DeployZap] Running verified install_amneziawg.sh --uninstall --yes --no-color..."
        bash "$SCRIPT" --uninstall --yes --no-color

        # Ensure no stale awg0 interface or /root/awg state remains
        if ip link show awg0 >/dev/null 2>&1; then
          ip link set dev awg0 down 2>/dev/null || true
          ip link delete dev awg0 2>/dev/null || true
        fi
        rm -rf /root/awg 2>/dev/null || true
        echo "DZ_CLEANUP_SCRIPT_DONE=1"
        """
    }

    /// Dynamically generates an SSH-safe cleanup script on the fly tailored to the detected third-party AmneziaWG artifacts.
    public static func buildThirdPartyAWGCleanupScript(report: ExistingInstallationReport) -> String {
        let set = Set(report.artifacts)
        var lines: [String] = [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "",
            "echo '[DeployZap] Starting on-the-fly cleanup of third-party AmneziaWG installation...'",
            "",
            "# 1. Verified safety backup of host and Docker AmneziaWG configs/keys before deleting anything",
            "BACKUP_STAGE=$(mktemp -d /tmp/dz-awg-backup.XXXXXX)",
            "chmod 700 \"$BACKUP_STAGE\"",
            "trap 'rm -rf \"$BACKUP_STAGE\"' EXIT",
            "REQ_FILES=()",
            "HOST_CONFS=0",
            "HOST_HAS_KEY=0",
            "if [ -d /etc/amnezia/amneziawg ]; then",
            "  mkdir -p \"$BACKUP_STAGE/host/etc/amnezia\"",
            "  cp -a /etc/amnezia/amneziawg \"$BACKUP_STAGE/host/etc/amnezia/amneziawg\"",
            "fi",
            "if [ -f /etc/wireguard/awg0.conf ]; then",
            "  mkdir -p \"$BACKUP_STAGE/host/etc/wireguard\"",
            "  cp -a /etc/wireguard/awg0.conf \"$BACKUP_STAGE/host/etc/wireguard/awg0.conf\"",
            "fi",
            "while IFS= read -r -d '' f; do",
            "  HOST_CONFS=1",
            "  if [ ! -s \"$f\" ]; then",
            "    echo \"ERROR: Empty host VPN config file $(basename \"$f\"); aborting without deleting configs.\" >&2",
            "    exit 1",
            "  fi",
            "  if grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]+' \"$f\"; then",
            "    HOST_HAS_KEY=1",
            "  fi",
            "  REQ_FILES+=(\"${f#\"$BACKUP_STAGE\"/}\")",
            "done < <(find \"$BACKUP_STAGE/host\" -type f -name '*.conf' -print0 2>/dev/null || true)",
            "while IFS= read -r -d '' f; do",
            "  if [ ! -s \"$f\" ] || ! grep -q '[^[:space:]]' \"$f\"; then",
            "    echo \"ERROR: Empty host key file $(basename \"$f\"); aborting without deleting configs.\" >&2",
            "    exit 1",
            "  fi",
            "  HOST_HAS_KEY=1",
            "  REQ_FILES+=(\"${f#\"$BACKUP_STAGE\"/}\")",
            "done < <(find \"$BACKUP_STAGE/host\" -type f -iname '*key*' -print0 2>/dev/null || true)",
            "while IFS= read -r -d '' f; do",
            "  if [ ! -s \"$f\" ]; then",
            "    echo \"ERROR: Empty host clientsTable; aborting without deleting configs.\" >&2",
            "    exit 1",
            "  fi",
            "  REQ_FILES+=(\"${f#\"$BACKUP_STAGE\"/}\")",
            "done < <(find \"$BACKUP_STAGE/host\" -type f -name 'clientsTable' -print0 2>/dev/null || true)",
            "if [ \"$HOST_CONFS\" -eq 1 ] && [ \"$HOST_HAS_KEY\" -eq 0 ]; then",
            "  echo 'ERROR: Host VPN config found without non-empty PrivateKey or key file; aborting without deleting configs.' >&2",
            "  exit 1",
            "fi"
        ]

        if set.contains(.dockerContainer) {
            lines.append(contentsOf: [
                "AWG_CONTAINERS=()",
                "if command -v docker >/dev/null 2>&1; then",
                "  if ! DOCKER_PS_OUT=$(docker ps -a --format '{{.ID}} {{.Names}}'); then",
                "    echo 'ERROR: Failed to list Docker containers; aborting without deleting configs.' >&2",
                "    exit 1",
                "  fi",
                "  while IFS=' ' read -r cid cname; do",
                "    [ -n \"$cid\" ] || continue",
                "    case \"$cname\" in",
                "      *[Aa][Mm][Nn][Ee][Zz][Ii][Aa]-[Aa][Ww][Gg]*)",
                "        AWG_CONTAINERS+=(\"${cid} ${cname}\")",
                "        ;;",
                "    esac",
                "  done <<EOF",
                "$DOCKER_PS_OUT",
                "EOF",
                "  copy_docker_path_if_present() {",
                "    local cid=\"$1\"",
                "    local cname=\"$2\"",
                "    local cpath=\"$3\"",
                "    local dst=\"$4\"",
                "    local err_out=\"\"",
                "    if err_out=$(docker cp \"${cid}:${cpath}\" \"$dst\" 2>&1); then",
                "      return 0",
                "    fi",
                "    if grep -qiE '(Could not find the file|No such container:path|lstat .*no such file or directory)' <<< \"$err_out\" && [ ! -e \"$dst\" ]; then",
                "      return 0",
                "    fi",
                "    echo \"ERROR: Failed to back up '${cpath}' from Docker container '${cname}' (${cid}): ${err_out}. Aborting without deleting configs or containers.\" >&2",
                "    return 1",
                "  }",
                "  for entry in \"${AWG_CONTAINERS[@]+${AWG_CONTAINERS[@]}}\"; do",
                "    cid=\"${entry%% *}\"",
                "    cname=\"${entry#* }\"",
                "    safe_cname=$(printf '%s' \"$cname\" | tr -c 'A-Za-z0-9._-' '_')",
                "    C_STAGE=\"$BACKUP_STAGE/docker/${safe_cname}_${cid:0:12}\"",
                "    mkdir -p \"$C_STAGE\"",
                "    copy_docker_path_if_present \"$cid\" \"$cname\" \"/opt/amnezia\" \"$C_STAGE/opt_amnezia\" || exit 1",
                "    copy_docker_path_if_present \"$cid\" \"$cname\" \"/etc/amnezia\" \"$C_STAGE/etc_amnezia\" || exit 1",
                "    copy_docker_path_if_present \"$cid\" \"$cname\" \"/etc/wireguard\" \"$C_STAGE/etc_wireguard\" || exit 1",
                "    C_HAS_CONF=0",
                "    C_HAS_KEY=0",
                "    while IFS= read -r -d '' f; do",
                "      if [ ! -s \"$f\" ]; then",
                "        echo \"ERROR: Container '${cname}' backup contains an empty VPN config file ($(basename \"$f\")). Aborting without deleting configs or containers. If '${cname}' is an empty or broken container from an aborted setup, verify it contains no needed VPN data, remove it manually, and retry cleanup.\" >&2",
                "        exit 1",
                "      fi",
                "      C_HAS_CONF=1",
                "      if grep -Eq '^[[:space:]]*PrivateKey[[:space:]]*=[[:space:]]*[^[:space:]]+' \"$f\"; then",
                "        C_HAS_KEY=1",
                "      fi",
                "      REQ_FILES+=(\"${f#\"$BACKUP_STAGE\"/}\")",
                "    done < <(find \"$C_STAGE\" -type f -name '*.conf' -print0 2>/dev/null || true)",
                "    while IFS= read -r -d '' f; do",
                "      if [ ! -s \"$f\" ] || ! grep -q '[^[:space:]]' \"$f\"; then",
                "        echo \"ERROR: Container '${cname}' backup contains an empty key file ($(basename \"$f\")). Aborting without deleting configs or containers. If '${cname}' is an empty or broken container from an aborted setup, verify it contains no needed VPN data, remove it manually, and retry cleanup.\" >&2",
                "        exit 1",
                "      fi",
                "      C_HAS_KEY=1",
                "      REQ_FILES+=(\"${f#\"$BACKUP_STAGE\"/}\")",
                "    done < <(find \"$C_STAGE\" -type f -iname '*key*' -print0 2>/dev/null || true)",
                "    while IFS= read -r -d '' f; do",
                "      if [ ! -s \"$f\" ]; then",
                "        echo \"ERROR: Container '${cname}' backup contains an empty clientsTable file. Aborting without deleting configs or containers. If '${cname}' is an empty or broken container from an aborted setup, verify it contains no needed VPN data, remove it manually, and retry cleanup.\" >&2",
                "        exit 1",
                "      fi",
                "      REQ_FILES+=(\"${f#\"$BACKUP_STAGE\"/}\")",
                "    done < <(find \"$C_STAGE\" -type f -name 'clientsTable' -print0 2>/dev/null || true)",
                "    if [ \"$C_HAS_CONF\" -eq 0 ] || [ \"$C_HAS_KEY\" -eq 0 ]; then",
                "      echo \"ERROR: Container '${cname}' backup is missing a non-empty VPN config or key material. Aborting without deleting configs or containers. If '${cname}' is an empty or broken container from an aborted setup, verify it contains no needed VPN data, remove it manually, and retry cleanup.\" >&2",
                "      exit 1",
                "    fi",
                "  done",
                "fi"
            ])
        }

        lines.append(contentsOf: [
            "HAS_ANY_STAGED_FILE=0",
            "if [ \"${#REQ_FILES[@]}\" -gt 0 ]; then",
            "  HAS_ANY_STAGED_FILE=1",
            "else",
            "  if ! FIND_FIRST=$(find \"$BACKUP_STAGE\" -type f -print -quit 2>/dev/null); then",
            "    echo 'ERROR: Failed to scan backup staging directory; aborting without deleting configs.' >&2",
            "    exit 1",
            "  fi",
            "  [ -n \"$FIND_FIRST\" ] && HAS_ANY_STAGED_FILE=1",
            "fi",
            "if [ \"$HAS_ANY_STAGED_FILE\" -eq 1 ]; then",
            "  BACKUP=\"/root/awg_thirdparty_backup_$(date +%F_%H-%M-%S).tar.gz\"",
            "  umask 077",
            "  if ! tar -czf \"$BACKUP\" -C \"$BACKUP_STAGE\" .; then",
            "    echo 'ERROR: Failed to create backup archive before cleanup; aborting without deleting configs.' >&2",
            "    rm -f \"$BACKUP\" 2>/dev/null || true",
            "    exit 1",
            "  fi",
            "  if ! LISTING=$(tar -tzf \"$BACKUP\" 2>/dev/null); then",
            "    echo 'ERROR: Backup archive verification failed (tar -tzf failed); aborting without deleting configs.' >&2",
            "    rm -f \"$BACKUP\" 2>/dev/null || true",
            "    exit 1",
            "  fi",
            "  if [ ! -s \"$BACKUP\" ] || [ -z \"$LISTING\" ]; then",
            "    echo 'ERROR: Backup archive is empty; aborting without deleting configs.' >&2",
            "    rm -f \"$BACKUP\" 2>/dev/null || true",
            "    exit 1",
            "  fi",
            "  NORM_LISTING=$(printf '%s\\n' \"$LISTING\" | sed 's|^\\./||')",
            "  for rel in \"${REQ_FILES[@]+${REQ_FILES[@]}}\"; do",
            "    if ! grep -Fxq \"$rel\" <<< \"$NORM_LISTING\"; then",
            "      echo \"ERROR: Backup archive missing required file '$rel'; aborting without deleting configs.\" >&2",
            "      rm -f \"$BACKUP\" 2>/dev/null || true",
            "      exit 1",
            "    fi",
            "  done",
            "  chmod 600 \"$BACKUP\"",
            "  echo \"[DeployZap] Verified backup saved: $BACKUP\"",
            "fi"
        ])

        if set.contains(.dockerContainer) {
            lines.append(contentsOf: [
                "",
                "# 2. Stop and remove AmneziaWG Docker containers using the exact verified IDs",
                "if command -v docker >/dev/null 2>&1 && [ \"${#AWG_CONTAINERS[@]}\" -gt 0 ]; then",
                "  for entry in \"${AWG_CONTAINERS[@]}\"; do",
                "    cid=\"${entry%% *}\"",
                "    cname=\"${entry#* }\"",
                "    echo \"[DeployZap] Removing Docker container: $cname ($cid)\"",
                "    docker rm -f \"$cid\" >/dev/null 2>&1 || true",
                "  done",
                "  IMAGES=$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -iE 'amnezia-awg' || true)",
                "  for img in $IMAGES; do",
                "    docker rmi -f \"$img\" >/dev/null 2>&1 || true",
                "  done",
                "fi"
            ])
        }

        if set.contains(.systemdService) || set.contains(.interfaceAwg0) {
            lines.append(contentsOf: [
                "",
                "# 3. Stop and disable awg-quick / exact AmneziaWG helper systemd services",
                "systemctl stop awg-quick@awg0 2>/dev/null || true",
                "systemctl disable awg-quick@awg0 2>/dev/null || true",
                "for unit in $(systemctl list-unit-files --no-legend 'awg-quick@*' 2>/dev/null | awk '{print $1}' || true); do",
                "  systemctl stop \"$unit\" 2>/dev/null || true",
                "  systemctl disable \"$unit\" 2>/dev/null || true",
                "done",
                "for helper_unit in amneziawg-ensure-module.service amneziawg-ipopts-guard.service; do",
                "  systemctl stop \"$helper_unit\" 2>/dev/null || true",
                "  systemctl disable \"$helper_unit\" 2>/dev/null || true",
                "done",
                "rm -f /etc/systemd/system/amneziawg-ensure-module.service /etc/systemd/system/amneziawg-ipopts-guard.service 2>/dev/null || true",
                "systemctl daemon-reload 2>/dev/null || true"
            ])
        }

        if set.contains(.serverConf) || set.contains(.interfaceAwg0) {
            lines.append(contentsOf: [
                "",
                "# 4. Clean UFW rules for old AWG ports/interfaces (preserving SSH rules)",
                "IFACES=\"awg0\"",
                "for f in /etc/amnezia/amneziawg/*.conf; do",
                "  [ -e \"$f\" ] || continue",
                "  t=$(basename \"$f\" .conf)",
                "  case \" $IFACES \" in *\" $t \"*) ;; *) IFACES=\"$IFACES $t\" ;; esac",
                "done",
                "for d in /sys/class/net/awg*; do",
                "  [ -e \"$d\" ] || continue",
                "  t=$(basename \"$d\")",
                "  case \" $IFACES \" in *\" $t \"*) ;; *) IFACES=\"$IFACES $t\" ;; esac",
                "done",
                "if command -v ufw >/dev/null 2>&1; then",
                "  OLD_PORTS=$(awk -F'=' '/^[[:space:]]*ListenPort[[:space:]]*=/ { gsub(/[[:space:]]/, \"\", $2); print $2 }' /etc/amnezia/amneziawg/*.conf 2>/dev/null | sort -u || true)",
                "  for p in $OLD_PORTS; do",
                "    ufw --force delete allow \"${p}/udp\" 2>/dev/null || true",
                "  done",
                "  MAIN_NIC=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"dev\") print $(i+1); exit}' || true)",
                "  for iface in $IFACES; do",
                "    if [ -n \"$MAIN_NIC\" ]; then",
                "      ufw route delete allow in on \"$iface\" out on \"$MAIN_NIC\" 2>/dev/null || true",
                "    fi",
                "    ufw route delete allow in on \"$iface\" 2>/dev/null || true",
                "  done",
                "fi",
                "",
                "# 5. Tear down awg0 and all detected awg* interfaces & stale iptables rules",
                "if command -v awg-quick >/dev/null 2>&1; then",
                "  for iface in $IFACES; do",
                "    [ -f \"/etc/amnezia/amneziawg/${iface}.conf\" ] && awg-quick down \"$iface\" 2>/dev/null || true",
                "  done",
                "fi",
                "for iface in $IFACES; do",
                "  if ip link show \"$iface\" >/dev/null 2>&1; then",
                "    ip link set dev \"$iface\" down 2>/dev/null || true",
                "    ip link delete dev \"$iface\" 2>/dev/null || true",
                "  fi",
                "  while iptables -D FORWARD -i \"$iface\" -o \"$iface\" -j DROP 2>/dev/null; do :; done",
                "  while ip6tables -D FORWARD -i \"$iface\" -o \"$iface\" -j DROP 2>/dev/null; do :; done",
                "done",
                "if ip link show awg0 >/dev/null 2>&1; then",
                "  ip link delete dev awg0 2>/dev/null || true",
                "fi",
                "rm -rf /etc/amnezia/amneziawg /etc/wireguard/awg0.conf 2>/dev/null || true",
                "rmdir /etc/amnezia 2>/dev/null || true"
            ])
        }

        if set.contains(.kernelModule) || set.contains(.amneziaPackages) {
            lines.append(contentsOf: [
                "",
                "# 6. Unload amneziawg kernel module, purge AmneziaWG packages & DKMS",
                "modprobe -r amneziawg 2>/dev/null || rmmod amneziawg 2>/dev/null || true",
                "for pkg in amneziawg amneziawg-dkms amneziawg-tools; do",
                "  apt-mark unhold \"$pkg\" >/dev/null 2>&1 || true",
                "done",
                "KMOD_PKGS=$(dpkg-query -W -f='${Package}\\n' 'amneziawg-kmod-*' 2>/dev/null || true)",
                "for kp in $KMOD_PKGS; do",
                "  apt-mark unhold \"$kp\" >/dev/null 2>&1 || true",
                "done",
                "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y amneziawg amneziawg-dkms amneziawg-tools $KMOD_PKGS 2>/dev/null || true",
                "if command -v dkms >/dev/null 2>&1; then",
                "  for dv in $(dkms status 2>/dev/null | awk -F'[,/ ]+' '/^amneziawg[,/]/{print $2}' | sort -u || true); do",
                "    dkms remove -m amneziawg -v \"$dv\" --all >/dev/null 2>&1 || true",
                "  done",
                "fi",
                "rm -rf /var/lib/dkms/amneziawg* /usr/src/amneziawg-* /etc/modules-load.d/amneziawg* 2>/dev/null || true",
                "find /lib/modules -name 'amneziawg.ko*' -delete 2>/dev/null || true",
                "command -v depmod >/dev/null 2>&1 && depmod -a >/dev/null 2>&1 || true",
                "rm -f /etc/apt/sources.list.d/amnezia-ppa.sources /etc/apt/sources.list.d/amnezia-ppa.list /etc/apt/sources.list.d/amnezia-ubuntu-ppa-*.list /etc/apt/sources.list.d/amnezia-ubuntu-ppa-*.sources /etc/apt/keyrings/amnezia-ppa.gpg 2>/dev/null || true"
            ])
        }

        lines.append(contentsOf: [
            "",
            "# 7. Clean residual AmneziaWG runtime files",
            "rm -rf /var/lib/amneziawg /run/amneziawg /etc/sysctl.d/99-amneziawg-*.conf /etc/logrotate.d/amneziawg* 2>/dev/null || true",
            "echo '[DeployZap] Third-party AmneziaWG cleanup finished.'",
            "echo 'DZ_CLEANUP_SCRIPT_DONE=1'"
        ])

        return lines.joined(separator: "\n")
    }

    /// Configures resilient APT defaults (`/etc/apt/apt.conf.d/99-deployzap-resilience.conf`) so every
    /// subsequent `apt` / `apt-get` call (including inside `install_amneziawg.sh`) handles transient
    /// Ubuntu/Launchpad 503 bursts, HTTP/1.1 pipelining stalls, slow mirrors, and first-boot dpkg locks.
    /// Optionally repairs interrupted dpkg state, refreshes APT package lists (`apt-get update`) with retries,
    /// and cleans orphaned dependency packages (`apt-get autoremove -y -qq`).
    private static var aptPatchCheckShellFunctions: String {
        """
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
            printf 'Acquire::ForceIPv4 "true";\\n' >> /etc/apt/apt.conf.d/99-deployzap-resilience.conf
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
        """
    }

    public static func buildAptPrepareScript(
        refreshLists: Bool,
        repairDpkgState: Bool = false,
        prewarmAmneziaPackages: Bool = false,
        upgradeAptSafely: Bool = false,
        promotePendingInstaller: Bool = false
    ) -> String {
        var lines: [String] = [
            "set -euo pipefail"
        ]
        if promotePendingInstaller {
            lines.append("mv /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh")
            lines.append("chmod +x /root/deployzap/install_amneziawg.sh")
        }
        lines.append(contentsOf: [
            "export DEBIAN_FRONTEND=noninteractive",
            "mkdir -p /etc/apt/apt.conf.d",
            aptPatchCheckShellFunctions,
            // Write Acquire::Retries "0" + ForceIPv4 BEFORE any apt-get call so failures never remove protection.
            "dz_write_apt_resilience_dropin",
            "test -s /etc/apt/apt.conf.d/99-deployzap-resilience.conf && grep -q 'Acquire::Retries \"0\";' /etc/apt/apt.conf.d/99-deployzap-resilience.conf"
        ])

        if upgradeAptSafely {
            // CVE-2026-109518: upgrade `apt` itself with retries explicitly disabled while keeping
            // /etc/apt/apt.conf.d/99-deployzap-resilience.conf intact even if all update attempts fail.
            lines.append(contentsOf: [
                "if ! apt-get check >/dev/null 2>&1; then",
                "  echo \"[DeployZap] Repairing interrupted dpkg state...\"",
                "  dpkg --configure -a --force-confdef --force-confold || true",
                "fi",
                "APT_UPG_OK=0",
                "for attempt in 1 2 3; do",
                "  DZ_APT_OPTS=(-o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::http::Pipeline-Depth=0 -o Acquire::https::Pipeline-Depth=0)",
                "  if [ -n \"$(ip -4 route show default 2>/dev/null || true)\" ]; then DZ_APT_OPTS+=(-o Acquire::ForceIPv4=true); fi",
                "  if apt-get \"${DZ_APT_OPTS[@]}\" update --error-on=any && apt-get \"${DZ_APT_OPTS[@]}\" install -y --only-upgrade apt; then",
                "    APT_UPG_OK=1",
                "    break",
                "  fi",
                "  if [ \"$attempt\" -lt 3 ]; then",
                "    WAIT=$((attempt * 5))",
                "    echo \"[DeployZap] Safe apt self-upgrade failed (attempt ${attempt}/3), retrying in ${WAIT}s...\"",
                "    sleep \"$WAIT\"",
                "  fi",
                "done",
                "if [ \"$APT_UPG_OK\" -ne 1 ]; then",
                "  echo \"ERROR: safe apt self-upgrade (Acquire::Retries=0) failed after 3 attempts\" >&2",
                "  exit 1",
                "fi",
                "DZ_APT_PATCHED=1",
                "if ! dz_is_apt_patched; then",
                "  DZ_APT_PATCHED=0",
                "  echo \"[DeployZap] WARNING: apt version '${DZ_APT_VER:-unknown}' is below CVE-2026-109518 threshold '${DZ_APT_MIN}' — keeping Acquire::Retries=0\"",
                "fi",
                "echo \"DZ_APT_VERSION=${DZ_APT_VER:-unknown}\"",
                "echo \"DZ_APT_PATCHED=${DZ_APT_PATCHED}\""
            ])
        }

        if (refreshLists || repairDpkgState) && !upgradeAptSafely {
            lines.append(contentsOf: [
                "if ! apt-get check >/dev/null 2>&1; then",
                "  echo \"[DeployZap] Repairing interrupted dpkg state...\"",
                "  dpkg --configure -a --force-confdef --force-confold || true",
                "fi"
            ])
        }

        if refreshLists {
            if prewarmAmneziaPackages {
                lines.append("if ! apt-cache show amneziawg-dkms >/dev/null 2>&1; then")
            }
            lines.append(contentsOf: [
                "APT_OK=0",
                "for attempt in 1 2 3; do",
                "  if [ -n \"$(ip -4 route show default 2>/dev/null || true)\" ]; then",
                "    if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true update --error-on=any; then",
                "      APT_OK=1",
                "      break",
                "    fi",
                "  else",
                "    if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 update --error-on=any; then",
                "      APT_OK=1",
                "      break",
                "    fi",
                "  fi",
                "  if [ \"$attempt\" -lt 3 ]; then",
                "    WAIT=$((attempt * 10))",
                "    echo \"[DeployZap] apt-get update failed (attempt ${attempt}/3), retrying in ${WAIT}s...\"",
                "    sleep \"$WAIT\"",
                "  fi",
                "done",
                "if [ \"$APT_OK\" -ne 1 ]; then",
                "  echo \"ERROR: apt-get update failed after 3 attempts\" >&2",
                "  exit 1",
                "fi"
            ])
            if prewarmAmneziaPackages {
                lines.append("fi")
            }
        }

        if prewarmAmneziaPackages {
            lines.append(contentsOf: [
                "PREWARM_PKGS=\"\"",
                "for pkg in amneziawg-dkms amneziawg-tools amneziawg; do",
                "  if apt-cache show \"$pkg\" >/dev/null 2>&1; then",
                "    PREWARM_PKGS=\"${PREWARM_PKGS} ${pkg}\"",
                "  fi",
                "done",
                "if [ -n \"$PREWARM_PKGS\" ]; then",
                "  for _dz_dl in 1 2 3 4 5 6; do",
                "    if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true install -y -d --fix-missing $PREWARM_PKGS; then",
                "      break",
                "    fi",
                "    if [ \"$_dz_dl\" -lt 6 ]; then",
                "      echo \"[DeployZap] PPA cache pre-warm attempt ${_dz_dl}/6 incomplete, retrying in 6s...\"",
                "      sleep 6",
                "    fi",
                "  done",
                "fi"
            ])
        }

        lines.append("echo 'DZ_APT_READY=1'")
        return lines.joined(separator: "\n")
    }

    /// Verifies Stage 4 final completion state (`setup_state` absent + all 4 live AWG artifacts present),
    /// optionally updates `CLIENT_DNS`, removes pending reboot markers, and removes the temporary APT resilience drop-in
    /// ONLY if `apt` is patched against CVE-2026-109518 (otherwise preserves `Acquire::Retries "0";`).
    public static func buildFinalizeBaseArtifactsScript(dnsCmd: String?) -> String {
        var lines: [String] = [
            "set -euo pipefail",
            aptPatchCheckShellFunctions,
            "if [ -e /root/awg/setup_state ]; then",
            "  echo \"DZ_FINALIZE_STATE_PRESENT=$(tr -cd '0-9' < /root/awg/setup_state 2>/dev/null || echo 1)\"",
            "  exit 42",
            "fi",
            "DZ_IM=$([ -f /root/awg/manage_amneziawg.sh ] && echo 1 || echo 0)",
            "DZ_IC=$([ -s /etc/amnezia/amneziawg/awg0.conf ] && echo 1 || echo 0)",
            "DZ_IS=$(systemctl is-active --quiet awg-quick@awg0 2>/dev/null && echo 1 || echo 0)",
            "DZ_II=$(ip link show awg0 >/dev/null 2>&1 && echo 1 || echo 0)",
            "if [ \"$DZ_IM\" != \"1\" ] || [ \"$DZ_IC\" != \"1\" ] || [ \"$DZ_IS\" != \"1\" ] || [ \"$DZ_II\" != \"1\" ]; then",
            "  printf 'DZ_INSTALL_MANAGE=%s\\nDZ_INSTALL_CONF=%s\\nDZ_INSTALL_SVC=%s\\nDZ_INSTALL_IFACE=%s\\n' \"$DZ_IM\" \"$DZ_IC\" \"$DZ_IS\" \"$DZ_II\"",
            "  echo \"DZ_FINALIZE_INCOMPLETE=1\"",
            "  exit 43",
            "fi"
        ]
        if let dnsCmd, !dnsCmd.isEmpty {
            lines.append(dnsCmd)
        }
        lines.append(contentsOf: [
            "rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf /root/deployzap/pending_reboot_1_boot_id /root/deployzap/pending_reboot_2_boot_id",
            "if dz_is_apt_patched; then",
            "  rm -f /etc/apt/apt.conf.d/99-deployzap-resilience.conf",
            "  test ! -e /etc/apt/apt.conf.d/99-deployzap-resilience.conf && test ! -e /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf",
            "else",
            "  mkdir -p /etc/apt/apt.conf.d",
            "  if [ ! -s /etc/apt/apt.conf.d/99-deployzap-resilience.conf ] || ! grep -q 'Acquire::Retries \"0\";' /etc/apt/apt.conf.d/99-deployzap-resilience.conf 2>/dev/null; then",
            "    dz_write_apt_resilience_dropin",
            "  fi",
            "  echo 'DZ_APT_RETRIES_LOCKED_UNPATCHED=1'",
            "fi"
        ])
        return lines.joined(separator: "\n")
    }

    /// Checks whether the base installer or dpkg/apt is still running on the VPS before
    /// triggering an automatic pending reboot on stage resume.
    public static func buildInstallerBusyCheckScript() -> String {
        """
        set -euo pipefail
        BUSY=0
        if pgrep -f 'install_amneziawg\\.sh' >/dev/null 2>&1; then BUSY=1; fi
        if pgrep -x dpkg >/dev/null 2>&1 || pgrep -x apt-get >/dev/null 2>&1; then BUSY=1; fi
        if command -v fuser >/dev/null 2>&1; then
          if fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || fuser /var/lib/dpkg/lock >/dev/null 2>&1; then
            BUSY=1
          fi
        fi
        echo "DZ_INSTALLER_BUSY=${BUSY}"
        """
    }

    /// Triggers a controlled server reboot after `install_amneziawg.sh --yes --no-reboot` exits with code 75.
    /// On systemd hosts, schedules a detached reboot (1s delay) so SSH exits cleanly with `DZ_REBOOT_TRIGGERED=1`.
    /// On non-systemd hosts, runs `reboot` directly so permission/init failures abort immediately.
    public static func buildControlledRebootScript() -> String {
        """
        set -euo pipefail
        sync
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
          nohup sh -c 'sleep 1; systemctl reboot || reboot' >/dev/null 2>&1 </dev/null &
          echo "DZ_REBOOT_TRIGGERED=1"
          exit 0
        fi
        if command -v reboot >/dev/null 2>&1; then
          if [ -d /run/systemd/system ]; then
            nohup sh -c 'sleep 1; reboot' >/dev/null 2>&1 </dev/null &
            echo "DZ_REBOOT_TRIGGERED=1"
            exit 0
          fi
          reboot
          echo "DZ_REBOOT_TRIGGERED=1"
          exit 0
        fi
        echo "ERROR: Neither systemctl nor reboot command is available." >&2
        exit 1
        """
    }

    /// Detects transient upstream APT / Launchpad PPA / Ubuntu mirror fetch or lock errors
    /// (such as HTTP 503 Service Unavailable, 502/504, Failed to fetch, Unable to fetch some archives, or dpkg lock).
    public static func isTransientAptRepositoryError(_ output: String) -> Bool {
        let lower = output.lowercased()
        let directMarkers = [
            "failed to fetch",
            "unable to fetch some archives",
            "some index files failed to download",
            "hash sum mismatch",
            "file has unexpected size",
            "mirror sync in progress",
            "temporary failure resolving",
            "could not get lock /var/lib/dpkg",
            "could not get lock /var/lib/apt",
            "unable to acquire the dpkg"
        ]
        if directMarkers.contains(where: { lower.contains($0) }) {
            return true
        }
        if lower.contains("503") && lower.contains("service unavailable") {
            return true
        }
        if lower.contains("502") && lower.contains("bad gateway") {
            return true
        }
        if lower.contains("504") && lower.contains("gateway timeout") {
            return true
        }
        if lower.contains("429") && lower.contains("too many requests") {
            return true
        }
        if lower.contains("ppa.launchpadcontent.net") && (
            lower.contains("timed out")
                || lower.contains("connection reset")
                || lower.contains("connection refused")
                || lower.contains("could not handshake")
                || lower.contains("500")
        ) {
            return true
        }
        return false
    }

    private static var sshSnapshotAndWatchdogHelpers: String {
        """
        DZ_SSH_STATE_ROOT="/root/deployzap/ssh-migration"
        DZ_SSH_LOCK_KIND=""

        dz_ensure_ssh_state_root() {
          if [ -L /root/deployzap ] || [ -L "$DZ_SSH_STATE_ROOT" ]; then
            echo "ERROR: SSH migration state path is a symlink" >&2
            return 1
          fi
          mkdir -p /root/deployzap "$DZ_SSH_STATE_ROOT" || return 1
          chmod 700 /root/deployzap "$DZ_SSH_STATE_ROOT" || return 1
        }

        dz_ssh_acquire_lock() {
          [ "${DZ_SSH_LOCK_HELD:-0}" -eq 1 ] && return 0
          dz_ensure_ssh_state_root || return 1
          if [ -L "$DZ_SSH_STATE_ROOT/lock" ] || [ -L "$DZ_SSH_STATE_ROOT/lock.d" ]; then
            echo "ERROR: SSH migration lock path is a symlink" >&2
            return 1
          fi
          if command -v flock >/dev/null 2>&1; then
            exec 9>"$DZ_SSH_STATE_ROOT/lock" || return 1
            flock -w 30 9 || { echo "ERROR: timed out acquiring SSH migration lock" >&2; return 1; }
            DZ_SSH_LOCK_KIND="flock"
          else
            local waited=0
            while ! mkdir "$DZ_SSH_STATE_ROOT/lock.d" 2>/dev/null; do
              waited=$((waited + 1))
              [ "$waited" -lt 300 ] || { echo "ERROR: timed out acquiring SSH migration lock" >&2; return 1; }
              sleep 0.1
            done
            DZ_SSH_LOCK_KIND="mkdir"
          fi
          DZ_SSH_LOCK_HELD=1
        }

        dz_ssh_release_lock() {
          if [ "$DZ_SSH_LOCK_KIND" = "flock" ]; then
            flock -u 9 2>/dev/null || true
            { exec 9>&-; } 2>/dev/null || true
          elif [ "$DZ_SSH_LOCK_KIND" = "mkdir" ]; then
            rmdir "$DZ_SSH_STATE_ROOT/lock.d" 2>/dev/null || true
          fi
          DZ_SSH_LOCK_KIND=""
          DZ_SSH_LOCK_HELD=0
        }

        dz_write_state_file() {
          local target="$1"
          local val="$2"
          local tmp
          tmp=$(mktemp "${target}.tmp.XXXXXX")
          printf '%s\\n' "$val" > "$tmp"
          chmod 600 "$tmp"
          mv -f "$tmp" "$target"
        }

        dz_read_snap_field() {
          local dir="$1"
          local key="$2"
          [ -f "$dir/meta.env" ] && [ ! -L "$dir/meta.env" ] || return 0
          grep -E "^${key}=" "$dir/meta.env" 2>/dev/null | tail -n1 | cut -d'=' -f2- || true
        }

        # Reads listening TCP sockets once; returns 1 (with diagnostics) if `ss` fails so callers never
        # mistake a read failure for a closed port. Ports are then checked against the same snapshot.
        dz_ss_snapshot() {
          DZ_SS_OUT=""
          if ! DZ_SS_OUT=$(ss -H -tln 2>/dev/null); then
            DZ_SS_OUT=""
            echo "ERROR: failed to read listening sockets (ss)" >&2
            echo "DZ_SS_READ_FAILED=1" >&2
            return 1
          fi
        }

        dz_ss_has_port() {
          grep -Eq ":${1}([[:space:]]|$)" <<< "$DZ_SS_OUT"
        }

        dz_has_legacy_ssh_migration() {
          if [ -e /tmp/dz-ssh-active-snap ] || [ -L /tmp/dz-ssh-active-snap ]; then
            return 0
          fi
          if command -v systemctl >/dev/null 2>&1; then
            local wd_units
            wd_units=$(systemctl list-units --plain --all --no-legend 'deployzap-ssh-wd-*' 2>/dev/null || true)
            if grep -q 'deployzap-ssh-wd-' <<< "$wd_units"; then
              return 0
            fi
          fi
          return 1
        }

        dz_has_any_orphan_snap_dir() {
          local d
          for d in "$DZ_SSH_STATE_ROOT"/snap.*; do
            [ -d "$d" ] && return 0
          done
          return 1
        }

        dz_write_ssh_snap_meta() {
          cat > "$SNAP_DIR/meta.env" <<DZ_META_EOF
        MIG_ID=${MIG_ID}
        PHASE=${PHASE:-dual_listen}
        OLD_PORT=${OLD_PORT}
        NEW_PORT=${NEW_PORT}
        USE_SSH_SOCKET=${USE_SSH_SOCKET}
        HAD_SSHD_CONFIG=${HAD_SSHD_CONFIG}
        HAD_DZ_PORT_CONF=${HAD_DZ_PORT_CONF}
        HAD_SOCKET_OVERRIDE=${HAD_SOCKET_OVERRIDE}
        UFW_ADDED=${UFW_ADDED}
        DZ_META_EOF
          chmod 600 "$SNAP_DIR/meta.env"
        }

        dz_load_active_ssh_snap() {
          SNAP_DIR=""
          MIG_ID=""
          [ -d "$DZ_SSH_STATE_ROOT" ] && [ ! -L "$DZ_SSH_STATE_ROOT" ] || return 1
          [ -f "$DZ_SSH_STATE_ROOT/active" ] && [ ! -L "$DZ_SSH_STATE_ROOT/active" ] || return 1
          local cand_id
          cand_id=$(tr -d '\\r\\n' < "$DZ_SSH_STATE_ROOT/active" 2>/dev/null || true)
          case "$cand_id" in
            snap.*) ;;
            *) return 1 ;;
          esac
          if ! grep -Eq '^snap\\.[A-Za-z0-9]+$' <<< "$cand_id"; then
            return 1
          fi
          local cand_dir="${DZ_SSH_STATE_ROOT}/${cand_id}"
          [ -d "$cand_dir" ] && [ ! -L "$cand_dir" ] || return 1
          [ -f "$cand_dir/meta.env" ] && [ ! -L "$cand_dir/meta.env" ] || return 1
          [ -x "$cand_dir/restore.sh" ] && [ ! -L "$cand_dir/restore.sh" ] || return 1
          SNAP_DIR="$cand_dir"
          MIG_ID="$cand_id"
          return 0
        }

        dz_disarm_ssh_watchdog() {
          local snap="${1:-}"
          [ -n "$snap" ] || return 0
          rm -f "$snap/watchdog.armed" 2>/dev/null || true
          if [ -f "$snap/watchdog.unit" ] && command -v systemctl >/dev/null 2>&1; then
            local wd_unit
            wd_unit=$(cat "$snap/watchdog.unit" 2>/dev/null || true)
            if [ -n "$wd_unit" ]; then
              systemctl stop "${wd_unit}.timer" "${wd_unit}.service" "$wd_unit" >/dev/null 2>&1 || true
              systemctl reset-failed "${wd_unit}.timer" "${wd_unit}.service" "$wd_unit" >/dev/null 2>&1 || true
            fi
            rm -f "$snap/watchdog.unit" 2>/dev/null || true
          fi
          if [ -f "$snap/watchdog.pid" ]; then
            local wd_pid
            wd_pid=$(cat "$snap/watchdog.pid" 2>/dev/null || true)
            if [ -n "$wd_pid" ]; then
              kill "$wd_pid" >/dev/null 2>&1 || true
            fi
            rm -f "$snap/watchdog.pid" 2>/dev/null || true
          fi
        }

        dz_clear_active_snap_pointer() {
          local expected_id="${1:-}"
          if [ -f "$DZ_SSH_STATE_ROOT/active" ] && [ ! -L "$DZ_SSH_STATE_ROOT/active" ]; then
            local cur_id
            cur_id=$(tr -d '\\r\\n' < "$DZ_SSH_STATE_ROOT/active" 2>/dev/null || true)
            if [ -z "$expected_id" ] || [ "$cur_id" = "$expected_id" ] || [ "${DZ_SSH_STATE_ROOT}/${cur_id}" = "$expected_id" ]; then
              rm -f "$DZ_SSH_STATE_ROOT/active" 2>/dev/null || true
            fi
          fi
        }

        dz_create_ssh_snapshot() {
          dz_ensure_ssh_state_root
          SNAP_DIR=$(mktemp -d "${DZ_SSH_STATE_ROOT}/snap.XXXXXX")
          MIG_ID=$(basename "$SNAP_DIR")
          PHASE="${PHASE:-dual_listen}"
          chmod 700 "$SNAP_DIR"
          mkdir -p "$SNAP_DIR/sshd_config.d"
          HAD_SSHD_CONFIG=0
          if [ -f /etc/ssh/sshd_config ]; then
            HAD_SSHD_CONFIG=1
            cp -a /etc/ssh/sshd_config "$SNAP_DIR/sshd_config"
          fi
          HAD_DZ_PORT_CONF=0
          [ -f /etc/ssh/sshd_config.d/99-deployzap-port.conf ] && HAD_DZ_PORT_CONF=1
          for f in /etc/ssh/sshd_config.d/*.conf; do
            [ -e "$f" ] || continue
            cp -a "$f" "$SNAP_DIR/sshd_config.d/"
          done
          HAD_SOCKET_OVERRIDE=0
          if [ -f /etc/systemd/system/ssh.socket.d/override.conf ]; then
            HAD_SOCKET_OVERRIDE=1
            cp -a /etc/systemd/system/ssh.socket.d/override.conf "$SNAP_DIR/override.conf"
          fi
          dz_write_ssh_snap_meta
          cat > "$SNAP_DIR/restore.sh" <<'DZ_RESTORE_EOF'
        #!/usr/bin/env bash
        set +e
        SNAP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
        STATE_ROOT=$(dirname -- "$SNAP_DIR")
        MIG_ID=$(basename -- "$SNAP_DIR")

        RB_LOCK_KIND=""
        if [ "${DZ_SSH_CALLER_LOCK_HELD:-0}" -ne 1 ]; then
          if command -v flock >/dev/null 2>&1; then
            exec 9>"$STATE_ROOT/lock"
            flock -w 30 9 || exit 1
            RB_LOCK_KIND="flock"
          else
            _w=0
            while ! mkdir "$STATE_ROOT/lock.d" 2>/dev/null; do
              _w=$((_w + 1))
              [ "$_w" -lt 300 ] || exit 1
              sleep 0.1
            done
            RB_LOCK_KIND="mkdir"
          fi
        fi
        rb_unlock() {
          if [ "$RB_LOCK_KIND" = "flock" ]; then
            flock -u 9 2>/dev/null || true
            { exec 9>&-; } 2>/dev/null || true
          elif [ "$RB_LOCK_KIND" = "mkdir" ]; then
            rmdir "$STATE_ROOT/lock.d" 2>/dev/null || true
          fi
        }
        trap rb_unlock EXIT

        if [ ! -f "$SNAP_DIR/meta.env" ]; then
          echo "ERROR: missing snapshot metadata in ${SNAP_DIR}" >&2
          echo "DZ_SSH_ROLLBACK_FAILED=${SNAP_DIR}" >&2
          exit 1
        fi
        read_meta() {
          grep -E "^${1}=" "$SNAP_DIR/meta.env" 2>/dev/null | tail -n1 | cut -d'=' -f2- || true
        }
        PHASE=$(read_meta PHASE)
        OLD_PORT=$(read_meta OLD_PORT)
        NEW_PORT=$(read_meta NEW_PORT)
        USE_SSH_SOCKET=$(read_meta USE_SSH_SOCKET)
        HAD_SSHD_CONFIG=$(read_meta HAD_SSHD_CONFIG)
        HAD_DZ_PORT_CONF=$(read_meta HAD_DZ_PORT_CONF)
        HAD_SOCKET_OVERRIDE=$(read_meta HAD_SOCKET_OVERRIDE)
        UFW_ADDED=$(read_meta UFW_ADDED)

        if [ "${PHASE:-}" = "confirmed" ]; then
          exit 0
        fi
        if [ "${PHASE:-}" = "rolled_back" ]; then
          echo "DZ_SSH_ALREADY_ROLLED_BACK=${OLD_PORT}"
          exit 0
        fi

        RB_OK=1
        RB_REASON=""
        if [ "${USE_SSH_SOCKET:-0}" -eq 1 ]; then
          journalctl -u ssh.socket -n 10 --no-pager >&2 2>/dev/null || true
        fi

        if [ "${HAD_SSHD_CONFIG:-0}" -eq 1 ] && [ -f "$SNAP_DIR/sshd_config" ]; then
          cp -a "$SNAP_DIR/sshd_config" /etc/ssh/sshd_config || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore sshd_config failed"; }
        fi
        for f in "$SNAP_DIR"/sshd_config.d/*.conf; do
          [ -e "$f" ] || continue
          cp -a "$f" "/etc/ssh/sshd_config.d/$(basename "$f")" || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore sshd_config.d failed"; }
        done
        if [ "${HAD_DZ_PORT_CONF:-0}" -eq 0 ]; then
          rm -f /etc/ssh/sshd_config.d/99-deployzap-port.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }remove 99-deployzap-port.conf failed"; }
        fi
        if [ "${HAD_SOCKET_OVERRIDE:-0}" -eq 1 ] && [ -f "$SNAP_DIR/override.conf" ]; then
          mkdir -p /etc/systemd/system/ssh.socket.d && cp -a "$SNAP_DIR/override.conf" /etc/systemd/system/ssh.socket.d/override.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore override.conf failed"; }
        else
          rm -f /etc/systemd/system/ssh.socket.d/override.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }remove override.conf failed"; }
        fi

        if [ "${UFW_ADDED:-0}" -eq 1 ] && command -v ufw >/dev/null 2>&1; then
          ufw --force delete limit "${NEW_PORT}/tcp" >/dev/null 2>&1 || true
        fi

        mkdir -p /run/sshd && chmod 0755 /run/sshd
        if ! SSHD_RB_ERR=$(sshd -t 2>&1); then
          RB_OK=0
          RB_REASON="${RB_REASON:+$RB_REASON; }sshd -t failed after restore: ${SSHD_RB_ERR}"
        fi

        if [ "${USE_SSH_SOCKET:-0}" -eq 1 ]; then
          if ! systemctl daemon-reload >/dev/null 2>&1; then
            RB_OK=0
            RB_REASON="${RB_REASON:+$RB_REASON; }systemctl daemon-reload failed"
          fi
          if ! systemctl stop ssh.socket ssh.service >/dev/null 2>&1; then
            RB_OK=0
            RB_REASON="${RB_REASON:+$RB_REASON; }systemctl stop ssh.socket ssh.service failed"
          fi
          systemctl reset-failed ssh.socket ssh.service >/dev/null 2>&1 || true
          if ! systemctl start ssh.socket >/dev/null 2>&1; then
            RB_OK=0
            RB_REASON="${RB_REASON:+$RB_REASON; }systemctl start ssh.socket failed"
          fi
        else
          if ! (systemctl restart ssh.service >/dev/null 2>&1 || systemctl restart sshd.service >/dev/null 2>&1 || service ssh restart >/dev/null 2>&1); then
            RB_OK=0
            RB_REASON="${RB_REASON:+$RB_REASON; }ssh service restart failed"
          fi
        fi

        sleep 1
        if ! SS_RB_OUT=$(ss -H -tln 2>/dev/null); then
          RB_OK=0
          RB_REASON="${RB_REASON:+$RB_REASON; }failed to read listening sockets (ss)"
        elif ! grep -Eq ":${OLD_PORT}([[:space:]]|$)" <<< "$SS_RB_OUT"; then
          RB_OK=0
          RB_REASON="${RB_REASON:+$RB_REASON; }old port ${OLD_PORT} not listening after rollback"
        fi

        if [ "$RB_OK" -eq 1 ]; then
          ACTIVE_ID=""
          if [ -f "$STATE_ROOT/active" ] && [ ! -L "$STATE_ROOT/active" ]; then
            ACTIVE_ID=$(tr -d '\\r\\n' < "$STATE_ROOT/active" 2>/dev/null || true)
          fi
          if [ "$ACTIVE_ID" = "$MIG_ID" ]; then
            rm -f "$STATE_ROOT/active"
          fi
          rm -rf "$SNAP_DIR"
          echo "DZ_SSH_RESTORED=${OLD_PORT}"
          exit 0
        else
          echo "ERROR: SSH rollback failed (${RB_REASON}); snapshot preserved at ${SNAP_DIR}" >&2
          echo "DZ_SSH_ROLLBACK_FAILED=${SNAP_DIR}" >&2
          exit 1
        fi
        DZ_RESTORE_EOF
          chmod 700 "$SNAP_DIR/restore.sh"
          dz_write_state_file "$DZ_SSH_STATE_ROOT/active" "$MIG_ID"
        }
        """
    }

    private static func ufwPruneOldPortShellBlock(oldPort: Int) -> String {
        """
        OLD_PORT=\(oldPort)
        if command -v ufw >/dev/null 2>&1; then
          if ! UFW_ST_RAW=$(ufw status 2>&1); then
            echo "ERROR: Failed to read UFW status before cleanup: ${UFW_ST_RAW}" >&2
            echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
            exit 1
          fi
          if ! SS_PRUNE_OUT=$(ss -H -tln 2>/dev/null); then
            echo "ERROR: failed to read listening sockets (ss) before UFW cleanup" >&2
            echo "DZ_SS_READ_FAILED=1" >&2
            exit 1
          fi
          if grep -qi "Status: active" <<< "$UFW_ST_RAW" && ! grep -Eq ":${OLD_PORT}([[:space:]]|$)" <<< "$SS_PRUNE_OUT"; then
            \(Self.ufwAuditShellFunctions)
            if ! PRE_UFW=$(ufw status numbered); then
              echo "ERROR: Failed to read numbered UFW rules before cleanup" >&2
              echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
              exit 1
            fi
            load_ufw_unified_rules numbered "$PRE_UFW" || exit 1
            check_ufw_unified_policy "${NEW_PORT}" "tcp" 0 || exit 1
            if [ "$UFW_PORT_ALREADY_ALLOWED" -ne 1 ]; then
              check_ufw_unified_no_exact_deny "${NEW_PORT}" "tcp" || exit 1
              ufw limit "${NEW_PORT}/tcp" comment "SSH Rate Limit"
            fi

            ufw --force delete limit "${OLD_PORT}/tcp" 2>/dev/null || true
            ufw --force delete allow "${OLD_PORT}/tcp" 2>/dev/null || true
            ufw --force delete limit "${OLD_PORT}" 2>/dev/null || true
            ufw --force delete allow "${OLD_PORT}" 2>/dev/null || true
            while true; do
              if ! SWEEP_UFW=$(ufw status numbered); then
                echo "ERROR: Failed to read numbered UFW rules during cleanup" >&2
                echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
                exit 1
              fi
              NUM=$(awk '/^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(oldPort)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\\[[[:space:]]*/, ""); sub(/\\].*$/, ""); n=$0+0; if (n > max) max=n } END { if (max > 0) print max }' <<< "$SWEEP_UFW")
              [ -n "$NUM" ] || break
              ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
            done
            if [ "$OLD_PORT" -eq 22 ]; then
              if ! CUR_CLEAN_UFW=$(ufw status numbered); then
                echo "ERROR: Failed to read numbered UFW rules before OpenSSH cleanup" >&2
                echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
                exit 1
              fi
              load_ufw_unified_rules numbered "$CUR_CLEAN_UFW" || exit 1
              DEL_OS_NUMS=$(list_deletable_openssh_rule_numbers "${NEW_PORT}" "" | sort -rn || true)
              if [ -n "$DEL_OS_NUMS" ]; then
                for NUM in $DEL_OS_NUMS; do
                  ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
                done
              fi
            fi
            ufw reload >/dev/null 2>&1 || true
            if ! FINAL_UFW=$(ufw status numbered); then
              echo "ERROR: Failed to read final UFW rules after cleanup" >&2
              echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
              exit 1
            fi
            if grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(oldPort)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$FINAL_UFW"; then
              echo "ERROR: stale SSH port \(oldPort)/tcp rule remains in UFW" >&2
              exit 1
            fi
            load_ufw_unified_rules numbered "$FINAL_UFW" || exit 1
            if [ "$OLD_PORT" -eq 22 ]; then
              OS_FIN_AUDIT=$(audit_ufw_openssh_port22 "${NEW_PORT}" "")
              if [ "$OS_FIN_AUDIT" = "STALE_DELETABLE" ]; then
                echo "ERROR: stale OpenSSH rule remains in UFW" >&2
                exit 1
              fi
            fi
            check_ufw_unified_policy "${NEW_PORT}" "tcp" 1 || exit 1
            echo "DZ_UFW_OLD_PORT_PRUNED=1"
          fi
        fi
        """
    }

    private static var sshCommentExistingPortsShellBlock: String {
        """
        mkdir -p /etc/ssh/sshd_config.d
        if [ -f /etc/ssh/sshd_config ]; then
          [ -f /etc/ssh/sshd_config.deployzap.bak ] || cp /etc/ssh/sshd_config /etc/ssh/sshd_config.deployzap.bak
          sed -i -E 's/^[[:space:]]*Port[[:space:]]+/#Port /g' /etc/ssh/sshd_config
        fi
        for f in /etc/ssh/sshd_config.d/*.conf; do
          [ -e "$f" ] || continue
          [ "$f" = "/etc/ssh/sshd_config.d/99-deployzap-port.conf" ] && continue
          sed -i -E 's/^[[:space:]]*Port[[:space:]]+/#Port /g' "$f" || true
        done
        """
    }

    private static func sshApplyPortsAndRestartShellBlock(portVars: [String], socketCondition: String) -> String {
        let portFormat = portVars.map { _ in #"Port %s\n"# }.joined()
        let portArgs = portVars.map { "\"$\($0)\"" }.joined(separator: " ")
        let listenStreams = portVars.map { "ListenStream=0.0.0.0:${\($0)}" }.joined(separator: "\n")
        return """
        mkdir -p /etc/ssh/sshd_config.d
        printf 'AddressFamily inet\\n\(portFormat)' \(portArgs) > /etc/ssh/sshd_config.d/99-deployzap-port.conf
        mkdir -p /run/sshd && chmod 0755 /run/sshd
        sshd -t

        if \(socketCondition); then
          mkdir -p /etc/systemd/system/ssh.socket.d
          cat > /etc/systemd/system/ssh.socket.d/override.conf <<EOF
        [Socket]
        ListenStream=
        \(listenStreams)
        EOF
          systemctl daemon-reload
          systemctl stop ssh.socket ssh.service
          systemctl reset-failed ssh.socket ssh.service >/dev/null 2>&1 || true
          systemctl start ssh.socket
        else
          systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service 2>/dev/null || service ssh restart
        fi
        """
    }

    /// Phase 1 of safe two-phase SSH port migration: acquires the root-only migration lock BEFORE checking
    /// listeners or modifying configs, refuses legacy/conflicting active operations, opens BOTH `oldPort`
    /// and `newPort` so Mac can verify end-to-end reachability, and preserves the original snapshot.
    public static func buildSSHPortDualListenScript(oldPort: Int, newPort: Int) -> String {
        """
        set -euo pipefail
        OLD_PORT=\(oldPort)
        NEW_PORT=\(newPort)
        \(Self.sshSnapshotAndWatchdogHelpers)

        dz_ssh_acquire_lock
        trap dz_ssh_release_lock EXIT

        if dz_has_legacy_ssh_migration; then
          echo "ERROR: legacy unfinished SSH migration or watchdog detected; resolve before starting a new migration" >&2
          echo "DZ_SSH_LEGACY_MIGRATION=1" >&2
          exit 1
        fi

        SNAP_DIR=""
        MIG_ID=""
        REUSING_SNAP=0
        if dz_load_active_ssh_snap; then
          CUR_PHASE=$(dz_read_snap_field "$SNAP_DIR" PHASE)
          CUR_OLD=$(dz_read_snap_field "$SNAP_DIR" OLD_PORT)
          CUR_NEW=$(dz_read_snap_field "$SNAP_DIR" NEW_PORT)
          if [ "$CUR_PHASE" != "confirmed" ] && [ "$CUR_PHASE" != "rolled_back" ]; then
            if [ "$CUR_OLD" != "$OLD_PORT" ] || [ "$CUR_NEW" != "$NEW_PORT" ] || [ "$CUR_PHASE" != "dual_listen" ]; then
              echo "ERROR: active SSH migration (${CUR_OLD:-?}->${CUR_NEW:-?}, phase=${CUR_PHASE:-?}) blocks starting (${OLD_PORT}->${NEW_PORT})" >&2
              exit 1
            fi
            REUSING_SNAP=1
          fi
        elif dz_has_any_orphan_snap_dir; then
          echo "ERROR: orphan SSH migration snapshot exists without active pointer; resolve before starting a new migration" >&2
          exit 1
        fi

        # Fail fast BEFORE modifying any SSH or systemd config if newPort is already bound by an unrelated service
        if [ "$REUSING_SNAP" -eq 0 ] && ! dz_ss_snapshot; then
          echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
          exit 1
        fi
        if [ "$REUSING_SNAP" -eq 0 ] && dz_ss_has_port "${NEW_PORT}"; then
          echo "ERROR: Port ${NEW_PORT} is already in use" >&2
          echo "DZ_SSH_PORT_IN_USE=${NEW_PORT}" >&2
          exit 1
        fi

        if [ "$REUSING_SNAP" -eq 1 ]; then
          USE_SSH_SOCKET=$(dz_read_snap_field "$SNAP_DIR" USE_SSH_SOCKET)
          HAD_SSHD_CONFIG=$(dz_read_snap_field "$SNAP_DIR" HAD_SSHD_CONFIG)
          HAD_DZ_PORT_CONF=$(dz_read_snap_field "$SNAP_DIR" HAD_DZ_PORT_CONF)
          HAD_SOCKET_OVERRIDE=$(dz_read_snap_field "$SNAP_DIR" HAD_SOCKET_OVERRIDE)
          UFW_ADDED=$(dz_read_snap_field "$SNAP_DIR" UFW_ADDED)
          PHASE="dual_listen"
        else
          # Capture activation mode before any edits so rollback uses the exact original mode
          USE_SSH_SOCKET=0
          if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket); then
            USE_SSH_SOCKET=1
          fi
          UFW_ADDED=0
          PHASE="dual_listen"
          dz_create_ssh_snapshot
        fi

        ROLLBACK_STARTED=0
        rollback_dual_listen() {
          if [ "${ROLLBACK_STARTED:-0}" -eq 1 ]; then
            return 0
          fi
          ROLLBACK_STARTED=1
          trap - ERR
          set +e
          if DZ_SSH_CALLER_LOCK_HELD=1 bash "$SNAP_DIR/restore.sh"; then
            echo "DZ_SSH_DUAL_ROLLED_BACK=${OLD_PORT}" >&2
            return 0
          else
            return 1
          fi
        }
        trap 'rollback_dual_listen || true; exit 1' ERR

        \(Self.ufwAuditShellFunctions)

        abort_dual_precheck() {
          trap - ERR
          if [ "$REUSING_SNAP" -eq 0 ]; then
            dz_clear_active_snap_pointer "$MIG_ID"
            rm -rf "$SNAP_DIR" 2>/dev/null || true
          fi
          exit 1
        }

        # Ensure new port is not blocked by an existing UFW policy and allow it before dual-listen
        if command -v ufw >/dev/null 2>&1; then
          if ! UFW_STATUS_RAW=$(ufw status 2>&1); then
            echo "ERROR: Failed to read UFW status: ${UFW_STATUS_RAW}" >&2
            echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
            echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
            abort_dual_precheck
          fi
          if grep -qi "Status: active" <<< "$UFW_STATUS_RAW"; then
            if ! CURRENT_UFW=$(ufw status numbered); then
              echo "ERROR: Failed to read numbered UFW rules" >&2
              echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
              echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
              abort_dual_precheck
            fi
            if ! load_ufw_unified_rules numbered "$CURRENT_UFW" || ! check_ufw_unified_policy "${NEW_PORT}" "tcp" 0; then
              echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
              abort_dual_precheck
            fi
            if [ "$UFW_PORT_ALREADY_ALLOWED" -ne 1 ]; then
              if ! check_ufw_unified_no_exact_deny "${NEW_PORT}" "tcp"; then
                echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
                abort_dual_precheck
              fi
              UFW_ADDED=1
              dz_write_ssh_snap_meta
              ufw limit "${NEW_PORT}/tcp" comment "SSH Rate Limit"
            fi
          fi
        fi

        # 1. Configure sshd to listen on BOTH oldPort and newPort temporarily & 2. Restart ssh.socket / sshd (IPv4-only)
        \(Self.sshCommentExistingPortsShellBlock)
        \(Self.sshApplyPortsAndRestartShellBlock(portVars: ["OLD_PORT", "NEW_PORT"], socketCondition: #"[ "$USE_SSH_SOCKET" -eq 1 ]"#))

        sleep 1
        if ! dz_ss_snapshot; then
          rollback_dual_listen || true
          exit 1
        fi
        if ! dz_ss_has_port "${OLD_PORT}"; then
          echo "ERROR: sshd lost old port ${OLD_PORT}" >&2
          rollback_dual_listen || true
          exit 1
        fi
        if ! dz_ss_has_port "${NEW_PORT}"; then
          echo "ERROR: sshd is not listening on port ${NEW_PORT}" >&2
          rollback_dual_listen || true
          exit 1
        fi
        trap - ERR
        echo "DZ_SSH_SNAP_DIR=${SNAP_DIR}"
        echo "DZ_SSH_DUAL_LISTENING=${OLD_PORT},${NEW_PORT}"
        """
    }

    public enum SSHMigrationProbeState: Equatable, Sendable {
        case completed
        case active(phase: String, oldPortOpen: Bool, watchdogArmed: Bool)
        case error(reason: String)
    }

    /// Strictly parses `buildSSHPortDualListenProbeScript` stdout, distinguishing verified completion,
    /// an active migration/snapshot requiring finalize/confirm, and any read/corruption/legacy/unknown error.
    public static func parseSSHMigrationProbeOutput(_ output: String) -> SSHMigrationProbeState {
        var markers: [String: String] = [:]
        var hasDZOK = false
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line == "DZ_OK" {
                hasDZOK = true
                continue
            }
            if let eq = line.firstIndex(of: "=") {
                let key = String(line[..<eq])
                let val = String(line[line.index(after: eq)...])
                if key.hasPrefix("DZ_") {
                    markers[key] = val
                }
            }
        }

        let migState = markers["DZ_SSH_MIG_STATE"]
        let migPhase = markers["DZ_SSH_MIG_PHASE"] ?? ""
        let readError = markers["DZ_SSH_READ_ERROR"] == "1"
        let readReason = markers["DZ_SSH_READ_ERROR_REASON"] ?? ""
        let legacyMig = markers["DZ_SSH_LEGACY_MIGRATION"] == "1"
        let wdArmed = markers["DZ_SSH_WATCHDOG_ARMED"] == "1"
        let oldOpenRaw = markers["DZ_OLD_SSH_PORT_OPEN"]

        if readError
            || migState == "error"
            || legacyMig
            || migPhase == "orphan_armed"
            || migPhase == "orphan"
            || migPhase == "state_error"
            || migPhase == "lock_error" {
            let reason: String
            if legacyMig {
                reason = "Legacy or orphaned SSH migration watchdog detected; resolve before retrying"
            } else if migPhase == "orphan_armed" || migPhase == "orphan" {
                reason = "Orphaned SSH migration snapshot detected without valid active pointer; resolve before retrying"
            } else if !readReason.isEmpty {
                reason = "Failed to verify SSH migration state (\(readReason)); resolve before retrying"
            } else {
                reason = "Unknown or corrupted SSH migration state detected; resolve before retrying"
            }
            return .error(reason: reason)
        }

        // Fail closed: a truncated or partial probe reply must never drive finalize/confirm.
        let isFlag: (String?) -> Bool = { $0 == "0" || $0 == "1" }
        guard hasDZOK,
              isFlag(oldOpenRaw),
              isFlag(markers["DZ_SSH_WATCHDOG_ARMED"]),
              isFlag(markers["DZ_SSH_LEGACY_MIGRATION"]),
              markers["DZ_SSH_READ_ERROR"] == "0",
              markers["DZ_SSH_MIG_PHASE"] != nil,
              migState == "active" || migState == "completed" else {
            return .error(reason: "Incomplete SSH migration probe output; resolve before retrying")
        }

        let oldPortOpen = oldOpenRaw == "1"
        if migState == "active" {
            let isActivePhase = (migPhase == "dual_listen" || migPhase == "finalizing" || migPhase == "awaiting_confirm")
            let effectivePhase = isActivePhase ? migPhase : (oldPortOpen ? "dual_listen" : "awaiting_confirm")
            return .active(phase: effectivePhase, oldPortOpen: oldPortOpen, watchdogArmed: wdArmed)
        }

        if !oldPortOpen && !wdArmed {
            return .completed
        }

        return .error(reason: "SSH migration probe did not confirm a clean completed state")
    }

    /// Probes SSH migration state under the root-only migration lock (`dz_ssh_acquire_lock`),
    /// explicitly distinguishing `DZ_SSH_MIG_STATE=completed`, `active`, and `error` (corrupt `active` pointer,
    /// orphan snapshots, legacy/stray watchdog units, port mismatch, or `ss`/config/systemd read errors).
    public static func buildSSHPortDualListenProbeScript(oldPort: Int, newPort: Int? = nil) -> String {
        let reqNewPort = newPort.map(String.init) ?? ""
        return """
        set -euo pipefail
        OLD_PORT=\(oldPort)
        REQ_NEW_PORT=\(shellQuote(reqNewPort))
        \(Self.sshSnapshotAndWatchdogHelpers)

        if ! dz_ssh_acquire_lock; then
          echo "DZ_SSH_MIG_STATE=error"
          echo "DZ_SSH_MIG_PHASE=lock_error"
          echo "DZ_SSH_WATCHDOG_ARMED=0"
          echo "DZ_SSH_LEGACY_MIGRATION=0"
          echo "DZ_SSH_READ_ERROR=1"
          echo "DZ_SSH_READ_ERROR_REASON=lock_acquire_failed"
          exit 1
        fi
        trap dz_ssh_release_lock EXIT

        OLD_OPEN=0
        READ_ERR=0
        READ_REASON=""
        add_read_err() {
          READ_ERR=1
          READ_REASON="${READ_REASON:+$READ_REASON;}$1"
        }

        if ! SS_OUT=$(ss -H -tln 2>/dev/null); then
          add_read_err "ss_read_failed"
        elif grep -Eq ":${OLD_PORT}([[:space:]]|$)" <<< "$SS_OUT"; then
          OLD_OPEN=1
        fi
        if [ -e /etc/ssh/sshd_config.d/99-deployzap-port.conf ]; then
          if ! PORT_CONF_OUT=$(cat /etc/ssh/sshd_config.d/99-deployzap-port.conf 2>/dev/null); then
            add_read_err "sshd_port_conf_read_failed"
          elif grep -Eq "^[[:space:]]*Port[[:space:]]+${OLD_PORT}([[:space:]]|$)" <<< "$PORT_CONF_OUT"; then
            OLD_OPEN=1
          fi
        fi
        if [ -e /etc/systemd/system/ssh.socket.d/override.conf ]; then
          if ! OVERRIDE_OUT=$(cat /etc/systemd/system/ssh.socket.d/override.conf 2>/dev/null); then
            add_read_err "socket_override_read_failed"
          elif grep -Eq "ListenStream=(.*:)?${OLD_PORT}([[:space:]]|$)" <<< "$OVERRIDE_OUT"; then
            OLD_OPEN=1
          fi
        fi

        MIG_STATE="error"
        MIG_PHASE="none"
        WD_ARMED=0
        LEGACY_MIG=0
        ACTIVE_VALID=0
        ACTIVE_SNAP_DIR=""

        if [ -e /tmp/dz-ssh-active-snap ] || [ -L /tmp/dz-ssh-active-snap ]; then
          LEGACY_MIG=1
        fi

        if [ -e "$DZ_SSH_STATE_ROOT/active" ] || [ -L "$DZ_SSH_STATE_ROOT/active" ]; then
          if [ ! -f "$DZ_SSH_STATE_ROOT/active" ] || [ -L "$DZ_SSH_STATE_ROOT/active" ]; then
            add_read_err "invalid_active_pointer"
          elif ! RAW_ACTIVE=$(cat "$DZ_SSH_STATE_ROOT/active" 2>/dev/null); then
            add_read_err "active_read_failed"
          else
            ACTIVE_ID=$(printf '%s' "$RAW_ACTIVE" | tr -d '\\r\\n')
            if ! grep -Eq '^snap\\.[A-Za-z0-9]+$' <<< "$ACTIVE_ID"; then
              add_read_err "corrupt_active_id"
            else
              CAND_DIR="${DZ_SSH_STATE_ROOT}/${ACTIVE_ID}"
              if [ ! -d "$CAND_DIR" ] || [ -L "$CAND_DIR" ] || [ ! -f "$CAND_DIR/meta.env" ] || [ -L "$CAND_DIR/meta.env" ] || [ ! -x "$CAND_DIR/restore.sh" ] || [ -L "$CAND_DIR/restore.sh" ]; then
                add_read_err "corrupt_active_snapshot"
              elif ! META_CONTENT=$(cat "$CAND_DIR/meta.env" 2>/dev/null); then
                add_read_err "meta_read_failed"
              else
                SNAP_PHASE=$(grep -E '^PHASE=' <<< "$META_CONTENT" | tail -n1 | cut -d'=' -f2- || true)
                SNAP_OLD=$(grep -E '^OLD_PORT=' <<< "$META_CONTENT" | tail -n1 | cut -d'=' -f2- || true)
                SNAP_NEW=$(grep -E '^NEW_PORT=' <<< "$META_CONTENT" | tail -n1 | cut -d'=' -f2- || true)
                case "$SNAP_PHASE" in
                  dual_listen|finalizing|awaiting_confirm)
                    ACTIVE_VALID=1
                    ACTIVE_SNAP_DIR="$CAND_DIR"
                    MIG_PHASE="$SNAP_PHASE"
                    ;;
                  confirmed|rolled_back)
                    add_read_err "uncleaned_terminal_snapshot"
                    ;;
                  *)
                    add_read_err "invalid_snap_phase"
                    ;;
                esac
                if [ "$ACTIVE_VALID" -eq 1 ]; then
                  if [ "$SNAP_OLD" != "$OLD_PORT" ]; then
                    add_read_err "snap_old_port_mismatch"
                  fi
                  if [ -n "$REQ_NEW_PORT" ] && [ "$SNAP_NEW" != "$REQ_NEW_PORT" ]; then
                    add_read_err "snap_new_port_mismatch"
                  fi
                  [ -f "$CAND_DIR/watchdog.armed" ] && WD_ARMED=1
                fi
              fi
            fi
          fi
        fi

        # Unconditionally inspect ALL snap.* entries so a corrupt active file never hides an orphan/armed snapshot.
        ORPHAN_SNAP=0
        ORPHAN_ARMED=0
        for _od in "$DZ_SSH_STATE_ROOT"/snap.*; do
          [ -e "$_od" ] || [ -L "$_od" ] || continue
          if [ "$ACTIVE_VALID" -eq 1 ] && [ "$_od" = "$ACTIVE_SNAP_DIR" ]; then
            continue
          fi
          ORPHAN_SNAP=1
          if [ -d "$_od" ] && [ ! -L "$_od" ] && [ -f "$_od/watchdog.armed" ]; then
            ORPHAN_ARMED=1
            WD_ARMED=1
          fi
        done

        EXPECTED_WD_UNIT=""
        if [ "$ACTIVE_VALID" -eq 1 ] && [ -f "$ACTIVE_SNAP_DIR/watchdog.unit" ] && [ ! -L "$ACTIVE_SNAP_DIR/watchdog.unit" ]; then
          EXPECTED_WD_UNIT=$(tr -d '\\r\\n' < "$ACTIVE_SNAP_DIR/watchdog.unit" 2>/dev/null || true)
        fi
        if command -v systemctl >/dev/null 2>&1; then
          if WD_UNITS_OUT=$(systemctl list-units --plain --all --no-legend 'deployzap-ssh-wd-*' 2>/dev/null); then
            while IFS= read -r _uline; do
              [ -n "$_uline" ] || continue
              _uname=$(awk '{for(i=1;i<=NF;i++) if ($i ~ /^deployzap-ssh-wd-/) { print $i; exit }}' <<< "$_uline")
              [ -n "$_uname" ] || continue
              case "$_uname" in
                deployzap-ssh-wd-*)
                  if [ -n "$EXPECTED_WD_UNIT" ] && { [ "$_uname" = "${EXPECTED_WD_UNIT}.timer" ] || [ "$_uname" = "${EXPECTED_WD_UNIT}.service" ] || [ "$_uname" = "$EXPECTED_WD_UNIT" ]; }; then
                    WD_ARMED=1
                  else
                    LEGACY_MIG=1
                    WD_ARMED=1
                  fi
                  ;;
              esac
            done <<< "$WD_UNITS_OUT"
          elif [ -d /run/systemd/system ]; then
            add_read_err "systemctl_units_read_failed"
          fi
        fi

        if [ -e "$DZ_SSH_STATE_ROOT/last_confirmed" ] || [ -L "$DZ_SSH_STATE_ROOT/last_confirmed" ]; then
          if [ ! -f "$DZ_SSH_STATE_ROOT/last_confirmed" ] || [ -L "$DZ_SSH_STATE_ROOT/last_confirmed" ]; then
            add_read_err "invalid_last_confirmed"
          elif ! LAST_CONF_RAW=$(cat "$DZ_SSH_STATE_ROOT/last_confirmed" 2>/dev/null); then
            add_read_err "last_confirmed_read_failed"
          else
            LAST_CONF=$(printf '%s' "$LAST_CONF_RAW" | tr -d '\\r\\n')
          fi
        else
          LAST_CONF=""
        fi

        if [ "$ORPHAN_ARMED" -eq 1 ]; then
          MIG_STATE="error"
          MIG_PHASE="orphan_armed"
        elif [ "$ORPHAN_SNAP" -eq 1 ]; then
          MIG_STATE="error"
          MIG_PHASE="orphan"
        elif [ "$READ_ERR" -eq 1 ]; then
          MIG_STATE="error"
          MIG_PHASE="state_error"
        elif [ "$LEGACY_MIG" -eq 1 ]; then
          MIG_STATE="error"
          MIG_PHASE="legacy"
        elif [ "$ACTIVE_VALID" -eq 1 ]; then
          MIG_STATE="active"
        elif [ "$OLD_OPEN" -eq 1 ]; then
          MIG_STATE="active"
          MIG_PHASE="dual_listen"
        else
          MIG_STATE="completed"
          if [ -n "$LAST_CONF" ] && { { [ -n "$REQ_NEW_PORT" ] && [ "$LAST_CONF" = "${OLD_PORT}:${REQ_NEW_PORT}" ]; } || { [ -z "$REQ_NEW_PORT" ] && [ "${LAST_CONF%%:*}" = "$OLD_PORT" ]; }; }; then
            MIG_PHASE="confirmed"
          else
            MIG_PHASE="none"
          fi
        fi

        echo "DZ_OK"
        echo "DZ_OLD_SSH_PORT_OPEN=${OLD_OPEN}"
        echo "DZ_SSH_MIG_STATE=${MIG_STATE}"
        echo "DZ_SSH_MIG_PHASE=${MIG_PHASE}"
        echo "DZ_SSH_WATCHDOG_ARMED=${WD_ARMED}"
        echo "DZ_SSH_LEGACY_MIGRATION=${LEGACY_MIG}"
        echo "DZ_SSH_READ_ERROR=${READ_ERR}"
        if [ -n "$READ_REASON" ]; then
          echo "DZ_SSH_READ_ERROR_REASON=${READ_REASON}"
        fi
        """
    }

    /// Phase 2 of safe two-phase SSH port migration (called AFTER Mac authenticates on `newPort`):
    /// acquires the root-only migration lock, verifies port pair & phase match, arms a server-side auto-rollback
    /// watchdog with `--timer-property=AccuracySec=1s`, switches SSH to `newPort` only with coordinated
    /// `ssh.socket`/`ssh.service` restart, and either leaves `PHASE=awaiting_confirm` or finalizes immediately.
    public static func buildSSHPortFinalizeScript(
        newPort: Int,
        oldPort: Int? = nil,
        watchdogSeconds: Int = 45,
        pruneOldPortUFW: Bool = true
    ) -> String {
        var script = """
        set -euo pipefail
        REQ_NEW_PORT=\(newPort)
        REQ_OLD_PORT=\(oldPort.map(String.init) ?? "")
        NEW_PORT="$REQ_NEW_PORT"
        OLD_PORT="$REQ_OLD_PORT"
        WATCHDOG_SECONDS=\(max(0, watchdogSeconds))
        \(Self.sshSnapshotAndWatchdogHelpers)

        dz_ssh_acquire_lock
        trap dz_ssh_release_lock EXIT

        USE_SSH_SOCKET=0
        if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket); then
          USE_SSH_SOCKET=1
        fi

        SNAP_DIR=""
        MIG_ID=""
        if dz_load_active_ssh_snap; then
          SNAP_PHASE=$(dz_read_snap_field "$SNAP_DIR" PHASE)
          SNAP_OLD=$(dz_read_snap_field "$SNAP_DIR" OLD_PORT)
          SNAP_NEW=$(dz_read_snap_field "$SNAP_DIR" NEW_PORT)
          if [ "$SNAP_NEW" != "$REQ_NEW_PORT" ]; then
            echo "ERROR: active SSH migration targets port ${SNAP_NEW}, expected ${REQ_NEW_PORT}" >&2
            exit 1
          fi
          if [ -n "$REQ_OLD_PORT" ] && [ -n "$SNAP_OLD" ] && [ "$SNAP_OLD" != "$REQ_OLD_PORT" ]; then
            echo "ERROR: active SSH migration old port ${SNAP_OLD} does not match expected ${REQ_OLD_PORT}" >&2
            exit 1
          fi
          if [ "$SNAP_PHASE" != "dual_listen" ] && [ "$SNAP_PHASE" != "finalizing" ]; then
            echo "ERROR: cannot finalize SSH migration from phase '${SNAP_PHASE:-unknown}'" >&2
            exit 1
          fi
          OLD_PORT="$SNAP_OLD"
          NEW_PORT="$REQ_NEW_PORT"
          USE_SSH_SOCKET=$(dz_read_snap_field "$SNAP_DIR" USE_SSH_SOCKET)
          [ -n "$USE_SSH_SOCKET" ] || USE_SSH_SOCKET=0
          HAD_SSHD_CONFIG=$(dz_read_snap_field "$SNAP_DIR" HAD_SSHD_CONFIG)
          HAD_DZ_PORT_CONF=$(dz_read_snap_field "$SNAP_DIR" HAD_DZ_PORT_CONF)
          HAD_SOCKET_OVERRIDE=$(dz_read_snap_field "$SNAP_DIR" HAD_SOCKET_OVERRIDE)
          UFW_ADDED=$(dz_read_snap_field "$SNAP_DIR" UFW_ADDED)
          [ -n "$UFW_ADDED" ] || UFW_ADDED=0
        else
          if dz_has_legacy_ssh_migration || dz_has_any_orphan_snap_dir; then
            echo "ERROR: legacy or orphan SSH migration snapshot exists without active pointer; refusing finalize" >&2
            exit 1
          fi
        fi

        if [ -z "$SNAP_DIR" ] && [ -n "$OLD_PORT" ] && [ "$OLD_PORT" != "$NEW_PORT" ]; then
          UFW_ADDED=0
          PHASE="finalizing"
          dz_create_ssh_snapshot
        elif [ -n "$SNAP_DIR" ]; then
          PHASE="finalizing"
          dz_write_ssh_snap_meta
        fi

        if [ -n "$SNAP_DIR" ] && [ -x "$SNAP_DIR/restore.sh" ] && [ "$WATCHDOG_SECONDS" -gt 0 ]; then
          OLD_WD_UNIT=""
          OLD_WD_PID=""
          HAD_PREV_WD=0
          if [ -f "$SNAP_DIR/watchdog.unit" ] && [ ! -L "$SNAP_DIR/watchdog.unit" ]; then
            OLD_WD_UNIT=$(tr -d '\\r\\n' < "$SNAP_DIR/watchdog.unit" 2>/dev/null || true)
            [ -n "$OLD_WD_UNIT" ] && HAD_PREV_WD=1
          fi
          if [ -f "$SNAP_DIR/watchdog.pid" ] && [ ! -L "$SNAP_DIR/watchdog.pid" ]; then
            OLD_WD_PID=$(tr -d '\\r\\n' < "$SNAP_DIR/watchdog.pid" 2>/dev/null || true)
            [ -n "$OLD_WD_PID" ] && HAD_PREV_WD=1
          fi
          [ -f "$SNAP_DIR/watchdog.armed" ] && HAD_PREV_WD=1

          dz_write_state_file "$SNAP_DIR/watchdog.armed" "1"
          WD_SH_TMP=$(mktemp "$SNAP_DIR/.watchdog.sh.tmp.XXXXXX")
          cat > "$WD_SH_TMP" <<'DZ_WD_EOF'
        #!/usr/bin/env bash
        set +e
        unset DZ_SSH_LOCK_HELD DZ_SSH_CALLER_LOCK_HELD
        exec 9>&- 2>/dev/null || true
        SNAP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
        WAIT_SEC="${1:-45}"
        SLEEP_PID=""
        trap '[ -n "$SLEEP_PID" ] && kill "$SLEEP_PID" >/dev/null 2>&1 || true; exit 0' TERM INT
        [ -f "$SNAP_DIR/watchdog.armed" ] || exit 0
        if [ "$WAIT_SEC" -gt 0 ] 2>/dev/null; then
          sleep "$WAIT_SEC" &
          SLEEP_PID=$!
          [ -f "$SNAP_DIR/watchdog.armed" ] || { kill "$SLEEP_PID" >/dev/null 2>&1 || true; exit 0; }
          wait "$SLEEP_PID" 2>/dev/null || true
        fi
        [ -f "$SNAP_DIR/watchdog.armed" ] || exit 0
        exec /bin/bash "$SNAP_DIR/restore.sh" >/dev/null 2>&1
        DZ_WD_EOF
          chmod 700 "$WD_SH_TMP"
          mv -f "$WD_SH_TMP" "$SNAP_DIR/watchdog.sh"

          WD_ARMED_OK=0
          NEW_WD_UNIT=""
          NEW_WD_PID=""
          if command -v systemd-run >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            WD_UNIT="deployzap-ssh-wd-$$-$(date +%s)-${RANDOM}"
            if systemd-run --quiet --unit="$WD_UNIT" --on-active="${WATCHDOG_SECONDS}s" --timer-property=AccuracySec=1s /bin/bash "$SNAP_DIR/watchdog.sh" 0 >/dev/null 2>&1 </dev/null; then
              NEW_WD_UNIT="$WD_UNIT"
              WD_ARMED_OK=1
            fi
          fi
          if [ "$WD_ARMED_OK" -eq 0 ]; then
            nohup /bin/bash "$SNAP_DIR/watchdog.sh" "$WATCHDOG_SECONDS" >/dev/null 2>&1 </dev/null 9>&- &
            WD_PID=$!
            if [ -n "$WD_PID" ] && (kill -0 "$WD_PID" 2>/dev/null || [ ! -f "$SNAP_DIR/watchdog.armed" ]); then
              NEW_WD_PID="$WD_PID"
              WD_ARMED_OK=1
            fi
          fi
          if [ "$WD_ARMED_OK" -ne 1 ]; then
            echo "ERROR: failed to arm SSH rollback watchdog before closing old port" >&2
            if [ "$HAD_PREV_WD" -eq 0 ]; then
              rm -f "$SNAP_DIR/watchdog.armed" 2>/dev/null || true
            fi
            exit 1
          fi

          cancel_new_wd() {
            if [ -n "$NEW_WD_UNIT" ] && command -v systemctl >/dev/null 2>&1; then
              systemctl stop "${NEW_WD_UNIT}.timer" "${NEW_WD_UNIT}.service" "$NEW_WD_UNIT" >/dev/null 2>&1 || true
              systemctl reset-failed "${NEW_WD_UNIT}.timer" "${NEW_WD_UNIT}.service" "$NEW_WD_UNIT" >/dev/null 2>&1 || true
            fi
            if [ -n "$NEW_WD_PID" ]; then
              kill -TERM "$NEW_WD_PID" >/dev/null 2>&1 || true
              sleep 0.1
              kill -KILL "$NEW_WD_PID" >/dev/null 2>&1 || true
            fi
          }

          # Guaranteed replacement of any prior watchdog (e.g. repeated finalize from phase=finalizing)
          if [ -n "$OLD_WD_UNIT" ] && [ "$OLD_WD_UNIT" != "$NEW_WD_UNIT" ]; then
            if ! command -v systemctl >/dev/null 2>&1; then
              echo "ERROR: systemctl unavailable to replace previous SSH watchdog unit ${OLD_WD_UNIT}" >&2
              cancel_new_wd
              exit 1
            fi
            systemctl stop "${OLD_WD_UNIT}.timer" "${OLD_WD_UNIT}.service" "$OLD_WD_UNIT" >/dev/null 2>&1 || true
            systemctl reset-failed "${OLD_WD_UNIT}.timer" "${OLD_WD_UNIT}.service" "$OLD_WD_UNIT" >/dev/null 2>&1 || true
            if ! OLD_WD_CHECK=$(systemctl list-units --plain --all --no-legend "${OLD_WD_UNIT}*" 2>/dev/null) \
               || awk -v u="$OLD_WD_UNIT" '{for(i=1;i<=NF;i++) if ($i==u || $i==u".timer" || $i==u".service") {found=1; exit 0}} END {exit(found ? 0 : 1)}' <<< "$OLD_WD_CHECK"; then
              echo "ERROR: failed to replace previous SSH watchdog unit ${OLD_WD_UNIT}" >&2
              cancel_new_wd
              exit 1
            fi
          fi
          if [ -n "$OLD_WD_PID" ] && [ "$OLD_WD_PID" != "$NEW_WD_PID" ]; then
            if kill -0 "$OLD_WD_PID" 2>/dev/null; then
              OLD_WD_CMD=""
              if command -v ps >/dev/null 2>&1; then
                OLD_WD_CMD=$(ps -p "$OLD_WD_PID" -o args= 2>/dev/null || true)
              fi
              if [ -z "$OLD_WD_CMD" ] || [[ "$OLD_WD_CMD" == *watchdog.sh* ]] || [[ "$OLD_WD_CMD" == *"$SNAP_DIR"* ]]; then
                kill -TERM "$OLD_WD_PID" >/dev/null 2>&1 || true
                _kw=0
                while [ "$_kw" -lt 10 ] && kill -0 "$OLD_WD_PID" 2>/dev/null; do
                  sleep 0.1
                  _kw=$((_kw + 1))
                done
                if kill -0 "$OLD_WD_PID" 2>/dev/null; then
                  kill -KILL "$OLD_WD_PID" >/dev/null 2>&1 || true
                  _kw=0
                  while [ "$_kw" -lt 5 ] && kill -0 "$OLD_WD_PID" 2>/dev/null; do
                    sleep 0.1
                    _kw=$((_kw + 1))
                  done
                fi
                if kill -0 "$OLD_WD_PID" 2>/dev/null; then
                  echo "ERROR: failed to stop previous SSH watchdog pid ${OLD_WD_PID}" >&2
                  cancel_new_wd
                  exit 1
                fi
              fi
            fi
          fi

          if [ -n "$NEW_WD_UNIT" ]; then
            dz_write_state_file "$SNAP_DIR/watchdog.unit" "$NEW_WD_UNIT"
            rm -f "$SNAP_DIR/watchdog.pid" 2>/dev/null || true
          elif [ -n "$NEW_WD_PID" ]; then
            dz_write_state_file "$SNAP_DIR/watchdog.pid" "$NEW_WD_PID"
            rm -f "$SNAP_DIR/watchdog.unit" 2>/dev/null || true
          fi
        fi

        FINALIZE_RB_STARTED=0
        rollback_finalize() {
          if [ "${FINALIZE_RB_STARTED:-0}" -eq 1 ]; then
            return 0
          fi
          FINALIZE_RB_STARTED=1
          trap - ERR
          set +e
          if [ -n "$SNAP_DIR" ] && [ -x "$SNAP_DIR/restore.sh" ]; then
            dz_disarm_ssh_watchdog "$SNAP_DIR"
            if DZ_SSH_CALLER_LOCK_HELD=1 bash "$SNAP_DIR/restore.sh"; then
              echo "DZ_SSH_FINALIZE_ROLLED_BACK=${OLD_PORT}" >&2
            fi
          fi
          return 1
        }
        trap 'rollback_finalize || true; exit 1' ERR

        \(Self.sshCommentExistingPortsShellBlock)
        \(Self.sshApplyPortsAndRestartShellBlock(portVars: ["NEW_PORT"], socketCondition: #"[ "$USE_SSH_SOCKET" -eq 1 ]"#))

        sleep 1
        if ! dz_ss_snapshot; then
          rollback_finalize || true
          exit 1
        fi
        if ! dz_ss_has_port "${NEW_PORT}"; then
          echo "ERROR: sshd is not listening on port ${NEW_PORT}" >&2
          rollback_finalize || true
          exit 1
        fi
        if [ -n "$OLD_PORT" ] && [ "$OLD_PORT" != "$NEW_PORT" ] && dz_ss_has_port "${OLD_PORT}"; then
          echo "ERROR: sshd still listening on old port ${OLD_PORT}" >&2
          rollback_finalize || true
          exit 1
        fi
        trap - ERR
        """

        if pruneOldPortUFW {
            script += "\n" + """
            if [ -n "$SNAP_DIR" ]; then
              PHASE="confirmed"
              dz_write_ssh_snap_meta
              dz_write_state_file "$DZ_SSH_STATE_ROOT/last_confirmed" "${OLD_PORT}:${NEW_PORT}"
              dz_disarm_ssh_watchdog "$SNAP_DIR"
              dz_clear_active_snap_pointer "$MIG_ID"
              rm -rf "$SNAP_DIR"
            fi
            """
            if let oldPort, oldPort != newPort {
                script += "\n" + Self.ufwPruneOldPortShellBlock(oldPort: oldPort)
            }
        } else {
            script += "\n" + """
            if [ -n "$SNAP_DIR" ]; then
              PHASE="awaiting_confirm"
              dz_write_ssh_snap_meta
            fi
            """
        }

        script += """

        echo "DZ_SSH_PORT_CHANGED=${NEW_PORT}"
        """
        return script
    }

    /// Phase 3 of safe SSH port migration: executed over a fresh strict SSH connection on `newPort`
    /// after `buildSSHPortFinalizeScript(..., pruneOldPortUFW: false)`. Acquires the migration lock,
    /// requires a proven `awaiting_confirm` snapshot (or matching `last_confirmed` on idempotent retry),
    /// verifies active `newPort` listener, closed `oldPort` listener, AND UFW new-port policy BEFORE
    /// disarming the watchdog and deleting the snapshot, then performs repeatable `oldPort` UFW cleanup.
    public static func buildSSHPortConfirmScript(newPort: Int, oldPort: Int? = nil) -> String {
        var script = """
        set -euo pipefail
        NEW_PORT=\(newPort)
        OLD_PORT=\(oldPort.map(String.init) ?? "")
        \(Self.sshSnapshotAndWatchdogHelpers)
        \(Self.ufwAuditShellFunctions)

        dz_ssh_acquire_lock
        trap dz_ssh_release_lock EXIT

        SNAP_DIR=""
        MIG_ID=""
        CHECK_OLD_PORT="$OLD_PORT"
        CONFIRMED_PAIR=""
        if dz_load_active_ssh_snap; then
          SNAP_PHASE=$(dz_read_snap_field "$SNAP_DIR" PHASE)
          SNAP_OLD=$(dz_read_snap_field "$SNAP_DIR" OLD_PORT)
          SNAP_NEW=$(dz_read_snap_field "$SNAP_DIR" NEW_PORT)
          if [ "$SNAP_NEW" != "$NEW_PORT" ]; then
            echo "ERROR: active SSH migration targets port ${SNAP_NEW}, expected ${NEW_PORT}" >&2
            exit 1
          fi
          if [ -n "$OLD_PORT" ] && [ -n "$SNAP_OLD" ] && [ "$SNAP_OLD" != "$OLD_PORT" ]; then
            echo "ERROR: active SSH migration old port ${SNAP_OLD} does not match expected ${OLD_PORT}" >&2
            exit 1
          fi
          if [ -z "$CHECK_OLD_PORT" ]; then
            CHECK_OLD_PORT="$SNAP_OLD"
          fi
          if [ "$SNAP_PHASE" != "awaiting_confirm" ]; then
            echo "ERROR: SSH migration phase is '${SNAP_PHASE:-unknown}', expected 'awaiting_confirm'" >&2
            exit 1
          fi
          USE_SSH_SOCKET=$(dz_read_snap_field "$SNAP_DIR" USE_SSH_SOCKET)
          HAD_SSHD_CONFIG=$(dz_read_snap_field "$SNAP_DIR" HAD_SSHD_CONFIG)
          HAD_DZ_PORT_CONF=$(dz_read_snap_field "$SNAP_DIR" HAD_DZ_PORT_CONF)
          HAD_SOCKET_OVERRIDE=$(dz_read_snap_field "$SNAP_DIR" HAD_SOCKET_OVERRIDE)
          UFW_ADDED=$(dz_read_snap_field "$SNAP_DIR" UFW_ADDED)
          OLD_PORT="${SNAP_OLD:-$CHECK_OLD_PORT}"
          CONFIRMED_PAIR="${CHECK_OLD_PORT}:${NEW_PORT}"
        else
          if dz_has_any_orphan_snap_dir || dz_has_legacy_ssh_migration; then
            echo "ERROR: orphan or legacy SSH migration snapshot exists without active pointer; refusing confirm" >&2
            exit 1
          fi
          LAST_CONF=""
          if [ -f "$DZ_SSH_STATE_ROOT/last_confirmed" ] && [ ! -L "$DZ_SSH_STATE_ROOT/last_confirmed" ]; then
            LAST_CONF=$(tr -d '\\r\\n' < "$DZ_SSH_STATE_ROOT/last_confirmed" 2>/dev/null || true)
          fi
          EXPECTED_CONF="${CHECK_OLD_PORT}:${NEW_PORT}"
          if [ -z "$LAST_CONF" ] || { [ "$LAST_CONF" != "$EXPECTED_CONF" ] && [ -n "$CHECK_OLD_PORT" -o "${LAST_CONF##*:}" != "$NEW_PORT" ]; }; then
            echo "ERROR: no active awaiting_confirm SSH migration or prior confirmation for port ${NEW_PORT}" >&2
            exit 1
          fi
          CONFIRMED_PAIR="$LAST_CONF"
        fi

        if ! dz_ss_snapshot; then
          echo "ERROR: cannot verify SSH listeners during confirm; watchdog and snapshot kept for rollback" >&2
          exit 1
        fi
        if ! dz_ss_has_port "${NEW_PORT}"; then
          echo "ERROR: sshd is not listening on port ${NEW_PORT}" >&2
          exit 1
        fi
        if [ -n "$CHECK_OLD_PORT" ] && [ "$CHECK_OLD_PORT" != "$NEW_PORT" ]; then
          if dz_ss_has_port "${CHECK_OLD_PORT}"; then
            echo "ERROR: old SSH port ${CHECK_OLD_PORT} is still open during confirm" >&2
            exit 1
          fi
        fi

        # Verify UFW status & new-port access BEFORE disarming watchdog or removing snapshot
        if command -v ufw >/dev/null 2>&1; then
          if ! UFW_ST_RAW=$(ufw status 2>&1); then
            echo "ERROR: Failed to read UFW status before confirm: ${UFW_ST_RAW}" >&2
            echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
            exit 1
          fi
          if grep -qi "Status: active" <<< "$UFW_ST_RAW"; then
            if ! PRE_UFW=$(ufw status numbered); then
              echo "ERROR: Failed to read numbered UFW rules before confirm" >&2
              echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
              exit 1
            fi
            load_ufw_unified_rules numbered "$PRE_UFW" || exit 1
            check_ufw_unified_policy "${NEW_PORT}" "tcp" 0 || exit 1
            if [ "$UFW_PORT_ALREADY_ALLOWED" -ne 1 ]; then
              check_ufw_unified_no_exact_deny "${NEW_PORT}" "tcp" || exit 1
              ufw limit "${NEW_PORT}/tcp" comment "SSH Rate Limit"
            fi
          fi
        fi

        if [ -n "$SNAP_DIR" ]; then
          PHASE="confirmed"
          dz_write_ssh_snap_meta
          dz_write_state_file "$DZ_SSH_STATE_ROOT/last_confirmed" "$CONFIRMED_PAIR"
          dz_disarm_ssh_watchdog "$SNAP_DIR"
          dz_clear_active_snap_pointer "$MIG_ID"
          rm -rf "$SNAP_DIR"
        fi
        echo "DZ_SSH_PORT_CONFIRMED=${NEW_PORT}"
        dz_ssh_release_lock
        trap - EXIT
        """

        if let oldPort, oldPort != newPort {
            script += "\n" + Self.ufwPruneOldPortShellBlock(oldPort: oldPort)
        }

        return script
    }

    /// Rollback script executed over `oldPort` if Mac fails to authenticate on `newPort`.
    /// Acquires the root-only migration lock, verifies port pair ownership, returns `DZ_SSH_ALREADY_ROLLED_BACK`
    /// when watchdog already rolled back without restarting sshd, or executes snapshot rollback safely.
    public static func buildSSHPortRollbackScript(oldPort: Int, newPort: Int) -> String {
        """
        set -euo pipefail
        OLD_PORT=\(oldPort)
        NEW_PORT=\(newPort)
        \(Self.sshSnapshotAndWatchdogHelpers)

        dz_ssh_acquire_lock
        trap dz_ssh_release_lock EXIT

        if dz_load_active_ssh_snap; then
          SNAP_PHASE=$(dz_read_snap_field "$SNAP_DIR" PHASE)
          SNAP_OLD=$(dz_read_snap_field "$SNAP_DIR" OLD_PORT)
          SNAP_NEW=$(dz_read_snap_field "$SNAP_DIR" NEW_PORT)
          if [ "$SNAP_OLD" != "$OLD_PORT" ] || [ "$SNAP_NEW" != "$NEW_PORT" ]; then
            echo "ERROR: active SSH migration (${SNAP_OLD:-?}->${SNAP_NEW:-?}) does not match rollback target (${OLD_PORT}->${NEW_PORT})" >&2
            exit 1
          fi
          if [ "$SNAP_PHASE" = "rolled_back" ]; then
            echo "DZ_SSH_ALREADY_ROLLED_BACK=${OLD_PORT}"
            exit 0
          fi
          dz_disarm_ssh_watchdog "$SNAP_DIR"
          if DZ_SSH_CALLER_LOCK_HELD=1 bash "$SNAP_DIR/restore.sh"; then
            echo "DZ_SSH_PORT_ROLLED_BACK=${OLD_PORT}"
            exit 0
          else
            exit 1
          fi
        fi

        if dz_has_any_orphan_snap_dir || dz_has_legacy_ssh_migration; then
          echo "ERROR: orphan or legacy SSH migration snapshot exists without active pointer; refusing blind rollback" >&2
          exit 1
        fi

        if ! dz_ss_snapshot; then
          echo "ERROR: cannot read SSH listeners; refusing blind rollback without snapshot" >&2
          exit 1
        fi
        if dz_ss_has_port "${OLD_PORT}" && ! dz_ss_has_port "${NEW_PORT}"; then
          echo "DZ_SSH_ALREADY_ROLLED_BACK=${OLD_PORT}"
          exit 0
        fi

        \(Self.sshApplyPortsAndRestartShellBlock(portVars: ["OLD_PORT"], socketCondition: "systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket)"))

        sleep 1
        { dz_ss_snapshot && dz_ss_has_port "${OLD_PORT}"; } || { echo "ERROR: sshd rollback failed for port ${OLD_PORT}" >&2; exit 1; }
        echo "DZ_SSH_PORT_ROLLED_BACK=${OLD_PORT}"
        """
    }

    /// Safely updates `export CLIENT_DNS='...'` in `/root/awg/awgsetup_cfg.init` without shell/sed interpolation.
    /// Returns `nil` if `dnsList` is invalid.
    public static func buildUpdateClientDNSScript(dnsList: String) -> String? {
        guard let normalized = DeployConfig.normalizedDNSList(dnsList) else { return nil }
        guard !normalized.isEmpty else { return "" }
        return """
        set -euo pipefail
        CFG="/root/awg/awgsetup_cfg.init"
        [ -f "$CFG" ] || { echo "ERROR: $CFG not found" >&2; exit 1; }
        DZ_DNS=\(shellQuote(normalized))
        TMP=$(mktemp /root/awg/.awgsetup_cfg.tmp.XXXXXX)
        trap 'rm -f "$TMP"' EXIT
        awk -v dns="$DZ_DNS" '
          BEGIN { updated = 0 }
          /^export CLIENT_DNS=/ {
            print "export CLIENT_DNS=\\x27" dns "\\x27"
            updated = 1
            next
          }
          { print }
          END {
            if (!updated) {
              print "export CLIENT_DNS=\\x27" dns "\\x27"
            }
          }
        ' "$CFG" > "$TMP"
        chmod 600 "$TMP"
        mv "$TMP" "$CFG"
        trap - EXIT
        grep -Fxq "export CLIENT_DNS='${DZ_DNS}'" "$CFG"
        echo "DZ_DNS_UPDATED=1"
        """
    }

    /// Removes bundled `my_laptop` and `my_phone` profiles if present (matching `# BEGIN_PEER` and `#_Name =`),
    /// checks `"applied":false`, and verifies none remain on disk, in `awg0.conf`, OR on the live `awg0` interface.
    public static func buildRemoveBundledProfilesScript() -> String {
        """
        set -euo pipefail
        SERVER_CONF="/etc/amnezia/amneziawg/awg0.conf"
        PENDING_BUNDLED_FILE="/root/deployzap/pending_bundled_remove_pubkeys"
        if [ -L /root/deployzap ] || [ -L "$PENDING_BUNDLED_FILE" ]; then
          echo "ERROR: pending bundled remove path is a symlink" >&2
          exit 1
        fi
        mkdir -p /root/deployzap && chmod 700 /root/deployzap

        extract_bundled_pubkeys() {
          for name in my_laptop my_phone; do
            if [ -s "/root/awg/${name}.conf" ]; then
              PRIV=$(awk '/^[[:space:]]*PrivateKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); print v; exit}' "/root/awg/${name}.conf" 2>/dev/null || true)
              if [ -n "$PRIV" ] && command -v awg >/dev/null 2>&1; then
                printf '%s\\n' "$PRIV" | awg pubkey 2>/dev/null || true
              elif [ -n "$PRIV" ] && command -v wg >/dev/null 2>&1; then
                printf '%s\\n' "$PRIV" | wg pubkey 2>/dev/null || true
              fi
            fi
          done
          if [ -f "$SERVER_CONF" ]; then
            awk '
              /^\\[Interface\\]/ { flush(); in_peer=0; next }
              /^\\[Peer\\]/ { flush(); in_peer=1; next }
              /^#[[:space:]]*BEGIN_PEER[[:space:]]+(my_laptop|my_phone)[[:space:]]*$/ {
                if (!in_peer) { flush(); pre_match=1 } else { blk_match=1 }
                next
              }
              /^#_Name[[:space:]]*=[[:space:]]*(my_laptop|my_phone)[[:space:]]*$/ { blk_match=1; next }
              in_peer && /^[[:space:]]*PublicKey[[:space:]]*=/ {
                v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); blk_pub=v; next
              }
              END { flush() }
              function flush() {
                if (in_peer && (pre_match || blk_match) && blk_pub != "") print blk_pub
                blk_pub=""; blk_match=0
                if (!in_peer) pre_match=0
              }
            ' "$SERVER_CONF" 2>/dev/null || true
          fi
        }

        NEW_BUNDLED_PUBS=$(extract_bundled_pubkeys | sort -u || true)
        if [ -n "$NEW_BUNDLED_PUBS" ]; then
          umask 077
          PEND_TMP=$(mktemp /root/deployzap/.bundled_remove.tmp.XXXXXX)
          if [ -f "$PENDING_BUNDLED_FILE" ]; then
            cat "$PENDING_BUNDLED_FILE" > "$PEND_TMP" 2>/dev/null || true
            printf '\\n' >> "$PEND_TMP"
          fi
          printf '%s\\n' "$NEW_BUNDLED_PUBS" >> "$PEND_TMP"
          awk 'NF' "$PEND_TMP" | sort -u > "${PEND_TMP}.u"
          chmod 600 "${PEND_TMP}.u"
          mv -f "${PEND_TMP}.u" "$PENDING_BUNDLED_FILE"
          rm -f "$PEND_TMP" 2>/dev/null || true
        fi

        TO_REMOVE=()
        for name in my_laptop my_phone; do
          if [ -f "/root/awg/${name}.conf" ] || grep -qE "^(# BEGIN_PEER[[:space:]]+${name}|#_Name[[:space:]]*=[[:space:]]*${name})[[:space:]]*$" "$SERVER_CONF" 2>/dev/null; then
            TO_REMOVE+=("$name")
          fi
        done
        if [ "${#TO_REMOVE[@]}" -gt 0 ]; then
          REM_RC=0
          REM_OUT=$(AWG_STRICT_CONFIRM=1 bash /root/awg/manage_amneziawg.sh remove "${TO_REMOVE[@]}" --yes --no-color --json 2>&1) || REM_RC=$?
          printf '%s\\n' "$REM_OUT"
          if [ "$REM_RC" -ne 0 ]; then
            exit "$REM_RC"
          fi
          if grep -Eq '"applied"[[:space:]]*:[[:space:]]*false' <<< "$REM_OUT"; then
            echo "ERROR: bundled profile removal reported applied=false" >&2
            exit 1
          fi
        fi
        for name in my_laptop my_phone; do
          if [ -f "/root/awg/${name}.conf" ] || grep -qE "^(# BEGIN_PEER[[:space:]]+${name}|#_Name[[:space:]]*=[[:space:]]*${name})[[:space:]]*$" "$SERVER_CONF" 2>/dev/null; then
            echo "ERROR: bundled profile ${name} still exists after removal" >&2
            exit 1
          fi
        done
        if [ -s "$PENDING_BUNDLED_FILE" ]; then
          if [ -L "$PENDING_BUNDLED_FILE" ]; then
            echo "ERROR: pending bundled remove file is a symlink" >&2
            exit 1
          fi
          LIVE_PEERS=""
          if command -v ip >/dev/null 2>&1; then
            if ! IP_OUT=$(ip link show awg0 2>&1); then
              echo "ERROR: failed to verify live awg0 interface for pending bundled peers: ${IP_OUT}" >&2
              exit 1
            fi
          fi
          if command -v awg >/dev/null 2>&1; then
            if ! LIVE_PEERS=$(awg show awg0 peers 2>&1); then
              echo "ERROR: failed to read live awg0 peers via awg: ${LIVE_PEERS}" >&2
              exit 1
            fi
          elif command -v wg >/dev/null 2>&1; then
            if ! LIVE_PEERS=$(wg show awg0 peers 2>&1); then
              echo "ERROR: failed to read live awg0 peers via wg: ${LIVE_PEERS}" >&2
              exit 1
            fi
          else
            echo "ERROR: neither awg nor wg is available to verify live awg0 peers" >&2
            exit 1
          fi
          if [ -n "$LIVE_PEERS" ]; then
            while IFS= read -r bpub || [ -n "$bpub" ]; do
              bpub=$(printf '%s' "$bpub" | tr -d '\\r')
              [ -n "$bpub" ] || continue
              if grep -Fxq "$bpub" <<< "$LIVE_PEERS"; then
                echo "ERROR: bundled peer ${bpub} still present on live awg0 interface" >&2
                exit 1
              fi
            done < "$PENDING_BUNDLED_FILE"
          fi
          rm -f "$PENDING_BUNDLED_FILE" 2>/dev/null || true
        fi
        echo "DZ_BUNDLED_REMOVED=1"
        """
    }

    /// Reads live AWG, UFW, and Fail2ban state directly from the VPS (used both during Stage 6 and before resumed exports).
    /// Evaluates UFW port-22 exposure read-only across raw rules AND resolved UFW application profiles (fail-closed on read errors).
    public static func buildLiveServerProbeScript(activeSSHPort: Int) -> String {
        """
        set -euo pipefail
        SSH_PORT=\(activeSSHPort)
        \(Self.ufwAuditShellFunctions)
        ADDR=$(awk -F'=' '/^[[:space:]]*Address[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); split($2, a, ","); print a[1]; exit }' /etc/amnezia/amneziawg/awg0.conf 2>/dev/null || echo '')
        PORT=$(awk -F'=' '/^[[:space:]]*ListenPort[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); print $2; exit }' /etc/amnezia/amneziawg/awg0.conf 2>/dev/null || echo '')
        PROTO=$(awk -F'=' '/^export AWG_PROTOCOL=/ { gsub(/["\\047[:space:]]/, "", $2); print $2; exit }' /root/awg/awgsetup_cfg.init 2>/dev/null || echo '')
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
        \(Self.ufwAwkPortMatchers)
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
        """
    }

    private static var ufwAwkPortMatchers: String {
        """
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
              if (s ~ /^Anywhere\\/(tcp|udp)$/) {
                return (substr(s, 10) == proto) ? 1 : 0
              }
              if (s ~ /[[:space:]]/) return 0
              if (s !~ /\\/[^,]+,/ && s ~ /\\/(tcp|udp)$/) {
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
              if (dst ~ /^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+(\\/[0-9]+)?$/) {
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
                if (seg == "Anywhere" || seg ~ /^Anywhere\\/(tcp|udp)$/) {
                  has_22 = 1
                  has_other = 1
                  continue
                }
                seg_proto = ""
                if (seg !~ /\\/[^,]+,/ && seg ~ /\\/(tcp|udp)$/) {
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
        """
    }

    private static var ufwAuditShellFunctions: String {
        """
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
                SSH_SRV_IP=$(printf '%s\\n' "$SSH_CONNECTION" | awk '{print $3}')
                case "$SSH_SRV_IP" in
                  *.*.*.*)
                    local SSH_IFACE=""
                    SSH_IFACE=$(ip -4 -o addr show 2>/dev/null | awk -v ip="$SSH_SRV_IP" '{split($4,a,"/"); if(a[1]==ip) print $2}' || true)
                    DEF_IFACES="${DEF_IFACES} ${SSH_IFACE}"
                    ;;
                esac
              fi
              HOST_IPV4_IFACES=$(printf '%s\\n' "$DEF_IFACES" | tr ' \\t\\n' '\\n' | awk 'NF && !seen[$0]++ { out = (out == "" ? $0 : out " " $0) } END { print out }')
            fi
          fi

          if [ "${DZ_HOST_IPV4_ADDRS+x}" = "x" ]; then
            HOST_IPV4_ADDRS="${DZ_HOST_IPV4_ADDRS}"
          else
            HOST_IPV4_ADDRS=""
            local ALL_ADDRS=""
            if [ -n "${SSH_CONNECTION:-}" ]; then
              local SSH_SRV_IP2=""
              SSH_SRV_IP2=$(printf '%s\\n' "$SSH_CONNECTION" | awk '{print $3}')
              case "$SSH_SRV_IP2" in
                *.*.*.*) ALL_ADDRS="${ALL_ADDRS} ${SSH_SRV_IP2}" ;;
              esac
            fi
            if command -v ip >/dev/null 2>&1; then
              local GLOBAL_ADDRS=""
              GLOBAL_ADDRS=$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}' || true)
              ALL_ADDRS="${ALL_ADDRS} ${GLOBAL_ADDRS}"
            fi
            HOST_IPV4_ADDRS=$(printf '%s\\n' "$ALL_ADDRS" | tr ' \\t\\n' '\\n' | awk 'NF && !seen[$0]++ { out = (out == "" ? $0 : out " " $0) } END { print out }')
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
                  gsub(/\\|/, ";", spec)
                  if (t_proto != "" && t_proto != "any" && spec !~ /\\/(tcp|udp)$/) {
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
                cand = (ip_p != "" && ip_p != "any" && ip_dp !~ /\\/(tcp|udp)$/) ? (ip_dp "/" ip_p) : ip_dp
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
          printf '%s\\n' "$APP_INFO" | awk '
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
          OS_V4_TUPLES=$(parse_ufw_compiled_app_tuples "${DZ_UFW_USER_RULES:-/etc/ufw/user.rules}" | tr '\\n' '@')
          OS_V6_TUPLES=$(parse_ufw_compiled_app_tuples "${DZ_UFW_USER6_RULES:-/etc/ufw/user6.rules}" | tr '\\n' '@')

          UFW_UNIFIED_RULES=$(printf '%s\\n' "$RAW_IN" | awk -v mode="$MODE" -v v4t="$OS_V4_TUPLES" -v v6t="$OS_V6_TUPLES" -v sq="'" '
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
              if (t ~ /^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+(\\/[0-9]+)?$/) return 1
              if (index(t, ":") > 0 && t !~ /^[0-9]+:[0-9]+(\\/(tcp|udp))?$/) return 1
              return 0
            }
            function is_port_spec_literal(s) {
              if (s == "Anywhere" || s == "any" || s ~ /^Anywhere\\/(tcp|udp)$/) return 1
              if (s ~ /^[0-9]+(:[0-9]+)?(\\/(tcp|udp))?(,[0-9]+(:[0-9]+)?(\\/(tcp|udp))?)*$/) return 1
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
                } else if (c == sq || c == "\\"") {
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
            mode == "numbered" && /^\\[[[:space:]]*[0-9]+\\]/ {
              line = $0
              num = line
              sub(/^\\[[[:space:]]*/, "", num)
              sub(/\\].*$/, "", num)
              rest = line
              sub(/^\\[[[:space:]]*[0-9]+\\][[:space:]]*/, "", rest)
              is_v6 = (rest ~ /\\(v6\\)/) ? 1 : 0
              if (match(rest, /[[:space:]]+(ALLOW|LIMIT|DENY|REJECT)[[:space:]]+(IN|OUT|FWD)[[:space:]]*/)) {
                to_part = substr(rest, 1, RSTART - 1)
                act_dir = substr(rest, RSTART, RLENGTH)
                from_part = substr(rest, RSTART + RLENGTH)
              } else {
                next
              }
              gsub(/\\(v6\\)/, "", to_part)
              gsub(/^[[:space:]]+|[[:space:]]+$/, "", to_part)
              gsub(/^[[:space:]]+|[[:space:]]+$/, "", act_dir)
              sub(/[[:space:]]+#.*$/, "", from_part)
              gsub(/^[[:space:]]+|[[:space:]]+$/, "", from_part)
              sub(/[[:space:]]+\\(log(-all)?\\)$/, "", from_part)
              gsub(/\\(v6\\)/, "", from_part)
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
              } else if (from_val ~ /^[0-9]+\\.[0-9]+/ || to_val ~ /^[0-9]+\\.[0-9]+/) {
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

          if awk -F'|' '$3=="in" && $8=="OpenSSH" && $10=="0" { found=1; exit } END { exit(found ? 0 : 1) }' <<< "$UFW_UNIFIED_RULES"; then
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
            UFW_UNIFIED_RULES=$(awk -F'|' -v OFS='|' -v pp="$PROFILE_PORTS" '
              NF >= 11 {
                if ($8 == "OpenSSH" && $10 == "0") $9 = pp
                print
              }
            ' <<< "$UFW_UNIFIED_RULES")
          fi

          local UNVERIFIED_BLOCK_APPS=""
          UNVERIFIED_BLOCK_APPS=$(awk -F'|' '$3=="in" && ($2=="deny" || $2=="reject") && $8!="" && $8!="OpenSSH" && $10=="0" && !seen[$8]++ { print $8 }' <<< "$UFW_UNIFIED_RULES" || true)
          if [ -n "$UNVERIFIED_BLOCK_APPS" ]; then
            while IFS= read -r APP_NAME; do
              [ -n "$APP_NAME" ] || continue
              local APP_PORTS=""
              APP_PORTS=$(extract_ufw_app_info_ports "$APP_NAME" || true)
              if [ -n "$APP_PORTS" ]; then
                UFW_UNIFIED_RULES=$(awk -F'|' -v OFS='|' -v aname="$APP_NAME" -v ap="$APP_PORTS" '
                  NF >= 11 {
                    if ($8 == aname && $10 == "0") $9 = ap
                    print
                  }
                ' <<< "$UFW_UNIFIED_RULES")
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
          CHECK_RES=$(awk -F'|' -v p="$P" -v proto="$PROTO" -v host_ifaces="$HOST_IPV4_IFACES" -v host_ipv4s="$HOST_IPV4_ADDRS" '
        \(Self.ufwAwkPortMatchers)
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
          ' <<< "$UFW_UNIFIED_RULES")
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
          CHECK_RES=$(awk -F'|' -v p="$P" -v proto="$PROTO" -v host_ifaces="$HOST_IPV4_IFACES" -v host_ipv4s="$HOST_IPV4_ADDRS" '
        \(Self.ufwAwkPortMatchers)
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
          ' <<< "$UFW_UNIFIED_RULES")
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
          awk -F'|' -v ssh_p="$SSH_P" -v awg_p="$AWG_P" '
        \(Self.ufwAwkPortMatchers)
            NF >= 11 {
              idx = $1; act = $2; dir = $3; app = $8; ports = $9; verified = ($10 + 0)
              if (dir != "in" || (act != "allow" && act != "limit") || app != "OpenSSH" || verified != 1) next
              if (classify_openssh_allow_ports(ports, ssh_p, awg_p) == "DELETE_SAFE") {
                print idx
              }
            }
          ' <<< "$UFW_UNIFIED_RULES"
        }

        audit_ufw_openssh_port22() {
          local SSH_P="${1:-}"
          local AWG_P="${2:-}"
          awk -F'|' -v ssh_p="$SSH_P" -v awg_p="$AWG_P" '
        \(Self.ufwAwkPortMatchers)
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
          ' <<< "$UFW_UNIFIED_RULES"
        }
        """
    }

    /// Removes leftover port 22 rules and any migrated `previousSSHPort` rules (IPv4 & IPv6) from UFW
    /// when SSH uses a new port and strictly verifies final state.
    public static func buildUFWCleanupScript(activeSSHPort: Int, awgPort: Int, previousSSHPort: Int? = nil) -> String {
        var prevCleanupBlock = ""
        var prevVerifyBlock = ""
        if let prev = previousSSHPort, prev != activeSSHPort, prev != 22 {
            prevCleanupBlock = """

            # Remove stale rule for migrated non-standard previous SSH port (\(prev)/tcp)
            if ! SS_PREV_OUT=$(ss -H -tln 2>/dev/null); then
              echo "ERROR: failed to read listening sockets (ss) before UFW cleanup" >&2
              echo "DZ_SS_READ_FAILED=1" >&2
              exit 1
            fi
            if ! grep -Eq ":\(prev)([[:space:]]|$)" <<< "$SS_PREV_OUT"; then
              if grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(prev)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$CURRENT_UFW"; then
                ufw --force delete limit "\(prev)/tcp" >/dev/null 2>&1 || true
                ufw --force delete allow "\(prev)/tcp" >/dev/null 2>&1 || true
                ufw --force delete limit "\(prev)" >/dev/null 2>&1 || true
                ufw --force delete allow "\(prev)" >/dev/null 2>&1 || true

                while true; do
                  if ! SWEEP_PREV_UFW=$(ufw status numbered); then
                    echo "ERROR: Failed to read numbered UFW rules during cleanup" >&2
                    echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
                    exit 1
                  fi
                  NUM=$(awk '/^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(prev)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\\[[[:space:]]*/, ""); sub(/\\].*$/, ""); n=$0+0; if (n > max) max=n } END { if (max > 0) print max }' <<< "$SWEEP_PREV_UFW")
                  [ -n "$NUM" ] || break
                  ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
                done
                UFW_CHANGED=1
              fi
            fi
            """

            prevVerifyBlock = """

            if ! SS_PREV_VER_OUT=$(ss -H -tln 2>/dev/null); then
              echo "ERROR: failed to read listening sockets (ss) during UFW verification" >&2
              echo "DZ_SS_READ_FAILED=1" >&2
              exit 1
            fi
            if ! grep -Eq ":\(prev)([[:space:]]|$)" <<< "$SS_PREV_VER_OUT"; then
              if grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(prev)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$STATUS_OUT"; then
                echo "ERROR: stale previous SSH port \(prev)/tcp rule remains in UFW" >&2
                exit 1
              fi
              echo "DZ_UFW_PREV_PORT_REMOVED=1"
            fi
            """
        }

        return """
        set -euo pipefail
        SSH_PORT=\(activeSSHPort)
        AWG_PORT=\(awgPort)

        if ! command -v ufw >/dev/null 2>&1; then
          echo "ERROR: ufw is not installed" >&2
          exit 1
        fi

        \(Self.ufwAuditShellFunctions)

        if ! UFW_STATUS_RAW=$(ufw status 2>&1); then
          echo "ERROR: Failed to read UFW status: ${UFW_STATUS_RAW}" >&2
          echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
          exit 1
        fi

        UFW_CHANGED=0
        WAS_UFW_ACTIVE=0
        if grep -qi "Status: active" <<< "$UFW_STATUS_RAW"; then
          WAS_UFW_ACTIVE=1
          if ! CURRENT_UFW=$(ufw status numbered); then
            echo "ERROR: Failed to read numbered UFW rules" >&2
            echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
            exit 1
          fi

          # Fail closed before calling ufw allow/limit (which would silently overwrite a conflicting DENY rule)
          load_ufw_unified_rules numbered "$CURRENT_UFW" || exit 1
          check_ufw_unified_policy "${SSH_PORT}" "tcp" 0 || exit 1
          SSH_ALREADY_ALLOWED="$UFW_PORT_ALREADY_ALLOWED"
          check_ufw_unified_policy "${AWG_PORT}" "udp" 0 || exit 1
          AWG_ALREADY_ALLOWED="$UFW_PORT_ALREADY_ALLOWED"

          # Ensure desired SSH and AWG ports are allowed before pruning, without calling allow/limit if already covered or exact-blocked
          if [ "$SSH_ALREADY_ALLOWED" -ne 1 ]; then
            check_ufw_unified_no_exact_deny "${SSH_PORT}" "tcp" || exit 1
            ufw limit "${SSH_PORT}/tcp" comment "SSH Rate Limit"
            UFW_CHANGED=1
          fi
          if [ "$AWG_ALREADY_ALLOWED" -ne 1 ]; then
            check_ufw_unified_no_exact_deny "${AWG_PORT}" "udp" || exit 1
            ufw allow "${AWG_PORT}/udp" comment "AmneziaWG VPN"
            UFW_CHANGED=1
          fi
        else
          if ! ADDED_UFW=$(ufw show added); then
            echo "ERROR: Failed to read saved UFW rules" >&2
            echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
            exit 1
          fi
          load_ufw_unified_rules added "$ADDED_UFW" || exit 1
          check_ufw_unified_policy "${SSH_PORT}" "tcp" 0 || exit 1
          SSH_ALREADY_ALLOWED="$UFW_PORT_ALREADY_ALLOWED"
          check_ufw_unified_policy "${AWG_PORT}" "udp" 0 || exit 1
          AWG_ALREADY_ALLOWED="$UFW_PORT_ALREADY_ALLOWED"

          if [ "$SSH_ALREADY_ALLOWED" -ne 1 ]; then
            check_ufw_unified_no_exact_deny "${SSH_PORT}" "tcp" || exit 1
            ufw limit "${SSH_PORT}/tcp" comment "SSH Rate Limit"
          fi
          if [ "$AWG_ALREADY_ALLOWED" -ne 1 ]; then
            check_ufw_unified_no_exact_deny "${AWG_PORT}" "udp" || exit 1
            ufw allow "${AWG_PORT}/udp" comment "AmneziaWG VPN"
          fi
          ufw --force enable
          if ! CURRENT_UFW=$(ufw status numbered); then
            echo "ERROR: Failed to read numbered UFW rules after enable" >&2
            echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
            exit 1
          fi
        fi

        # Remove explicit port 22 rules and only those OpenSSH rules proven to carry only port 22 / already-covered ports
        if [ "$SSH_PORT" -ne 22 ]; then
          if grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+22(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$CURRENT_UFW"; then
            ufw --force delete allow 22/tcp >/dev/null 2>&1 || true
            ufw --force delete limit 22/tcp >/dev/null 2>&1 || true
            ufw --force delete allow 22 >/dev/null 2>&1 || true
            ufw --force delete limit 22 >/dev/null 2>&1 || true

            # Sweep any remaining numbered rules targeting port 22 (reverse order keeps indices stable)
            while true; do
              if ! SWEEP_P22_UFW=$(ufw status numbered); then
                echo "ERROR: Failed to read numbered UFW rules during cleanup" >&2
                echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
                exit 1
              fi
              NUM=$(awk '/^\\[[[:space:]]*[0-9]+\\][[:space:]]+22(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\\[[[:space:]]*/, ""); sub(/\\].*$/, ""); n=$0+0; if (n > max) max=n } END { if (max > 0) print max }' <<< "$SWEEP_P22_UFW")
              [ -n "$NUM" ] || break
              ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
            done
            UFW_CHANGED=1
          fi
          if ! CUR_STAGE5_UFW=$(ufw status numbered); then
            echo "ERROR: Failed to read numbered UFW rules before OpenSSH cleanup" >&2
            echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
            exit 1
          fi
          load_ufw_unified_rules numbered "$CUR_STAGE5_UFW" || exit 1
          DEL_STAGE5_OS=$(list_deletable_openssh_rule_numbers "${SSH_PORT}" "${AWG_PORT}" | sort -rn || true)
          if [ -n "$DEL_STAGE5_OS" ]; then
            for NUM in $DEL_STAGE5_OS; do
              ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
            done
            UFW_CHANGED=1
          fi
        fi
        \(prevCleanupBlock)
        if [ "$WAS_UFW_ACTIVE" -eq 0 ]; then
          if [ "$UFW_CHANGED" -eq 1 ]; then
            ufw reload
          fi
        elif ! UFW_POST_ST=$(ufw status 2>/dev/null) || ! grep -qi "Status: active" <<< "$UFW_POST_ST"; then
          ufw --force enable
          UFW_CHANGED=1
        elif [ "$UFW_CHANGED" -eq 1 ]; then
          ufw reload
        fi

        if ! STATUS_OUT=$(ufw status numbered); then
          echo "ERROR: Failed to read final UFW rules" >&2
          echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
          exit 1
        fi
        printf '%s\\n' "$STATUS_OUT"

        UFW_FIN_ST=$(ufw status 2>/dev/null || true)
        grep -qi "Status: active" <<< "$UFW_FIN_ST" || { echo "ERROR: UFW is not active" >&2; exit 1; }

        load_ufw_unified_rules numbered "$STATUS_OUT" || exit 1
        check_ufw_unified_policy "${SSH_PORT}" "tcp" 1 || exit 1
        check_ufw_unified_policy "${AWG_PORT}" "udp" 1 || exit 1

        if [ "$SSH_PORT" -ne 22 ]; then
          if grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+22(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)' <<< "$STATUS_OUT"; then
            echo "ERROR: stale port 22 rule remains in UFW" >&2
            exit 1
          fi
          OS_STAGE5_AUDIT=$(audit_ufw_openssh_port22 "${SSH_PORT}" "${AWG_PORT}")
          case "$OS_STAGE5_AUDIT" in
            STALE_DELETABLE)
              echo "ERROR: stale port 22 rule remains in UFW" >&2
              exit 1
              ;;
            UNCONFIRMED)
              echo "WARNING: OpenSSH rule remains in UFW and compiled user.rules ports could not be verified as free of port 22" >&2
              echo "DZ_UFW_PORT22_REMOVED=0"
              ;;
            CONFIRMED)
              echo "DZ_UFW_PORT22_REMOVED=1"
              ;;
          esac
        else
          echo "DZ_UFW_PORT22_REMOVED=0"
        fi
        \(prevVerifyBlock)
        echo "DZ_UFW_CLEANED=1"
        """
    }

    /// Formats the complete Fail2ban exclusion list (normalized AWG subnet + caller IPv4 + any extra ignore IPs)
    /// for UI summary and `server-access.txt`.
    public static func formatFail2banExclusions(
        awgSubnetCIDR: String,
        clientIPv4: String,
        extraIgnoreIPs: String = ""
    ) -> String {
        func sanitizeINIToken(_ raw: String) -> String {
            let cleaned = raw.unicodeScalars.filter { scalar in
                scalar.isASCII && (scalar.value >= 0x21 && scalar.value <= 0x7E) && scalar != "[" && scalar != "]" && scalar != "=" && scalar != "#" && scalar != ";"
            }
            return String(String.UnicodeScalarView(cleaned))
        }

        var entries: [String] = []
        let normSubnet = sanitizeINIToken(normalizeToNetworkCIDR(awgSubnetCIDR))
        if !normSubnet.isEmpty && !entries.contains(normSubnet) {
            entries.append(normSubnet)
        }
        let cleanClientIP = sanitizeINIToken(clientIPv4)
        if !cleanClientIP.isEmpty && !entries.contains(cleanClientIP) {
            entries.append(cleanClientIP)
        }
        let extras = extraIgnoreIPs
            .split(whereSeparator: { $0 == "," || $0.isWhitespace })
            .map { sanitizeINIToken(String($0)) }
            .filter { !$0.isEmpty }
        for item in extras where !entries.contains(item) {
            entries.append(item)
        }
        return entries.joined(separator: ", ")
    }

    /// Renders `/etc/fail2ban/jail.local` matching START.md specifications.
    public static func buildFail2banJailLocal(
        sshPort: Int,
        awgSubnetCIDR: String,
        clientIPv4: String,
        banTime: String = "1y",
        findTime: String = "2h",
        maxRetry: Int = 2,
        extraIgnoreIPs: String = ""
    ) -> String {
        func sanitizeINIToken(_ raw: String, fallback: String) -> String {
            let cleaned = raw.unicodeScalars.filter { scalar in
                scalar.isASCII && (scalar.value >= 0x21 && scalar.value <= 0x7E) && scalar != "[" && scalar != "]" && scalar != "=" && scalar != "#" && scalar != ";"
            }
            let str = String(String.UnicodeScalarView(cleaned))
            return str.isEmpty ? fallback : str
        }

        var ignoreEntries: [String] = ["127.0.0.1/8", "::1"]
        let normSubnet = sanitizeINIToken(normalizeToNetworkCIDR(awgSubnetCIDR), fallback: "")
        if !normSubnet.isEmpty && !ignoreEntries.contains(normSubnet) {
            ignoreEntries.append(normSubnet)
        }
        let cleanClientIP = sanitizeINIToken(clientIPv4, fallback: "")
        if !cleanClientIP.isEmpty && !ignoreEntries.contains(cleanClientIP) {
            ignoreEntries.append(cleanClientIP)
        }
        let extras = extraIgnoreIPs
            .split(whereSeparator: { $0 == "," || $0.isWhitespace })
            .map { sanitizeINIToken(String($0), fallback: "") }
            .filter { !$0.isEmpty }
        for item in extras where !ignoreEntries.contains(item) {
            ignoreEntries.append(item)
        }

        let ignoreLine = ignoreEntries.joined(separator: " ")
        let safeBanTime = sanitizeINIToken(banTime, fallback: "1y")
        let safeFindTime = sanitizeINIToken(findTime, fallback: "2h")
        let safeRetries = max(1, maxRetry)

        return """
        # Generated by DeployZap
        [DEFAULT]
        ignoreip = \(ignoreLine)
        banaction = ufw
        banaction_allports = ufw
        bantime = \(safeBanTime)
        findtime = \(safeFindTime)
        maxretry = \(safeRetries)

        [sshd]
        enabled = true
        port = \(sshPort)
        backend = systemd
        banaction = ufw
        bantime = \(safeBanTime)
        findtime = \(safeFindTime)
        maxretry = \(safeRetries)
        ignoreip = \(ignoreLine)
        """
    }

    /// Writes `/etc/fail2ban/jail.local`, removes conflicting base-installer `jail.d/amneziawg.conf`, restarts & verifies Fail2ban.
    public static func buildFail2banApplyScript(jailLocalContent: String) -> String {
        let delimiter = "DEPLOYZAP_JAIL_LOCAL_EOF"
        return """
        set -euo pipefail
        \(aptPatchCheckShellFunctions)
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

        cat > /etc/fail2ban/jail.local <<'\(delimiter)'
        \(jailLocalContent)
        \(delimiter)
        chmod 644 /etc/fail2ban/jail.local

        systemctl enable fail2ban >/dev/null 2>&1 || true
        systemctl restart fail2ban
        sleep 1
        fail2ban-client status sshd
        echo "DZ_F2B_MAXRETRY=$(fail2ban-client get sshd maxretry 2>/dev/null || echo unknown)"
        echo "DZ_F2B_BANTIME=$(fail2ban-client get sshd bantime 2>/dev/null || echo unknown)"
        echo "DZ_F2B_FINDTIME=$(fail2ban-client get sshd findtime 2>/dev/null || echo unknown)"
        echo "DZ_F2B_ACTIVE=1"
        """
    }

    public enum CompletedInstallProbeResult: Equatable, Sendable {
        case complete
        case notInstalled
        case inconsistent
    }

    public static func buildCompletedInstallProbeScript() -> String {
        """
        set -euo pipefail
        printf 'DZ_INSTALL_MANAGE=%s\n' "$([ -f /root/awg/manage_amneziawg.sh ] && echo 1 || echo 0)"
        printf 'DZ_INSTALL_CONF=%s\n' "$([ -s /etc/amnezia/amneziawg/awg0.conf ] && echo 1 || echo 0)"
        printf 'DZ_INSTALL_SVC=%s\n' "$(systemctl is-active --quiet awg-quick@awg0 2>/dev/null && echo 1 || echo 0)"
        printf 'DZ_INSTALL_IFACE=%s\n' "$(ip link show awg0 >/dev/null 2>&1 && echo 1 || echo 0)"
        """
    }

    public static func parseCompletedInstallProbeOutput(_ stdout: String) -> CompletedInstallProbeResult? {
        var manage: Bool?
        var conf: Bool?
        var svc: Bool?
        var iface: Bool?
        for rawLine in stdout.split(whereSeparator: \.isNewline) {
            let line = String(rawLine).trimmingCharacters(in: .whitespacesAndNewlines)
            if line == "DZ_INSTALL_MANAGE=1" { manage = true }
            else if line == "DZ_INSTALL_MANAGE=0" { manage = false }
            else if line == "DZ_INSTALL_CONF=1" { conf = true }
            else if line == "DZ_INSTALL_CONF=0" { conf = false }
            else if line == "DZ_INSTALL_SVC=1" { svc = true }
            else if line == "DZ_INSTALL_SVC=0" { svc = false }
            else if line == "DZ_INSTALL_IFACE=1" { iface = true }
            else if line == "DZ_INSTALL_IFACE=0" { iface = false }
        }
        guard let m = manage, let c = conf, let s = svc, let i = iface else {
            return nil
        }
        if m && c && s && i {
            return .complete
        }
        if !m && !c && !s && !i {
            return .notInstalled
        }
        return .inconsistent
    }
}
