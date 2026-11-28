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

    /// Creates all requested client profiles and streams their exported artifacts (`conf`, `png`, `vpnuri`, `vpnuri.png`)
    /// in a single SSH connection so post-UFW runs stay well below `ufw limit`'s 6-connections/30s threshold.
    public static func buildAddAndFetchClientsScript(clientNames: [String], disablePSK: Bool) -> String {
        let quotedNames = clientNames.map(shellQuote).joined(separator: " ")
        let pskFlag = disablePSK ? "--no-psk" : "--psk"
        return """
        set -euo pipefail
        bash /root/awg/manage_amneziawg.sh add \(quotedNames) \(pskFlag) --no-color --json
        echo '===DZ_BUNDLE_START==='
        for name in \(quotedNames); do
          for ext in conf png vpnuri vpnuri.png; do
            f="/root/awg/${name}.${ext}"
            if [ -f "$f" ]; then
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

        public init(hasConf: Bool, isServerPeer: Bool, hasPSK: Bool) {
            self.hasConf = hasConf
            self.isServerPeer = isServerPeer
            self.hasPSK = hasPSK
        }
    }

    /// Read-only verification script used after an ambiguous SSH drop (exit 255) during client creation.
    /// Checks each client's `.conf`, matching peer presence in `awg0.conf`, and `PresharedKey` status before streaming existing files.
    public static func buildVerifyAndFetchClientsScript(clientNames: [String]) -> String {
        let quotedNames = clientNames.map(shellQuote).joined(separator: " ")
        return """
        set -euo pipefail
        SERVER_CONF="/etc/amnezia/amneziawg/awg0.conf"
        for name in \(quotedNames); do
          CONF_FILE="/root/awg/${name}.conf"
          HAS_CONF=0
          IS_PEER=0
          HAS_PSK=0
          if [ -s "$CONF_FILE" ]; then
            HAS_CONF=1
            if grep -Eq '^[[:space:]]*PresharedKey[[:space:]]*=[[:space:]]*[^[:space:]]+' "$CONF_FILE"; then
              HAS_PSK=1
            fi
            if [ -f "$SERVER_CONF" ]; then
              PRIV=$(awk '/^[[:space:]]*PrivateKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); print v; exit}' "$CONF_FILE" 2>/dev/null || true)
              PUB=""
              if [ -n "$PRIV" ] && command -v awg >/dev/null 2>&1; then
                PUB=$(printf '%s\\n' "$PRIV" | awg pubkey 2>/dev/null || true)
              elif [ -n "$PRIV" ] && command -v wg >/dev/null 2>&1; then
                PUB=$(printf '%s\\n' "$PRIV" | wg pubkey 2>/dev/null || true)
              fi
              if [ -n "$PUB" ] && awk -v pub="$PUB" '/^[[:space:]]*PublicKey[[:space:]]*=/{v=$0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); if (v == pub) { found=1; exit 0 }} END { exit(found ? 0 : 1) }' "$SERVER_CONF"; then
                IS_PEER=1
              fi
            fi
          fi
          printf 'DZ_CLIENT_STATUS:%s:CONF=%s:PEER=%s:PSK=%s\\n' "$name" "$HAS_CONF" "$IS_PEER" "$HAS_PSK"
        done
        echo '===DZ_BUNDLE_START==='
        for name in \(quotedNames); do
          for ext in conf png vpnuri vpnuri.png; do
            f="/root/awg/${name}.${ext}"
            if [ -f "$f" ]; then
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
            for token in parts.dropFirst(2) {
                if token == "CONF=1" { hasConf = true }
                else if token == "PEER=1" { isPeer = true }
                else if token == "PSK=1" { hasPSK = true }
            }
            statuses[name] = RemoteClientStatus(hasConf: hasConf, isServerPeer: isPeer, hasPSK: hasPSK)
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
        let isRoot = (values["DZ_UID"] ?? "0") == "0"
        let existing = parseExistingInstallation(values)
        return ServerInspection(
            osID: values["DZ_OS_ID"] ?? "unknown",
            osVersion: values["DZ_OS_VERSION"] ?? "unknown",
            osPrettyName: values["DZ_OS_PRETTY"] ?? "Linux",
            kernel: values["DZ_KERNEL"] ?? "unknown",
            arch: values["DZ_ARCH"] ?? "unknown",
            clientPublicIPv4: ipv4,
            isRootUser: isRoot,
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
        curl --retry 4 --retry-delay 3 --retry-connrefused --connect-timeout 20 --max-time 120 -fLs -o "$PENDING" \(shellQuote(installerURL))
        curl --retry 4 --retry-delay 3 --retry-connrefused --connect-timeout 20 --max-time 120 -fLs -o "$SIG" \(shellQuote(minisigURL))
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

    /// Runs official `bivlked/amneziawg-installer --uninstall --yes` after creating and verifying
    /// a mandatory DeployZap backup archive (since upstream `--uninstall` only warns on tar errors).
    public static func buildBivlkedUninstallScript() -> String {
        """
        set -euo pipefail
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

        if [ "${#REQ_FILES[@]}" -gt 0 ] || find "$BACKUP_STAGE" -type f 2>/dev/null | grep -q .; then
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
            if ! printf '%s\\n' "$NORM_LISTING" | grep -Fxq "$rel"; then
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
        echo "DZ_CLEANUP_OK=1"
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
                "    if printf '%s\\n' \"$err_out\" | grep -qiE '(Could not find the file|No such container:path|lstat .*no such file or directory)' && [ ! -e \"$dst\" ]; then",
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
            "if [ \"${#REQ_FILES[@]}\" -gt 0 ] || find \"$BACKUP_STAGE\" -type f 2>/dev/null | grep -q .; then",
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
            "    if ! printf '%s\\n' \"$NORM_LISTING\" | grep -Fxq \"$rel\"; then",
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
            "echo 'DZ_CLEANUP_OK=1'"
        ])

        return lines.joined(separator: "\n")
    }

    /// Configures resilient APT defaults (`/etc/apt/apt.conf.d/99-deployzap-resilience.conf`) so every
    /// subsequent `apt` / `apt-get` call (including inside `install_amneziawg.sh`) handles transient
    /// Ubuntu/Launchpad 503 bursts, HTTP/1.1 pipelining stalls, slow mirrors, and first-boot dpkg locks.
    /// Optionally repairs interrupted dpkg state, refreshes APT package lists (`apt-get update`) with retries,
    /// and cleans orphaned dependency packages (`apt-get autoremove -y -qq`).
    public static func buildAptPrepareScript(
        forceIPv4: Bool,
        refreshLists: Bool,
        temporaryIPv4Fallback: Bool = false,
        autoremoveOrphans: Bool = false,
        prewarmAmneziaPackages: Bool = false
    ) -> String {
        var lines: [String] = [
            "set -euo pipefail",
            "export DEBIAN_FRONTEND=noninteractive",
            "mkdir -p /etc/apt/apt.conf.d",
            "cat > /etc/apt/apt.conf.d/99-deployzap-resilience.conf <<'DZ_APT_EOF'",
            "Acquire::Retries \"5\";",
            "Acquire::http::Timeout \"60\";",
            "Acquire::https::Timeout \"60\";",
            "Acquire::http::Pipeline-Depth \"0\";",
            "Acquire::https::Pipeline-Depth \"0\";",
            "DPkg::Lock::Timeout \"300\";",
            "DZ_APT_EOF"
        ]

        if forceIPv4 {
            lines.append(contentsOf: [
                "if ip -4 route show default 2>/dev/null | grep -q .; then",
                "  printf 'Acquire::ForceIPv4 \"true\";\\n' >> /etc/apt/apt.conf.d/99-deployzap-resilience.conf",
                "fi"
            ])
        }

        if temporaryIPv4Fallback {
            lines.append(contentsOf: [
                "if ip -4 route show default 2>/dev/null | grep -q .; then",
                "  printf 'Acquire::ForceIPv4 \"true\";\\n' > /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf",
                "fi"
            ])
        }

        if refreshLists || autoremoveOrphans {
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
                "  if [ \"$attempt\" -ge 2 ] && ip -4 route show default 2>/dev/null | grep -q .; then",
                "    if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::ForceIPv4=true update --error-on=any; then",
                "      APT_OK=1",
                "      break",
                "    fi",
                "  else",
                "    if apt-get -o DPkg::Lock::Timeout=300 update --error-on=any; then",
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
                "    if apt-get -o DPkg::Lock::Timeout=300 install -y -d --fix-missing $PREWARM_PKGS; then",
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

        if autoremoveOrphans {
            lines.append("DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 autoremove -y -qq >/dev/null 2>&1 || true")
        }

        lines.append("echo 'DZ_APT_READY=1'")
        return lines.joined(separator: "\n")
    }

    /// Removes temporary IPv4-only APT fallback drop-in after an IPv6-enabled host recovers from a PPA IPv6 outage.
    public static func buildAptCleanupTemporaryFallbackScript() -> String {
        "rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf 2>/dev/null || true"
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

    /// Detects exact, unambiguous `reboot` command failure strings (such as `v6.3.8` "Команда reboot не удалась.")
    /// that must abort immediately even if SSH transport drops alongside them.
    public static func containsExactRebootCommandFailure(_ output: String) -> Bool {
        let lower = output.lowercased()
        let exactMarkers = [
            "команда reboot не удалась",
            "команда reboot не найдена",
            "не удалось выполнить перезагрузку",
            "не удалось перезагрузить",
            "ошибка перезагрузки",
            "reboot command failed",
            "failed to reboot",
            "failed to execute reboot",
            "reboot: command not found",
            "reboot: operation not permitted",
            "reboot: must be superuser",
            "error: reboot failed"
        ]
        return exactMarkers.contains(where: { lower.contains($0) })
    }

    /// Detects explicit `reboot` command failures as well as broader non-systemd/manual reboot fallback messages
    /// when SSH remained connected cleanly without a normal reboot transport drop.
    public static func containsExplicitRebootFailure(_ output: String) -> Bool {
        if containsExactRebootCommandFailure(output) {
            return true
        }
        let lower = output.lowercased()
        let broaderMarkers = [
            "перезагрузите сервер вручную",
            "перезагрузите систему вручную",
            "выполните перезагрузку вручную",
            "failed to connect to bus",
            "failed to talk to init daemon",
            "system has not been booted with systemd",
            "reboot manually",
            "please reboot the server manually"
        ]
        return broaderMarkers.contains(where: { lower.contains($0) })
    }

    /// Detects whether an APT repository fetch error occurred over an IPv6 endpoint (e.g. `[IP: 2620:2d:4000:1009::15f 443]`).
    public static func containsIPv6RepositoryError(_ output: String) -> Bool {
        output.range(
            of: #"\[IP:\s*[0-9a-fA-F:]*:[0-9a-fA-F:]+\s+[0-9]+\]"#,
            options: [.regularExpression, .caseInsensitive]
        ) != nil
    }

    /// Phase 1 of safe two-phase SSH port migration: opens BOTH `oldPort` and `newPort`
    /// so the Mac client can verify end-to-end reachability (including cloud provider firewalls)
    /// before closing `oldPort`.
    public static func buildSSHPortDualListenScript(oldPort: Int, newPort: Int) -> String {
        """
        set -euo pipefail
        OLD_PORT=\(oldPort)
        NEW_PORT=\(newPort)

        # 0. Fail fast BEFORE modifying any SSH or systemd config if newPort is already bound
        if ss -H -tln 2>/dev/null | grep -Eq ":${NEW_PORT}([[:space:]]|$)"; then
          echo "ERROR: Port ${NEW_PORT} is already in use" >&2
          echo "DZ_SSH_PORT_IN_USE=${NEW_PORT}" >&2
          exit 1
        fi

        # Capture activation mode before any edits so rollback uses the exact original mode
        USE_SSH_SOCKET=0
        if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket); then
          USE_SSH_SOCKET=1
        fi

        # Snapshot existing SSH / ssh.socket configs so any failure restores the working oldPort state immediately
        SNAP_DIR=$(mktemp -d /tmp/dz-ssh-snap.XXXXXX)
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
        UFW_ADDED=0
        ROLLBACK_STARTED=0

        rollback_dual_listen() {
          if [ "${ROLLBACK_STARTED:-0}" -eq 1 ]; then
            return 0
          fi
          ROLLBACK_STARTED=1
          trap - ERR
          set +e
          RB_OK=1
          RB_REASON=""

          if [ "$HAD_SSHD_CONFIG" -eq 1 ] && [ -f "$SNAP_DIR/sshd_config" ]; then
            cp -a "$SNAP_DIR/sshd_config" /etc/ssh/sshd_config || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore sshd_config failed"; }
          fi
          for f in "$SNAP_DIR"/sshd_config.d/*.conf; do
            [ -e "$f" ] || continue
            cp -a "$f" "/etc/ssh/sshd_config.d/$(basename "$f")" || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore sshd_config.d failed"; }
          done
          if [ "$HAD_DZ_PORT_CONF" -eq 0 ]; then
            rm -f /etc/ssh/sshd_config.d/99-deployzap-port.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }remove 99-deployzap-port.conf failed"; }
          fi
          if [ "$HAD_SOCKET_OVERRIDE" -eq 1 ] && [ -f "$SNAP_DIR/override.conf" ]; then
            mkdir -p /etc/systemd/system/ssh.socket.d && cp -a "$SNAP_DIR/override.conf" /etc/systemd/system/ssh.socket.d/override.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }restore override.conf failed"; }
          else
            rm -f /etc/systemd/system/ssh.socket.d/override.conf || { RB_OK=0; RB_REASON="${RB_REASON:+$RB_REASON; }remove override.conf failed"; }
          fi

          if [ "$UFW_ADDED" -eq 1 ] && command -v ufw >/dev/null 2>&1; then
            ufw --force delete limit "${NEW_PORT}/tcp" >/dev/null 2>&1 || true
          fi

          if ! sshd -t >/dev/null 2>&1; then
            RB_OK=0
            RB_REASON="${RB_REASON:+$RB_REASON; }sshd -t failed after restore"
          fi

          if [ "$USE_SSH_SOCKET" -eq 1 ]; then
            if ! systemctl daemon-reload >/dev/null 2>&1; then
              RB_OK=0
              RB_REASON="${RB_REASON:+$RB_REASON; }systemctl daemon-reload failed"
            fi
            if ! systemctl restart ssh.socket >/dev/null 2>&1; then
              RB_OK=0
              RB_REASON="${RB_REASON:+$RB_REASON; }systemctl restart ssh.socket failed"
            fi
            systemctl restart ssh.service >/dev/null 2>&1 || true
          else
            if ! (systemctl restart ssh.service >/dev/null 2>&1 || systemctl restart sshd.service >/dev/null 2>&1 || service ssh restart >/dev/null 2>&1); then
              RB_OK=0
              RB_REASON="${RB_REASON:+$RB_REASON; }ssh service restart failed"
            fi
          fi

          sleep 1
          if ! ss -H -tln 2>/dev/null | grep -Eq ":${OLD_PORT}([[:space:]]|$)"; then
            RB_OK=0
            RB_REASON="${RB_REASON:+$RB_REASON; }old port ${OLD_PORT} not listening after rollback"
          fi

          if [ "$RB_OK" -eq 1 ]; then
            rm -rf "$SNAP_DIR"
            echo "DZ_SSH_DUAL_ROLLED_BACK=${OLD_PORT}" >&2
            return 0
          else
            echo "ERROR: SSH dual-listen rollback failed (${RB_REASON}); snapshot preserved at ${SNAP_DIR}" >&2
            echo "DZ_SSH_ROLLBACK_FAILED=${SNAP_DIR}" >&2
            return 1
          fi
        }
        trap 'rollback_dual_listen || true; exit 1' ERR

        \(Self.ufwAuditShellFunctions)

        # Ensure new port is not blocked by an existing UFW policy and allow it before dual-listen
        if command -v ufw >/dev/null 2>&1; then
          if ! UFW_STATUS_RAW=$(ufw status 2>&1); then
            echo "ERROR: Failed to read UFW status: ${UFW_STATUS_RAW}" >&2
            echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
            echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
            trap - ERR
            rm -rf "$SNAP_DIR" 2>/dev/null || true
            exit 1
          fi
          if printf '%s\\n' "$UFW_STATUS_RAW" | grep -qi "Status: active"; then
            if ! CURRENT_UFW=$(ufw status numbered); then
              echo "ERROR: Failed to read numbered UFW rules" >&2
              echo "DZ_UFW_STATUS_READ_FAILED=1" >&2
              echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
              trap - ERR
              rm -rf "$SNAP_DIR" 2>/dev/null || true
              exit 1
            fi
            if ! load_ufw_unified_rules numbered "$CURRENT_UFW" || ! check_ufw_unified_policy "${NEW_PORT}" "tcp" 0; then
              echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
              trap - ERR
              rm -rf "$SNAP_DIR" 2>/dev/null || true
              exit 1
            fi
            if [ "$UFW_PORT_ALREADY_ALLOWED" -ne 1 ]; then
              if ! check_ufw_unified_no_exact_deny "${NEW_PORT}" "tcp"; then
                echo "DZ_SSH_PRECHECK_ABORTED=1" >&2
                trap - ERR
                rm -rf "$SNAP_DIR" 2>/dev/null || true
                exit 1
              fi
              UFW_ADDED=1
              ufw limit "${NEW_PORT}/tcp" comment "SSH Rate Limit"
            fi
          fi
        fi

        # 1. Configure sshd to listen on BOTH oldPort and newPort temporarily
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
        printf 'Port %s\\nPort %s\\n' "$OLD_PORT" "$NEW_PORT" > /etc/ssh/sshd_config.d/99-deployzap-port.conf

        sshd -t

        # 2. Ubuntu 24.04 / 26.04 uses systemd ssh.socket activation by default
        if [ "$USE_SSH_SOCKET" -eq 1 ]; then
          mkdir -p /etc/systemd/system/ssh.socket.d
          cat > /etc/systemd/system/ssh.socket.d/override.conf <<EOF
        [Socket]
        ListenStream=
        ListenStream=0.0.0.0:${OLD_PORT}
        ListenStream=[::]:${OLD_PORT}
        ListenStream=0.0.0.0:${NEW_PORT}
        ListenStream=[::]:${NEW_PORT}
        EOF
          systemctl daemon-reload
          systemctl restart ssh.socket
          systemctl restart ssh.service || true
        else
          systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service 2>/dev/null || service ssh restart
        fi

        sleep 1
        if ! ss -H -tln 2>/dev/null | grep -Eq ":${OLD_PORT}([[:space:]]|$)"; then
          echo "ERROR: sshd lost old port ${OLD_PORT}" >&2
          rollback_dual_listen || true
          exit 1
        fi
        if ! ss -H -tln 2>/dev/null | grep -Eq ":${NEW_PORT}([[:space:]]|$)"; then
          echo "ERROR: sshd is not listening on port ${NEW_PORT}" >&2
          rollback_dual_listen || true
          exit 1
        fi
        trap - ERR
        rm -rf "$SNAP_DIR"
        echo "DZ_SSH_DUAL_LISTENING=${OLD_PORT},${NEW_PORT}"
        """
    }

    /// Probes whether the VPS SSH daemon is still dual-listening on `oldPort` (e.g., if interrupted
    /// between `buildSSHPortDualListenScript` and `buildSSHPortFinalizeScript`).
    public static func buildSSHPortDualListenProbeScript(oldPort: Int) -> String {
        """
        echo DZ_OK
        OLD_OPEN=0
        if ss -H -tln 2>/dev/null | grep -Eq ':\(oldPort)([[:space:]]|$)'; then OLD_OPEN=1; fi
        if [ -f /etc/ssh/sshd_config.d/99-deployzap-port.conf ] && grep -Eq '^[[:space:]]*Port[[:space:]]+\(oldPort)([[:space:]]|$)' /etc/ssh/sshd_config.d/99-deployzap-port.conf; then OLD_OPEN=1; fi
        if [ -f /etc/systemd/system/ssh.socket.d/override.conf ] && grep -Eq 'ListenStream=.*:\(oldPort)([[:space:]]|$)' /etc/systemd/system/ssh.socket.d/override.conf; then OLD_OPEN=1; fi
        echo "DZ_OLD_SSH_PORT_OPEN=${OLD_OPEN}"
        """
    }

    /// Phase 2 of safe two-phase SSH port migration (called AFTER Mac authenticates on `newPort`):
    /// closes the old port so SSH listens exclusively on `newPort`, and prunes the old port's UFW rule if provided.
    public static func buildSSHPortFinalizeScript(newPort: Int, oldPort: Int? = nil) -> String {
        var script = """
        set -euo pipefail
        NEW_PORT=\(newPort)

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
        printf 'Port %s\\n' "$NEW_PORT" > /etc/ssh/sshd_config.d/99-deployzap-port.conf

        sshd -t

        if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket); then
          mkdir -p /etc/systemd/system/ssh.socket.d
          cat > /etc/systemd/system/ssh.socket.d/override.conf <<EOF
        [Socket]
        ListenStream=
        ListenStream=0.0.0.0:${NEW_PORT}
        ListenStream=[::]:${NEW_PORT}
        EOF
          systemctl daemon-reload
          systemctl restart ssh.socket
          systemctl restart ssh.service || true
        else
          systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service 2>/dev/null || service ssh restart
        fi

        sleep 1
        ss -H -tln | grep -q ":${NEW_PORT} " || { echo "ERROR: sshd is not listening on port ${NEW_PORT}" >&2; exit 1; }
        """

        if let oldPort, oldPort != newPort {
            script += """

            OLD_PORT=\(oldPort)
            if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi "Status: active"; then
              if ! ss -H -tln 2>/dev/null | grep -Eq ":${OLD_PORT}([[:space:]]|$)"; then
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
                  NUM=$(ufw status numbered | awk '/^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(oldPort)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\\[[[:space:]]*/, ""); sub(/\\].*$/, ""); print }' | sort -rn | head -n1 || true)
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
                if printf '%s\\n' "$FINAL_UFW" | grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(oldPort)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)'; then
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
              fi
            fi
            """
        }

        script += """

        echo "DZ_SSH_PORT_CHANGED=${NEW_PORT}"
        """
        return script
    }

    /// Rollback script executed over `oldPort` if Mac fails to authenticate on `newPort`
    /// (for example, when an upstream cloud firewall blocks `newPort`).
    public static func buildSSHPortRollbackScript(oldPort: Int, newPort: Int) -> String {
        """
        set -euo pipefail
        OLD_PORT=\(oldPort)
        NEW_PORT=\(newPort)

        mkdir -p /etc/ssh/sshd_config.d
        printf 'Port %s\\n' "$OLD_PORT" > /etc/ssh/sshd_config.d/99-deployzap-port.conf
        sshd -t

        if systemctl list-unit-files ssh.socket >/dev/null 2>&1 && (systemctl is-active --quiet ssh.socket || systemctl is-enabled --quiet ssh.socket); then
          mkdir -p /etc/systemd/system/ssh.socket.d
          cat > /etc/systemd/system/ssh.socket.d/override.conf <<EOF
        [Socket]
        ListenStream=
        ListenStream=0.0.0.0:${OLD_PORT}
        ListenStream=[::]:${OLD_PORT}
        EOF
          systemctl daemon-reload
          systemctl restart ssh.socket
          systemctl restart ssh.service || true
        else
          systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service 2>/dev/null || service ssh restart
        fi

        if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi "Status: active"; then
          ufw --force delete limit "${NEW_PORT}/tcp" 2>/dev/null || true
        fi

        sleep 1
        ss -H -tln | grep -q ":${OLD_PORT} " || { echo "ERROR: sshd rollback failed for port ${OLD_PORT}" >&2; exit 1; }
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

    /// Removes bundled `my_laptop` and `my_phone` profiles if present and verifies none remain.
    public static func buildRemoveBundledProfilesScript() -> String {
        """
        set -euo pipefail
        TO_REMOVE=()
        for name in my_laptop my_phone; do
          if [ -f "/root/awg/${name}.conf" ] || grep -qE "^# BEGIN_PEER ${name}$" /etc/amnezia/amneziawg/awg0.conf 2>/dev/null; then
            TO_REMOVE+=("$name")
          fi
        done
        if [ "${#TO_REMOVE[@]}" -gt 0 ]; then
          AWG_STRICT_CONFIRM=1 bash /root/awg/manage_amneziawg.sh remove "${TO_REMOVE[@]}" --yes --no-color --json
        fi
        for name in my_laptop my_phone; do
          if [ -f "/root/awg/${name}.conf" ] || grep -qE "^# BEGIN_PEER ${name}$" /etc/amnezia/amneziawg/awg0.conf 2>/dev/null; then
            echo "ERROR: bundled profile ${name} still exists after removal" >&2
            exit 1
          fi
        done
        echo "DZ_BUNDLED_REMOVED=1"
        """
    }

    /// Reads live AWG, UFW, and Fail2ban state directly from the VPS (used both during Stage 6 and before resumed exports).
    public static func buildLiveServerProbeScript(activeSSHPort: Int) -> String {
        """
        set -euo pipefail
        SSH_PORT=\(activeSSHPort)
        ADDR=$(awk -F'=' '/^[[:space:]]*Address[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); split($2, a, ","); print a[1]; exit }' /etc/amnezia/amneziawg/awg0.conf 2>/dev/null || echo '')
        PORT=$(awk -F'=' '/^[[:space:]]*ListenPort[[:space:]]*=/ { gsub(/[[:space:]]/, "", $2); print $2; exit }' /etc/amnezia/amneziawg/awg0.conf 2>/dev/null || echo '')
        PROTO=$(grep -E '^export AWG_PROTOCOL=' /root/awg/awgsetup_cfg.init 2>/dev/null | head -n1 | cut -d'=' -f2 | tr -d "'\\"" || echo '')
        UFW_ACTIVE=0
        UFW_PORT22_PRESENT=0
        if command -v ufw >/dev/null 2>&1 && ufw status | grep -qi "Status: active"; then
          UFW_ACTIVE=1
          if ufw status numbered | grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+(22(\\/tcp)?|OpenSSH)([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)'; then
            UFW_PORT22_PRESENT=1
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

          if printf '%s\\n' "$UFW_UNIFIED_RULES" | awk -F'|' '$3=="in" && $8=="OpenSSH" && $10=="0" { found=1; exit } END { exit(found ? 0 : 1) }'; then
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
            UFW_UNIFIED_RULES=$(printf '%s\\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v OFS='|' -v pp="$PROFILE_PORTS" '
              NF >= 11 {
                if ($8 == "OpenSSH" && $10 == "0") $9 = pp
                print
              }
            ')
          fi

          local UNVERIFIED_BLOCK_APPS=""
          UNVERIFIED_BLOCK_APPS=$(printf '%s\\n' "$UFW_UNIFIED_RULES" | awk -F'|' '$3=="in" && ($2=="deny" || $2=="reject") && $8!="" && $8!="OpenSSH" && $10=="0" && !seen[$8]++ { print $8 }' || true)
          if [ -n "$UNVERIFIED_BLOCK_APPS" ]; then
            while IFS= read -r APP_NAME; do
              [ -n "$APP_NAME" ] || continue
              local APP_PORTS=""
              APP_PORTS=$(extract_ufw_app_info_ports "$APP_NAME" || true)
              if [ -n "$APP_PORTS" ]; then
                UFW_UNIFIED_RULES=$(printf '%s\\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v OFS='|' -v aname="$APP_NAME" -v ap="$APP_PORTS" '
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
          CHECK_RES=$(printf '%s\\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v p="$P" -v proto="$PROTO" -v host_ifaces="$HOST_IPV4_IFACES" -v host_ipv4s="$HOST_IPV4_ADDRS" '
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
          CHECK_RES=$(printf '%s\\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v p="$P" -v proto="$PROTO" -v host_ifaces="$HOST_IPV4_IFACES" -v host_ipv4s="$HOST_IPV4_ADDRS" '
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
          printf '%s\\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v ssh_p="$SSH_P" -v awg_p="$AWG_P" '
        \(Self.ufwAwkPortMatchers)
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
          printf '%s\\n' "$UFW_UNIFIED_RULES" | awk -F'|' -v ssh_p="$SSH_P" -v awg_p="$AWG_P" '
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
          '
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
            if ! ss -H -tln 2>/dev/null | grep -Eq ":\(prev)([[:space:]]|$)"; then
              if printf '%s\\n' "$CURRENT_UFW" | grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(prev)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)'; then
                ufw --force delete limit "\(prev)/tcp" >/dev/null 2>&1 || true
                ufw --force delete allow "\(prev)/tcp" >/dev/null 2>&1 || true
                ufw --force delete limit "\(prev)" >/dev/null 2>&1 || true
                ufw --force delete allow "\(prev)" >/dev/null 2>&1 || true

                while true; do
                  NUM=$(ufw status numbered | awk '/^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(prev)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\\[[[:space:]]*/, ""); sub(/\\].*$/, ""); print }' | sort -rn | head -n1 || true)
                  [ -n "$NUM" ] || break
                  ufw --force delete "$NUM" >/dev/null 2>&1 || { echo "ERROR: failed to delete UFW rule #$NUM" >&2; exit 1; }
                done
                UFW_CHANGED=1
              fi
            fi
            """

            prevVerifyBlock = """

            if ! ss -H -tln 2>/dev/null | grep -Eq ":\(prev)([[:space:]]|$)"; then
              if printf '%s\\n' "$STATUS_OUT" | grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+\(prev)(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)'; then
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
        if printf '%s\\n' "$UFW_STATUS_RAW" | grep -qi "Status: active"; then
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
          if printf '%s\\n' "$CURRENT_UFW" | grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+22(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)'; then
            ufw --force delete allow 22/tcp >/dev/null 2>&1 || true
            ufw --force delete limit 22/tcp >/dev/null 2>&1 || true
            ufw --force delete allow 22 >/dev/null 2>&1 || true
            ufw --force delete limit 22 >/dev/null 2>&1 || true

            # Sweep any remaining numbered rules targeting port 22 (reverse order keeps indices stable)
            while true; do
              NUM=$(ufw status numbered | awk '/^\\[[[:space:]]*[0-9]+\\][[:space:]]+22(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\\[[[:space:]]*/, ""); sub(/\\].*$/, ""); print }' | sort -rn | head -n1 || true)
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
        elif ! ufw status | grep -qi "Status: active"; then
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

        ufw status | grep -qi "Status: active" || { echo "ERROR: UFW is not active" >&2; exit 1; }

        load_ufw_unified_rules numbered "$STATUS_OUT" || exit 1
        check_ufw_unified_policy "${SSH_PORT}" "tcp" 1 || exit 1
        check_ufw_unified_policy "${AWG_PORT}" "udp" 1 || exit 1

        if [ "$SSH_PORT" -ne 22 ]; then
          if printf '%s\\n' "$STATUS_OUT" | grep -qE '^\\[[[:space:]]*[0-9]+\\][[:space:]]+22(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)'; then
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
        if ! command -v fail2ban-client >/dev/null 2>&1; then
          DEBIAN_FRONTEND=noninteractive apt-get update -qq
          DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban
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
