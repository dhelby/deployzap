import Foundation
import Security
import Darwin

public enum AWGProtocolVersion: String, CaseIterable, Identifiable, Sendable, Codable {
    case v31 = "3.1"
    case v20 = "2.0"

    public var id: String { rawValue }
}

public enum AWGPortMode: String, CaseIterable, Identifiable, Sendable, Codable {
    case random
    case port443
    case custom

    public var id: String { rawValue }
}

public enum AWGPreset: String, CaseIterable, Identifiable, Sendable, Codable {
    case `default`
    case mobile

    public var id: String { rawValue }
}

public enum AWGRoutingMode: String, CaseIterable, Identifiable, Sendable, Codable {
    case all
    case amnezia
    case custom

    public var id: String { rawValue }
}

public enum IPv6Policy: String, CaseIterable, Identifiable, Sendable, Codable {
    case disable
    case allowHost
    case enableTunnel

    public var id: String { rawValue }
}

public struct DeployConfig: Sendable, Equatable, Codable {
    // Step 1: Initial Server Access
    public var host: String = ""
    public var sshUser: String = "root"
    public var currentPassword: String = ""
    public var currentSSHPort: String = "22"

    // Step 2: Pre-Install Hardening (both enabled by default)
    public var changeRootPassword: Bool = true
    public var newRootPassword: String = DeployConfig.generateStrongPassword()
    public var changeSSHPort: Bool = true
    public var newSSHPort: String = String(DeployConfig.generateRandomSSHPort())

    // Step 3: Base Script & Firewall Parameters
    public var protocolVersion: AWGProtocolVersion = .v31
    public var awgPortMode: AWGPortMode = .random
    public var customAWGPort: String = "39743"
    public var obfuscationPreset: AWGPreset = .default
    public var routingMode: AWGRoutingMode = .all
    public var customRouteCIDRs: String = ""
    public var serverName: String = "DeployZap VPN"
    public var cleanUbuntuPackages: Bool = true

    // Step 3: Advanced Parameters
    public var tunnelSubnet: String = "10.9.9.1/24"
    public var clientDNS: String = "1.1.1.1, 1.0.0.1"
    public var ipv6Policy: IPv6Policy = .disable
    public var isolateClients: Bool = true
    public var disableCPS: Bool = false
    public var disablePSK: Bool = false
    public var customEndpoint: String = ""

    // Step 3: Fail2ban jail.local Policy (defaults from START.md)
    public var fail2banBanTime: String = "1y"
    public var fail2banFindTime: String = "2h"
    public var fail2banMaxRetry: Int = 2
    public var fail2banExtraIgnoreIPs: String = ""

    // Step 4: Clients & Local Export (No email/SMTP)
    public var clients: [ClientDevice] = [
        ClientDevice(name: "iphone_1", type: .ios),
        ClientDevice(name: "macbook_1", type: .macos)
    ]
    public var exportFolderPath: String = DeployConfig.defaultExportFolder(host: "")
    public var saveServerAccessFile: Bool = true
    public var saveConfFiles: Bool = true
    public var saveQRAndVpnURI: Bool = true

    public init() {}

    // MARK: - Computed Helpers

    public var trimmedHost: String {
        host.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    public var initialSSHPortNumber: Int? {
        Self.parseValidPort(currentSSHPort)
    }

    public var targetSSHPortNumber: Int? {
        if changeSSHPort {
            return Self.parseValidPort(newSSHPort)
        }
        return initialSSHPortNumber
    }

    public var activePasswordAfterHardening: String {
        changeRootPassword ? newRootPassword : currentPassword
    }

    public var customAWGPortNumber: Int? {
        Self.parseValidPort(customAWGPort)
    }

    public var hasPortConflictWithAWG: Bool {
        guard let sshPort = targetSSHPortNumber else { return false }
        switch awgPortMode {
        case .random: return false
        case .port443: return sshPort == 443
        case .custom: return customAWGPortNumber == sshPort
        }
    }

    // MARK: - Validation per Step

    public var isStep1Valid: Bool {
        let user = sshUser.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmedHost.isEmpty &&
        !trimmedHost.hasPrefix("-") &&
        !user.isEmpty &&
        !user.hasPrefix("-") &&
        !currentPassword.isEmpty &&
        Self.isASCIIPassword(currentPassword) &&
        initialSSHPortNumber != nil
    }

    public var isNewSSHPortValid: Bool {
        guard let p = Self.parseValidPort(newSSHPort) else { return false }
        return p >= 1 && p <= 65535 && p != 22
    }

    public var isStep2Valid: Bool {
        if changeRootPassword && (newRootPassword.count < 8 || !Self.isASCIIPassword(newRootPassword)) {
            return false
        }
        if changeSSHPort && !isNewSSHPortValid {
            return false
        }
        return true
    }

    public var isStep3Valid: Bool {
        if awgPortMode == .custom && customAWGPortNumber == nil {
            return false
        }
        if hasPortConflictWithAWG {
            return false
        }
        if routingMode == .custom && !Self.isValidCustomRouteCIDRs(customRouteCIDRs) {
            return false
        }
        if !Self.isValidTunnelCIDR(tunnelSubnet) {
            return false
        }
        if !Self.isValidDNSList(clientDNS) {
            return false
        }
        if !Self.isValidFail2banDuration(fail2banBanTime) || !Self.isValidFail2banDuration(fail2banFindTime) {
            return false
        }
        if !Self.isValidFail2banIgnoreList(fail2banExtraIgnoreIPs) {
            return false
        }
        if serverName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return false
        }
        return true
    }

    /// Returns a copy stripped of all root passwords for safe persistence in server history.
    public func withoutPasswords() -> DeployConfig {
        var copy = self
        copy.currentPassword = ""
        copy.newRootPassword = ""
        return copy
    }

    public var isStep4Valid: Bool {
        guard !clients.isEmpty else { return false }
        guard !exportFolderPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        let names = clients.map { $0.name.lowercased() }
        let hasUniqueNames = Set(names).count == names.count
        let allValidNames = clients.allSatisfy { $0.isValidName }
        let hasAnyExportSelection = saveServerAccessFile || saveConfFiles || saveQRAndVpnURI
        return hasUniqueNames && allValidNames && hasAnyExportSelection
    }

    // MARK: - Base Installer CLI Argument Assembly

    /// Builds exact unattended CLI arguments for `bivlked/amneziawg-installer` (`install_amneziawg.sh`).
    public func buildInstallerArguments(activeSSHPort: Int) -> [String] {
        var args: [String] = [
            "--yes",
            "--no-color",
            "--protocol=\(protocolVersion.rawValue)",
            "--ssh-port=\(activeSSHPort)"
        ]

        // Preset & UDP port
        if obfuscationPreset == .mobile {
            args.append("--preset=mobile")
        } else {
            args.append("--preset=default")
        }

        switch awgPortMode {
        case .random:
            break
        case .port443:
            args.append("--port=443")
        case .custom:
            if let p = customAWGPortNumber {
                args.append("--port=\(p)")
            }
        }

        // Tunnel subnet
        let cleanSubnet = tunnelSubnet.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanSubnet.isEmpty {
            args.append("--subnet=\(cleanSubnet)")
        }

        // IPv6
        switch ipv6Policy {
        case .disable:
            args.append("--disallow-ipv6")
        case .allowHost:
            args.append("--allow-ipv6")
        case .enableTunnel:
            args.append("--allow-ipv6")
            args.append("--allow-ipv6-tunnel")
        }

        // Routing mode
        switch routingMode {
        case .all:
            args.append("--route-all")
        case .amnezia:
            args.append("--route-amnezia")
        case .custom:
            let cidrs = customRouteCIDRs
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: ",")
            args.append("--route-custom=\(cidrs)")
        }

        // Packages, isolation, server name
        if !cleanUbuntuPackages {
            args.append("--keep-packages")
        }
        args.append("--isolation=\(isolateClients ? "on" : "off")")

        let safeServerName = Self.sanitizeServerName(serverName)
        if !safeServerName.isEmpty {
            args.append("--server-name=\(safeServerName)")
        }

        // Obfuscation / PSK / Endpoint
        if disableCPS {
            args.append("--no-cps")
        }
        if disablePSK {
            args.append("--no-psk")
        }
        let cleanEndpoint = customEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanEndpoint.isEmpty {
            args.append("--endpoint=\(cleanEndpoint)")
        }

        return args
    }

    // MARK: - Generators & Validators

    public static func defaultExportFolder(host: String) -> String {
        let desktop = FileManager.default.urls(for: .desktopDirectory, in: .userDomainMask).first?.path
            ?? (NSHomeDirectory() + "/Desktop")
        let cleanHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: ":", with: "_")
            .replacingOccurrences(of: "/", with: "_")
        if cleanHost.isEmpty {
            return "\(desktop)/DeployZap_Export"
        }
        return "\(desktop)/DeployZap_\(cleanHost)"
    }

    public static func parseValidPort(_ raw: String) -> Int? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let port = Int(trimmed), (1...65535).contains(port) else { return nil }
        return port
    }

    public static func isValidTunnelCIDR(_ cidr: String) -> Bool {
        isValidCIDR(cidr, ipv4PrefixRange: 16...30, ipv6PrefixRange: nil)
    }

    /// Validates an IPv4 or IPv6 CIDR literal using `inet_pton`.
    public static func isValidCIDR(
        _ raw: String,
        ipv4PrefixRange: ClosedRange<Int>? = 0...32,
        ipv6PrefixRange: ClosedRange<Int>? = 0...128
    ) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.allSatisfy({ $0.isASCII && !$0.isWhitespace }) else { return false }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              !parts[0].isEmpty,
              !parts[1].isEmpty,
              let prefix = Int(parts[1]) else { return false }
        let ip = String(parts[0])
        var ipv4 = in_addr()
        if ip.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            return ipv4PrefixRange?.contains(prefix) ?? false
        }
        var ipv6 = in6_addr()
        if ip.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            return ipv6PrefixRange?.contains(prefix) ?? false
        }
        return false
    }

    /// Validates comma-separated custom routing CIDRs (required non-empty when custom routing is selected).
    public static func isValidCustomRouteCIDRs(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("\n"), !trimmed.contains("\r") else { return false }
        let items = trimmed.split(separator: ",", omittingEmptySubsequences: false)
        guard !items.isEmpty else { return false }
        return items.allSatisfy { isValidCIDR(String($0).trimmingCharacters(in: .whitespaces)) }
    }

    /// Validates Fail2ban time tokens such as `1y`, `2h`, `30m`, `3600`, or `-1`.
    public static func isValidFail2banDuration(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        if trimmed == "-1" { return true }
        guard trimmed.range(of: #"^[0-9]+[smhdwySMHDWY]?$"#, options: .regularExpression) != nil else {
            return false
        }
        let digits = trimmed.last?.isLetter == true ? String(trimmed.dropLast()) : trimmed
        guard let value = Int(digits), value > 0 else { return false }
        return true
    }

    /// Validates optional extra Fail2ban ignore IPs or CIDRs separated by spaces or commas.
    public static func isValidFail2banIgnoreList(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return true }
        guard !trimmed.contains("\n"), !trimmed.contains("\r") else { return false }
        let tokens = trimmed
            .split(whereSeparator: { $0 == "," || $0.isWhitespace })
            .map(String.init)
            .filter { !$0.isEmpty }
        guard !tokens.isEmpty else { return false }
        return tokens.allSatisfy { isValidIPAddress($0) || isValidCIDR($0) }
    }

    public static func isValidIPAddress(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.allSatisfy({ $0.isASCII && !$0.isWhitespace }) else { return false }
        var ipv4 = in_addr()
        if trimmed.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 {
            return true
        }
        var ipv6 = in6_addr()
        if trimmed.withCString({ inet_pton(AF_INET6, $0, &ipv6) }) == 1 {
            return true
        }
        return false
    }

    /// Validates comma-separated IPv4/IPv6 DNS addresses (empty string allowed to use installer default).
    public static func isValidDNSList(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return true }
        guard !trimmed.contains("\n"), !trimmed.contains("\r") else { return false }
        let items = trimmed.split(separator: ",", omittingEmptySubsequences: false)
        guard !items.isEmpty else { return false }
        for item in items {
            let ip = item.trimmingCharacters(in: .whitespaces)
            if !isValidIPAddress(ip) {
                return false
            }
        }
        return true
    }

    /// Returns a normalized comma-space-separated list of validated DNS IP addresses, or `nil` if invalid.
    public static func normalizedDNSList(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return "" }
        guard isValidDNSList(trimmed) else { return nil }
        return trimmed
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .joined(separator: ", ")
    }

    public static func sanitizeServerName(_ raw: String) -> String {
        let forbidden = CharacterSet(charactersIn: "'\"\\\n\r\t")
        let cleaned = raw.unicodeScalars.filter { !forbidden.contains($0) }
        return String(String.UnicodeScalarView(cleaned))
            .trimmingCharacters(in: .whitespaces)
            .prefix(128)
            .description
    }

    public static func generateStrongPassword(length: Int = 20) -> String {
        // Excludes quotes, backslashes, and ambiguous characters for effortless shell/clipboard safety.
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*_-+=?")
        var bytes = [UInt8](repeating: 0, count: length)
        let status = SecRandomCopyBytes(kSecRandomDefault, length, &bytes)
        if status == errSecSuccess {
            return String(bytes.map { alphabet[Int($0) % alphabet.count] })
        }
        return String((0..<length).map { _ in alphabet.randomElement()! })
    }

    public static func generateRandomSSHPort() -> Int {
        // Avoids privileged ports, 51820/51821 (WireGuard), and 39743 (AWG fallback).
        let excluded: Set<Int> = [22, 443, 39743, 51820, 51821]
        for _ in 0..<20 {
            let candidate = Int.random(in: 20000...58999)
            if !excluded.contains(candidate) {
                return candidate
            }
        }
        return 48291
    }

    public static func isASCIIPassword(_ password: String) -> Bool {
        password.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && scalar.value >= 0x21 && scalar.value <= 0x7E
        }
    }

    public static func filterASCIIPassword(_ raw: String) -> String {
        let filtered = raw.unicodeScalars.filter { scalar in
            scalar.isASCII && scalar.value >= 0x21 && scalar.value <= 0x7E
        }
        return String(String.UnicodeScalarView(filtered))
    }

    public static func passwordStrengthBits(_ password: String) -> Int {
        guard !password.isEmpty else { return 0 }
        var pool = 0
        if password.rangeOfCharacter(from: .lowercaseLetters) != nil { pool += 26 }
        if password.rangeOfCharacter(from: .uppercaseLetters) != nil { pool += 26 }
        if password.rangeOfCharacter(from: .decimalDigits) != nil { pool += 10 }
        if password.rangeOfCharacter(from: CharacterSet.alphanumerics.inverted) != nil { pool += 24 }
        guard pool > 0 else { return 0 }
        return Int(Double(password.count) * log2(Double(pool)))
    }
}
