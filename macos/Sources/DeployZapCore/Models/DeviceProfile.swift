import Foundation

public enum ClientDeviceType: String, CaseIterable, Identifiable, Sendable, Codable {
    case ios
    case android
    case macos
    case windows
    case linux
    case router

    public var id: String { rawValue }

    public var sfSymbol: String {
        switch self {
        case .ios: return "iphone"
        case .android: return "smartphone"
        case .macos: return "laptopcomputer"
        case .windows: return "desktopcomputer"
        case .linux: return "terminal"
        case .router: return "wifi.router"
        }
    }

    public var defaultNamePrefix: String {
        switch self {
        case .ios: return "iphone"
        case .android: return "android"
        case .macos: return "macbook"
        case .windows: return "win_pc"
        case .linux: return "linux"
        case .router: return "router"
        }
    }

    public struct ClientExportRequirements: Equatable, Sendable {
        public let requiresConf: Bool
        public let requiresVpnURI: Bool
        public let requiresQR: Bool

        public init(requiresConf: Bool, requiresVpnURI: Bool, requiresQR: Bool) {
            self.requiresConf = requiresConf
            self.requiresVpnURI = requiresVpnURI
            self.requiresQR = requiresQR
        }
    }

    public func exportRequirements(saveConf: Bool, saveQRAndVpnURI: Bool) -> ClientExportRequirements {
        guard saveQRAndVpnURI else {
            return ClientExportRequirements(requiresConf: saveConf, requiresVpnURI: false, requiresQR: false)
        }
        switch self {
        case .ios, .android:
            return ClientExportRequirements(requiresConf: saveConf, requiresVpnURI: true, requiresQR: true)
        case .macos, .windows:
            return ClientExportRequirements(requiresConf: saveConf, requiresVpnURI: true, requiresQR: false)
        case .linux, .router:
            return ClientExportRequirements(requiresConf: saveConf, requiresVpnURI: false, requiresQR: false)
        }
    }

    public func effectiveFormatSummary(saveConf: Bool, saveQRAndVpnURI: Bool) -> String {
        let req = exportRequirements(saveConf: saveConf, saveQRAndVpnURI: saveQRAndVpnURI)
        var parts: [String] = []
        if req.requiresConf {
            parts.append(".conf")
        }
        if req.requiresQR {
            parts.append("QR")
        }
        if req.requiresVpnURI {
            parts.append("vpn://")
        }
        return parts.isEmpty ? "—" : parts.joined(separator: " + ")
    }

    public func label(lang: AppLanguage) -> String {
        switch (self, lang) {
        case (.ios, .ru): return "iPhone / iPad"
        case (.ios, .en): return "iPhone / iPad"
        case (.android, .ru): return "Android"
        case (.android, .en): return "Android"
        case (.macos, .ru): return "macOS"
        case (.macos, .en): return "macOS"
        case (.windows, .ru): return "Windows"
        case (.windows, .en): return "Windows"
        case (.linux, .ru): return "Linux"
        case (.linux, .en): return "Linux"
        case (.router, .ru): return "Роутер (Keenetic / OpenWrt / MikroTik)"
        case (.router, .en): return "Router (Keenetic / OpenWrt / MikroTik)"
        }
    }

    public func shortLabel(lang: AppLanguage) -> String {
        switch (self, lang) {
        case (.router, .ru): return "Роутер (AWG)"
        case (.router, .en): return "Router (AWG)"
        default: return label(lang: lang)
        }
    }

    public func compatibilityTip(lang: AppLanguage, protocolVersion: AWGProtocolVersion) -> String? {
        switch (self, lang) {
        case (.macos, .ru):
            return "Совет: если AmneziaVPN на macOS не подключается, включите «Для macOS (без CPS)» в расширенных параметрах на Шаге 3."
        case (.macos, .en):
            return "Tip: If AmneziaVPN on macOS won't connect, enable \"For macOS (no CPS)\" in Advanced settings on Step 3."
        case (.router, .ru):
            return protocolVersion == .v31
                ? "Для AWG 3.1 нужна актуальная прошивка роутера (KeeneticOS 5.2 dev, community-сборки OpenWrt, GL.iNet 4.11.1+ — кроме 4.11.x-op25 — или MikroTik). Для стабильных/старых прошивок выберите AWG 2.0."
                : "AWG 2.0 поддерживается большинством прошивок роутеров (Keenetic, OpenWrt, GL.iNet)."
        case (.router, .en):
            return protocolVersion == .v31
                ? "AWG 3.1 requires recent router firmware (KeeneticOS 5.2 dev, OpenWrt community builds, GL.iNet 4.11.1+ except 4.11.x-op25, or MikroTik). For stable/older firmware, choose AWG 2.0."
                : "AWG 2.0 is widely supported on Keenetic, OpenWrt, and GL.iNet routers."
        default:
            return nil
        }
    }
}

public struct ClientDevice: Identifiable, Equatable, Sendable, Codable {
    public let id: UUID
    public var name: String
    public var type: ClientDeviceType

    public init(id: UUID = UUID(), name: String, type: ClientDeviceType) {
        self.id = id
        self.name = name
        self.type = type
    }

    /// Validated per manage_amneziawg.sh rules: ^[a-zA-Z0-9_-]+$ without leading `-`, max 63 chars.
    public var isValidName: Bool {
        guard !name.isEmpty, name.count <= 63, !name.hasPrefix("-") else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
        return name.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    public static func sanitizeName(_ raw: String) -> String {
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
        var filtered = String(raw.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }.prefix(63))
        if filtered.hasPrefix("-") {
            let tail = filtered.drop(while: { $0 == "-" })
            filtered = String(repeating: "_", count: filtered.count - tail.count) + tail
        }
        return filtered
    }
}
