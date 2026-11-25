import Foundation

public enum WizardStep: Int, CaseIterable, Identifiable, Sendable {
    case welcome = 0
    case serverAccess = 1
    case hardening = 2
    case vpnConfig = 3
    case clientsExport = 4
    case deployment = 5
    case summary = 6

    public var id: Int { rawValue }
}

public enum AppLanguage: String, CaseIterable, Identifiable, Sendable {
    case ru
    case en

    public var id: String { rawValue }

    /// Detects initial UI language from current macOS system locale.
    public static func detectSystemLanguage() -> AppLanguage {
        let preferred = Locale.preferredLanguages.first?.lowercased() ?? "en"
        if preferred.hasPrefix("ru") {
            return .ru
        }
        return .en
    }
}

public enum AppAppearance: String, CaseIterable, Identifiable, Sendable {
    case system
    case dark
    case light

    public var id: String { rawValue }
}
