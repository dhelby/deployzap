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

    /// 1-based display number shown in the sidebar and bottom progress bar (`1...7`).
    public var displayNumber: Int { rawValue + 1 }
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

public enum Step1PrimaryAction: Equatable, Sendable {
    case testing
    case trustChangedHostKey
    case testConnection
    case resumeDeployment
    case proceedNext
}

public enum Step1VerificationGate {
    public static func canProceed(
        isStep1Valid: Bool,
        isTestingSSH: Bool,
        isCleaningServer: Bool,
        sshTestError: UserFacingError?,
        serverInspection: ServerInspection?
    ) -> Bool {
        guard isStep1Valid,
              !isTestingSSH,
              !isCleaningServer,
              sshTestError == nil,
              let info = serverInspection else {
            return false
        }
        guard info.isComplete && info.isRootUser && info.isSupportedOS else {
            return false
        }
        if info.existingInstallation.kind == .thirdPartyAWG || info.existingInstallation.kind == .bivlkedInstaller {
            return false
        }
        if info.existingInstallation.kind == .bivlkedIncomplete && !info.existingInstallation.hasDeployZapInstaller {
            return false
        }
        return true
    }

    public static func canResumePending(
        isStep1Valid: Bool,
        isTestingSSH: Bool,
        isCleaningServer: Bool,
        sshTestError: UserFacingError?,
        serverInspection: ServerInspection?,
        hasPendingResume: Bool
    ) -> Bool {
        guard hasPendingResume,
              isStep1Valid,
              !isTestingSSH,
              !isCleaningServer,
              sshTestError == nil,
              let info = serverInspection else {
            return false
        }
        guard info.isComplete && info.isRootUser && info.isSupportedOS else {
            return false
        }
        if info.existingInstallation.kind == .thirdPartyAWG {
            return false
        }
        return true
    }

    public static func primaryAction(
        isStep1Valid: Bool,
        isTestingSSH: Bool,
        isCleaningServer: Bool,
        sshTestError: UserFacingError?,
        serverInspection: ServerInspection?,
        hasPendingResume: Bool = false
    ) -> Step1PrimaryAction {
        if isTestingSSH {
            return .testing
        }
        if canResumePending(
            isStep1Valid: isStep1Valid,
            isTestingSSH: isTestingSSH,
            isCleaningServer: isCleaningServer,
            sshTestError: sshTestError,
            serverInspection: serverInspection,
            hasPendingResume: hasPendingResume
        ) {
            return .resumeDeployment
        }
        if !hasPendingResume, canProceed(
            isStep1Valid: isStep1Valid,
            isTestingSSH: isTestingSSH,
            isCleaningServer: isCleaningServer,
            sshTestError: sshTestError,
            serverInspection: serverInspection
        ) {
            return .proceedNext
        }
        if case .hostKeyMismatch = sshTestError {
            return .trustChangedHostKey
        }
        return .testConnection
    }

    public static func isPrimaryActionEnabled(
        isStep1Valid: Bool,
        isStep1Busy: Bool,
        action: Step1PrimaryAction
    ) -> Bool {
        switch action {
        case .testing:
            return false
        case .resumeDeployment, .proceedNext:
            return !isStep1Busy
        case .trustChangedHostKey, .testConnection:
            return isStep1Valid && !isStep1Busy
        }
    }

    public static func allowsDefaultKeyboardShortcut(for action: Step1PrimaryAction) -> Bool {
        switch action {
        case .testing, .trustChangedHostKey:
            return false
        case .testConnection, .resumeDeployment, .proceedNext:
            return true
        }
    }
}
