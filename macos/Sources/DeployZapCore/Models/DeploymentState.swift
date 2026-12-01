import Foundation

public enum ExistingInstallationKind: String, Equatable, Sendable {
    case clean
    case bivlkedInstaller
    case bivlkedIncomplete
    case thirdPartyAWG
}

public enum DetectedAWGArtifact: String, CaseIterable, Equatable, Sendable, Hashable {
    case interfaceAwg0
    case serverConf
    case systemdService
    case bivlkedConfig
    case bivlkedManageScript
    case bivlkedSetupState
    case bivlkedHelpers
    case kernelModule
    case amneziaPackages
    case dockerContainer
}

public struct ExistingInstallationReport: Equatable, Sendable {
    public let kind: ExistingInstallationKind
    public let artifacts: [DetectedAWGArtifact]
    public let detectedVersion: String?
    public let detectedProtocol: String?
    public let setupState: Int?
    public let detectedTunnels: [String]
    public let hasDeployZapInstaller: Bool

    public var isClean: Bool { kind == .clean }
    public var supportsBaseUninstall: Bool { kind == .bivlkedInstaller || kind == .bivlkedIncomplete }
    public var hasAdditionalTunnels: Bool { detectedTunnels.contains { $0 != "awg0" } }

    public static let clean = ExistingInstallationReport(
        kind: .clean,
        artifacts: [],
        detectedVersion: nil,
        detectedProtocol: nil,
        setupState: nil,
        detectedTunnels: [],
        hasDeployZapInstaller: true
    )

    public init(
        kind: ExistingInstallationKind,
        artifacts: [DetectedAWGArtifact],
        detectedVersion: String? = nil,
        detectedProtocol: String? = nil,
        setupState: Int? = nil,
        detectedTunnels: [String] = [],
        hasDeployZapInstaller: Bool = true
    ) {
        self.kind = kind
        self.artifacts = artifacts
        self.detectedVersion = detectedVersion
        self.detectedProtocol = detectedProtocol
        self.setupState = setupState
        self.detectedTunnels = detectedTunnels
        self.hasDeployZapInstaller = hasDeployZapInstaller
    }
}

public struct DeploymentHostSession: Equatable, Sendable {
    public let normalizedHost: String?
    public let failedStage: PipelineStageID?

    public init(host: String?, failedStage: PipelineStageID?) {
        let norm = host.map { Self.normalize($0) }
        self.normalizedHost = (norm?.isEmpty == false) ? norm : nil
        self.failedStage = failedStage
    }

    public static func normalize(_ raw: String) -> String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public func matches(host candidate: String) -> Bool {
        guard let normalizedHost else { return false }
        let norm = Self.normalize(candidate)
        return !norm.isEmpty && norm == normalizedHost
    }

    public func resolvedRetryStage(for candidateHost: String) -> PipelineStageID {
        guard matches(host: candidateHost), let failedStage else {
            return .preflight
        }
        return failedStage
    }
}

public struct PendingResumeTarget: Equatable, Sendable {
    public let entryID: UUID
    public let normalizedHost: String
    public let stage: PipelineStageID
    public let activeSSHPortOverride: Int?

    public init(entryID: UUID, host: String, stage: PipelineStageID, activeSSHPortOverride: Int? = nil) {
        self.entryID = entryID
        self.normalizedHost = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.stage = stage
        self.activeSSHPortOverride = activeSSHPortOverride
    }

    public func matches(host: String) -> Bool {
        let candidate = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return !normalizedHost.isEmpty && candidate == normalizedHost
    }

    public func effectiveStep1SSHPort(for config: DeployConfig) -> Int? {
        guard matches(host: config.host) else {
            return config.initialSSHPortNumber
        }
        return activeSSHPortOverride ?? config.initialSSHPortNumber
    }

    public static func resolvePortOverride(for entry: ServerHistoryEntry, resumeStage: PipelineStageID) -> Int? {
        if entry.sshPortChanged {
            return entry.config.targetSSHPortNumber
        }
        if entry.hardeningCompleted && resumeStage.rawValue > PipelineStageID.hardening.rawValue {
            return entry.config.targetSSHPortNumber
        }
        return nil
    }
}

public struct TerminationGuardPolicy: Equatable, Sendable {
    public static func shouldPromptBeforeExit(isDeploying: Bool, isCleaningServer: Bool) -> Bool {
        isDeploying || isCleaningServer
    }
}

public struct ServerInspection: Equatable, Sendable {
    public let osID: String
    public let osVersion: String
    public let osPrettyName: String
    public let kernel: String
    public let arch: String
    public let clientPublicIPv4: String
    public let isSupportedOS: Bool
    public let isRootUser: Bool
    public let isComplete: Bool
    public let existingInstallation: ExistingInstallationReport

    public init(
        osID: String,
        osVersion: String,
        osPrettyName: String,
        kernel: String,
        arch: String,
        clientPublicIPv4: String,
        isRootUser: Bool = true,
        isComplete: Bool = true,
        existingInstallation: ExistingInstallationReport = .clean
    ) {
        self.osID = osID
        self.osVersion = osVersion
        self.osPrettyName = osPrettyName
        self.kernel = kernel
        self.arch = arch
        self.clientPublicIPv4 = clientPublicIPv4
        self.isSupportedOS = (osID.lowercased() == "ubuntu" && (osVersion == "24.04" || osVersion == "26.04"))
        self.isRootUser = isRootUser
        self.isComplete = isComplete
        self.existingInstallation = existingInstallation
    }
}

public enum PipelineStageID: Int, CaseIterable, Identifiable, Sendable {
    case preflight = 0
    case hardening = 1
    case baseStep1Reboot1 = 2
    case baseStep2Reboot2 = 3
    case baseFinalize = 4
    case postHardening = 5
    case clientsAndExport = 6

    public var id: Int { rawValue }
}

public enum StageStatus: Equatable, Sendable {
    case pending
    case running(detail: StageDetail?)
    case completed(elapsedSeconds: Int)
    case failed(error: UserFacingError)
}

public struct PipelineStageState: Identifiable, Equatable, Sendable {
    public let id: PipelineStageID
    public var status: StageStatus

    public init(id: PipelineStageID, status: StageStatus = .pending) {
        self.id = id
        self.status = status
    }
}

public enum LogLevel: String, Sendable {
    case info
    case command
    case success
    case warning
    case error
}

public struct LogEntry: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let level: LogLevel
    public let message: LogMessage

    public init(id: UUID = UUID(), timestamp: Date = Date(), level: LogLevel, message: LogMessage) {
        self.id = id
        self.timestamp = timestamp
        self.level = level
        self.message = message
    }
}

public struct ExportedClientArtifact: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let name: String
    public let deviceType: ClientDeviceType
    public let confPath: String?
    public let confQRPath: String?
    public let vpnURIPath: String?
    public let vpnURIQRPath: String?
    public let vpnURIContent: String?

    public init(
        id: UUID = UUID(),
        name: String,
        deviceType: ClientDeviceType,
        confPath: String?,
        confQRPath: String?,
        vpnURIPath: String?,
        vpnURIQRPath: String?,
        vpnURIContent: String?
    ) {
        self.id = id
        self.name = name
        self.deviceType = deviceType
        self.confPath = confPath
        self.confQRPath = confQRPath
        self.vpnURIPath = vpnURIPath
        self.vpnURIQRPath = vpnURIQRPath
        self.vpnURIContent = vpnURIContent
    }
}

public struct DeploymentResult: Equatable, Sendable {
    public let serverName: String
    public let host: String
    public let finalSSHPort: Int
    public let rootUser: String
    public let finalRootPassword: String
    public let awgProtocol: String
    public let awgPort: Int
    public let awgSubnetCIDR: String
    public let clientIPv4Whitelisted: String
    public let ufwCleanedPort22: Bool
    public let fail2banActive: Bool
    public let fail2banBanTime: String
    public let fail2banFindTime: String
    public let fail2banMaxRetry: Int
    public let fail2banExtraIgnoreIPs: String
    public let savedConfFiles: Bool
    public let savedQRAndVpnURI: Bool
    public let exportDirectory: String
    public let serverAccessFilePath: String?
    public let exportedClients: [ExportedClientArtifact]

    public init(
        serverName: String = "AmneziaWG",
        host: String,
        finalSSHPort: Int,
        rootUser: String,
        finalRootPassword: String,
        awgProtocol: String,
        awgPort: Int,
        awgSubnetCIDR: String,
        clientIPv4Whitelisted: String,
        ufwCleanedPort22: Bool,
        fail2banActive: Bool,
        fail2banBanTime: String = "1y",
        fail2banFindTime: String = "2h",
        fail2banMaxRetry: Int = 2,
        fail2banExtraIgnoreIPs: String = "",
        savedConfFiles: Bool = true,
        savedQRAndVpnURI: Bool = true,
        exportDirectory: String,
        serverAccessFilePath: String?,
        exportedClients: [ExportedClientArtifact]
    ) {
        self.serverName = serverName
        self.host = host
        self.finalSSHPort = finalSSHPort
        self.rootUser = rootUser
        self.finalRootPassword = finalRootPassword
        self.awgProtocol = awgProtocol
        self.awgPort = awgPort
        self.awgSubnetCIDR = awgSubnetCIDR
        self.clientIPv4Whitelisted = clientIPv4Whitelisted
        self.ufwCleanedPort22 = ufwCleanedPort22
        self.fail2banActive = fail2banActive
        self.fail2banBanTime = fail2banBanTime
        self.fail2banFindTime = fail2banFindTime
        self.fail2banMaxRetry = fail2banMaxRetry
        self.fail2banExtraIgnoreIPs = fail2banExtraIgnoreIPs
        self.savedConfFiles = savedConfFiles
        self.savedQRAndVpnURI = savedQRAndVpnURI
        self.exportDirectory = exportDirectory
        self.serverAccessFilePath = serverAccessFilePath
        self.exportedClients = exportedClients
    }
}
