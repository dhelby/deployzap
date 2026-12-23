import Foundation
import SwiftUI
import AppKit
import UniformTypeIdentifiers
import DeployZapCore

@MainActor
@Observable
public final class AppViewModel {
    // Navigation, Locale & Appearance
    public var currentStep: WizardStep = .welcome
    public var confirmedSteps: Set<WizardStep> = []
    public var language: AppLanguage = AppLanguage.detectSystemLanguage()
    public var appearance: AppAppearance = AppAppearance(
        rawValue: UserDefaults.standard.string(forKey: "DeployZap.appearance") ?? ""
    ) ?? .system {
        didSet {
            UserDefaults.standard.set(appearance.rawValue, forKey: "DeployZap.appearance")
            applyWindowAppearance()
        }
    }

    public func applyWindowAppearance() {
        let target: NSAppearance?
        switch appearance {
        case .system:
            target = nil
        case .dark:
            target = NSAppearance(named: .darkAqua)
        case .light:
            target = NSAppearance(named: .aqua)
        }
        NSApp.appearance = target
        for window in NSApp.windows {
            window.appearance = target
        }
    }

    // Core Configuration
    public var config: DeployConfig = DeployConfig()

    // Step 1 SSH Check & Pre-Install Cleanup State
    public var isTestingSSH: Bool = false
    public var serverInspection: ServerInspection?
    public var sshTestError: UserFacingError?
    public var isCleaningServer: Bool = false
    public var cleanupLogs: [DZMiniLogLine] = []
    public var cleanupError: UserFacingError?
    public var showCleanupConfirm: Bool = false

    // Server History (max 5 recent servers for resuming after network drops; passwords never stored on disk)
    public var historyEntries: [ServerHistoryEntry] = [] {
        didSet {
            refreshHistoryLogURLCache()
        }
    }
    public private(set) var historyLogURLs: [UUID: URL] = [:]
    public var historyPersistenceWarning: String?
    public var pendingResumeTarget: PendingResumeTarget?
    public var pendingResumeStage: PipelineStageID? {
        guard let target = pendingResumeTarget, target.matches(host: config.host) else {
            return nil
        }
        return target.stage
    }
    public var effectiveStep1SSHPort: Int? {
        if let target = pendingResumeTarget {
            return target.effectiveStep1SSHPort(for: config)
        }
        return config.initialSSHPortNumber
    }
    public var isResumingAfterSSHPortMigration: Bool {
        guard let target = pendingResumeTarget,
              target.matches(host: config.host),
              let overridePort = target.activeSSHPortOverride else {
            return false
        }
        return overridePort != config.initialSSHPortNumber
    }
    private var sessionPasswords: [String: (current: String, new: String)] = [:]

    // Step 2 UI State
    public var showNewPassword: Bool = true
    public var showCurrentPassword: Bool = false
    public var step1PasswordNonASCIIWarning: Bool = false
    public var step2PasswordNonASCIIWarning: Bool = false

    public func notifyPasswordNonASCII(step: Int) {
        if step == 1 {
            step1NonASCIITask?.cancel()
            step1PasswordNonASCIIWarning = true
            step1NonASCIITask = Task { [weak self] in
                try? await Task.sleep(for: .seconds(3.5))
                guard !Task.isCancelled else { return }
                self?.step1PasswordNonASCIIWarning = false
            }
        } else {
            step2NonASCIITask?.cancel()
            step2PasswordNonASCIIWarning = true
            step2NonASCIITask = Task { [weak self] in
                try? await Task.sleep(for: .seconds(3.5))
                guard !Task.isCancelled else { return }
                self?.step2PasswordNonASCIIWarning = false
            }
        }
    }

    // Step 3 UI State
    public var showAdvancedSettings: Bool = false

    public var hasAdvancedStep3Error: Bool {
        !DeployConfig.isValidTunnelCIDR(config.tunnelSubnet, protocolVersion: config.protocolVersion)
            || !DeployConfig.isValidDNSList(config.clientDNS)
            || !DeployConfig.isValidCustomEndpoint(config.customEndpoint)
            || !DeployConfig.isValidFail2banDuration(config.fail2banBanTime)
            || !DeployConfig.isValidFail2banDuration(config.fail2banFindTime, allowPermanent: false)
            || !DeployConfig.isValidFail2banIgnoreList(config.fail2banExtraIgnoreIPs)
    }

    // Step 5 Deployment Pipeline State
    public var stages: [PipelineStageState] = PipelineStageID.allCases.map { PipelineStageState(id: $0) }
    public var logs: [LogEntry] = []
    public var totalLogLineCount: Int = 0
    public var isDeploying: Bool = false
    public var isCancellingDeployment: Bool = false
    public var lastDeploymentHost: String?
    public var showTerminalLog: Bool = false
    public var shouldExpandWindowForTerminalLog: Bool {
        currentStep == .deployment && showTerminalLog
    }
    public var onWindowLogExpansionChanged: ((Bool, Bool) -> Void)?
    public var showCancelDeploymentConfirm: Bool = false
    public var failedStage: PipelineStageID?
    public var deploymentError: UserFacingError?
    public var elapsedSeconds: Int = 0

    // Step 6 Final Result State
    public var deploymentResult: DeploymentResult?
    public var liveDetectedAWGProtocol: String?
    public var showSummaryPassword: Bool = false
    public var selectedQRArtifact: ExportedClientArtifact?
    public var selectedQRImage: NSImage?
    public var qrModalCopied: Bool = false
    public var toastKind: ToastKind?

    public var qrModalShowsVpnURI: Bool = false

    /// Dynamic major AWG protocol version shown on Step 0
    /// (reflects user's Step 3 choice, and live/final protocol from the base installer script).
    public var displayedAWGProtocolVersion: String {
        if let res = deploymentResult, !res.awgProtocol.isEmpty {
            return res.awgProtocol
        }
        if isDeploying, let live = liveDetectedAWGProtocol, !live.isEmpty {
            return live
        }
        return config.protocolVersion.rawValue
    }

    private let sshService = SSHService()
    private let orchestrator: DeploymentOrchestrator
    private let historyStore = ServerHistoryStore()
    private let sessionLogWriter = SessionLogWriter()
    private var deploymentTask: Task<Void, Never>?
    private var step1Task: Task<Void, Never>?
    private var timerTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private var step1NonASCIITask: Task<Void, Never>?
    private var step2NonASCIITask: Task<Void, Never>?
    private var qrModalCopiedTask: Task<Void, Never>?
    private var sessionLogQueueTask: Task<Void, Never>?
    private var hasUserEditedExportFolder = false
    private var hardeningCompletedInRun = false
    private var passwordChangedInRun = false
    private var sshPortChangedInRun = false
    private var activeDeploymentRunID: UUID = UUID()
    private var currentSessionLogPath: String?
    private var fullCleanupLogLines: [String] = []
    private var hasReportedLogWriteWarning = false

    public init() {
        self.orchestrator = DeploymentOrchestrator(ssh: sshService)
        let loaded = historyStore.loadDetailed()
        self.historyEntries = loaded.entries
        if loaded.loadError != nil || loaded.legacyScrubError != nil {
            self.historyPersistenceWarning = L10n(language).historyPersistenceFailedBanner
        }
        refreshHistoryLogURLCache()
    }

    // MARK: - Step Navigation & Validation

    public var isStep1Verified: Bool {
        Step1VerificationGate.canProceed(
            isStep1Valid: config.isStep1Valid,
            isTestingSSH: isTestingSSH,
            isCleaningServer: isCleaningServer,
            sshTestError: sshTestError,
            serverInspection: serverInspection
        )
    }

    public var isStep1ResumeVerified: Bool {
        Step1VerificationGate.canResumePending(
            isStep1Valid: config.isStep1Valid,
            isTestingSSH: isTestingSSH,
            isCleaningServer: isCleaningServer,
            sshTestError: sshTestError,
            serverInspection: serverInspection,
            hasPendingResume: pendingResumeStage != nil
        )
    }

    public var step1PrimaryAction: Step1PrimaryAction {
        Step1VerificationGate.primaryAction(
            isStep1Valid: config.isStep1Valid,
            isTestingSSH: isTestingSSH,
            isCleaningServer: isCleaningServer,
            sshTestError: sshTestError,
            serverInspection: serverInspection,
            hasPendingResume: pendingResumeStage != nil
        )
    }

    public var isStep1PrimaryActionEnabled: Bool {
        Step1VerificationGate.isPrimaryActionEnabled(
            isStep1Valid: config.isStep1Valid,
            isStep1Busy: isStep1Busy,
            action: step1PrimaryAction
        )
    }

    public func performStep1PrimaryAction() {
        switch step1PrimaryAction {
        case .testing:
            break
        case .testConnection:
            testSSHConnection()
        case .trustChangedHostKey:
            trustChangedHostKey()
        case .resumeDeployment:
            resumePendingDeployment()
        case .proceedNext:
            goNext()
        }
    }

    public var canProceedCurrentStep: Bool {
        switch currentStep {
        case .welcome: return true
        case .serverAccess: return isStep1Verified
        case .hardening: return config.isStep2Valid
        case .vpnConfig: return config.isStep3Valid
        case .clientsExport: return config.isStep4Valid && isExportFolderWritable
        case .deployment: return deploymentResult != nil
        case .summary: return true
        }
    }

    public func canJumpToStep(_ target: WizardStep) -> Bool {
        if isDeploying { return target == .deployment }
        if isStep1Busy { return target == currentStep }
        if pendingResumeTarget != nil && target.rawValue > WizardStep.serverAccess.rawValue {
            return false
        }
        let hostSession = DeploymentHostSession(host: lastDeploymentHost, failedStage: failedStage)
        if target == .summary { return deploymentResult != nil && hostSession.matches(host: config.host) }
        if target == .deployment { return (failedStage != nil || deploymentResult != nil) && hostSession.matches(host: config.host) }
        if target.rawValue > WizardStep.serverAccess.rawValue && !isStep1Verified {
            return false
        }
        if target.rawValue <= currentStep.rawValue { return true }
        // Allow jumping forward only to steps whose predecessors are already confirmed (or immediate next step if valid)
        if target.rawValue == currentStep.rawValue + 1 {
            return canProceedCurrentStep
        }
        for raw in 0..<target.rawValue {
            guard let step = WizardStep(rawValue: raw) else { continue }
            if !confirmedSteps.contains(step) { return false }
        }
        return true
    }

    public func jumpToStep(_ target: WizardStep) {
        guard canJumpToStep(target) else { return }
        if target.rawValue == currentStep.rawValue + 1 {
            goNext()
        } else {
            currentStep = target
        }
    }

    public func isStepConfirmed(_ step: WizardStep) -> Bool {
        confirmedSteps.contains(step)
    }

    public func goNext() {
        guard canProceedCurrentStep else { return }
        switch currentStep {
        case .welcome:
            confirmedSteps.insert(.welcome)
            currentStep = .serverAccess
        case .serverAccess:
            confirmedSteps.insert(.serverAccess)
            syncDefaultExportFolderIfUnmodified()
            currentStep = .hardening
        case .hardening:
            confirmedSteps.insert(.hardening)
            currentStep = .vpnConfig
        case .vpnConfig:
            confirmedSteps.insert(.vpnConfig)
            syncDefaultExportFolderIfUnmodified()
            currentStep = .clientsExport
        case .clientsExport:
            confirmedSteps.insert(.clientsExport)
            currentStep = .deployment
            startDeployment(from: .preflight)
        case .deployment:
            if deploymentResult != nil {
                confirmedSteps.insert(.deployment)
                currentStep = .summary
            }
        case .summary:
            openExportFolderInFinder()
        }
    }

    public func goBack() {
        guard !isDeploying, currentStep.rawValue > 0, currentStep != .summary else { return }
        if let prev = WizardStep(rawValue: currentStep.rawValue - 1) {
            currentStep = prev
        }
    }

    public func syncDefaultExportFolderIfUnmodified() {
        guard !hasUserEditedExportFolder else { return }
        config.exportFolderPath = DeployConfig.defaultExportFolder(host: config.trimmedHost)
    }

    public var isStep1Busy: Bool {
        isTestingSSH || isCleaningServer || isDeploying
    }

    public func dismissTextFieldFocus() {
        NSApp.keyWindow?.makeFirstResponder(nil)
    }

    public static func formatAppVersion(infoDictionary: [String: Any]?) -> String {
        let short = (infoDictionary?["CFBundleShortVersionString"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let build = (infoDictionary?["CFBundleVersion"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !short.isEmpty && !build.isEmpty {
            return "DeployZap \(short) (\(build))"
        }
        if !short.isEmpty {
            return "DeployZap \(short)"
        }
        return "DeployZap dev"
    }

    private func buildSessionLogHeader() -> String {
        let iso = ISO8601DateFormatter().string(from: Date())
        let appVersion = Self.formatAppVersion(infoDictionary: Bundle.main.infoDictionary)
        return [
            "============================================================",
            "DeployZap — Deployment Log",
            "App:       \(appVersion)",
            "Date:      \(iso)",
            "Host:      \(config.trimmedHost)",
            "SSH Port:  \(config.targetSSHPortNumber.map(String.init) ?? config.currentSSHPort)",
            "Protocol:  AmneziaWG \(config.protocolVersion.rawValue)",
            "Clients:   \(config.clients.map(\.name).joined(separator: ", "))",
            "============================================================"
        ].joined(separator: "\n") + "\n"
    }

    private func buildStep1PreludeLines() -> [String] {
        var lines: [String] = []
        if !fullCleanupLogLines.isEmpty {
            lines.append("[STEP 1: SERVER CLEANUP]")
            lines.append(contentsOf: fullCleanupLogLines)
            lines.append("")
        }
        return lines
    }

    private func reportLogWriteErrorOnce(_ detail: String) {
        guard !hasReportedLogWriteWarning else { return }
        hasReportedLogWriteWarning = true
        logs.append(LogEntry(level: .warning, message: .sessionLogWriteWarning(detail)))
        totalLogLineCount += 1
        if logs.count > 5000 {
            logs.removeFirst(logs.count - 5000)
        }
    }

    private func startSessionLogFile() {
        hasReportedLogWriteWarning = false
        let host = config.trimmedHost
        let header = buildSessionLogHeader()
        let prelude = buildStep1PreludeLines()
        let previous = sessionLogQueueTask
        sessionLogQueueTask = Task { [sessionLogWriter, weak self] in
            _ = await previous?.value
            let url = await sessionLogWriter.startSession(
                host: host,
                headerText: header,
                preludeLines: prelude
            )
            if let path = url?.path {
                await MainActor.run {
                    guard let self else { return }
                    self.currentSessionLogPath = path
                    self.attachLogFilePathToHistory(path, host: host)
                }
            } else if let errDetail = await sessionLogWriter.lastWriteError {
                await MainActor.run {
                    self?.reportLogWriteErrorOnce(errDetail)
                }
            }
        }
    }

    private func resumeSessionLogFile(stage: PipelineStageID) {
        hasReportedLogWriteWarning = false
        let host = config.trimmedHost
        let header = buildSessionLogHeader()
        let appVersion = Self.formatAppVersion(infoDictionary: Bundle.main.infoDictionary)
        let existingURL = currentSessionLogPath.map { URL(fileURLWithPath: $0) }
        let stageNumber = stage.rawValue + 1
        let previous = sessionLogQueueTask
        sessionLogQueueTask = Task { [sessionLogWriter, weak self] in
            _ = await previous?.value
            let url = await sessionLogWriter.resumeSession(
                existingFileURL: existingURL,
                host: host,
                stageNumber: stageNumber,
                headerText: header,
                appVersion: appVersion
            )
            let writeWarning = await sessionLogWriter.lastWriteError
            await MainActor.run {
                guard let self else { return }
                if let path = url?.path {
                    self.currentSessionLogPath = path
                    self.attachLogFilePathToHistory(path, host: host)
                }
                if let writeWarning {
                    self.reportLogWriteErrorOnce(writeWarning)
                }
            }
        }
    }

    private func appendToSessionLogFile(level: LogLevel, message: LogMessage) {
        let formatted = L10n(language).logText(message)
        let previous = sessionLogQueueTask
        sessionLogQueueTask = Task { [sessionLogWriter, weak self] in
            _ = await previous?.value
            if let errDetail = await sessionLogWriter.append(level: level, text: formatted) {
                await MainActor.run {
                    self?.reportLogWriteErrorOnce(errDetail)
                }
            }
        }
    }

    private func finishSessionLogFile(footer: String? = nil) {
        let previous = sessionLogQueueTask
        sessionLogQueueTask = Task { [sessionLogWriter, weak self] in
            _ = await previous?.value
            if let footer, !footer.isEmpty {
                if let errDetail = await sessionLogWriter.appendFooter(footer) {
                    await MainActor.run {
                        self?.reportLogWriteErrorOnce(errDetail)
                    }
                }
            }
            await sessionLogWriter.close()
        }
    }

    // MARK: - Step 1: Test SSH Connection & OS

    public func testSSHConnection() {
        runSSHConnectionCheck(resetHostKeyFirst: false)
    }

    public func trustChangedHostKey() {
        runSSHConnectionCheck(resetHostKeyFirst: true)
    }

    private func runSSHConnectionCheck(resetHostKeyFirst: Bool, autoResumeIfVerified: Bool = false) {
        guard !isStep1Busy,
              let port = effectiveStep1SSHPort,
              !config.trimmedHost.isEmpty,
              !config.currentPassword.isEmpty else {
            return
        }

        let host = config.trimmedHost
        dismissTextFieldFocus()
        isTestingSSH = true
        sshTestError = nil
        serverInspection = nil

        let creds = SSHCredentials(
            host: host,
            port: port,
            username: config.sshUser.trimmingCharacters(in: .whitespacesAndNewlines),
            password: config.currentPassword
        )

        step1Task?.cancel()
        step1Task = Task { [weak self] in
            guard let self else { return }
            do {
                let info: ServerInspection
                if resetHostKeyFirst {
                    try await self.sshService.resetHostKey(host: host, port: port)
                    info = try await self.sshService.inspectServer(credentials: creds, allowTrustOnFirstUse: true)
                } else if self.pendingResumeTarget != nil {
                    if let initialPort = self.config.initialSSHPortNumber,
                       port != initialPort,
                       try await !self.sshService.hasPinnedHostKey(host: host, port: port),
                       try await self.sshService.hasPinnedHostKey(host: host, port: initialPort) {
                        try await self.sshService.migrateHostKey(host: host, fromPort: initialPort, toPort: port)
                    }
                    info = try await self.sshService.inspectServer(credentials: creds, allowTrustOnFirstUse: false)
                } else {
                    info = try await self.sshService.inspectServer(credentials: creds)
                }
                guard !Task.isCancelled else { return }
                self.serverInspection = info
                self.sshTestError = nil
                self.syncDefaultExportFolderIfUnmodified()
                if resetHostKeyFirst {
                    self.showToast(.hostKeyReset)
                }
            } catch is CancellationError {
                return
            } catch let err as SSHError {
                self.sshTestError = err.userFacingError
            } catch let uf as UserFacingError {
                self.sshTestError = uf
            } catch {
                self.sshTestError = UserFacingError.classifySSHStderr(error.localizedDescription, host: host, port: port)
            }
            self.isTestingSSH = false
            if autoResumeIfVerified && self.isStep1ResumeVerified {
                self.resumePendingDeployment()
            }
        }
    }

    public func clearSSHCheckResult() {
        sshTestError = nil
        serverInspection = nil
        cleanupError = nil
        cleanupLogs = []
        fullCleanupLogLines = []
        confirmedSteps.remove(.serverAccess)
    }

    public func clearPendingResume(resetRunFlags: Bool = true) {
        pendingResumeTarget = nil
        if resetRunFlags {
            hardeningCompletedInRun = false
            passwordChangedInRun = false
            sshPortChangedInRun = false
            currentSessionLogPath = nil
        }
    }

    public func handleHostChanged() {
        clearSSHCheckResult()
        if let target = pendingResumeTarget, !target.matches(host: config.host) {
            clearPendingResume(resetRunFlags: true)
            hasUserEditedExportFolder = false
        }
        let hostSession = DeploymentHostSession(host: lastDeploymentHost, failedStage: failedStage)
        if lastDeploymentHost != nil, !hostSession.matches(host: config.host) {
            failedStage = nil
            deploymentError = nil
            deploymentResult = nil
            liveDetectedAWGProtocol = nil
            stages = PipelineStageID.allCases.map { PipelineStageState(id: $0) }
            logs = []
            totalLogLineCount = 0
            elapsedSeconds = 0
            confirmedSteps = confirmedSteps.contains(.welcome) ? [.welcome] : []
            hardeningCompletedInRun = false
            passwordChangedInRun = false
            sshPortChangedInRun = false
            currentSessionLogPath = nil
            lastDeploymentHost = nil
            hasUserEditedExportFolder = false
        }
        syncDefaultExportFolderIfUnmodified()
    }

    public func runServerCleanup() {
        guard !isStep1Busy,
              let port = effectiveStep1SSHPort,
              let report = serverInspection?.existingInstallation,
              !report.isClean else { return }

        let supportsBaseUninstall = report.supportsBaseUninstall
        let thirdPartyScript = supportsBaseUninstall ? "" : HardeningScripts.buildThirdPartyAWGCleanupScript(report: report)

        dismissTextFieldFocus()
        isCleaningServer = true
        cleanupError = nil
        cleanupLogs = []
        fullCleanupLogLines = []

        let creds = SSHCredentials(
            host: config.trimmedHost,
            port: port,
            username: config.sshUser.trimmingCharacters(in: .whitespacesAndNewlines),
            password: config.currentPassword
        )

        step1Task?.cancel()
        step1Task = Task { [weak self] in
            guard let self else { return }
            do {
                let scriptToRun: String
                if supportsBaseUninstall {
                    // Download latest bivlked installer + detached minisign signature and verify authorship on Mac before running as root.
                    let dlScript = HardeningScripts.buildInstallerDownloadAndHashScript()
                    let dlRes = try await self.sshService.run(credentials: creds, command: dlScript, connectTimeoutSeconds: 20)
                    guard dlRes.exitCode == 0 else {
                        self.cleanupError = UserFacingError.classifySSHStderr(dlRes.stderr, exitCode: dlRes.exitCode, host: creds.host, port: creds.port, stdout: dlRes.stdout)
                        self.isCleaningServer = false
                        return
                    }
                    guard let parsed = HardeningScripts.parseInstallerHashAndMinisig(dlRes.stdout),
                          case .valid(let trustedComment) = MinisignVerifier.verifyPrehashed(
                            blake2b512Hex: parsed.blake2b512Hex,
                            minisigText: parsed.minisigText,
                            requiredTrustedCommentSubstrings: ["amneziawg-installer ", " install_amneziawg.sh"]
                          ) else {
                        _ = try? await self.sshService.run(credentials: creds, command: "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig")
                        self.cleanupError = .installerSignatureInvalid
                        self.isCleaningServer = false
                        return
                    }
                    let scriptVersion = HardeningScripts.parseInstallerScriptVersion(dlRes.stdout)
                    if let versionError = HardeningScripts.validateInstallerMinimumVersion(
                        trustedComment: trustedComment,
                        fallbackScriptVersion: scriptVersion
                    ) {
                        _ = try? await self.sshService.run(credentials: creds, command: "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig")
                        self.cleanupError = versionError
                        self.isCleaningServer = false
                        return
                    }
                    let verifyLine = "[DeployZap] " + L10n(self.language).logText(.installerSignatureVerified(
                        trustedComment: trustedComment,
                        scriptVersion: scriptVersion,
                        blake2b512Hex: parsed.blake2b512Hex
                    ))
                    self.fullCleanupLogLines.append(verifyLine)
                    self.cleanupLogs.append(DZMiniLogLine(verifyLine))
                    if self.cleanupLogs.count > 200 {
                        self.cleanupLogs.removeFirst(self.cleanupLogs.count - 200)
                    }
                    scriptToRun = HardeningScripts.buildBivlkedUninstallScript(promotePendingFirst: true)
                } else {
                    scriptToRun = thirdPartyScript
                }

                let cleanupLogFilter = BundleLogFilter()
                let res = try await self.sshService.run(credentials: creds, command: scriptToRun, connectTimeoutSeconds: 20) { [weak self] line in
                    guard cleanupLogFilter.shouldEmit(line) else { return }
                    Task { @MainActor in
                        guard let self else { return }
                        self.fullCleanupLogLines.append(line)
                        self.cleanupLogs.append(DZMiniLogLine(line))
                        if self.cleanupLogs.count > 200 {
                            self.cleanupLogs.removeFirst(self.cleanupLogs.count - 200)
                        }
                    }
                }
                guard res.exitCode == 0 else {
                    self.cleanupError = UserFacingError.classifySSHStderr(res.stderr, exitCode: res.exitCode, host: creds.host, port: creds.port, stdout: res.stdout)
                    self.isCleaningServer = false
                    return
                }
                // Re-inspect server immediately to confirm clean state
                let fresh = try await self.sshService.inspectServer(credentials: creds)
                guard !Task.isCancelled else { return }
                self.serverInspection = fresh
                self.sshTestError = nil
                self.isCleaningServer = false
                if fresh.existingInstallation.isClean {
                    self.cleanupError = nil
                    self.showToast(.serverCleaned)
                } else {
                    let residualError = UserFacingError.cleanupResidualArtifactsDetected(
                        artifacts: fresh.existingInstallation.artifacts
                    )
                    self.cleanupError = residualError
                    let residualLine = "[DeployZap] \(L10n(self.language).errorMessage(residualError))"
                    self.fullCleanupLogLines.append(residualLine)
                    self.cleanupLogs.append(DZMiniLogLine(residualLine))
                    if self.cleanupLogs.count > 200 {
                        self.cleanupLogs.removeFirst(self.cleanupLogs.count - 200)
                    }
                }
            } catch is CancellationError {
                self.isCleaningServer = false
            } catch let err as SSHError {
                self.cleanupError = err.userFacingError
                self.isCleaningServer = false
            } catch let uf as UserFacingError {
                self.cleanupError = uf
                self.isCleaningServer = false
            } catch {
                self.cleanupError = UserFacingError.classifySSHStderr(error.localizedDescription, host: creds.host, port: creds.port)
                self.isCleaningServer = false
            }
        }
    }

    private func showToast(_ toast: ToastKind, durationSeconds: Double = 2.5) {
        toastTask?.cancel()
        toastKind = toast
        toastTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(durationSeconds))
            guard !Task.isCancelled else { return }
            if self?.toastKind == toast {
                self?.toastKind = nil
            }
        }
    }

    // MARK: - Step 2: Generators

    public func regeneratePassword() {
        config.newRootPassword = DeployConfig.generateStrongPassword()
    }

    public func regenerateSSHPort() {
        var port = DeployConfig.generateRandomSSHPort()
        if config.awgPortMode == .custom, let awgP = config.customAWGPortNumber, port == awgP {
            port = (port < 58000) ? port + 1 : port - 1
        }
        config.newSSHPort = String(port)
    }

    // MARK: - Step 4: Client Device Builder & Folder Picker

    public func addClient(type: ClientDeviceType = .android) {
        let prefix = type.defaultNamePrefix
        var idx = 1
        let existing = Set(config.clients.map { $0.name.lowercased() })
        while existing.contains("\(prefix)_\(idx)") {
            idx += 1
        }
        config.clients.append(ClientDevice(name: "\(prefix)_\(idx)", type: type))
    }

    public func removeClient(id: UUID) {
        guard config.clients.count > 1 else { return }
        config.clients.removeAll { $0.id == id }
    }

    public func updateClientType(id: UUID, newType: ClientDeviceType) {
        guard let idx = config.clients.firstIndex(where: { $0.id == id }) else { return }
        let oldType = config.clients[idx].type
        config.clients[idx].type = newType

        // If the name still follows the old auto-prefix pattern, update it cleanly
        let currentName = config.clients[idx].name
        if currentName.hasPrefix("\(oldType.defaultNamePrefix)_") {
            let existing = Set(config.clients.enumerated().filter { $0.offset != idx }.map { $0.element.name.lowercased() })
            var num = 1
            while existing.contains("\(newType.defaultNamePrefix)_\(num)") {
                num += 1
            }
            config.clients[idx].name = "\(newType.defaultNamePrefix)_\(num)"
        }
    }

    public func chooseExportFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.directoryURL = URL(fileURLWithPath: (config.exportFolderPath as NSString).expandingTildeInPath)
        if panel.runModal() == .OK, let url = panel.url {
            hasUserEditedExportFolder = true
            config.exportFolderPath = url.path
        }
    }

    public var isExportFolderWritable: Bool {
        LocalExporter.isExportFolderWritable(config.exportFolderPath)
    }

    public func markExportFolderEdited() {
        hasUserEditedExportFolder = true
    }

    // MARK: - Step 5: Deployment Execution & Step Recovery

    public func startDeployment(from stage: PipelineStageID) {
        dismissTextFieldFocus()
        let previousTask = deploymentTask
        previousTask?.cancel()
        timerTask?.cancel()

        let runID = UUID()
        activeDeploymentRunID = runID
        isCancellingDeployment = false

        if stage == .preflight {
            stages = PipelineStageID.allCases.map { PipelineStageState(id: $0) }
            logs = []
            totalLogLineCount = 0
            elapsedSeconds = 0
            currentSessionLogPath = nil
            startSessionLogFile()
        } else {
            resumeSessionLogFile(stage: stage)
            for i in stages.indices where stages[i].id.rawValue >= stage.rawValue {
                stages[i].status = .pending
            }
        }

        failedStage = nil
        deploymentError = nil
        deploymentResult = nil
        liveDetectedAWGProtocol = nil
        isDeploying = true

        // Live elapsed timer
        timerTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self, self.activeDeploymentRunID == runID, self.isDeploying else { break }
                self.elapsedSeconds += 1
            }
        }

        let currentConfig = config
        lastDeploymentHost = currentConfig.trimmedHost
        let hostKey = currentConfig.trimmedHost.lowercased()
        if !hostKey.isEmpty {
            sessionPasswords[hostKey] = (currentConfig.currentPassword, currentConfig.newRootPassword)
        }
        clearPendingResume(resetRunFlags: false)

        let cachedInspection = serverInspection
        if stage.rawValue > PipelineStageID.hardening.rawValue {
            hardeningCompletedInRun = true
            passwordChangedInRun = currentConfig.changeRootPassword
            sshPortChangedInRun = currentConfig.changeSSHPort
        } else if stage == .preflight {
            hardeningCompletedInRun = false
            passwordChangedInRun = false
            sshPortChangedInRun = false
        }
        persistHistory(
            status: .inProgress(stageRaw: stage.rawValue),
            hardeningCompleted: hardeningCompletedInRun,
            passwordChanged: passwordChangedInRun,
            sshPortChanged: sshPortChangedInRun
        )

        let callbacks = DeploymentCallbacks(
            onStageChanged: { [weak self] stageID, status in
                Task { @MainActor in
                    guard let self, self.activeDeploymentRunID == runID else { return }
                    if let idx = self.stages.firstIndex(where: { $0.id == stageID }) {
                        self.stages[idx].status = status
                    }
                    if case .completed = status {
                        if stageID.rawValue >= PipelineStageID.hardening.rawValue {
                            self.hardeningCompletedInRun = true
                        }
                        let nextRaw = min(PipelineStageID.clientsAndExport.rawValue, stageID.rawValue + 1)
                        self.persistHistory(
                            status: .inProgress(stageRaw: nextRaw),
                            hardeningCompleted: self.hardeningCompletedInRun,
                            passwordChanged: self.passwordChangedInRun,
                            sshPortChanged: self.sshPortChangedInRun
                        )
                    }
                }
            },
            onLog: { [weak self] level, message in
                Task { @MainActor in
                    guard let self, self.activeDeploymentRunID == runID else { return }
                    if case .liveAWGConfig(let proto, _, _) = message, !proto.isEmpty {
                        self.liveDetectedAWGProtocol = proto
                    }
                    self.logs.append(LogEntry(level: level, message: message))
                    self.totalLogLineCount += 1
                    self.appendToSessionLogFile(level: level, message: message)
                    if self.logs.count > 5000 {
                        self.logs.removeFirst(self.logs.count - 5000)
                    }
                }
            },
            onInspection: { [weak self] inspection in
                Task { @MainActor in
                    guard let self, self.activeDeploymentRunID == runID else { return }
                    self.serverInspection = inspection
                }
            },
            onHardeningProgress: { [weak self] passChanged, portChanged in
                Task { @MainActor in
                    guard let self, self.activeDeploymentRunID == runID else { return }
                    self.passwordChangedInRun = passChanged
                    self.sshPortChangedInRun = portChanged
                    self.hardeningCompletedInRun = passChanged || portChanged
                    self.persistHistory(
                        status: .inProgress(stageRaw: PipelineStageID.hardening.rawValue),
                        hardeningCompleted: self.hardeningCompletedInRun,
                        passwordChanged: passChanged,
                        sshPortChanged: portChanged
                    )
                }
            }
        )

        deploymentTask = Task { [weak self] in
            if let previousTask {
                _ = await previousTask.value
            }
            guard let self, !Task.isCancelled, self.activeDeploymentRunID == runID else { return }
            do {
                let result = try await self.orchestrator.run(
                    config: currentConfig,
                    currentLanguage: { [weak self] in
                        await MainActor.run { self?.language ?? .en }
                    },
                    startFromStage: stage,
                    existingInspection: cachedInspection,
                    callbacks: callbacks
                )
                guard self.activeDeploymentRunID == runID else { return }
                self.deploymentResult = result
                self.isDeploying = false
                self.timerTask?.cancel()
                self.finishSessionLogFile(footer: "=== Deployment Completed ===")
                self.persistHistory(status: .completed, hardeningCompleted: true)
                self.currentStep = .summary
            } catch is CancellationError {
                guard self.activeDeploymentRunID == runID else { return }
                self.isDeploying = false
                self.timerTask?.cancel()
                self.finishSessionLogFile(footer: "=== Deployment Cancelled ===")
                let pausedStage = self.stages.first(where: {
                    if case .failed = $0.status { return true }
                    if case .running = $0.status { return true }
                    return false
                })?.id ?? stage
                self.persistHistory(status: .inProgress(stageRaw: pausedStage.rawValue), hardeningCompleted: self.hardeningCompletedInRun)
            } catch let err as DeploymentError {
                guard self.activeDeploymentRunID == runID else { return }
                self.isDeploying = false
                self.timerTask?.cancel()
                if case .remoteStepFailed(let st, let uf) = err {
                    self.failedStage = st
                    self.deploymentError = uf
                    self.finishSessionLogFile(footer: "=== Failed at Stage \(st.rawValue + 1): \(L10n(self.language).errorMessage(uf)) ===")
                    self.persistHistory(status: .failed(stageRaw: st.rawValue), hardeningCompleted: self.hardeningCompletedInRun)
                } else {
                    self.failedStage = stage
                    self.deploymentError = err.userFacingError
                    self.finishSessionLogFile(footer: "=== Failed at Stage \(stage.rawValue + 1): \(L10n(self.language).errorMessage(err.userFacingError)) ===")
                    self.persistHistory(status: .failed(stageRaw: stage.rawValue), hardeningCompleted: self.hardeningCompletedInRun)
                }
            } catch let err as SSHError {
                guard self.activeDeploymentRunID == runID else { return }
                self.isDeploying = false
                self.timerTask?.cancel()
                self.failedStage = stage
                self.deploymentError = err.userFacingError
                self.finishSessionLogFile(footer: "=== Failed at Stage \(stage.rawValue + 1): \(L10n(self.language).errorMessage(err.userFacingError)) ===")
                self.persistHistory(status: .failed(stageRaw: stage.rawValue), hardeningCompleted: self.hardeningCompletedInRun)
            } catch {
                guard self.activeDeploymentRunID == runID else { return }
                self.isDeploying = false
                self.timerTask?.cancel()
                let uf = UserFacingError.classifySSHStderr(error.localizedDescription)
                self.failedStage = stage
                self.deploymentError = uf
                self.finishSessionLogFile(footer: "=== Failed at Stage \(stage.rawValue + 1): \(L10n(self.language).errorMessage(uf)) ===")
                self.persistHistory(status: .failed(stageRaw: stage.rawValue), hardeningCompleted: self.hardeningCompletedInRun)
            }
        }
    }

    // MARK: - Server History Management (max 5 servers)

    private func attachLogFilePathToHistory(_ path: String, host: String) {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty,
              var top = historyEntries.first(where: { $0.displayHost.lowercased() == trimmed }),
              top.logFilePath != path else {
            return
        }
        top.logFilePath = path
        do {
            historyEntries = try historyStore.upsertPersisting(top)
            historyPersistenceWarning = nil
        } catch {
            historyPersistenceWarning = L10n(language).historyPersistenceFailedBanner
            historyEntries = historyStore.load()
        }
    }

    private func persistHistory(
        status: ServerHistoryStatus,
        hardeningCompleted: Bool,
        passwordChanged: Bool? = nil,
        sshPortChanged: Bool? = nil
    ) {
        guard !config.trimmedHost.isEmpty else { return }
        let existingPath = historyEntries.first(where: {
            $0.displayHost.lowercased() == config.trimmedHost.lowercased()
        })?.logFilePath
        let entry = ServerHistoryEntry(
            updatedAt: Date(),
            status: status,
            hardeningCompleted: hardeningCompleted,
            passwordChanged: passwordChanged ?? passwordChangedInRun,
            sshPortChanged: sshPortChanged ?? sshPortChangedInRun,
            config: config,
            logFilePath: currentSessionLogPath ?? existingPath
        )
        do {
            historyEntries = try historyStore.upsertPersisting(entry)
            historyPersistenceWarning = nil
        } catch {
            historyPersistenceWarning = L10n(language).historyPersistenceFailedBanner
            historyEntries = historyStore.load()
            let detail = error.localizedDescription
            logs.append(LogEntry(level: .warning, message: .historyPersistenceWarning(detail)))
            appendToSessionLogFile(level: .warning, message: .historyPersistenceWarning(detail))
        }
    }

    public func resumeFromHistoryEntry(_ entry: ServerHistoryEntry) {
        guard !isStep1Busy, let resumeStage = entry.status.resumeStage else { return }
        dismissTextFieldFocus()
        var loaded = entry.config.withoutPasswords()
        let hostKey = loaded.trimmedHost.lowercased()
        if let cached = sessionPasswords[hostKey] {
            loaded.currentPassword = cached.current
            loaded.newRootPassword = cached.new
            if (resumeStage.rawValue > PipelineStageID.hardening.rawValue || entry.passwordChanged)
                && !loaded.activePasswordAfterHardening.isEmpty {
                loaded.currentPassword = loaded.activePasswordAfterHardening
            }
        } else if loaded.changeRootPassword && !entry.passwordChanged {
            loaded.newRootPassword = DeployConfig.generateStrongPassword()
        }
        if lastDeploymentHost?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != hostKey {
            lastDeploymentHost = nil
            failedStage = nil
            deploymentError = nil
            deploymentResult = nil
            liveDetectedAWGProtocol = nil
        }
        config = loaded
        hasUserEditedExportFolder = true
        showCurrentPassword = false
        showSummaryPassword = false
        serverInspection = nil
        sshTestError = nil
        cleanupError = nil
        cleanupLogs = []
        fullCleanupLogLines = []
        currentSessionLogPath = historyLogURL(for: entry)?.path
        hardeningCompletedInRun = entry.hardeningCompleted
        passwordChangedInRun = entry.passwordChanged
        sshPortChangedInRun = entry.sshPortChanged

        // Always verify Step 1 (reachable port + strict host key) before resuming, even when cached passwords exist.
        let portOverride = PendingResumeTarget.resolvePortOverride(for: entry, resumeStage: resumeStage)
        pendingResumeTarget = PendingResumeTarget(
            entryID: entry.id,
            host: loaded.trimmedHost,
            stage: resumeStage,
            activeSSHPortOverride: portOverride
        )
        confirmedSteps = [.welcome]
        currentStep = .serverAccess

        if !config.currentPassword.isEmpty {
            runSSHConnectionCheck(resetHostKeyFirst: false, autoResumeIfVerified: true)
        }
    }

    public func cachedHistoryLogURL(for entry: ServerHistoryEntry) -> URL? {
        historyLogURLs[entry.id]
    }

    private func refreshHistoryLogURLCache() {
        var resolved: [UUID: URL] = [:]
        resolved.reserveCapacity(historyEntries.count)
        for entry in historyEntries {
            if let url = historyLogURL(for: entry) {
                resolved[entry.id] = url
            }
        }
        historyLogURLs = resolved
    }

    public func historyLogURL(for entry: ServerHistoryEntry) -> URL? {
        SessionLogWriter.resolveLogFileURL(
            preferredPath: entry.logFilePath,
            host: entry.displayHost
        )
    }

    public func saveHistoryLog(for entry: ServerHistoryEntry) {
        guard let sourceURL = historyLogURL(for: entry),
              let data = try? Data(contentsOf: sourceURL) else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.plainText]
        let safeHost = SessionLogWriter.sanitizedHostToken(entry.displayHost)
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd_HH-mm"
        panel.nameFieldStringValue = "DeployZap_\(safeHost)_\(df.string(from: Date())).txt"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let destURL = panel.url {
            if (try? data.write(to: destURL, options: .atomic)) != nil {
                showToast(.savedLogFile)
            }
        }
    }

    public func resumePendingDeployment() {
        guard let target = pendingResumeTarget, target.matches(host: config.host) else {
            clearPendingResume(resetRunFlags: true)
            return
        }
        guard isStep1ResumeVerified else { return }
        let resumeStage = target.stage
        if (resumeStage.rawValue > PipelineStageID.hardening.rawValue || passwordChangedInRun) && config.changeRootPassword {
            // User entered the active root password on Step 1; align `newRootPassword` so resumed stages use it.
            config.newRootPassword = config.currentPassword
        } else if config.changeRootPassword && config.newRootPassword.count < 8 {
            config.newRootPassword = DeployConfig.generateStrongPassword()
        }
        clearPendingResume(resetRunFlags: false)
        launchResumedDeployment(from: resumeStage)
    }

    private func launchResumedDeployment(from resumeStage: PipelineStageID) {
        confirmedSteps = [.welcome, .serverAccess, .hardening, .vpnConfig, .clientsExport]
        stages = PipelineStageID.allCases.map { st in
            if st.rawValue < resumeStage.rawValue {
                return PipelineStageState(id: st, status: .completed(elapsedSeconds: 0))
            }
            return PipelineStageState(id: st, status: .pending)
        }
        logs = []
        totalLogLineCount = 0
        elapsedSeconds = 0
        currentStep = .deployment
        startDeployment(from: resumeStage)
    }

    public func deleteHistoryEntry(id: UUID) {
        do {
            historyEntries = try historyStore.removePersisting(id: id)
            historyPersistenceWarning = nil
            if pendingResumeTarget?.entryID == id {
                clearPendingResume(resetRunFlags: true)
            }
        } catch {
            historyPersistenceWarning = L10n(language).historyPersistenceFailedBanner
            historyEntries = historyStore.load()
        }
    }

    public func clearHistory() {
        do {
            try historyStore.clearAllPersisting()
            historyEntries = []
            historyPersistenceWarning = nil
            clearPendingResume(resetRunFlags: true)
        } catch {
            historyPersistenceWarning = L10n(language).historyPersistenceFailedBanner
            historyEntries = historyStore.load()
        }
    }

    public var activeRunningStage: PipelineStageID? {
        if let running = stages.first(where: {
            if case .running = $0.status { return true }
            return false
        }) {
            return running.id
        }
        if isDeploying {
            return stages.first(where: {
                if case .completed = $0.status { return false }
                return true
            })?.id ?? .preflight
        }
        return nil
    }

    public func prepareForForcedTermination() {
        if isDeploying {
            cancelDeployment()
        }
        if isCleaningServer {
            step1Task?.cancel()
            isCleaningServer = false
        }
    }

    public func retryFromFailedStage() {
        guard !isCancellingDeployment else { return }
        let session = DeploymentHostSession(host: lastDeploymentHost, failedStage: failedStage)
        let resumeStage = session.resolvedRetryStage(for: config.host)
        startDeployment(from: resumeStage)
    }

    public func cancelDeployment() {
        let cancellingTask = deploymentTask
        activeDeploymentRunID = UUID()
        cancellingTask?.cancel()
        timerTask?.cancel()
        isDeploying = false
        isCancellingDeployment = (cancellingTask != nil)

        var cancelledStage: PipelineStageID?
        if let idx = stages.firstIndex(where: {
            if case .running = $0.status { return true }
            return false
        }) {
            stages[idx].status = .failed(error: .cancelled)
            failedStage = stages[idx].id
            cancelledStage = stages[idx].id
            deploymentError = .cancelled
        }
        let pausedStage = cancelledStage ?? stages.first(where: {
            if case .failed = $0.status { return true }
            return false
        })?.id ?? .preflight
        finishSessionLogFile(footer: "=== Deployment Cancelled ===")
        persistHistory(status: .inProgress(stageRaw: pausedStage.rawValue), hardeningCompleted: hardeningCompletedInRun)

        if let cancellingTask {
            Task { [weak self] in
                _ = await cancellingTask.value
                await MainActor.run {
                    self?.isCancellingDeployment = false
                }
            }
        }
    }

    public var completedStagesCount: Int {
        stages.filter {
            if case .completed = $0.status { return true }
            return false
        }.count
    }

    public var deploymentProgress: Double {
        let total = Double(PipelineStageID.allCases.count)
        var score = 0.0
        for st in stages {
            switch st.status {
            case .completed: score += 1.0
            case .running: score += 0.45
            case .failed: score += 0.35
            case .pending: break
            }
        }
        return min(1.0, score / total)
    }

    public var formattedElapsedTime: String {
        let m = elapsedSeconds / 60
        let s = elapsedSeconds % 60
        return String(format: "%02d:%02d", m, s)
    }

    // MARK: - Utilities & Summary Actions

    public func openQRModal(for artifact: ExportedClientArtifact) {
        qrModalCopiedTask?.cancel()
        qrModalCopied = false
        if let confQR = QRCodeGenerator.loadOrGenerate(imagePath: artifact.confQRPath, fallbackContent: nil) {
            selectedQRImage = confQR
            qrModalShowsVpnURI = false
        } else if let confPath = artifact.confPath,
                  let confText = try? String(contentsOfFile: confPath, encoding: .utf8)
                      .trimmingCharacters(in: .whitespacesAndNewlines),
                  !confText.isEmpty,
                  let generatedConfQR = QRCodeGenerator.loadOrGenerate(imagePath: nil, fallbackContent: confText) {
            selectedQRImage = generatedConfQR
            qrModalShowsVpnURI = false
        } else {
            let fallbackQR = QRCodeGenerator.loadOrGenerate(
                imagePath: artifact.vpnURIQRPath,
                fallbackContent: artifact.vpnURIContent
            )
            selectedQRImage = fallbackQR
            qrModalShowsVpnURI = (fallbackQR != nil)
        }
        selectedQRArtifact = artifact
    }

    public func closeQRModal() {
        qrModalCopiedTask?.cancel()
        qrModalCopied = false
        qrModalShowsVpnURI = false
        selectedQRArtifact = nil
        selectedQRImage = nil
    }

    public func copyFromQRModal(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        qrModalCopiedTask?.cancel()
        qrModalCopied = true
        qrModalCopiedTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(1.8))
            guard !Task.isCancelled else { return }
            self?.qrModalCopied = false
        }
    }

    public func copyToClipboard(_ text: String, toast: ToastKind) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        showToast(toast, durationSeconds: 2.0)
    }

    public func buildFullLogReportText() -> String {
        let l10n = L10n(language)
        let iso = ISO8601DateFormatter().string(from: Date())
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"

        var headerLines: [String] = [
            "============================================================",
            "DeployZap — Deployment Log",
            "Date:      \(iso)",
            "Host:      \(config.trimmedHost)",
            "SSH Port:  \(config.targetSSHPortNumber.map(String.init) ?? config.currentSSHPort)",
            "Protocol:  AmneziaWG \(config.protocolVersion.rawValue)",
            "Clients:   \(config.clients.map(\.name).joined(separator: ", "))"
        ]
        if let failedStage, let err = deploymentError {
            headerLines.append("Failed:    Stage \(failedStage.rawValue + 1) — \(l10n.pipelineStageTitle(failedStage))")
            headerLines.append("Reason:    \(l10n.errorMessage(err))")
        }
        headerLines.append("============================================================")
        headerLines.append("")

        let body = logs.map {
            "[\(df.string(from: $0.timestamp))] [\($0.level.rawValue.uppercased())] \(l10n.logText($0.message))"
        }.joined(separator: "\n")

        return headerLines.joined(separator: "\n") + body + "\n"
    }

    public func copyFullLog() {
        let text: String
        if let path = currentSessionLogPath,
           let fileText = try? String(contentsOfFile: path, encoding: .utf8),
           !fileText.isEmpty {
            text = fileText
        } else {
            text = buildFullLogReportText()
        }
        copyToClipboard(text, toast: .copiedLog)
    }

    public func saveFullLogToTxt() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.plainText]
        let safeHost = SessionLogWriter.sanitizedHostToken(config.trimmedHost)
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd_HH-mm"
        panel.nameFieldStringValue = "DeployZap_\(safeHost)_\(df.string(from: Date())).txt"
        panel.canCreateDirectories = true
        if panel.runModal() == .OK, let url = panel.url {
            let dataToWrite: Data
            if let path = currentSessionLogPath,
               let fileData = try? Data(contentsOf: URL(fileURLWithPath: path)),
               !fileData.isEmpty {
                dataToWrite = fileData
            } else {
                dataToWrite = Data(buildFullLogReportText().utf8)
            }
            if (try? dataToWrite.write(to: url, options: .atomic)) != nil {
                showToast(.savedLogFile)
            }
        }
    }

    public func openExportFolderInFinder() {
        let path = deploymentResult?.exportDirectory ?? config.exportFolderPath
        let expanded = (path as NSString).expandingTildeInPath
        NSWorkspace.shared.open(URL(fileURLWithPath: expanded, isDirectory: true))
    }

    public func resetForNewServer() {
        activeDeploymentRunID = UUID()
        deploymentTask?.cancel()
        step1Task?.cancel()
        timerTask?.cancel()
        toastTask?.cancel()
        step1NonASCIITask?.cancel()
        step2NonASCIITask?.cancel()
        qrModalCopiedTask?.cancel()
        qrModalCopied = false
        isCancellingDeployment = false
        lastDeploymentHost = nil
        historyPersistenceWarning = nil
        finishSessionLogFile()
        currentSessionLogPath = nil
        config = DeployConfig()
        showCurrentPassword = false
        showNewPassword = true
        showSummaryPassword = false
        confirmedSteps = []
        hasUserEditedExportFolder = false
        clearPendingResume(resetRunFlags: true)
        hardeningCompletedInRun = false
        passwordChangedInRun = false
        sshPortChangedInRun = false
        serverInspection = nil
        sshTestError = nil
        isTestingSSH = false
        isCleaningServer = false
        cleanupLogs = []
        fullCleanupLogLines = []
        cleanupError = nil
        showCleanupConfirm = false
        showCancelDeploymentConfirm = false
        selectedQRArtifact = nil
        selectedQRImage = nil
        toastKind = nil
        stages = PipelineStageID.allCases.map { PipelineStageState(id: $0) }
        logs = []
        totalLogLineCount = 0
        failedStage = nil
        deploymentError = nil
        deploymentResult = nil
        liveDetectedAWGProtocol = nil
        isDeploying = false
        elapsedSeconds = 0
        currentStep = .welcome
    }
}
