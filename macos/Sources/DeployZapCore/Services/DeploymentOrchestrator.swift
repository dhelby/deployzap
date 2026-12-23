import Foundation

public struct DeploymentCallbacks: Sendable {
    public let onStageChanged: @Sendable (PipelineStageID, StageStatus) -> Void
    public let onLog: @Sendable (LogLevel, LogMessage) -> Void
    public let onInspection: @Sendable (ServerInspection) -> Void
    public let onHardeningProgress: (@Sendable (_ passwordChanged: Bool, _ sshPortChanged: Bool) -> Void)?

    public init(
        onStageChanged: @escaping @Sendable (PipelineStageID, StageStatus) -> Void,
        onLog: @escaping @Sendable (LogLevel, LogMessage) -> Void,
        onInspection: @escaping @Sendable (ServerInspection) -> Void,
        onHardeningProgress: (@Sendable (_ passwordChanged: Bool, _ sshPortChanged: Bool) -> Void)? = nil
    ) {
        self.onStageChanged = onStageChanged
        self.onLog = onLog
        self.onInspection = onInspection
        self.onHardeningProgress = onHardeningProgress
    }
}

public enum DeploymentError: LocalizedError, Sendable {
    case remoteStepFailed(stage: PipelineStageID, error: UserFacingError)

    public var userFacingError: UserFacingError {
        switch self {
        case .remoteStepFailed(_, let err): return err
        }
    }

    public var errorDescription: String? {
        L10n(.en).errorMessage(userFacingError)
    }
}

public struct OrchestratorTiming: Sendable {
    public let sshPortVerifyDelaySeconds: Double
    public let rebootInitialWaitSeconds: Double
    public let rebootPollIntervalSeconds: Double
    public let rebootStabilizeSeconds: Double
    public let rebootTimeoutSeconds: Double
    public let rateLimitRetryBaseSeconds: Double
    public let rateLimitRefusedWaitSeconds: Double
    public let aptRetryBaseSeconds: Double
    public let maxAptRetries: Int
    public let probeCommandTimeoutSeconds: Double
    public let stateProbeRetryBaseSeconds: Double
    public let sshFinalizeWatchdogSeconds: Int
    public let sshWatchdogRecoveryPollSeconds: Double

    public static let production = OrchestratorTiming(
        sshPortVerifyDelaySeconds: 2,
        rebootInitialWaitSeconds: 10,
        rebootPollIntervalSeconds: 5,
        rebootStabilizeSeconds: 3,
        rebootTimeoutSeconds: 300,
        rateLimitRetryBaseSeconds: 10,
        rateLimitRefusedWaitSeconds: 35,
        aptRetryBaseSeconds: 15,
        maxAptRetries: 3,
        probeCommandTimeoutSeconds: 25,
        stateProbeRetryBaseSeconds: 3,
        sshFinalizeWatchdogSeconds: 45,
        sshWatchdogRecoveryPollSeconds: 5
    )

    public init(
        sshPortVerifyDelaySeconds: Double,
        rebootInitialWaitSeconds: Double,
        rebootPollIntervalSeconds: Double,
        rebootStabilizeSeconds: Double,
        rebootTimeoutSeconds: Double,
        rateLimitRetryBaseSeconds: Double,
        rateLimitRefusedWaitSeconds: Double? = nil,
        aptRetryBaseSeconds: Double = 15,
        maxAptRetries: Int = 3,
        probeCommandTimeoutSeconds: Double = 25,
        stateProbeRetryBaseSeconds: Double = 3,
        sshFinalizeWatchdogSeconds: Int = 45,
        sshWatchdogRecoveryPollSeconds: Double = 5
    ) {
        self.sshPortVerifyDelaySeconds = sshPortVerifyDelaySeconds
        self.rebootInitialWaitSeconds = rebootInitialWaitSeconds
        self.rebootPollIntervalSeconds = rebootPollIntervalSeconds
        self.rebootStabilizeSeconds = rebootStabilizeSeconds
        self.rebootTimeoutSeconds = rebootTimeoutSeconds
        self.rateLimitRetryBaseSeconds = rateLimitRetryBaseSeconds
        self.rateLimitRefusedWaitSeconds = rateLimitRefusedWaitSeconds ?? (rateLimitRetryBaseSeconds > 0 ? max(35, rateLimitRetryBaseSeconds) : 0)
        self.aptRetryBaseSeconds = aptRetryBaseSeconds
        self.maxAptRetries = maxAptRetries
        self.probeCommandTimeoutSeconds = probeCommandTimeoutSeconds
        self.stateProbeRetryBaseSeconds = stateProbeRetryBaseSeconds
        self.sshFinalizeWatchdogSeconds = sshFinalizeWatchdogSeconds
        self.sshWatchdogRecoveryPollSeconds = sshWatchdogRecoveryPollSeconds
    }
}

public final class BundleLogFilter: @unchecked Sendable {
    private let lock = NSLock()
    private var suppressed = false

    public init() {}

    public func shouldEmit(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        lock.lock()
        defer { lock.unlock() }
        if suppressed { return false }
        if trimmed == "===DZ_BUNDLE_START===" || trimmed.hasPrefix("===DZ_BEGIN:") {
            suppressed = true
            return false
        }
        if trimmed.hasPrefix("DZ_CLIENT_STATUS:") {
            return false
        }
        return true
    }
}

private final class OneShotFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var triggered = false

    func markIfUnset() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !triggered else { return false }
        triggered = true
        return true
    }
}

/// Orchestrates the complete 7-stage VPS setup pipeline with reboot tracking (`boot_id`),
/// two-phase SSH port migration with automatic rollback, minisign verification of `releases/latest`,
/// and resume-from-stage recovery.
public actor DeploymentOrchestrator {
    private let ssh: any SSHTransport
    private let installerURL: String
    private let installerMinisigURL: String
    private let timing: OrchestratorTiming
    private let minimumInstallerVersion: (Int, Int, Int)?

    private struct RunState {
        var activeCredentials: SSHCredentials?
        var capturedClientIPv4: String = ""
        var detectedAWGPort: Int = 39743
        var detectedAWGProtocol: String = "3.1"
        var detectedAWGSubnetCIDR: String = "10.9.9.0/24"
        var ufwCleanedPort22: Bool = false
        var fail2banActive: Bool = false
        var hasProbedLiveState: Bool = false
        var preflightConfirmedClean: Bool = false
    }

    public init(
        ssh: any SSHTransport = SSHService(),
        installerURL: String = HardeningScripts.defaultInstallerURL,
        installerMinisigURL: String = HardeningScripts.defaultInstallerMinisigURL,
        timing: OrchestratorTiming = .production,
        minimumInstallerVersion: (Int, Int, Int)? = HardeningScripts.minimumInstallerVersion
    ) {
        self.ssh = ssh
        self.installerURL = installerURL
        self.installerMinisigURL = installerMinisigURL
        self.timing = timing
        self.minimumInstallerVersion = minimumInstallerVersion
    }

    public func run(
        config: DeployConfig,
        currentLanguage: @escaping @Sendable () async -> AppLanguage,
        startFromStage: PipelineStageID = .preflight,
        existingInspection: ServerInspection? = nil,
        callbacks: DeploymentCallbacks
    ) async throws -> DeploymentResult {
        guard let initialPort = config.initialSSHPortNumber,
              let targetPort = config.targetSSHPortNumber else {
            throw DeploymentError.remoteStepFailed(stage: startFromStage, error: .invalidConfiguration)
        }

        // Isolate per-run mutable state locally so concurrent or sequential runs never cross-contaminate.
        var state = RunState(
            detectedAWGProtocol: config.protocolVersion.rawValue,
            detectedAWGSubnetCIDR: HardeningScripts.normalizeToNetworkCIDR(config.tunnelSubnet)
        )

        if let existingInspection, !existingInspection.clientPublicIPv4.isEmpty {
            state.capturedClientIPv4 = existingInspection.clientPublicIPv4
        }

        let host = config.trimmedHost
        guard DeployConfig.isValidSSHUser(config.sshUser) else {
            throw DeploymentError.remoteStepFailed(stage: startFromStage, error: .invalidConfiguration)
        }
        let user = config.sshUser.trimmingCharacters(in: .whitespacesAndNewlines)

        if startFromStage.rawValue > PipelineStageID.hardening.rawValue {
            let resumedCreds = SSHCredentials(
                host: host,
                port: targetPort,
                username: user,
                password: config.activePasswordAfterHardening
            )
            state.activeCredentials = resumedCreds
            // Ensure host key is pinned on resumed connections (never silently TOFU on resume).
            if try await !ssh.hasPinnedHostKey(host: host, port: targetPort) {
                if try await ssh.hasPinnedHostKey(host: host, port: initialPort) {
                    try await ssh.migrateHostKey(host: host, fromPort: initialPort, toPort: targetPort)
                } else {
                    throw SSHError.userFacing(.hostKeyMismatch(host: host, port: targetPort))
                }
            }
        } else {
            state.activeCredentials = SSHCredentials(
                host: host,
                port: initialPort,
                username: user,
                password: config.currentPassword
            )
        }

        for stage in PipelineStageID.allCases where stage.rawValue >= startFromStage.rawValue {
            try Task.checkCancellation()
            let startedAt = Date()
            callbacks.onStageChanged(stage, .running(detail: nil))

            do {
                switch stage {
                case .preflight:
                    try await runPreflight(state: &state, callbacks: callbacks)
                case .hardening:
                    try await runHardening(
                        config: config,
                        initialPort: initialPort,
                        targetPort: targetPort,
                        allowInitialTOFU: startFromStage == .preflight,
                        state: &state,
                        callbacks: callbacks
                    )
                case .baseStep1Reboot1:
                    try await runBaseStep1AndReboot(config: config, activePort: targetPort, state: state, callbacks: callbacks)
                case .baseStep2Reboot2:
                    try await runBaseStep2AndReboot(config: config, activePort: targetPort, state: state, callbacks: callbacks)
                case .baseFinalize:
                    try await runBaseFinalize(config: config, activePort: targetPort, state: state, callbacks: callbacks)
                case .postHardening:
                    let previousPort = (config.changeSSHPort && initialPort != targetPort) ? initialPort : nil
                    try await runPostHardening(config: config, activePort: targetPort, previousSSHPort: previousPort, state: &state, callbacks: callbacks)
                case .clientsAndExport:
                    let langNow = await currentLanguage()
                    let result = try await runClientsAndExport(
                        config: config,
                        language: langNow,
                        activePort: targetPort,
                        isResumedStage: startFromStage == .clientsAndExport,
                        state: &state,
                        callbacks: callbacks
                    )
                    let elapsed = max(1, Int(Date().timeIntervalSince(startedAt)))
                    callbacks.onStageChanged(stage, .completed(elapsedSeconds: elapsed))
                    return result
                }
                let elapsed = max(1, Int(Date().timeIntervalSince(startedAt)))
                callbacks.onStageChanged(stage, .completed(elapsedSeconds: elapsed))
            } catch is CancellationError {
                callbacks.onStageChanged(stage, .failed(error: .cancelled))
                throw CancellationError()
            } catch let err as SSHError {
                let uf = err.userFacingError
                callbacks.onLog(.error, .stageError(stageNumber: stage.rawValue + 1, error: uf))
                callbacks.onStageChanged(stage, .failed(error: uf))
                throw DeploymentError.remoteStepFailed(stage: stage, error: uf)
            } catch let err as DeploymentError {
                let uf = err.userFacingError
                callbacks.onLog(.error, .stageError(stageNumber: stage.rawValue + 1, error: uf))
                callbacks.onStageChanged(stage, .failed(error: uf))
                throw err
            } catch let uf as UserFacingError {
                callbacks.onLog(.error, .stageError(stageNumber: stage.rawValue + 1, error: uf))
                callbacks.onStageChanged(stage, .failed(error: uf))
                throw DeploymentError.remoteStepFailed(stage: stage, error: uf)
            } catch {
                let uf = UserFacingError.connectionOther(error.localizedDescription)
                callbacks.onLog(.error, .stageError(stageNumber: stage.rawValue + 1, error: uf))
                callbacks.onStageChanged(stage, .failed(error: uf))
                throw DeploymentError.remoteStepFailed(stage: stage, error: uf)
            }
        }

        throw DeploymentError.remoteStepFailed(stage: .clientsAndExport, error: .invalidConfiguration)
    }

    // MARK: - Stage 0: Preflight

    private func runPreflight(state: inout RunState, callbacks: DeploymentCallbacks) async throws {
        guard let creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }
        callbacks.onLog(.info, .connecting(user: creds.username, host: creds.host, port: creds.port))
        let info = try await ssh.inspectServer(credentials: creds, allowTrustOnFirstUse: true)
        callbacks.onInspection(info)
        if !info.clientPublicIPv4.isEmpty {
            state.capturedClientIPv4 = info.clientPublicIPv4
        }
        callbacks.onLog(.success, .connected(osPrettyName: info.osPrettyName, arch: info.arch))
        if !state.capturedClientIPv4.isEmpty {
            callbacks.onLog(.info, .detectedLocalIPv4(state.capturedClientIPv4))
        }

        // Gate 1: Require root privileges before modifying password, SSH port, or system files.
        guard info.isRootUser else {
            throw UserFacingError.notRootUser
        }

        // Gate 2: Require supported Ubuntu LTS before any irreversible SSH changes.
        if !info.isSupportedOS {
            callbacks.onLog(.warning, .unsupportedOSWarning(osID: info.osID, osVersion: info.osVersion))
            throw UserFacingError.unsupportedOS(info.osPrettyName)
        }

        // Gate 3: Block third-party or completed previous installations until cleaned up;
        // permit resuming an incomplete previous bivlked setup (`bivlkedIncomplete`).
        let existing = info.existingInstallation
        switch existing.kind {
        case .clean:
            state.preflightConfirmedClean = true
            callbacks.onLog(.success, .vpsCleanConfirmed)
        case .bivlkedIncomplete:
            guard existing.hasDeployZapInstaller else {
                callbacks.onLog(.warning, .previousBivlkedDetected(version: existing.detectedVersion, protocolVersion: existing.detectedProtocol, incompleteStep: existing.setupState))
                throw UserFacingError.incompleteManualInstallationRequiresCleanup
            }
            callbacks.onLog(.warning, .previousBivlkedDetected(version: existing.detectedVersion, protocolVersion: existing.detectedProtocol, incompleteStep: existing.setupState))
        case .bivlkedInstaller:
            callbacks.onLog(.warning, .previousBivlkedDetected(version: existing.detectedVersion, protocolVersion: existing.detectedProtocol, incompleteStep: nil))
            throw UserFacingError.existingInstallationRequiresCleanup
        case .thirdPartyAWG:
            callbacks.onLog(.warning, .thirdPartyAWGDetected(artifacts: existing.artifacts))
            throw UserFacingError.thirdPartyAWGBlocked
        }
    }

    // MARK: - Stage 1: Root Password & Safe Two-Phase SSH Port Hardening

    private func runHardening(
        config: DeployConfig,
        initialPort: Int,
        targetPort: Int,
        allowInitialTOFU: Bool = false,
        state: inout RunState,
        callbacks: DeploymentCallbacks
    ) async throws {
        guard var creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        let initialPinned = try await ssh.hasPinnedHostKey(host: creds.host, port: creds.port)
        let targetPinned = (targetPort != creds.port)
            ? (try await ssh.hasPinnedHostKey(host: creds.host, port: targetPort))
            : initialPinned

        // Ensure host key is pinned for the initial port unless the target port is already pinned,
        // never silently TOFU on a direct retry/resume at hardening.
        if !initialPinned && !targetPinned {
            guard allowInitialTOFU else {
                throw SSHError.userFacing(.hostKeyMismatch(host: creds.host, port: creds.port))
            }
            do {
                _ = try await ssh.inspectServer(credentials: creds, allowTrustOnFirstUse: true)
            } catch let err as SSHError {
                let isTransportErr: Bool
                switch err.userFacingError {
                case .connectionRefused, .connectionTimeout, .networkUnreachable, .connectionReset:
                    isTransportErr = true
                default:
                    isTransportErr = false
                }
                if !(isTransportErr && config.changeSSHPort && targetPort != creds.port) {
                    throw err
                }
            }
        }

        var passwordAlreadyDone = !config.changeRootPassword
        var portAlreadyMoved = (config.changeSSHPort && creds.port == targetPort && targetPort != initialPort)
        let desiredPassword = config.activePasswordAfterHardening

        // Recovery check 1: Target port (with desired or still-current password) is already reachable.
        if config.changeRootPassword || config.changeSSHPort {
            let finalCandidate = SSHCredentials(
                host: creds.host,
                port: targetPort,
                username: creds.username,
                password: desiredPassword
            )
            let isPortMigration = config.changeSSHPort && targetPort != initialPort
            if finalCandidate != creds || isPortMigration {
                let nowTargetPinned = try await ssh.hasPinnedHostKey(host: creds.host, port: targetPort)
                if targetPort != creds.port && !nowTargetPinned {
                    if try await ssh.hasPinnedHostKey(host: creds.host, port: creds.port) {
                        try await ssh.migrateHostKey(host: creds.host, fromPort: creds.port, toPort: targetPort)
                    } else {
                        throw SSHError.userFacing(.hostKeyMismatch(host: creds.host, port: targetPort))
                    }
                }
                let probeCmd = isPortMigration
                    ? HardeningScripts.buildSSHPortDualListenProbeScript(oldPort: initialPort, newPort: targetPort)
                    : "echo DZ_OK"
                if let probe = try? await ssh.run(credentials: finalCandidate, command: probeCmd, connectTimeoutSeconds: 5) {
                    if isPortMigration {
                        switch try evaluateSSHMigrationProbeResult(probe, allowEmptyFallback: creds.port != targetPort) {
                        case .unreachable:
                            break
                        case .active(let skipFinalize):
                            let oldPortCreds = SSHCredentials(
                                host: finalCandidate.host,
                                port: initialPort,
                                username: finalCandidate.username,
                                password: finalCandidate.password
                            )
                            try await finalizeAndConfirmSSHPort(
                                oldCreds: oldPortCreds,
                                newCreds: finalCandidate,
                                oldPort: initialPort,
                                targetPort: targetPort,
                                skipFinalize: skipFinalize,
                                callbacks: callbacks
                            )
                            state.activeCredentials = finalCandidate
                            callbacks.onHardeningProgress?(config.changeRootPassword, true)
                            callbacks.onLog(.success, .reconnectedSSHPort(port: targetPort))
                            return
                        case .completed:
                            state.activeCredentials = finalCandidate
                            callbacks.onHardeningProgress?(config.changeRootPassword, config.changeSSHPort)
                            callbacks.onLog(.success, .targetSSHAlreadyActive(port: targetPort))
                            return
                        }
                    } else if probe.exitCode == 0 && probe.stdout.contains("DZ_OK") {
                        state.activeCredentials = finalCandidate
                        callbacks.onHardeningProgress?(config.changeRootPassword, config.changeSSHPort)
                        callbacks.onLog(.success, .targetSSHAlreadyActive(port: targetPort))
                        return
                    }
                }

                // Fallback within targetPort: SSH port already moved, but root password has not been rotated yet.
                if isPortMigration && config.changeRootPassword && creds.password != desiredPassword && !creds.password.isEmpty {
                    let altTargetCandidate = SSHCredentials(
                        host: creds.host,
                        port: targetPort,
                        username: creds.username,
                        password: creds.password
                    )
                    if let altProbe = try? await ssh.run(credentials: altTargetCandidate, command: probeCmd, connectTimeoutSeconds: 5) {
                        switch try evaluateSSHMigrationProbeResult(altProbe, allowEmptyFallback: creds.port != targetPort) {
                        case .unreachable:
                            break
                        case .active(let skipFinalize):
                            let oldPortCreds = SSHCredentials(
                                host: altTargetCandidate.host,
                                port: initialPort,
                                username: altTargetCandidate.username,
                                password: altTargetCandidate.password
                            )
                            try await finalizeAndConfirmSSHPort(
                                oldCreds: oldPortCreds,
                                newCreds: altTargetCandidate,
                                oldPort: initialPort,
                                targetPort: targetPort,
                                skipFinalize: skipFinalize,
                                callbacks: callbacks
                            )
                            creds = altTargetCandidate
                            state.activeCredentials = altTargetCandidate
                            portAlreadyMoved = true
                            callbacks.onHardeningProgress?(false, true)
                            callbacks.onLog(.success, .targetSSHAlreadyActive(port: targetPort))
                        case .completed:
                            creds = altTargetCandidate
                            state.activeCredentials = altTargetCandidate
                            portAlreadyMoved = true
                            callbacks.onHardeningProgress?(false, true)
                            callbacks.onLog(.success, .targetSSHAlreadyActive(port: targetPort))
                        }
                    }
                }
            }
        }

        // Recovery check 2: Password already changed on `initialPort`, but SSH port not yet moved.
        if config.changeRootPassword && config.newRootPassword != config.currentPassword {
            let midCandidate = SSHCredentials(
                host: creds.host,
                port: initialPort,
                username: creds.username,
                password: config.newRootPassword
            )
            if let probe = try? await ssh.run(credentials: midCandidate, command: "echo DZ_OK", connectTimeoutSeconds: 5),
               probe.exitCode == 0,
               probe.stdout.contains("DZ_OK") {
                creds = midCandidate
                state.activeCredentials = midCandidate
                passwordAlreadyDone = true
                callbacks.onHardeningProgress?(true, false)
                callbacks.onLog(.success, .passwordAlreadyUpdatedResumingPort(port: initialPort))
            }
        }

        // Step 1A: Change root password if not already changed.
        if config.changeRootPassword && !passwordAlreadyDone {
            guard DeployConfig.isValidSSHUser(creds.username),
                  config.newRootPassword.count >= 8,
                  DeployConfig.isASCIIPassword(config.newRootPassword) else {
                throw UserFacingError.invalidConfiguration
            }
            callbacks.onLog(.command, .updatingRootPassword(user: creds.username))
            let payload = "\(creds.username):\(config.newRootPassword)\n"
            let res = try await ssh.run(
                credentials: creds,
                command: "chpasswd",
                stdinData: Data(payload.utf8)
            )
            guard res.exitCode == 0 else {
                throw SSHError.userFacing(
                    UserFacingError.classifySSHStderr(res.stderr, exitCode: res.exitCode, host: creds.host, port: creds.port),
                    rawDetail: res.stderr
                )
            }
            creds = SSHCredentials(host: creds.host, port: creds.port, username: creds.username, password: config.newRootPassword)
            state.activeCredentials = creds
            passwordAlreadyDone = true
            callbacks.onHardeningProgress?(true, portAlreadyMoved)
            callbacks.onLog(.success, .rootPasswordUpdated)
        }

        // Step 1B: Safe Two-Phase SSH Port Migration (dual-listen -> Mac verify -> close old OR rollback).
        if config.changeSSHPort && targetPort != creds.port {
            let oldCreds = creds
            let oldPort = creds.port

            callbacks.onLog(.command, .configuringSSHPort(port: targetPort))
            let dualScript = HardeningScripts.buildSSHPortDualListenScript(oldPort: oldPort, newPort: targetPort)
            let dualRes = try await ssh.run(credentials: oldCreds, command: dualScript) { line in
                callbacks.onLog(.info, .raw(line))
            }
            guard dualRes.exitCode == 0 else {
                if dualRes.stderr.contains("DZ_SSH_PORT_IN_USE=") {
                    throw UserFacingError.sshPortInUse(port: targetPort)
                }
                if let (ruleNum, portSpec) = extractUFWConflictRule(stderr: dualRes.stderr, stdout: dualRes.stdout) {
                    throw UserFacingError.ufwRuleConflict(ruleNumber: ruleNum, portSpec: portSpec)
                }
                if dualRes.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=")
                    || dualRes.stderr.contains("DZ_UFW_STATUS_READ_FAILED=") {
                    throw UserFacingError.ufwVerificationFailed
                }
                if let rbFailure = Self.parseSSHRollbackFailed(stderr: dualRes.stderr) {
                    throw SSHError.userFacing(
                        .sshRollbackFailed(reason: rbFailure.reason, snapshotPath: rbFailure.snapshotPath),
                        rawDetail: dualRes.stderr
                    )
                }
                if !dualRes.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK=")
                    && !dualRes.stderr.contains("DZ_SSH_PRECHECK_ABORTED=")
                    && !dualRes.stderr.contains("DZ_SSH_ROLLBACK_FAILED=") {
                    callbacks.onLog(.warning, .rollingBackSSHPort(oldPort: oldPort, newPort: targetPort))
                    let rollbackScript = HardeningScripts.buildSSHPortRollbackScript(oldPort: oldPort, newPort: targetPort)
                    if let rbRes = try? await ssh.run(credentials: oldCreds, command: rollbackScript, onOutputLine: { line in
                        callbacks.onLog(.info, .raw(line))
                    }), let rbFailure = Self.parseSSHRollbackFailed(stderr: rbRes.stderr) {
                        throw SSHError.userFacing(
                            .sshRollbackFailed(reason: rbFailure.reason, snapshotPath: rbFailure.snapshotPath),
                            rawDetail: rbRes.stderr
                        )
                    }
                }
                throw SSHError.userFacing(
                    UserFacingError.classifySSHStderr(dualRes.stderr, exitCode: dualRes.exitCode, host: oldCreds.host, port: oldPort, stdout: dualRes.stdout),
                    rawDetail: dualRes.stderr
                )
            }

            // Pin the exact same host key under the new port before connecting strictly.
            try await ssh.migrateHostKey(host: oldCreds.host, fromPort: oldPort, toPort: targetPort)

            let newCreds = SSHCredentials(
                host: oldCreds.host,
                port: targetPort,
                username: oldCreds.username,
                password: oldCreds.password
            )

            callbacks.onLog(.info, .verifyingSSHReconnect(port: targetPort))
            if timing.sshPortVerifyDelaySeconds > 0 {
                try await Task.sleep(for: .seconds(timing.sshPortVerifyDelaySeconds))
            }

            let verifyResult = try? await ssh.run(
                credentials: newCreds,
                command: "echo DZ_RECONNECTED",
                connectTimeoutSeconds: 12,
                hostKeyPolicy: .strict
            )
            let newPortVerified = (verifyResult?.exitCode == 0) && (verifyResult?.stdout.contains("DZ_RECONNECTED") == true)

            guard newPortVerified else {
                // Roll back SSH configuration over the still-open oldPort so the user never gets locked out.
                callbacks.onLog(.warning, .rollingBackSSHPort(oldPort: oldPort, newPort: targetPort))
                let rollbackScript = HardeningScripts.buildSSHPortRollbackScript(oldPort: oldPort, newPort: targetPort)
                let rbRes = try? await ssh.run(credentials: oldCreds, command: rollbackScript) { line in
                    callbacks.onLog(.info, .raw(line))
                }
                if let rbRes, let rbFailure = Self.parseSSHRollbackFailed(stderr: rbRes.stderr) {
                    throw SSHError.userFacing(
                        .sshRollbackFailed(reason: rbFailure.reason, snapshotPath: rbFailure.snapshotPath),
                        rawDetail: rbRes.stderr
                    )
                }
                if rbRes?.exitCode == 0 {
                    throw UserFacingError.sshPortBlockedRolledBack(port: targetPort, oldPort: oldPort)
                }
                throw UserFacingError.sshPortReconnectFailed(port: targetPort)
            }

            // Mac verified newPort end-to-end: close oldPort with server watchdog armed, then confirm fresh strict login.
            try await finalizeAndConfirmSSHPort(
                oldCreds: oldCreds,
                newCreds: newCreds,
                oldPort: oldPort,
                targetPort: targetPort,
                callbacks: callbacks
            )

            state.activeCredentials = newCreds
            callbacks.onHardeningProgress?(passwordAlreadyDone, true)
            callbacks.onLog(.success, .reconnectedSSHPort(port: targetPort))
        } else {
            callbacks.onHardeningProgress?(passwordAlreadyDone, portAlreadyMoved)
            callbacks.onLog(.info, .sshPortUnchanged(port: creds.port))
        }
    }

    private enum SSHMigrationProbeDecision {
        case unreachable
        case active(skipFinalize: Bool)
        case completed
    }

    private func evaluateSSHMigrationProbeResult(_ probe: SSHCommandResult, allowEmptyFallback: Bool) throws -> SSHMigrationProbeDecision {
        // Explicit server-side probe error markers must fail closed regardless of exit code.
        if probe.stdout.contains("DZ_SSH_MIG_STATE=error")
            || probe.stdout.contains("DZ_SSH_READ_ERROR=1")
            || probe.stdout.contains("DZ_SSH_LEGACY_MIGRATION=1") {
            let parsed = HardeningScripts.parseSSHMigrationProbeOutput(probe.stdout)
            let reason: String
            if case .error(let r) = parsed {
                reason = r
            } else {
                reason = "Failed to verify SSH migration state; resolve before retrying"
            }
            throw SSHError.userFacing(
                .sshRollbackFailed(reason: reason, snapshotPath: "/root/deployzap/ssh-migration"),
                rawDetail: probe.stdout + (probe.stderr.isEmpty ? "" : "\n" + probe.stderr)
            )
        }

        // Exit 255 without server probe markers means SSH transport/auth failure (port closed or wrong password) -> try fallback.
        if probe.exitCode == 255 {
            return .unreachable
        }

        // Any other non-zero exit code means the probe ran on the target port and failed -> fail closed.
        if probe.exitCode != 0 {
            throw SSHError.userFacing(
                .sshRollbackFailed(
                    reason: "SSH migration state probe exited with status \(probe.exitCode); resolve before retrying",
                    snapshotPath: "/root/deployzap/ssh-migration"
                ),
                rawDetail: probe.stdout + (probe.stderr.isEmpty ? "" : "\n" + probe.stderr)
            )
        }

        // If targetPort was not yet active and probe produced neither DZ_OK nor any DZ_SSH_* marker, fall through to oldPort migration.
        if allowEmptyFallback
            && !probe.stdout.contains("DZ_OK")
            && !probe.stdout.contains("DZ_SSH_")
            && !probe.stdout.contains("DZ_OLD_SSH_PORT_OPEN=") {
            return .unreachable
        }

        switch HardeningScripts.parseSSHMigrationProbeOutput(probe.stdout) {
        case .completed:
            return .completed
        case .active(let phase, let oldPortOpen, _):
            let skipFinalize = !oldPortOpen && (phase == "awaiting_confirm")
            return .active(skipFinalize: skipFinalize)
        case .error(let reason):
            throw SSHError.userFacing(
                .sshRollbackFailed(reason: reason, snapshotPath: "/root/deployzap/ssh-migration"),
                rawDetail: probe.stdout
            )
        }
    }

    private static func parseSSHRollbackFailed(stderr: String) -> (reason: String, snapshotPath: String)? {
        let lines = stderr.split(whereSeparator: \.isNewline).map(String.init)
        guard let markerLine = lines.first(where: { $0.contains("DZ_SSH_ROLLBACK_FAILED=") }),
              let range = markerLine.range(of: "DZ_SSH_ROLLBACK_FAILED=") else {
            return nil
        }
        let snapshotPath = String(markerLine[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
        var reason = ""
        if let errLine = lines.first(where: { $0.contains("rollback failed (") }),
           let start = errLine.range(of: "rollback failed ("),
           let end = errLine[start.upperBound...].range(of: "); snapshot preserved") ?? errLine[start.upperBound...].lastIndex(of: ")").map({ $0..<$0 }) {
            reason = String(errLine[start.upperBound..<end.lowerBound]).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return (reason, snapshotPath.isEmpty ? "/root/deployzap/ssh-migration" : snapshotPath)
    }

    private func finalizeAndConfirmSSHPort(
        oldCreds: SSHCredentials,
        newCreds: SSHCredentials,
        oldPort: Int,
        targetPort: Int,
        skipFinalize: Bool = false,
        callbacks: DeploymentCallbacks
    ) async throws {
        var finalizeTransportFailure = false
        if !skipFinalize {
            callbacks.onLog(.info, .finalizingSSHPort(port: targetPort))
            let finalizeScript = HardeningScripts.buildSSHPortFinalizeScript(
                newPort: targetPort,
                oldPort: oldPort,
                watchdogSeconds: timing.sshFinalizeWatchdogSeconds,
                pruneOldPortUFW: false
            )

            do {
                let finTimeout = timing.probeCommandTimeoutSeconds > 0 ? max(30.0, timing.probeCommandTimeoutSeconds) : 0.0
                let finRes = try await runBoundedSSH(
                    creds: newCreds,
                    command: finalizeScript,
                    connectTimeoutSeconds: 15,
                    wallClockTimeoutSeconds: finTimeout,
                    onOutputLine: { line in callbacks.onLog(.info, .raw(line)) }
                )
                if finRes.exitCode != 0 {
                    if let rbFailure = Self.parseSSHRollbackFailed(stderr: finRes.stderr) {
                        throw SSHError.userFacing(
                            .sshRollbackFailed(reason: rbFailure.reason, snapshotPath: rbFailure.snapshotPath),
                            rawDetail: finRes.stderr
                        )
                    }
                    if finRes.stderr.contains("DZ_SSH_FINALIZE_ROLLED_BACK=") {
                        throw UserFacingError.sshPortBlockedRolledBack(port: targetPort, oldPort: oldPort)
                    }
                    if finRes.exitCode != 255 {
                        throw SSHError.userFacing(
                            UserFacingError.classifySSHStderr(finRes.stderr, exitCode: finRes.exitCode, host: newCreds.host, port: targetPort),
                            rawDetail: finRes.stderr
                        )
                    }
                    finalizeTransportFailure = true
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch let uf as UserFacingError {
                throw uf
            } catch let sshErr as SSHError {
                if case .userFacing(let uf, _) = sshErr {
                    switch uf {
                    case .sshRollbackFailed, .sshPortBlockedRolledBack, .authenticationFailed, .hostKeyMismatch, .hostNotFound, .remoteCommandFailed:
                        throw sshErr
                    default:
                        finalizeTransportFailure = true
                    }
                } else {
                    finalizeTransportFailure = true
                }
            } catch is SSHProbeTimeoutError {
                finalizeTransportFailure = true
            }
        }

        callbacks.onLog(.info, .confirmingSSHPort(port: targetPort))
        if !skipFinalize && timing.sshPortVerifyDelaySeconds > 0 {
            let settleDelay = min(1.0, timing.sshPortVerifyDelaySeconds)
            try await Task.sleep(for: .seconds(settleDelay))
        }

        let confirmScript = HardeningScripts.buildSSHPortConfirmScript(newPort: targetPort, oldPort: oldPort)
        var confirmResult: SSHCommandResult?
        var confirmError: Error?
        let confirmAttempts = timing.sshPortVerifyDelaySeconds > 0 ? 2 : 1
        let confirmTimeout = timing.probeCommandTimeoutSeconds > 0 ? max(20.0, timing.probeCommandTimeoutSeconds) : 0.0

        for attempt in 0..<confirmAttempts {
            do {
                let res = try await runBoundedSSH(
                    creds: newCreds,
                    command: confirmScript,
                    connectTimeoutSeconds: 12,
                    wallClockTimeoutSeconds: confirmTimeout,
                    hostKeyPolicy: .strict,
                    onOutputLine: { line in callbacks.onLog(.info, .raw(line)) }
                )
                confirmResult = res
                confirmError = nil
                if res.exitCode != 255 {
                    break
                }
                let classified = UserFacingError.classifySSHStderr(res.stderr, exitCode: 255, host: newCreds.host, port: targetPort)
                if classified == .authenticationFailed || classified == .hostKeyMismatch(host: newCreds.host, port: targetPort) || classified == .hostNotFound {
                    break
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                confirmError = error
            }
            if attempt + 1 < confirmAttempts {
                try await Task.sleep(for: .seconds(min(2.0, timing.sshPortVerifyDelaySeconds)))
            }
        }

        if let res = confirmResult, res.exitCode == 0, res.stdout.contains("DZ_SSH_PORT_CONFIRMED=\(targetPort)") {
            return
        }

        if let res = confirmResult, res.exitCode != 0, res.exitCode != 255 {
            if let (ruleNum, portSpec) = extractUFWConflictRule(stderr: res.stderr, stdout: res.stdout) {
                throw UserFacingError.ufwRuleConflict(ruleNumber: ruleNum, portSpec: portSpec)
            }
            if res.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=") || res.stderr.contains("DZ_UFW_STATUS_READ_FAILED=") {
                throw UserFacingError.ufwVerificationFailed
            }
            if (!res.stderr.contains("is not listening on port \(targetPort)") && !finalizeTransportFailure)
                || res.stdout.contains("DZ_SSH_PORT_CONFIRMED=\(targetPort)") {
                throw SSHError.userFacing(
                    UserFacingError.classifySSHStderr(res.stderr, exitCode: res.exitCode, host: newCreds.host, port: targetPort),
                    rawDetail: res.stderr
                )
            }
        }

        let confirmFailureDetail: String
        if let confirmError {
            if let sshErr = confirmError as? SSHError {
                switch sshErr {
                case .userFacing(_, let rawDetail):
                    let trimmed = rawDetail.trimmingCharacters(in: .whitespacesAndNewlines)
                    confirmFailureDetail = trimmed.isEmpty
                        ? (sshErr.errorDescription ?? String(describing: sshErr))
                        : trimmed
                }
            } else {
                confirmFailureDetail = confirmError.localizedDescription
            }
        } else if let confirmResult {
            confirmFailureDetail = confirmResult.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            confirmFailureDetail = ""
        }
        if !confirmFailureDetail.isEmpty {
            callbacks.onLog(.warning, .raw("[SSH port \(targetPort) confirm failed] \(confirmFailureDetail)"))
        }

        // Strict reconnect on newPort failed — poll oldPort so either immediate rollback or the VPS watchdog restores access.
        callbacks.onLog(.warning, .rollingBackSSHPort(oldPort: oldPort, newPort: targetPort))
        let maxRecoveryWait = timing.sshWatchdogRecoveryPollSeconds > 0
            ? Double(timing.sshFinalizeWatchdogSeconds) + 25.0
            : 0.0
        let recoveryDeadline = Date().addingTimeInterval(maxRecoveryWait)
        var oldPortRecovered = false

        while true {
            if let probe = try? await runBoundedSSH(creds: oldCreds, command: "echo DZ_OK", connectTimeoutSeconds: 6, wallClockTimeoutSeconds: 10),
               probe.exitCode == 0,
               probe.stdout.contains("DZ_OK") {
                oldPortRecovered = true
                break
            }
            if Date() >= recoveryDeadline {
                break
            }
            try await Task.sleep(for: .seconds(timing.sshWatchdogRecoveryPollSeconds))
        }

        if oldPortRecovered {
            let rollbackScript = HardeningScripts.buildSSHPortRollbackScript(oldPort: oldPort, newPort: targetPort)
            let rbRes = try? await ssh.run(credentials: oldCreds, command: rollbackScript) { line in
                callbacks.onLog(.info, .raw(line))
            }
            if let rbRes, let rbFailure = Self.parseSSHRollbackFailed(stderr: rbRes.stderr) {
                throw SSHError.userFacing(
                    .sshRollbackFailed(reason: rbFailure.reason, snapshotPath: rbFailure.snapshotPath),
                    rawDetail: rbRes.stderr
                )
            }
            if let rbRes,
               rbRes.exitCode == 0,
               (rbRes.stdout.contains("DZ_SSH_PORT_ROLLED_BACK=") || rbRes.stdout.contains("DZ_SSH_ALREADY_ROLLED_BACK=")) {
                throw UserFacingError.sshPortBlockedRolledBack(port: targetPort, oldPort: oldPort)
            }
            throw SSHError.userFacing(
                .sshRollbackFailed(reason: rbRes?.stderr.trimmingCharacters(in: .whitespacesAndNewlines) ?? "rollback command did not confirm recovery", snapshotPath: "/root/deployzap/ssh-migration"),
                rawDetail: rbRes?.stderr ?? confirmFailureDetail
            )
        }

        throw SSHError.userFacing(.sshPortReconnectFailed(port: targetPort), rawDetail: confirmFailureDetail)
    }

    // MARK: - Stage 2: Download & Verify Latest Installer + Run Step 1 + Reboot #1

    private func runBaseStep1AndReboot(config: DeployConfig, activePort: Int, state: RunState, callbacks: DeploymentCallbacks) async throws {
        guard let creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        if !state.preflightConfirmedClean {
            let setupState = try await readSetupState(creds: creds, callbacks: callbacks)
            switch setupState {
            case .absent:
                switch try await probeCompletedInstallation(creds: creds, callbacks: callbacks) {
                case .complete:
                    callbacks.onLog(.info, .skippingReboot1(setupState: 99))
                    return
                case .inconsistent:
                    throw UserFacingError.incompleteInstallStateDetected
                case .notInstalled:
                    break
                }
            case .present(let existingState) where existingState >= 2:
                let marker = try await readPendingRebootBootID(
                    creds: creds,
                    rebootNumber: 1,
                    fallbackBivlkedStep2Path: "/root/awg/.boot_id_before_step2",
                    callbacks: callbacks
                )
                switch marker {
                case .present(let savedBoot):
                    let currentBoot = try await readBootID(creds: creds, callbacks: callbacks)
                    if currentBoot == savedBoot {
                        if existingState == 2,
                           try await tryRecoverPendingReboot(
                               creds: creds,
                               stage: .baseStep1Reboot1,
                               rebootNumber: 1,
                               savedBoot: savedBoot,
                               expectedSetupState: 2,
                               callbacks: callbacks
                           ) {
                            return
                        }
                        throw UserFacingError.rebootRequiredBeforeResume(rebootNumber: 1)
                    }
                    callbacks.onLog(.info, .skippingReboot1(setupState: existingState))
                    return
                case .absent:
                    if existingState >= 3 {
                        callbacks.onLog(.info, .skippingReboot1(setupState: existingState))
                        return
                    }
                    let currentBoot = try await readBootID(creds: creds, callbacks: callbacks)
                    try await savePendingRebootBootID(creds: creds, rebootNumber: 1, bootID: currentBoot, callbacks: callbacks)
                    throw UserFacingError.rebootVerificationRequired(rebootNumber: 1)
                }
            case .present:
                break
            }
        }

        // Download latest release + detached minisign signature, verify cryptographically on Mac before running as root.
        callbacks.onLog(.command, .downloadingInstaller)
        let downloadScript = HardeningScripts.buildInstallerDownloadAndHashScript(
            installerURL: installerURL,
            minisigURL: installerMinisigURL
        )
        let dlRes = try await runWithRateLimitRetry(
            creds: creds,
            command: downloadScript,
            connectTimeoutSeconds: 15,
            callbacks: callbacks
        ) { line in
            if line.hasPrefix("SCRIPT_VERSION=") {
                callbacks.onLog(.info, .raw(line))
            }
        }
        guard dlRes.exitCode == 0 else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(dlRes.stderr, exitCode: dlRes.exitCode, host: creds.host, port: creds.port),
                rawDetail: dlRes.stderr
            )
        }

        guard let parsed = HardeningScripts.parseInstallerHashAndMinisig(dlRes.stdout) else {
            _ = try? await ssh.run(credentials: creds, command: "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig")
            throw UserFacingError.installerSignatureInvalid
        }

        let verification = MinisignVerifier.verifyPrehashed(
            blake2b512Hex: parsed.blake2b512Hex,
            minisigText: parsed.minisigText,
            requiredTrustedCommentSubstrings: ["amneziawg-installer ", " install_amneziawg.sh"]
        )
        guard case .valid(let trustedComment) = verification else {
            _ = try? await ssh.run(credentials: creds, command: "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig")
            throw UserFacingError.installerSignatureInvalid
        }
        let scriptVersion = HardeningScripts.parseInstallerScriptVersion(dlRes.stdout)
        callbacks.onLog(.success, .installerSignatureVerified(
            trustedComment: trustedComment,
            scriptVersion: scriptVersion,
            blake2b512Hex: parsed.blake2b512Hex
        ))

        if let minVer = minimumInstallerVersion,
           let versionError = HardeningScripts.validateInstallerMinimumVersion(
               trustedComment: trustedComment,
               fallbackScriptVersion: scriptVersion,
               minimum: minVer
           ) {
            _ = try? await ssh.run(credentials: creds, command: "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig")
            throw versionError
        }

        // Promote verified installer and configure resilient APT defaults in a single SSH session
        // to stay under `ufw limit` (6 connections / 30s) when reinstalling on an active-UFW host.
        callbacks.onLog(.command, .preparingAptSources)
        try await runAptPrepare(
            creds: creds,
            refreshLists: false,
            upgradeAptSafely: true,
            promotePendingInstaller: true,
            requireReadyMarker: false,
            callbacks: callbacks
        )
        callbacks.onLog(.success, .aptSourcesUpdated)

        let bootIDBefore = try await readBootID(creds: creds, callbacks: callbacks)
        try await savePendingRebootBootID(creds: creds, rebootNumber: 1, bootID: bootIDBefore, callbacks: callbacks)
        let args = config.buildInstallerArguments(activeSSHPort: activePort)
        let quotedArgs = args.map(HardeningScripts.shellQuote).joined(separator: " ")
        callbacks.onLog(.command, .runningInstallerStep1(args: quotedArgs))

        try await runInstallerPassWithRebootAndAptRetry(
            command: "bash /root/deployzap/install_amneziawg.sh \(quotedArgs)",
            config: config,
            creds: creds,
            stage: .baseStep1Reboot1,
            rebootNumber: 1,
            expectedSetupState: 2,
            bootIDBefore: bootIDBefore,
            callbacks: callbacks
        )
    }

    // MARK: - Stage 3: Resume Step 2 (DKMS / AWG) + Reboot #2

    private func runBaseStep2AndReboot(config: DeployConfig, activePort: Int, state: RunState, callbacks: DeploymentCallbacks) async throws {
        guard let creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        let setupState = try await readSetupState(creds: creds, callbacks: callbacks)
        switch setupState {
        case .absent:
            switch try await probeCompletedInstallation(creds: creds, callbacks: callbacks) {
            case .complete:
                callbacks.onLog(.info, .skippingReboot2(setupState: 99))
                return
            case .inconsistent:
                throw UserFacingError.incompleteInstallStateDetected
            case .notInstalled:
                break
            }
        case .present(let existingState) where existingState >= 3:
            let marker = try await readPendingRebootBootID(creds: creds, rebootNumber: 2, callbacks: callbacks)
            switch marker {
            case .present(let savedBoot):
                let currentBoot = try await readBootID(creds: creds, callbacks: callbacks)
                if currentBoot == savedBoot {
                    if try await tryRecoverPendingReboot(
                        creds: creds,
                        stage: .baseStep2Reboot2,
                        rebootNumber: 2,
                        savedBoot: savedBoot,
                        expectedSetupState: 3,
                        callbacks: callbacks
                    ) {
                        return
                    }
                    throw UserFacingError.rebootRequiredBeforeResume(rebootNumber: 2)
                }
                callbacks.onLog(.info, .skippingReboot2(setupState: existingState))
                return
            case .absent:
                let currentBoot = try await readBootID(creds: creds, callbacks: callbacks)
                try await savePendingRebootBootID(creds: creds, rebootNumber: 2, bootID: currentBoot, callbacks: callbacks)
                throw UserFacingError.rebootVerificationRequired(rebootNumber: 2)
            }
        case .present:
            break
        }

        try await ensureAptResilienceDropIn(creds: creds, repairDpkgState: true, callbacks: callbacks)

        let bootIDBefore = try await readBootID(creds: creds, callbacks: callbacks)
        try await savePendingRebootBootID(creds: creds, rebootNumber: 2, bootID: bootIDBefore, callbacks: callbacks)
        let cmd = "[ -x /root/deployzap/install_amneziawg.sh ] || { echo 'DZ_INSTALLER_MISSING=1' >&2; exit 127; }; grep -q -- '--no-reboot' /root/deployzap/install_amneziawg.sh || { echo 'DZ_INSTALLER_LEGACY_NO_REBOOT=1' >&2; exit 64; }; bash /root/deployzap/install_amneziawg.sh --yes --no-reboot --no-color --ssh-port=\(activePort)"
        callbacks.onLog(.command, .resumingInstallerStep2)

        try await runInstallerPassWithRebootAndAptRetry(
            command: cmd,
            config: config,
            creds: creds,
            stage: .baseStep2Reboot2,
            rebootNumber: 2,
            expectedSetupState: 3,
            bootIDBefore: bootIDBefore,
            callbacks: callbacks
        )
    }

    private func runInstallerPassWithRebootAndAptRetry(
        command: String,
        config: DeployConfig,
        creds: SSHCredentials,
        stage: PipelineStageID,
        rebootNumber: Int,
        expectedSetupState: Int,
        bootIDBefore: String,
        callbacks: DeploymentCallbacks
    ) async throws {
        let res = try await runInstallerCommandWithAptRetry(
            command: command,
            creds: creds,
            acceptExitCode75: true,
            prewarmAmneziaPackages: rebootNumber == 2,
            callbacks: callbacks
        )

        switch evaluateInstallerPassOutcome(result: res) {
        case .triggerRebootAndWait:
            if rebootNumber == 1 {
                callbacks.onLog(.info, .step1FinishedWaitingReboot1(exitCode: res.exitCode))
            } else {
                callbacks.onLog(.info, .step2FinishedWaitingReboot2(exitCode: res.exitCode))
            }
            try await triggerControlledReboot(creds: creds, callbacks: callbacks)
            try await waitForReboot(
                creds: creds,
                stage: stage,
                rebootNumber: rebootNumber,
                previousBootID: bootIDBefore,
                expectedSetupState: expectedSetupState,
                callbacks: callbacks
            )
        case .completedWithoutReboot:
            let setupState = try await readSetupState(creds: creds, callbacks: callbacks)
            switch setupState {
            case .absent:
                switch try await probeCompletedInstallation(creds: creds, callbacks: callbacks) {
                case .complete:
                    callbacks.onLog(.success, .baseInstallerCompleted)
                    return
                case .inconsistent, .notInstalled:
                    throw UserFacingError.incompleteInstallStateDetected
                }
            case .present(let actualState):
                throw UserFacingError.rebootStateMismatch(
                    rebootNumber: rebootNumber,
                    expectedState: expectedSetupState,
                    actualState: actualState
                )
            }
        case .failed:
            throw UserFacingError.remoteCommandFailed(exitCode: res.exitCode)
        }
    }

    private func runInstallerCommandWithAptRetry(
        command: String,
        creds: SSHCredentials,
        acceptExitCode75: Bool,
        prewarmAmneziaPackages: Bool,
        callbacks: DeploymentCallbacks
    ) async throws -> SSHCommandResult {
        let maxRetries = max(0, timing.maxAptRetries)
        var rateLimitRetriesUsed = 0

        var attempt = 0
        while attempt <= maxRetries {
            try Task.checkCancellation()
            let res = try await ssh.run(credentials: creds, command: command) { line in
                callbacks.onLog(.info, .raw(line))
            }
            if res.exitCode == 0 || (acceptExitCode75 && res.exitCode == 75) {
                return res
            }

            let combinedOut = res.stdout + "\n" + res.stderr
            if combinedOut.contains("DZ_INSTALLER_MISSING=1") {
                throw UserFacingError.incompleteManualInstallationRequiresCleanup
            }
            if combinedOut.contains("DZ_INSTALLER_LEGACY_NO_REBOOT=1") {
                throw UserFacingError.installerUnsupportedVersion(version: nil)
            }
            if res.exitCode == 2 {
                throw UserFacingError.remoteCommandFailed(exitCode: 2)
            }
            if !acceptExitCode75 && res.exitCode == 75 {
                throw UserFacingError.incompleteInstallStateDetected
            }
            // Handle ambiguous SSH transport loss (exit 255) BEFORE APT text matching so we never blindly
            // re-run an installer that may have already advanced `setup_state` on the VPS.
            if res.exitCode == 255 {
                let classified = UserFacingError.classifySSHStderr(
                    res.stderr,
                    exitCode: res.exitCode,
                    host: creds.host,
                    port: creds.port,
                    stdout: res.stdout
                )
                // If TCP SYN was rejected by `ufw limit` before sshd launched the script (empty stdout),
                // wait out the rate-limit window and retry cleanly without burning an APT retry.
                if classified == .connectionRefused, res.stdout.isEmpty, rateLimitRetriesUsed < 2 {
                    rateLimitRetriesUsed += 1
                    let waitSeconds = max(Double(rateLimitRetriesUsed) * timing.rateLimitRetryBaseSeconds, timing.rateLimitRefusedWaitSeconds)
                    callbacks.onLog(
                        .info,
                        .retryingSSHRateLimit(
                            attempt: rateLimitRetriesUsed,
                            maxAttempts: 2,
                            waitSeconds: max(0, Int(waitSeconds.rounded()))
                        )
                    )
                    if waitSeconds > 0 {
                        try await Task.sleep(for: .seconds(waitSeconds))
                    }
                    continue
                }
                throw SSHError.userFacing(classified, rawDetail: res.stderr)
            }
            if attempt < maxRetries, HardeningScripts.isTransientAptRepositoryError(combinedOut) {
                let retryNumber = attempt + 1
                let waitSeconds = max(0, Int((Double(retryNumber) * timing.aptRetryBaseSeconds).rounded()))
                callbacks.onLog(
                    .warning,
                    .retryingTransientAptError(attempt: retryNumber, maxAttempts: maxRetries, waitSeconds: waitSeconds)
                )
                if waitSeconds > 0 {
                    try await Task.sleep(for: .seconds(waitSeconds))
                }
                try await runAptPrepare(
                    creds: creds,
                    refreshLists: true,
                    prewarmAmneziaPackages: prewarmAmneziaPackages,
                    callbacks: callbacks
                )
                attempt += 1
                continue
            }

            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(
                    res.stderr,
                    exitCode: res.exitCode,
                    host: creds.host,
                    port: creds.port,
                    stdout: res.stdout
                ),
                rawDetail: res.stderr
            )
        }

        throw UserFacingError.remoteCommandFailed(exitCode: 1)
    }

    private enum InstallerPassOutcome {
        case triggerRebootAndWait
        case completedWithoutReboot
        case failed
    }

    /// Evaluates `--yes --no-reboot` exit codes per `bivlked/amneziawg-installer` v6.3.11+ contract:
    /// `75` = step saved, host reboot required; `0` = setup completed; anything else (`2` invalid CLI args, etc.) = failure.
    private func evaluateInstallerPassOutcome(result: SSHCommandResult) -> InstallerPassOutcome {
        if result.exitCode == 75 {
            return .triggerRebootAndWait
        }
        if result.exitCode == 0 {
            return .completedWithoutReboot
        }
        return .failed
    }

    /// Checks whether the VPS is idle (`DZ_INSTALLER_BUSY=0`) before automatically triggering
    /// a pending reboot on Stage 3/4 resume (e.g., after an SSH drop during DKMS build where the
    /// installer finished its pass on the server and updated `setup_state` without rebooting).
    /// Fails closed (returns `false`) if the installer/dpkg is still running or the probe is inconclusive.
    private func tryRecoverPendingReboot(
        creds: SSHCredentials,
        stage: PipelineStageID,
        rebootNumber: Int,
        savedBoot: String,
        expectedSetupState: Int,
        callbacks: DeploymentCallbacks
    ) async throws -> Bool {
        let probe: SSHCommandResult
        do {
            probe = try await runStateProbeWithRetry(
                creds: creds,
                command: HardeningScripts.buildInstallerBusyCheckScript(),
                probeLabel: "installer-busy-check",
                connectTimeoutSeconds: 8,
                callbacks: callbacks
            )
        } catch is CancellationError {
            throw CancellationError()
        } catch let sshErr as SSHError where Self.isFatalProbeSSHError(sshErr.userFacingError) {
            throw sshErr
        } catch {
            return false
        }
        guard probe.exitCode == 0 else { return false }
        let lines = probe.stdout.split(whereSeparator: \.isNewline).map {
            String($0).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard lines.contains("DZ_INSTALLER_BUSY=0"), !lines.contains("DZ_INSTALLER_BUSY=1") else {
            return false
        }

        callbacks.onLog(.info, .resumingPendingReboot(rebootNumber: rebootNumber))
        try await triggerControlledReboot(creds: creds, callbacks: callbacks)
        try await waitForReboot(
            creds: creds,
            stage: stage,
            rebootNumber: rebootNumber,
            previousBootID: savedBoot,
            expectedSetupState: expectedSetupState,
            callbacks: callbacks
        )
        return true
    }

    private func triggerControlledReboot(creds: SSHCredentials, callbacks: DeploymentCallbacks) async throws {
        let script = HardeningScripts.buildControlledRebootScript()
        var res = try await ssh.run(credentials: creds, command: script) { line in
            if line != "DZ_REBOOT_TRIGGERED=1" {
                callbacks.onLog(.info, .raw(line))
            }
        }
        for attempt in 1...2 {
            guard res.exitCode == 255, res.stdout.isEmpty else { break }
            let preClassified = UserFacingError.classifySSHStderr(
                res.stderr,
                exitCode: res.exitCode,
                host: creds.host,
                port: creds.port
            )
            guard preClassified == .connectionRefused else { break }
            try Task.checkCancellation()
            let waitSeconds = max(Double(attempt) * timing.rateLimitRetryBaseSeconds, timing.rateLimitRefusedWaitSeconds)
            callbacks.onLog(
                .info,
                .retryingSSHRateLimit(
                    attempt: attempt,
                    maxAttempts: 2,
                    waitSeconds: max(0, Int(waitSeconds.rounded()))
                )
            )
            if waitSeconds > 0 {
                try await Task.sleep(for: .seconds(waitSeconds))
            }
            res = try await ssh.run(credentials: creds, command: script) { line in
                if line != "DZ_REBOOT_TRIGGERED=1" {
                    callbacks.onLog(.info, .raw(line))
                }
            }
        }
        if res.exitCode == 0 && res.stdout.contains("DZ_REBOOT_TRIGGERED=1") {
            return
        }
        let preClassified = UserFacingError.classifySSHStderr(
            res.stderr,
            exitCode: res.exitCode,
            host: creds.host,
            port: creds.port
        )
        switch preClassified {
        case .authenticationFailed, .hostKeyMismatch, .hostNotFound, .connectionRefused:
            throw SSHError.userFacing(preClassified, rawDetail: res.stderr)
        default:
            break
        }
        if [255, 129, 137, 143].contains(res.exitCode) {
            return
        }
        let lowerStderr = res.stderr.lowercased()
        if lowerStderr.contains("closed by remote host")
            || lowerStderr.contains("connection closed")
            || lowerStderr.contains("connection reset") {
            return
        }
        let reportedCode: Int32 = res.exitCode == 0 ? 1 : res.exitCode
        throw SSHError.userFacing(
            UserFacingError.classifySSHStderr(
                res.stderr,
                exitCode: reportedCode,
                host: creds.host,
                port: creds.port,
                stdout: res.stdout
            ),
            rawDetail: res.stderr
        )
    }

    private func ensureAptResilienceDropIn(
        creds: SSHCredentials,
        repairDpkgState: Bool,
        callbacks: DeploymentCallbacks
    ) async throws {
        try await runAptPrepare(
            creds: creds,
            refreshLists: false,
            repairDpkgState: repairDpkgState,
            callbacks: callbacks
        )
    }

    private func runAptPrepare(
        creds: SSHCredentials,
        refreshLists: Bool,
        repairDpkgState: Bool = false,
        prewarmAmneziaPackages: Bool = false,
        upgradeAptSafely: Bool = false,
        promotePendingInstaller: Bool = false,
        requireReadyMarker: Bool = true,
        callbacks: DeploymentCallbacks
    ) async throws {
        let script = HardeningScripts.buildAptPrepareScript(
            refreshLists: refreshLists,
            repairDpkgState: repairDpkgState,
            prewarmAmneziaPackages: prewarmAmneziaPackages,
            upgradeAptSafely: upgradeAptSafely,
            promotePendingInstaller: promotePendingInstaller
        )
        let res = try await runWithRateLimitRetry(
            creds: creds,
            command: script,
            connectTimeoutSeconds: 15,
            callbacks: callbacks
        ) { line in
            if line != "DZ_APT_READY=1" {
                callbacks.onLog(.info, .raw(line))
            }
        }
        guard res.exitCode == 0, (!requireReadyMarker || res.stdout.contains("DZ_APT_READY=1")) else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(
                    res.stderr,
                    exitCode: res.exitCode,
                    host: creds.host,
                    port: creds.port,
                    stdout: res.stdout
                ),
                rawDetail: res.stderr
            )
        }
    }

    // MARK: - Stage 4: Finalize Base Installer (Steps 3-99)

    private func runBaseFinalize(config: DeployConfig, activePort: Int, state: RunState, callbacks: DeploymentCallbacks) async throws {
        guard let creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        let setupState = try await readSetupState(creds: creds, callbacks: callbacks)
        switch setupState {
        case .absent:
            switch try await probeCompletedInstallation(creds: creds, callbacks: callbacks) {
            case .complete:
                try await finalizeBaseArtifacts(config: config, creds: creds, callbacks: callbacks)
                callbacks.onLog(.success, .baseInstallerCompleted)
                return
            case .inconsistent:
                throw UserFacingError.incompleteInstallStateDetected
            case .notInstalled:
                break
            }
        case .present(let existingState) where existingState >= 3:
            let marker = try await readPendingRebootBootID(creds: creds, rebootNumber: 2, callbacks: callbacks)
            let currentBoot = try await readBootID(creds: creds, callbacks: callbacks)
            switch marker {
            case .present(let savedBoot):
                if currentBoot == savedBoot {
                    throw UserFacingError.rebootRequiredBeforeResume(rebootNumber: 2)
                }
            case .absent:
                try await savePendingRebootBootID(creds: creds, rebootNumber: 2, bootID: currentBoot, callbacks: callbacks)
                throw UserFacingError.rebootVerificationRequired(rebootNumber: 2)
            }
        case .present:
            break
        }

        try await ensureAptResilienceDropIn(creds: creds, repairDpkgState: false, callbacks: callbacks)

        let cmd = "[ -x /root/deployzap/install_amneziawg.sh ] || { echo 'DZ_INSTALLER_MISSING=1' >&2; exit 127; }; grep -q -- '--no-reboot' /root/deployzap/install_amneziawg.sh || { echo 'DZ_INSTALLER_LEGACY_NO_REBOOT=1' >&2; exit 64; }; bash /root/deployzap/install_amneziawg.sh --yes --no-reboot --no-color --ssh-port=\(activePort)"
        callbacks.onLog(.command, .finalizingBaseInstaller)
        _ = try await runInstallerCommandWithAptRetry(
            command: cmd,
            creds: creds,
            acceptExitCode75: false,
            prewarmAmneziaPackages: false,
            callbacks: callbacks
        )

        try await finalizeBaseArtifacts(config: config, creds: creds, callbacks: callbacks)
        callbacks.onLog(.success, .baseInstallerCompleted)
    }

    private func finalizeBaseArtifacts(
        config: DeployConfig,
        creds: SSHCredentials,
        callbacks: DeploymentCallbacks
    ) async throws {
        let trimmedDNS = config.clientDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        var dnsCmd: String? = nil
        if !trimmedDNS.isEmpty {
            guard let builtDNS = HardeningScripts.buildUpdateClientDNSScript(dnsList: trimmedDNS),
                  !builtDNS.isEmpty else {
                throw UserFacingError.invalidConfiguration
            }
            dnsCmd = builtDNS
        }
        let combinedScript = HardeningScripts.buildFinalizeBaseArtifactsScript(dnsCmd: dnsCmd)
        let res = try await runWithRateLimitRetry(creds: creds, command: combinedScript, callbacks: callbacks)
        if res.stdout.contains("DZ_FINALIZE_STATE_PRESENT=") || res.stdout.contains("DZ_FINALIZE_INCOMPLETE=1") {
            throw UserFacingError.incompleteInstallStateDetected
        }
        if res.exitCode != 0 {
            if res.exitCode == 255 {
                throw SSHError.userFacing(
                    UserFacingError.classifySSHStderr(res.stderr, exitCode: res.exitCode, host: creds.host, port: creds.port),
                    rawDetail: res.stderr
                )
            }
            if !trimmedDNS.isEmpty {
                throw UserFacingError.dnsUpdateFailed
            }
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(res.stderr, exitCode: res.exitCode, host: creds.host, port: creds.port, stdout: res.stdout),
                rawDetail: res.stderr
            )
        }
        if !trimmedDNS.isEmpty, !res.stdout.contains("DZ_DNS_UPDATED=1") {
            throw UserFacingError.dnsUpdateFailed
        }
    }

    // MARK: - Stage 5: Post-Install Hardening

    private func runPostHardening(config: DeployConfig, activePort: Int, previousSSHPort: Int? = nil, state: inout RunState, callbacks: DeploymentCallbacks) async throws {
        guard let creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        // Stage 5a (1 SSH call): remove bundled profiles + probe live AWG / UFW / Fail2ban state.
        let probePrefixes = [
            "DZ_AWG_ADDR=",
            "DZ_AWG_PORT=",
            "DZ_AWG_PROTO=",
            "DZ_CUR_SSH_CLIENT=",
            "DZ_UFW_ACTIVE=",
            "DZ_UFW_PORT22_PRESENT=",
            "DZ_F2B_ACTIVE="
        ]
        callbacks.onLog(.command, .removingBundledProfiles)
        let stage5aScript = HardeningScripts.buildRemoveBundledProfilesScript()
            + "\n"
            + HardeningScripts.buildLiveServerProbeScript(activeSSHPort: activePort)
        let stage5aRes = try await runWithRateLimitRetry(creds: creds, command: stage5aScript, callbacks: callbacks) { line in
            if !probePrefixes.contains(where: { line.hasPrefix($0) }) {
                callbacks.onLog(.info, .raw(line))
            }
        }
        if stage5aRes.exitCode == 255 {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(stage5aRes.stderr, exitCode: 255, host: creds.host, port: creds.port),
                rawDetail: stage5aRes.stderr
            )
        }
        guard stage5aRes.exitCode == 0, stage5aRes.stdout.contains("DZ_BUNDLED_REMOVED=1") else {
            throw UserFacingError.bundledProfilesRemovalFailed
        }
        callbacks.onLog(.success, .bundledProfilesCleaned(exitCode: stage5aRes.exitCode))

        try parseLiveServerProbeOutput(stage5aRes.stdout, activePort: activePort, state: &state)
        callbacks.onLog(.info, .liveAWGConfig(protocolVersion: state.detectedAWGProtocol, port: state.detectedAWGPort, subnetCIDR: state.detectedAWGSubnetCIDR))

        // Stage 5b (1 SSH call): audit UFW rules + configure Fail2ban while preserving exact UFW error taxonomy.
        callbacks.onLog(.command, .auditingUFWRules)
        let ufwScript = HardeningScripts.buildUFWCleanupScript(activeSSHPort: activePort, awgPort: state.detectedAWGPort, previousSSHPort: previousSSHPort)
        let jailLocal = HardeningScripts.buildFail2banJailLocal(
            sshPort: activePort,
            awgSubnetCIDR: state.detectedAWGSubnetCIDR,
            clientIPv4: state.capturedClientIPv4,
            banTime: config.fail2banBanTime,
            findTime: config.fail2banFindTime,
            maxRetry: config.fail2banMaxRetry,
            extraIgnoreIPs: config.fail2banExtraIgnoreIPs
        )
        let f2bScript = HardeningScripts.buildFail2banApplyScript(jailLocalContent: jailLocal)
        let stage5bScript = ufwScript + "\n" + f2bScript
        let ufwDoneFlag = OneShotFlag()
        let stage5bRes = try await runWithRateLimitRetry(creds: creds, command: stage5bScript, callbacks: callbacks) { line in
            callbacks.onLog(.info, .raw(line))
            if line.trimmingCharacters(in: .whitespacesAndNewlines) == "DZ_UFW_CLEANED=1",
               ufwDoneFlag.markIfUnset() {
                callbacks.onLog(.success, .ufwRulesVerified)
                callbacks.onLog(.command, .configuringFail2ban(banTime: config.fail2banBanTime, maxRetry: config.fail2banMaxRetry, findTime: config.fail2banFindTime))
            }
        }
        guard stage5bRes.stdout.contains("DZ_UFW_CLEANED=1") else {
            if let (ruleNum, portSpec) = extractUFWConflictRule(stderr: stage5bRes.stderr, stdout: stage5bRes.stdout) {
                throw UserFacingError.ufwRuleConflict(ruleNumber: ruleNum, portSpec: portSpec)
            }
            throw UserFacingError.ufwVerificationFailed
        }
        if ufwDoneFlag.markIfUnset() {
            callbacks.onLog(.success, .ufwRulesVerified)
            callbacks.onLog(.command, .configuringFail2ban(banTime: config.fail2banBanTime, maxRetry: config.fail2banMaxRetry, findTime: config.fail2banFindTime))
        }
        state.ufwCleanedPort22 = (activePort != 22) && stage5bRes.stdout.contains("DZ_UFW_PORT22_REMOVED=1")
        guard stage5bRes.exitCode == 0 else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(stage5bRes.stderr, exitCode: stage5bRes.exitCode, host: creds.host, port: creds.port),
                rawDetail: stage5bRes.stderr
            )
        }
        guard stage5bRes.stdout.contains("DZ_F2B_ACTIVE=1") else {
            throw UserFacingError.fail2banVerificationFailed
        }
        state.fail2banActive = true
        state.hasProbedLiveState = true
        let exclusionsStr = HardeningScripts.formatFail2banExclusions(
            awgSubnetCIDR: state.detectedAWGSubnetCIDR,
            clientIPv4: state.capturedClientIPv4,
            extraIgnoreIPs: config.fail2banExtraIgnoreIPs
        )
        callbacks.onLog(.success, .fail2banActive(exclusions: exclusionsStr))
    }

    // MARK: - Stage 6: Generate Client Configs & Export Locally

    private func runClientsAndExport(
        config: DeployConfig,
        language: AppLanguage,
        activePort: Int,
        isResumedStage: Bool = false,
        state: inout RunState,
        callbacks: DeploymentCallbacks
    ) async throws -> DeploymentResult {
        guard let creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        // If resumed directly at Stage 7 (e.g. after app restart), fetch live AWG / UFW / Fail2ban state from VPS
        // so server-access.txt and Summary never display stale defaults.
        if !state.hasProbedLiveState {
            try await probeLiveServerState(creds: creds, activePort: activePort, state: &state, callbacks: callbacks)
        }

        let sanitizedNames = config.clients.map { ClientDevice.sanitizeName($0.name) }

        var downloaded: [DownloadedClientFiles] = []
        if isResumedStage {
            callbacks.onLog(.command, .creatingClients(names: sanitizedNames))
            downloaded = try await verifyAndAddMissingClients(
                config: config,
                creds: creds,
                sanitizedNames: sanitizedNames,
                requireManagedForExisting: true,
                callbacks: callbacks
            )
        } else {
            // Stage 6 (1 SSH call in happy path): create all requested client profiles and fetch their artifacts together.
            // On ambiguous transport drop (exit 255) or `exists` on retry, verify live peer/conf/PSK/managed state before adding missing clients.
            callbacks.onLog(.command, .creatingClients(names: sanitizedNames))
            let addAndFetchScript = HardeningScripts.buildAddAndFetchClientsScript(
                clientNames: sanitizedNames,
                disablePSK: config.disablePSK
            )
            let logFilter = BundleLogFilter()
            let initialRes = try await ssh.run(credentials: creds, command: addAndFetchScript, connectTimeoutSeconds: 15) { line in
                if logFilter.shouldEmit(line) {
                    callbacks.onLog(.info, .raw(line))
                }
            }

            let initialCombined = initialRes.stdout + "\n" + initialRes.stderr
            let initialReportsUnapplied = initialRes.stdout.contains("\"applied\":false") || initialRes.stdout.contains("\"applied\": false")
            let initialReportsExists = initialCombined.contains("\"status\":\"exists\"") || initialCombined.contains("\"status\": \"exists\"")

            if initialRes.exitCode == 0 && !initialReportsUnapplied {
                for name in sanitizedNames {
                    callbacks.onLog(.info, .downloadingClientConfigs(name: name))
                }
                let parsedFiles = HardeningScripts.parseClientBundleOutput(initialRes.stdout)
                for device in config.clients {
                    let safeName = ClientDevice.sanitizeName(device.name)
                    let files = parsedFiles[safeName] ?? [:]
                    let item = DownloadedClientFiles(
                        device: device,
                        confData: files["conf"],
                        confQRData: files["png"],
                        vpnURIData: files["vpnuri"],
                        vpnURIQRData: files["vpnuri.png"]
                    )
                    try item.validate(
                        saveConf: config.saveConfFiles,
                        saveQRAndVpnURI: config.saveQRAndVpnURI,
                        throwConfigDownloadErrorOnMissingConf: true
                    )
                    downloaded.append(item)
                }
            } else if initialReportsUnapplied || (initialRes.exitCode != 0 && initialRes.exitCode != 255 && initialReportsExists) {
                downloaded = try await verifyAndAddMissingClients(
                    config: config,
                    creds: creds,
                    sanitizedNames: sanitizedNames,
                    requireManagedForExisting: true,
                    callbacks: callbacks
                )
            } else {
                let initialClassified = UserFacingError.classifySSHStderr(
                    initialRes.stderr,
                    exitCode: initialRes.exitCode,
                    host: creds.host,
                    port: creds.port
                )
                guard initialRes.exitCode == 255 else {
                    throw SSHError.userFacing(initialClassified, rawDetail: initialRes.stderr)
                }
                switch initialClassified {
                case .authenticationFailed, .hostKeyMismatch, .hostNotFound:
                    throw SSHError.userFacing(initialClassified, rawDetail: initialRes.stderr)
                default:
                    break
                }

                var lastRecoveryError: SSHError = .userFacing(initialClassified, rawDetail: initialRes.stderr)
                var recovered: [DownloadedClientFiles]?

                for attempt in 1...2 {
                    try Task.checkCancellation()
                    let waitSeconds = Double(attempt) * timing.rateLimitRetryBaseSeconds
                    callbacks.onLog(
                        .info,
                        .retryingSSHRateLimit(
                            attempt: attempt,
                            maxAttempts: 2,
                            waitSeconds: max(0, Int(waitSeconds.rounded()))
                        )
                    )
                    if waitSeconds > 0 {
                        try await Task.sleep(for: .seconds(waitSeconds))
                    }

                    do {
                        recovered = try await verifyAndAddMissingClients(
                            config: config,
                            creds: creds,
                            sanitizedNames: sanitizedNames,
                            requireManagedForExisting: true,
                            callbacks: callbacks
                        )
                        break
                    } catch let sshErr as SSHError {
                        switch sshErr.userFacingError {
                        case .authenticationFailed, .hostKeyMismatch, .hostNotFound, .remoteCommandFailed:
                            throw sshErr
                        default:
                            lastRecoveryError = sshErr
                        }
                        if attempt == 2 {
                            throw lastRecoveryError
                        }
                    }
                }
                guard let recovered else {
                    throw lastRecoveryError
                }
                downloaded = recovered
            }
        }

        callbacks.onLog(.info, .savingFilesLocally(path: config.exportFolderPath))
        let result: DeploymentResult
        do {
            result = try LocalExporter.exportAll(
                config: config,
                language: language,
                finalSSHPort: activePort,
                awgProtocol: state.detectedAWGProtocol,
                awgPort: state.detectedAWGPort,
                awgSubnetCIDR: state.detectedAWGSubnetCIDR,
                clientIPv4Whitelisted: state.capturedClientIPv4,
                ufwCleanedPort22: state.ufwCleanedPort22,
                fail2banActive: state.fail2banActive,
                downloadedClients: downloaded
            )
        } catch let uf as UserFacingError {
            throw uf
        } catch SecureFileError.destinationNotRegularFile(let conflictPath) {
            throw UserFacingError.localExportDestinationConflict(path: conflictPath)
        } catch SecureFileError.rollbackIncomplete(let backupPath, let leftoverPaths, _) {
            throw UserFacingError.localExportRollbackFailed(
                path: config.exportFolderPath,
                backupPath: backupPath,
                leftoverPaths: leftoverPaths
            )
        } catch {
            throw UserFacingError.localExportFailed(path: config.exportFolderPath)
        }
        callbacks.onLog(.success, .allFilesSavedLocally)
        return result
    }

    private func verifyAndAddMissingClients(
        config: DeployConfig,
        creds: SSHCredentials,
        sanitizedNames: [String],
        requireManagedForExisting: Bool,
        callbacks: DeploymentCallbacks
    ) async throws -> [DownloadedClientFiles] {
        let verifyScript = HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: sanitizedNames)
        let verifyRes = try await runWithRateLimitRetry(creds: creds, command: verifyScript, callbacks: callbacks)
        guard verifyRes.exitCode == 0 else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(verifyRes.stderr, exitCode: verifyRes.exitCode, host: creds.host, port: creds.port),
                rawDetail: verifyRes.stderr
            )
        }

        let statuses = HardeningScripts.parseClientStatusOutput(verifyRes.stdout)
        let existingFiles = HardeningScripts.parseClientBundleOutput(verifyRes.stdout)
        let expectPSK = !config.disablePSK

        var verifiedByName: [String: DownloadedClientFiles] = [:]
        var missingDevices: [ClientDevice] = []

        for device in config.clients {
            let safeName = ClientDevice.sanitizeName(device.name)
            guard let st = statuses[safeName] else {
                throw UserFacingError.clientStateMismatch(clientName: safeName)
            }
            if !st.hasConf && !st.isServerPeer {
                missingDevices.append(device)
            } else if st.hasConf && st.isServerPeer && st.hasPSK == expectPSK {
                if requireManagedForExisting && st.isManaged != true {
                    throw UserFacingError.clientStateMismatch(clientName: safeName)
                }
                let files = existingFiles[safeName] ?? [:]
                let item = DownloadedClientFiles(
                    device: device,
                    confData: files["conf"],
                    confQRData: files["png"],
                    vpnURIData: files["vpnuri"],
                    vpnURIQRData: files["vpnuri.png"]
                )
                try item.validate(
                    saveConf: config.saveConfFiles,
                    saveQRAndVpnURI: config.saveQRAndVpnURI,
                    throwConfigDownloadErrorOnMissingConf: true
                )
                verifiedByName[safeName] = item
            } else {
                throw UserFacingError.clientStateMismatch(clientName: safeName)
            }
        }

        if !missingDevices.isEmpty {
            let missingNames = missingDevices.map { ClientDevice.sanitizeName($0.name) }
            let addMissingScript = HardeningScripts.buildAddAndFetchClientsScript(
                clientNames: missingNames,
                disablePSK: config.disablePSK
            )
            let missingLogFilter = BundleLogFilter()
            let addRes = try await ssh.run(credentials: creds, command: addMissingScript, connectTimeoutSeconds: 15) { line in
                if missingLogFilter.shouldEmit(line) {
                    callbacks.onLog(.info, .raw(line))
                }
            }
            guard addRes.exitCode == 0 else {
                throw SSHError.userFacing(
                    UserFacingError.classifySSHStderr(addRes.stderr, exitCode: addRes.exitCode, host: creds.host, port: creds.port),
                    rawDetail: addRes.stderr
                )
            }

            let reportsUnapplied = addRes.stdout.contains("\"applied\":false") || addRes.stdout.contains("\"applied\": false")
            let addedFiles: [String: [String: Data]]
            if reportsUnapplied {
                let reverifyScript = HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: missingNames)
                let reverifyRes = try await runWithRateLimitRetry(creds: creds, command: reverifyScript, callbacks: callbacks)
                guard reverifyRes.exitCode == 0 else {
                    throw SSHError.userFacing(
                        UserFacingError.classifySSHStderr(reverifyRes.stderr, exitCode: reverifyRes.exitCode, host: creds.host, port: creds.port),
                        rawDetail: reverifyRes.stderr
                    )
                }
                let reverifyStatuses = HardeningScripts.parseClientStatusOutput(reverifyRes.stdout)
                for device in missingDevices {
                    let safeName = ClientDevice.sanitizeName(device.name)
                    guard let st = reverifyStatuses[safeName], st.hasConf, st.isServerPeer, st.hasPSK == expectPSK, st.isManaged == true else {
                        throw UserFacingError.clientStateMismatch(clientName: safeName)
                    }
                }
                addedFiles = HardeningScripts.parseClientBundleOutput(reverifyRes.stdout)
            } else {
                addedFiles = HardeningScripts.parseClientBundleOutput(addRes.stdout)
            }

            for device in missingDevices {
                let safeName = ClientDevice.sanitizeName(device.name)
                let files = addedFiles[safeName] ?? [:]
                let item = DownloadedClientFiles(
                    device: device,
                    confData: files["conf"],
                    confQRData: files["png"],
                    vpnURIData: files["vpnuri"],
                    vpnURIQRData: files["vpnuri.png"]
                )
                try item.validate(
                    saveConf: config.saveConfFiles,
                    saveQRAndVpnURI: config.saveQRAndVpnURI,
                    throwConfigDownloadErrorOnMissingConf: true
                )
                verifiedByName[safeName] = item
            }
        }

        var ordered: [DownloadedClientFiles] = []
        for device in config.clients {
            let safeName = ClientDevice.sanitizeName(device.name)
            callbacks.onLog(.info, .downloadingClientConfigs(name: safeName))
            guard let item = verifiedByName[safeName] else {
                throw UserFacingError.clientStateMismatch(clientName: safeName)
            }
            ordered.append(item)
        }
        return ordered
    }

    // MARK: - Live State Probe & Rate Limit Retry

    private func extractUFWConflictRule(stderr: String, stdout: String) -> (Int, String)? {
        let combined = stderr + "\n" + stdout
        for line in combined.split(whereSeparator: \.isNewline) where line.hasPrefix("DZ_UFW_CONFLICT_RULE=") {
            let payload = String(line.dropFirst("DZ_UFW_CONFLICT_RULE=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if let colon = payload.firstIndex(of: ":"),
               let ruleNum = Int(payload[..<colon]) {
                let portSpec = String(payload[payload.index(after: colon)...])
                return (ruleNum, portSpec)
            }
        }
        return nil
    }

    private func probeLiveServerState(creds: SSHCredentials, activePort: Int, state: inout RunState, callbacks: DeploymentCallbacks? = nil) async throws {
        let probeScript = HardeningScripts.buildLiveServerProbeScript(activeSSHPort: activePort)
        let probeRes = try await runWithRateLimitRetry(creds: creds, command: probeScript, callbacks: callbacks)
        guard probeRes.exitCode == 0 else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(probeRes.stderr, exitCode: probeRes.exitCode, host: creds.host, port: creds.port),
                rawDetail: probeRes.stderr
            )
        }
        try parseLiveServerProbeOutput(probeRes.stdout, activePort: activePort, state: &state)
    }

    private func parseLiveServerProbeOutput(_ stdout: String, activePort: Int, state: inout RunState) throws {
        var ufwActive = false
        var ufwStatusOK = true
        var ufwPort22Present = true
        var parsedSubnetCIDR: String?
        var parsedAWGPort: Int?
        for line in stdout.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("DZ_AWG_ADDR=") {
                let raw = String(line.dropFirst("DZ_AWG_ADDR=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                let cidr = HardeningScripts.normalizeToNetworkCIDR(raw)
                if !raw.isEmpty && DeployConfig.isValidCIDR(cidr, ipv4PrefixRange: 16...30) {
                    parsedSubnetCIDR = cidr
                }
            } else if line.hasPrefix("DZ_AWG_PORT="),
                      let p = Int(line.dropFirst("DZ_AWG_PORT=".count).trimmingCharacters(in: .whitespacesAndNewlines)),
                      (1...65535).contains(p) {
                parsedAWGPort = p
            } else if line.hasPrefix("DZ_AWG_PROTO=") {
                let pr = String(line.dropFirst("DZ_AWG_PROTO=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if !pr.isEmpty { state.detectedAWGProtocol = pr }
            } else if line.hasPrefix("DZ_CUR_SSH_CLIENT="), state.capturedClientIPv4.isEmpty {
                let rawClient = String(line.dropFirst("DZ_CUR_SSH_CLIENT=".count))
                state.capturedClientIPv4 = HardeningScripts.extractIPv4FromSSHClient(rawClient)
            } else if line.hasPrefix("DZ_UFW_ACTIVE=") {
                ufwActive = line.dropFirst("DZ_UFW_ACTIVE=".count).trimmingCharacters(in: .whitespacesAndNewlines) == "1"
            } else if line.hasPrefix("DZ_UFW_STATUS_OK=") {
                ufwStatusOK = line.dropFirst("DZ_UFW_STATUS_OK=".count).trimmingCharacters(in: .whitespacesAndNewlines) == "1"
            } else if line.hasPrefix("DZ_UFW_PORT22_PRESENT=") {
                ufwPort22Present = line.dropFirst("DZ_UFW_PORT22_PRESENT=".count).trimmingCharacters(in: .whitespacesAndNewlines) == "1"
            } else if line.hasPrefix("DZ_F2B_ACTIVE=") {
                state.fail2banActive = line.dropFirst("DZ_F2B_ACTIVE=".count).trimmingCharacters(in: .whitespacesAndNewlines) == "1"
            }
        }
        guard let validPort = parsedAWGPort else {
            throw UserFacingError.liveAWGConfigReadFailed(file: "/etc/amnezia/amneziawg/awg0.conf", field: "ListenPort")
        }
        guard let validSubnet = parsedSubnetCIDR else {
            throw UserFacingError.liveAWGConfigReadFailed(file: "/etc/amnezia/amneziawg/awg0.conf", field: "Address")
        }
        if !ufwStatusOK {
            ufwPort22Present = true
        }
        state.detectedAWGPort = validPort
        state.detectedAWGSubnetCIDR = validSubnet
        state.ufwCleanedPort22 = (activePort != 22) && ufwActive && ufwStatusOK && !ufwPort22Present
        state.hasProbedLiveState = true
    }

    /// Retries transient SSH transport drops (exit 255) caused by `ufw limit` rate limiting right after firewall setup.
    private func runWithRateLimitRetry(
        creds: SSHCredentials,
        command: String,
        connectTimeoutSeconds: Int = 10,
        callbacks: DeploymentCallbacks? = nil,
        onOutputLine: (@Sendable (String) -> Void)? = nil
    ) async throws -> SSHCommandResult {
        var lastResult = try await ssh.run(
            credentials: creds,
            command: command,
            connectTimeoutSeconds: connectTimeoutSeconds,
            onOutputLine: onOutputLine
        )
        for attempt in 1...2 {
            guard lastResult.exitCode == 255 else { return lastResult }
            let classified = UserFacingError.classifySSHStderr(
                lastResult.stderr,
                exitCode: 255,
                host: creds.host,
                port: creds.port
            )
            switch classified {
            case .authenticationFailed, .hostKeyMismatch, .hostNotFound:
                return lastResult
            default:
                break
            }
            try Task.checkCancellation()
            let baseWait = Double(attempt) * timing.rateLimitRetryBaseSeconds
            let waitSeconds = classified == .connectionRefused
                ? max(baseWait, timing.rateLimitRefusedWaitSeconds)
                : baseWait
            callbacks?.onLog(
                .info,
                .retryingSSHRateLimit(
                    attempt: attempt,
                    maxAttempts: 2,
                    waitSeconds: max(0, Int(waitSeconds.rounded()))
                )
            )
            if waitSeconds > 0 {
                try await Task.sleep(for: .seconds(waitSeconds))
            }
            lastResult = try await ssh.run(
                credentials: creds,
                command: command,
                connectTimeoutSeconds: connectTimeoutSeconds,
                onOutputLine: onOutputLine
            )
        }
        return lastResult
    }

    // MARK: - Reboot Polling & Bounded State Probe Helpers

    private struct SSHProbeTimeoutError: Error {}

    private func runBoundedSSH(
        creds: SSHCredentials,
        command: String,
        connectTimeoutSeconds: Int,
        wallClockTimeoutSeconds: Double? = nil,
        hostKeyPolicy: SSHHostKeyPolicy = .strict,
        onOutputLine: (@Sendable (String) -> Void)? = nil
    ) async throws -> SSHCommandResult {
        let timeout = wallClockTimeoutSeconds ?? timing.probeCommandTimeoutSeconds
        let transport = self.ssh
        return try await withAsyncTimeout(
            seconds: timeout,
            timeoutError: { SSHProbeTimeoutError() }
        ) {
            try await transport.run(
                credentials: creds,
                command: command,
                connectTimeoutSeconds: connectTimeoutSeconds,
                hostKeyPolicy: hostKeyPolicy,
                onOutputLine: onOutputLine
            )
        }
    }

    private func runStateProbeWithRetry(
        creds: SSHCredentials,
        command: String,
        probeLabel: String,
        connectTimeoutSeconds: Int = 8,
        maxRetries: Int = 2,
        callbacks: DeploymentCallbacks? = nil
    ) async throws -> SSHCommandResult {
        var lastError: Error?
        var lastResult: SSHCommandResult?

        for attempt in 0...maxRetries {
            try Task.checkCancellation()
            let attemptStart = Date()
            var failureReason = ""
            var isConnectionRefused = false

            do {
                let res = try await runBoundedSSH(
                    creds: creds,
                    command: command,
                    connectTimeoutSeconds: connectTimeoutSeconds
                )
                if res.exitCode != 255 {
                    return res
                }
                let classified = UserFacingError.classifySSHStderr(
                    res.stderr,
                    exitCode: 255,
                    host: creds.host,
                    port: creds.port
                )
                switch classified {
                case .authenticationFailed, .hostKeyMismatch, .hostNotFound:
                    throw SSHError.userFacing(classified, rawDetail: res.stderr)
                case .connectionRefused:
                    isConnectionRefused = true
                    lastResult = res
                    lastError = nil
                    let detail = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    failureReason = detail.isEmpty ? "ssh exit 255" : detail
                default:
                    lastResult = res
                    lastError = nil
                    let detail = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                    failureReason = detail.isEmpty ? "ssh exit 255" : detail
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch let err as SSHError {
                switch err.userFacingError {
                case .authenticationFailed, .hostKeyMismatch, .hostNotFound:
                    throw err
                case .connectionRefused:
                    isConnectionRefused = true
                    lastError = err
                    lastResult = nil
                    failureReason = L10n(.en).errorMessage(err.userFacingError)
                default:
                    lastError = err
                    lastResult = nil
                    failureReason = L10n(.en).errorMessage(err.userFacingError)
                }
            } catch is SSHProbeTimeoutError {
                let err = SSHProbeTimeoutError()
                lastError = err
                lastResult = nil
                failureReason = "timeout"
            } catch {
                lastError = error
                lastResult = nil
                failureReason = error.localizedDescription
            }

            if attempt < maxRetries {
                let elapsed = max(0, Int(Date().timeIntervalSince(attemptStart).rounded()))
                let baseWait = Double(attempt + 1) * timing.stateProbeRetryBaseSeconds
                let waitSeconds = isConnectionRefused
                    ? max(baseWait, timing.rateLimitRefusedWaitSeconds)
                    : baseWait
                callbacks?.onLog(
                    .warning,
                    .retryingStateProbe(
                        target: probeLabel,
                        attempt: attempt + 1,
                        maxAttempts: maxRetries,
                        reason: failureReason,
                        elapsedSeconds: elapsed,
                        waitSeconds: max(0, Int(waitSeconds.rounded()))
                    )
                )
                if waitSeconds > 0 {
                    try await Task.sleep(for: .seconds(waitSeconds))
                }
            }
        }

        if let lastResult {
            return lastResult
        }
        throw lastError ?? SSHProbeTimeoutError()
    }

    private static func isFatalProbeSSHError(_ error: UserFacingError) -> Bool {
        switch error {
        case .authenticationFailed, .hostKeyMismatch, .hostNotFound:
            return true
        default:
            return false
        }
    }

    public static func canonicalBootID(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 36, let uuid = UUID(uuidString: trimmed) else { return nil }
        return uuid.uuidString.lowercased()
    }

    public static func isValidBootID(_ raw: String) -> Bool {
        canonicalBootID(raw) != nil
    }

    private func readBootID(creds: SSHCredentials, callbacks: DeploymentCallbacks? = nil) async throws -> String {
        let res: SSHCommandResult
        do {
            res = try await runStateProbeWithRetry(
                creds: creds,
                command: "cat /proc/sys/kernel/random/boot_id",
                probeLabel: "/proc/sys/kernel/random/boot_id",
                connectTimeoutSeconds: 10,
                callbacks: callbacks
            )
        } catch is SSHProbeTimeoutError {
            throw SSHError.userFacing(.connectionTimeout)
        }
        guard res.exitCode == 0 else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(res.stderr, exitCode: res.exitCode, host: creds.host, port: creds.port),
                rawDetail: res.stderr
            )
        }
        guard let canonical = Self.canonicalBootID(res.stdout) else {
            throw UserFacingError.remoteStateReadFailed(path: "/proc/sys/kernel/random/boot_id")
        }
        return canonical
    }

    private func executeStateProbe(
        creds: SSHCredentials,
        command: String,
        path: String,
        connectTimeoutSeconds: Int = 8,
        callbacks: DeploymentCallbacks? = nil
    ) async throws -> SSHCommandResult {
        let res: SSHCommandResult
        do {
            res = try await runStateProbeWithRetry(
                creds: creds,
                command: command,
                probeLabel: path,
                connectTimeoutSeconds: connectTimeoutSeconds,
                callbacks: callbacks
            )
        } catch is CancellationError {
            throw CancellationError()
        } catch let sshErr as SSHError where Self.isFatalProbeSSHError(sshErr.userFacingError) {
            throw sshErr
        } catch {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        guard res.exitCode == 0 else {
            if res.exitCode == 255 {
                let classified = UserFacingError.classifySSHStderr(res.stderr, exitCode: 255, host: creds.host, port: creds.port)
                if Self.isFatalProbeSSHError(classified) {
                    throw SSHError.userFacing(classified, rawDetail: res.stderr)
                }
            }
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        return res
    }

    private func probeCompletedInstallation(
        creds: SSHCredentials,
        callbacks: DeploymentCallbacks? = nil
    ) async throws -> HardeningScripts.CompletedInstallProbeResult {
        let path = "/root/awg/manage_amneziawg.sh"
        let res = try await executeStateProbe(
            creds: creds,
            command: HardeningScripts.buildCompletedInstallProbeScript(),
            path: path,
            callbacks: callbacks
        )
        guard let parsed = HardeningScripts.parseCompletedInstallProbeOutput(res.stdout) else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        return parsed
    }

    private func verifyPostRebootState(
        creds: SSHCredentials,
        rebootNumber: Int,
        expectedSetupState: Int,
        callbacks: DeploymentCallbacks? = nil
    ) async throws {
        let setupState = try await readSetupState(creds: creds, callbacks: callbacks)
        switch setupState {
        case .present(let st):
            guard st >= expectedSetupState else {
                throw UserFacingError.rebootStateMismatch(
                    rebootNumber: rebootNumber,
                    expectedState: expectedSetupState,
                    actualState: st
                )
            }
        case .absent:
            let installStatus = try await probeCompletedInstallation(creds: creds, callbacks: callbacks)
            guard installStatus == .complete else {
                throw UserFacingError.rebootStateMismatch(
                    rebootNumber: rebootNumber,
                    expectedState: expectedSetupState,
                    actualState: 0
                )
            }
        }
    }

    private enum RemoteMarkerReadResult: Equatable {
        case present(String)
        case absent
    }

    private enum SetupStateReadResult: Equatable {
        case present(Int)
        case absent
    }

    private func pendingRebootMarkerPath(rebootNumber: Int) -> String {
        "/root/deployzap/pending_reboot_\(rebootNumber)_boot_id"
    }

    private func savePendingRebootBootID(
        creds: SSHCredentials,
        rebootNumber: Int,
        bootID: String,
        callbacks: DeploymentCallbacks? = nil
    ) async throws {
        let path = pendingRebootMarkerPath(rebootNumber: rebootNumber)
        guard let canonicalBootID = Self.canonicalBootID(bootID) else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        let tmpTemplate = "/root/deployzap/pending_reboot_\(rebootNumber)_boot_id.XXXXXX"
        let cmd = "mkdir -p /root/deployzap && umask 077 && TMP=$(mktemp \(HardeningScripts.shellQuote(tmpTemplate))) && printf '%s\\n' \(HardeningScripts.shellQuote(canonicalBootID)) > \"$TMP\" && mv -f \"$TMP\" \(HardeningScripts.shellQuote(path)) && test -s \(HardeningScripts.shellQuote(path)) && echo 'DZ_PENDING_REBOOT_SAVED=1'"
        let res = try await executeStateProbe(creds: creds, command: cmd, path: path, callbacks: callbacks)
        guard res.stdout.contains("DZ_PENDING_REBOOT_SAVED=1") else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
    }

    private func readPendingRebootBootID(
        creds: SSHCredentials,
        rebootNumber: Int,
        fallbackBivlkedStep2Path: String? = nil,
        callbacks: DeploymentCallbacks? = nil
    ) async throws -> RemoteMarkerReadResult {
        let path = pendingRebootMarkerPath(rebootNumber: rebootNumber)
        var cmd = "if [ -e \(HardeningScripts.shellQuote(path)) ]; then V=$(cat \(HardeningScripts.shellQuote(path))) && printf 'DZ_PENDING_REBOOT_BOOT=%s\\n' \"$V\";"
        if let fallback = fallbackBivlkedStep2Path {
            cmd += " elif [ -e \(HardeningScripts.shellQuote(fallback)) ]; then V=$(cat \(HardeningScripts.shellQuote(fallback))) && printf 'DZ_PENDING_REBOOT_BOOT=%s\\n' \"$V\";"
        }
        cmd += " else printf 'DZ_PENDING_REBOOT_ABSENT=1\\n'; fi"
        let res = try await executeStateProbe(creds: creds, command: cmd, path: path, callbacks: callbacks)
        let lines = res.stdout.split(whereSeparator: \.isNewline).map(String.init)
        if lines.contains(where: { $0.trimmingCharacters(in: .whitespacesAndNewlines) == "DZ_PENDING_REBOOT_ABSENT=1" }) {
            return .absent
        }
        for line in lines where line.hasPrefix("DZ_PENDING_REBOOT_BOOT=") {
            let val = String(line.dropFirst("DZ_PENDING_REBOOT_BOOT=".count))
            guard let canonical = Self.canonicalBootID(val) else {
                throw UserFacingError.remoteStateReadFailed(path: path)
            }
            return .present(canonical)
        }
        throw UserFacingError.remoteStateReadFailed(path: path)
    }

    private func readSetupState(creds: SSHCredentials, callbacks: DeploymentCallbacks? = nil) async throws -> SetupStateReadResult {
        let path = "/root/awg/setup_state"
        let cmd = "if [ -e /root/awg/setup_state ]; then V=$(cat /root/awg/setup_state) && printf 'DZ_SETUP_STATE=%s\\n' \"$V\"; else printf 'DZ_SETUP_STATE_ABSENT=1\\n'; fi"
        let res = try await executeStateProbe(creds: creds, command: cmd, path: path, callbacks: callbacks)
        let lines = res.stdout.split(whereSeparator: \.isNewline).map(String.init)
        if lines.contains(where: { $0.trimmingCharacters(in: .whitespacesAndNewlines) == "DZ_SETUP_STATE_ABSENT=1" }) {
            return .absent
        }
        for line in lines where line.hasPrefix("DZ_SETUP_STATE=") {
            let raw = String(line.dropFirst("DZ_SETUP_STATE=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            guard let state = Int(raw) else {
                throw UserFacingError.remoteStateReadFailed(path: path)
            }
            return .present(state)
        }
        throw UserFacingError.remoteStateReadFailed(path: path)
    }

    private func waitForReboot(
        creds: SSHCredentials,
        stage: PipelineStageID,
        rebootNumber: Int,
        previousBootID: String,
        expectedSetupState: Int,
        callbacks: DeploymentCallbacks
    ) async throws {
        if timing.rebootInitialWaitSeconds > 0 {
            try await Task.sleep(for: .seconds(timing.rebootInitialWaitSeconds))
        }

        let deadline = Date().addingTimeInterval(timing.rebootTimeoutSeconds)
        var attempt = 0
        var sameBootStableCount = 0

        while Date() < deadline {
            try Task.checkCancellation()
            attempt += 1
            callbacks.onStageChanged(
                stage,
                .running(detail: .waitingForReboot(port: creds.port, attempt: attempt))
            )

            var pollRes: SSHCommandResult?
            do {
                let res = try await runBoundedSSH(
                    creds: creds,
                    command: "cat /proc/sys/kernel/random/boot_id",
                    connectTimeoutSeconds: 6
                )
                if res.exitCode == 255 {
                    let classified = UserFacingError.classifySSHStderr(res.stderr, exitCode: 255, host: creds.host, port: creds.port)
                    if Self.isFatalProbeSSHError(classified) {
                        throw SSHError.userFacing(classified, rawDetail: res.stderr)
                    }
                }
                pollRes = res
            } catch is CancellationError {
                throw CancellationError()
            } catch let sshErr as SSHError where Self.isFatalProbeSSHError(sshErr.userFacingError) {
                throw sshErr
            } catch {
                pollRes = nil
            }

            if let res = pollRes, res.exitCode == 0,
               let canonicalCurrent = Self.canonicalBootID(res.stdout) {
                let canonicalPrev = Self.canonicalBootID(previousBootID)
                if canonicalCurrent != canonicalPrev {
                    if timing.rebootStabilizeSeconds > 0 {
                        try await Task.sleep(for: .seconds(timing.rebootStabilizeSeconds))
                    }
                    try await verifyPostRebootState(
                        creds: creds,
                        rebootNumber: rebootNumber,
                        expectedSetupState: expectedSetupState,
                        callbacks: callbacks
                    )
                    callbacks.onLog(.success, .rebootVerified(rebootNumber: rebootNumber))
                    return
                }
                if canonicalCurrent == canonicalPrev {
                    sameBootStableCount += 1
                    // If SSH remained up with unchanged boot_id across 3 polls, verify whether installer actually
                    // reached reboot state and whether systemd is still running/degraded (reboot failed to start).
                    if sameBootStableCount >= 3 {
                        let setupRes = try await readSetupState(creds: creds, callbacks: callbacks)
                        switch setupRes {
                        case .present(let st) where st < expectedSetupState:
                            throw UserFacingError.remoteCommandFailed(exitCode: 1)
                        case .absent:
                            if (try await probeCompletedInstallation(creds: creds, callbacks: callbacks)) != .complete {
                                throw UserFacingError.remoteCommandFailed(exitCode: 1)
                            }
                        case .present:
                            break
                        }
                        if let sysRes = try? await runBoundedSSH(
                            creds: creds,
                            command: "systemctl is-system-running 2>/dev/null || true",
                            connectTimeoutSeconds: 6
                        ), sysRes.exitCode == 0 {
                            let sysState = sysRes.stdout.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                            if sysState == "running" || sysState == "degraded" {
                                throw UserFacingError.remoteCommandFailed(exitCode: 1)
                            }
                        }
                    }
                }
            }

            if timing.rebootPollIntervalSeconds > 0 {
                try await Task.sleep(for: .seconds(timing.rebootPollIntervalSeconds))
            }
        }

        throw UserFacingError.rebootTimeout(rebootNumber: rebootNumber)
    }
}
