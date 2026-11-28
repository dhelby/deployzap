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
    public let aptRetryBaseSeconds: Double
    public let maxAptRetries: Int

    public static let production = OrchestratorTiming(
        sshPortVerifyDelaySeconds: 2,
        rebootInitialWaitSeconds: 10,
        rebootPollIntervalSeconds: 5,
        rebootStabilizeSeconds: 3,
        rebootTimeoutSeconds: 300,
        rateLimitRetryBaseSeconds: 10,
        aptRetryBaseSeconds: 15,
        maxAptRetries: 3
    )

    public init(
        sshPortVerifyDelaySeconds: Double,
        rebootInitialWaitSeconds: Double,
        rebootPollIntervalSeconds: Double,
        rebootStabilizeSeconds: Double,
        rebootTimeoutSeconds: Double,
        rateLimitRetryBaseSeconds: Double,
        aptRetryBaseSeconds: Double = 15,
        maxAptRetries: Int = 3
    ) {
        self.sshPortVerifyDelaySeconds = sshPortVerifyDelaySeconds
        self.rebootInitialWaitSeconds = rebootInitialWaitSeconds
        self.rebootPollIntervalSeconds = rebootPollIntervalSeconds
        self.rebootStabilizeSeconds = rebootStabilizeSeconds
        self.rebootTimeoutSeconds = rebootTimeoutSeconds
        self.rateLimitRetryBaseSeconds = rateLimitRetryBaseSeconds
        self.aptRetryBaseSeconds = aptRetryBaseSeconds
        self.maxAptRetries = maxAptRetries
    }
}

private final class BundleLogFilter: @unchecked Sendable {
    private let lock = NSLock()
    private var suppressed = false

    func shouldEmit(_ line: String) -> Bool {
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

    private struct RunState {
        var activeCredentials: SSHCredentials?
        var capturedClientIPv4: String = ""
        var detectedAWGPort: Int = 39743
        var detectedAWGProtocol: String = "3.1"
        var detectedAWGSubnetCIDR: String = "10.9.9.0/24"
        var ufwCleanedPort22: Bool = false
        var fail2banActive: Bool = false
        var hasProbedLiveState: Bool = false
    }

    public init(
        ssh: any SSHTransport = SSHService(),
        installerURL: String = HardeningScripts.defaultInstallerURL,
        installerMinisigURL: String = HardeningScripts.defaultInstallerMinisigURL,
        timing: OrchestratorTiming = .production
    ) {
        self.ssh = ssh
        self.installerURL = installerURL
        self.installerMinisigURL = installerMinisigURL
        self.timing = timing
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
        let user = config.sshUser.trimmingCharacters(in: .whitespacesAndNewlines)

        if startFromStage.rawValue > PipelineStageID.hardening.rawValue {
            let resumedCreds = SSHCredentials(
                host: host,
                port: targetPort,
                username: user,
                password: config.activePasswordAfterHardening
            )
            state.activeCredentials = resumedCreds
            // Ensure host key is pinned on resumed connections (if e.g. resumed after restart on new port).
            if try await !ssh.hasPinnedHostKey(host: host, port: targetPort) {
                if try await ssh.hasPinnedHostKey(host: host, port: initialPort) {
                    try await ssh.migrateHostKey(host: host, fromPort: initialPort, toPort: targetPort)
                } else {
                    _ = try await ssh.inspectServer(credentials: resumedCreds, allowTrustOnFirstUse: true)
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
                    try await runHardening(config: config, initialPort: initialPort, targetPort: targetPort, state: &state, callbacks: callbacks)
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
        state: inout RunState,
        callbacks: DeploymentCallbacks
    ) async throws {
        guard var creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        let initialPinned = try await ssh.hasPinnedHostKey(host: creds.host, port: creds.port)
        let targetPinned = (targetPort != creds.port)
            ? (try await ssh.hasPinnedHostKey(host: creds.host, port: targetPort))
            : initialPinned

        // Ensure host key is pinned for the initial port unless the target port is already pinned,
        // and allow falling through to target-port recovery if initialPort is unreachable during a port-migration resume.
        if !initialPinned && !targetPinned {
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
                        do {
                            _ = try await ssh.inspectServer(credentials: finalCandidate, allowTrustOnFirstUse: true)
                        } catch let err as SSHError {
                            if err.userFacingError != .authenticationFailed {
                                throw err
                            }
                        }
                    }
                }
                let probeCmd = isPortMigration
                    ? HardeningScripts.buildSSHPortDualListenProbeScript(oldPort: initialPort)
                    : "echo DZ_OK"
                if let probe = try? await ssh.run(credentials: finalCandidate, command: probeCmd, connectTimeoutSeconds: 5),
                   probe.exitCode == 0,
                   probe.stdout.contains("DZ_OK") {
                    if isPortMigration {
                        let oldPortStillOpen = probe.stdout.contains("DZ_OLD_SSH_PORT_OPEN=1")
                            || !probe.stdout.contains("DZ_OLD_SSH_PORT_OPEN=0")
                        if oldPortStillOpen {
                            callbacks.onLog(.info, .finalizingSSHPort(port: targetPort))
                            let finalizeScript = HardeningScripts.buildSSHPortFinalizeScript(newPort: targetPort, oldPort: initialPort)
                            let finRes = try await ssh.run(credentials: finalCandidate, command: finalizeScript) { line in
                                callbacks.onLog(.info, .raw(line))
                            }
                            guard finRes.exitCode == 0 else {
                                throw SSHError.userFacing(
                                    UserFacingError.classifySSHStderr(finRes.stderr, exitCode: finRes.exitCode, host: finalCandidate.host, port: targetPort),
                                    rawDetail: finRes.stderr
                                )
                            }
                            state.activeCredentials = finalCandidate
                            callbacks.onHardeningProgress?(config.changeRootPassword, true)
                            callbacks.onLog(.success, .reconnectedSSHPort(port: targetPort))
                            return
                        }
                    }
                    state.activeCredentials = finalCandidate
                    callbacks.onHardeningProgress?(config.changeRootPassword, config.changeSSHPort)
                    callbacks.onLog(.success, .targetSSHAlreadyActive(port: targetPort))
                    return
                }

                // Fallback within targetPort: SSH port already moved, but root password has not been rotated yet.
                if isPortMigration && config.changeRootPassword && creds.password != desiredPassword && !creds.password.isEmpty {
                    let altTargetCandidate = SSHCredentials(
                        host: creds.host,
                        port: targetPort,
                        username: creds.username,
                        password: creds.password
                    )
                    if let altProbe = try? await ssh.run(credentials: altTargetCandidate, command: probeCmd, connectTimeoutSeconds: 5),
                       altProbe.exitCode == 0,
                       altProbe.stdout.contains("DZ_OK") {
                        let oldPortStillOpen = altProbe.stdout.contains("DZ_OLD_SSH_PORT_OPEN=1")
                            || !altProbe.stdout.contains("DZ_OLD_SSH_PORT_OPEN=0")
                        if oldPortStillOpen {
                            callbacks.onLog(.info, .finalizingSSHPort(port: targetPort))
                            let finalizeScript = HardeningScripts.buildSSHPortFinalizeScript(newPort: targetPort, oldPort: initialPort)
                            let finRes = try await ssh.run(credentials: altTargetCandidate, command: finalizeScript) { line in
                                callbacks.onLog(.info, .raw(line))
                            }
                            guard finRes.exitCode == 0 else {
                                throw SSHError.userFacing(
                                    UserFacingError.classifySSHStderr(finRes.stderr, exitCode: finRes.exitCode, host: altTargetCandidate.host, port: targetPort),
                                    rawDetail: finRes.stderr
                                )
                            }
                        }
                        creds = altTargetCandidate
                        state.activeCredentials = altTargetCandidate
                        portAlreadyMoved = true
                        callbacks.onHardeningProgress?(false, true)
                        callbacks.onLog(.success, .targetSSHAlreadyActive(port: targetPort))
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
                if !dualRes.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK=")
                    && !dualRes.stderr.contains("DZ_SSH_PRECHECK_ABORTED=") {
                    callbacks.onLog(.warning, .rollingBackSSHPort(oldPort: oldPort, newPort: targetPort))
                    let rollbackScript = HardeningScripts.buildSSHPortRollbackScript(oldPort: oldPort, newPort: targetPort)
                    _ = try? await ssh.run(credentials: oldCreds, command: rollbackScript) { line in
                        callbacks.onLog(.info, .raw(line))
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
                if rbRes?.exitCode == 0 {
                    throw UserFacingError.sshPortBlockedRolledBack(port: targetPort, oldPort: oldPort)
                }
                throw UserFacingError.sshPortReconnectFailed(port: targetPort)
            }

            // Mac verified newPort end-to-end: now close oldPort exclusively over newCreds.
            callbacks.onLog(.info, .finalizingSSHPort(port: targetPort))
            let finalizeScript = HardeningScripts.buildSSHPortFinalizeScript(newPort: targetPort, oldPort: oldPort)
            let finRes = try await ssh.run(credentials: newCreds, command: finalizeScript) { line in
                callbacks.onLog(.info, .raw(line))
            }
            guard finRes.exitCode == 0 else {
                throw SSHError.userFacing(
                    UserFacingError.classifySSHStderr(finRes.stderr, exitCode: finRes.exitCode, host: newCreds.host, port: targetPort),
                    rawDetail: finRes.stderr
                )
            }

            state.activeCredentials = newCreds
            callbacks.onHardeningProgress?(passwordAlreadyDone, true)
            callbacks.onLog(.success, .reconnectedSSHPort(port: targetPort))
        } else {
            callbacks.onHardeningProgress?(passwordAlreadyDone, portAlreadyMoved)
            callbacks.onLog(.info, .sshPortUnchanged(port: creds.port))
        }
    }

    // MARK: - Stage 2: Download & Verify Latest Installer + Run Step 1 + Reboot #1

    private func runBaseStep1AndReboot(config: DeployConfig, activePort: Int, state: RunState, callbacks: DeploymentCallbacks) async throws {
        guard let creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        let setupState = try await readSetupState(creds: creds)
        switch setupState {
        case .absent:
            switch try await probeCompletedInstallation(creds: creds) {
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
                fallbackBivlkedStep2Path: "/root/awg/.boot_id_before_step2"
            )
            switch marker {
            case .present(let savedBoot):
                let currentBoot = try await readBootID(creds: creds)
                if currentBoot == savedBoot {
                    throw UserFacingError.rebootRequiredBeforeResume(rebootNumber: 1)
                }
                callbacks.onLog(.info, .skippingReboot1(setupState: existingState))
                return
            case .absent:
                if existingState >= 3 {
                    callbacks.onLog(.info, .skippingReboot1(setupState: existingState))
                    return
                }
                let currentBoot = try await readBootID(creds: creds)
                try await savePendingRebootBootID(creds: creds, rebootNumber: 1, bootID: currentBoot)
                throw UserFacingError.rebootVerificationRequired(rebootNumber: 1)
            }
        case .present:
            break
        }

        // Download latest release + detached minisign signature, verify cryptographically on Mac before running as root.
        callbacks.onLog(.command, .downloadingInstaller)
        let downloadScript = HardeningScripts.buildInstallerDownloadAndHashScript(
            installerURL: installerURL,
            minisigURL: installerMinisigURL
        )
        let dlRes = try await ssh.run(credentials: creds, command: downloadScript) { line in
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
        callbacks.onLog(.success, .installerSignatureVerified(trustedComment: trustedComment))

        let promoteRes = try await ssh.run(
            credentials: creds,
            command: "set -euo pipefail; mv /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh; chmod +x /root/deployzap/install_amneziawg.sh"
        )
        guard promoteRes.exitCode == 0 else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(promoteRes.stderr, exitCode: promoteRes.exitCode, host: creds.host, port: creds.port),
                rawDetail: promoteRes.stderr
            )
        }

        // Configure resilient APT defaults before starting the base script (base Pass 1 runs apt update after cleanup).
        callbacks.onLog(.command, .preparingAptSources)
        let aptPrepareScript = HardeningScripts.buildAptPrepareScript(
            forceIPv4: config.ipv6Policy == .disable,
            refreshLists: false
        )
        let aptPrepRes = try await ssh.run(credentials: creds, command: aptPrepareScript) { line in
            if line != "DZ_APT_READY=1" {
                callbacks.onLog(.info, .raw(line))
            }
        }
        guard aptPrepRes.exitCode == 0 else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(
                    aptPrepRes.stderr,
                    exitCode: aptPrepRes.exitCode,
                    host: creds.host,
                    port: creds.port,
                    stdout: aptPrepRes.stdout
                ),
                rawDetail: aptPrepRes.stderr
            )
        }
        callbacks.onLog(.success, .aptSourcesUpdated)

        let bootIDBefore = try await readBootID(creds: creds)
        try await savePendingRebootBootID(creds: creds, rebootNumber: 1, bootID: bootIDBefore)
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

        let setupState = try await readSetupState(creds: creds)
        switch setupState {
        case .absent:
            switch try await probeCompletedInstallation(creds: creds) {
            case .complete:
                callbacks.onLog(.info, .skippingReboot2(setupState: 99))
                return
            case .inconsistent:
                throw UserFacingError.incompleteInstallStateDetected
            case .notInstalled:
                break
            }
        case .present(let existingState) where existingState >= 3:
            let marker = try await readPendingRebootBootID(creds: creds, rebootNumber: 2)
            switch marker {
            case .present(let savedBoot):
                let currentBoot = try await readBootID(creds: creds)
                if currentBoot == savedBoot {
                    throw UserFacingError.rebootRequiredBeforeResume(rebootNumber: 2)
                }
                callbacks.onLog(.info, .skippingReboot2(setupState: existingState))
                return
            case .absent:
                let currentBoot = try await readBootID(creds: creds)
                try await savePendingRebootBootID(creds: creds, rebootNumber: 2, bootID: currentBoot)
                throw UserFacingError.rebootVerificationRequired(rebootNumber: 2)
            }
        case .present:
            break
        }

        // Ensure APT resilience drop-in is present even if resumed directly at Stage 4, and clean orphaned packages from Pass 1 cleanup.
        let aptConfigScript = HardeningScripts.buildAptPrepareScript(
            forceIPv4: config.ipv6Policy == .disable,
            refreshLists: false,
            autoremoveOrphans: true
        )
        _ = try? await ssh.run(credentials: creds, command: aptConfigScript)

        let bootIDBefore = try await readBootID(creds: creds)
        try await savePendingRebootBootID(creds: creds, rebootNumber: 2, bootID: bootIDBefore)
        let cmd = "[ -x /root/deployzap/install_amneziawg.sh ] || { echo 'DZ_INSTALLER_MISSING=1' >&2; exit 127; }; bash /root/deployzap/install_amneziawg.sh --yes --no-color --ssh-port=\(activePort)"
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
        let maxRetries = max(0, timing.maxAptRetries)
        var createdTemporaryIPv4Fallback = false

        for attempt in 0...maxRetries {
            try Task.checkCancellation()
            let res = try await ssh.run(credentials: creds, command: command) { line in
                callbacks.onLog(.info, .raw(line))
            }

            let outcome = await evaluateInstallerPassOutcome(
                result: res,
                creds: creds,
                bootIDBefore: bootIDBefore,
                expectedSetupState: expectedSetupState
            )
            switch outcome {
            case .rebootAlreadyCompleted:
                try await verifyPostRebootState(creds: creds, rebootNumber: rebootNumber, expectedSetupState: expectedSetupState)
                callbacks.onLog(.success, .rebootVerified(rebootNumber: rebootNumber))
                return
            case .waitForReboot:
                if rebootNumber == 1 {
                    callbacks.onLog(.info, .step1FinishedWaitingReboot1(exitCode: res.exitCode))
                } else {
                    callbacks.onLog(.info, .step2FinishedWaitingReboot2(exitCode: res.exitCode))
                }
                try await waitForReboot(
                    creds: creds,
                    stage: stage,
                    rebootNumber: rebootNumber,
                    previousBootID: bootIDBefore,
                    expectedSetupState: expectedSetupState,
                    callbacks: callbacks
                )
                return
            case .failed:
                let combinedOut = res.stdout + "\n" + res.stderr
                if combinedOut.contains("DZ_INSTALLER_MISSING=1") {
                    throw UserFacingError.incompleteManualInstallationRequiresCleanup
                }
                if HardeningScripts.containsExactRebootCommandFailure(combinedOut) {
                    if createdTemporaryIPv4Fallback {
                        _ = try? await ssh.run(credentials: creds, command: HardeningScripts.buildAptCleanupTemporaryFallbackScript())
                    }
                    let reportedCode: Int32 = (res.exitCode == 0 || res.exitCode == 255) ? 1 : res.exitCode
                    throw UserFacingError.remoteCommandFailed(exitCode: reportedCode)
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
                    let usedIPv6 = HardeningScripts.containsIPv6RepositoryError(combinedOut)
                    let useTempIPv4 = (config.ipv6Policy != .disable) && usedIPv6
                    if useTempIPv4 {
                        createdTemporaryIPv4Fallback = true
                    }
                    let refreshScript = HardeningScripts.buildAptPrepareScript(
                        forceIPv4: config.ipv6Policy == .disable,
                        refreshLists: true,
                        temporaryIPv4Fallback: useTempIPv4,
                        prewarmAmneziaPackages: rebootNumber == 2
                    )
                    let refreshRes = try await ssh.run(credentials: creds, command: refreshScript) { line in
                        if line != "DZ_APT_READY=1" {
                            callbacks.onLog(.info, .raw(line))
                        }
                    }
                    guard refreshRes.exitCode == 0, refreshRes.stdout.contains("DZ_APT_READY=1") else {
                        if createdTemporaryIPv4Fallback {
                            _ = try? await ssh.run(credentials: creds, command: HardeningScripts.buildAptCleanupTemporaryFallbackScript())
                        }
                        throw SSHError.userFacing(
                            UserFacingError.classifySSHStderr(
                                refreshRes.stderr,
                                exitCode: refreshRes.exitCode,
                                host: creds.host,
                                port: creds.port,
                                stdout: refreshRes.stdout
                            ),
                            rawDetail: refreshRes.stderr
                        )
                    }
                    continue
                }

                if createdTemporaryIPv4Fallback {
                    _ = try? await ssh.run(credentials: creds, command: HardeningScripts.buildAptCleanupTemporaryFallbackScript())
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
        }
    }

    private enum InstallerPassOutcome {
        case waitForReboot
        case rebootAlreadyCompleted
        case failed
    }

    /// Distinguishes an intentional `request_reboot()` exit (`reboot` + `exit 1` or SSH signal/drop)
    /// from an actual installer failure before reboot, avoiding both false failures and 5-minute hangs.
    private func evaluateInstallerPassOutcome(
        result: SSHCommandResult,
        creds: SSHCredentials,
        bootIDBefore: String,
        expectedSetupState: Int
    ) async -> InstallerPassOutcome {
        // Check exact `reboot` command failure BEFORE SSH transport drop or generic banners,
        // so an explicit `reboot` failure (e.g. `v6.3.8` "Команда reboot не удалась.") is reported
        // immediately even if the SSH session closed right after printing it.
        let combinedOut = result.stdout + "\n" + result.stderr
        if HardeningScripts.containsExactRebootCommandFailure(combinedOut) {
            return .failed
        }

        // SSH transport drop (255) or systemd shutdown signals (SIGHUP=129, SIGKILL=137, SIGTERM=143).
        if [255, 129, 137, 143].contains(result.exitCode) {
            return .waitForReboot
        }

        let lowerStderr = result.stderr.lowercased()
        if lowerStderr.contains("closed by remote host")
            || lowerStderr.contains("connection closed")
            || lowerStderr.contains("connection reset") {
            return .waitForReboot
        }

        // Check broader non-systemd/manual reboot messages below transport drop so stray strings
        // from unrelated commands never interrupt a legitimate `255` reboot disconnect.
        if HardeningScripts.containsExplicitRebootFailure(combinedOut) {
            return .failed
        }

        if result.exitCode == 0 {
            return .waitForReboot
        }

        if combinedOut.contains("Инициирована перезагрузка")
            || combinedOut.contains("ТРЕБУЕТСЯ ПЕРЕЗАГРУЗКА")
            || combinedOut.localizedCaseInsensitiveContains("Reboot initiated")
            || combinedOut.localizedCaseInsensitiveContains("REBOOT REQUIRED") {
            return .waitForReboot
        }

        // No reboot text marker: run a single fast state check on the VPS before deciding to fail immediately.
        let probeCmd = "printf 'BOOT=%s\\nSTATE=%s\\n' \"$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo '')\" \"$(cat /root/awg/setup_state 2>/dev/null || echo 0)\""
        guard let probe = try? await ssh.run(credentials: creds, command: probeCmd, connectTimeoutSeconds: 6),
              probe.exitCode == 0 else {
            // Host is already unreachable over SSH -> likely shutting down for reboot.
            return .waitForReboot
        }

        var currentBoot = ""
        var currentState = 0
        for line in probe.stdout.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("BOOT=") {
                currentBoot = String(line.dropFirst("BOOT=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            } else if line.hasPrefix("STATE="), let st = Int(line.dropFirst("STATE=".count).trimmingCharacters(in: .whitespacesAndNewlines)) {
                currentState = st
            }
        }

        if Self.isValidBootID(currentBoot) && currentBoot != bootIDBefore {
            if currentState >= expectedSetupState || currentState == 0 {
                return .rebootAlreadyCompleted
            }
            return .failed
        }
        if currentState >= expectedSetupState {
            return .waitForReboot
        }
        return .failed
    }

    // MARK: - Stage 4: Finalize Base Installer (Steps 3-99)

    private func runBaseFinalize(config: DeployConfig, activePort: Int, state: RunState, callbacks: DeploymentCallbacks) async throws {
        guard let creds = state.activeCredentials else { throw UserFacingError.invalidConfiguration }

        let setupState = try await readSetupState(creds: creds)
        switch setupState {
        case .absent:
            switch try await probeCompletedInstallation(creds: creds) {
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
            let marker = try await readPendingRebootBootID(creds: creds, rebootNumber: 2)
            let currentBoot = try await readBootID(creds: creds)
            switch marker {
            case .present(let savedBoot):
                if currentBoot == savedBoot {
                    throw UserFacingError.rebootRequiredBeforeResume(rebootNumber: 2)
                }
            case .absent:
                try await savePendingRebootBootID(creds: creds, rebootNumber: 2, bootID: currentBoot)
                throw UserFacingError.rebootVerificationRequired(rebootNumber: 2)
            }
        case .present:
            break
        }

        // Ensure APT resilience config exists in case Stage 4 was resumed directly.
        let aptConfigScript = HardeningScripts.buildAptPrepareScript(
            forceIPv4: config.ipv6Policy == .disable,
            refreshLists: false
        )
        _ = try? await ssh.run(credentials: creds, command: aptConfigScript)

        let cmd = "[ -x /root/deployzap/install_amneziawg.sh ] || { echo 'DZ_INSTALLER_MISSING=1' >&2; exit 127; }; bash /root/deployzap/install_amneziawg.sh --yes --no-color --ssh-port=\(activePort)"
        callbacks.onLog(.command, .finalizingBaseInstaller)

        let maxRetries = max(0, timing.maxAptRetries)
        var finalRes: SSHCommandResult?
        var createdTemporaryIPv4Fallback = false
        for attempt in 0...maxRetries {
            try Task.checkCancellation()
            let res = try await ssh.run(credentials: creds, command: cmd) { line in
                callbacks.onLog(.info, .raw(line))
            }
            if res.exitCode == 0 {
                finalRes = res
                break
            }
            let combinedOut = res.stdout + "\n" + res.stderr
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
                let useTempIPv4 = (config.ipv6Policy != .disable) && HardeningScripts.containsIPv6RepositoryError(combinedOut)
                if useTempIPv4 {
                    createdTemporaryIPv4Fallback = true
                }
                let refreshScript = HardeningScripts.buildAptPrepareScript(
                    forceIPv4: config.ipv6Policy == .disable,
                    refreshLists: true,
                    temporaryIPv4Fallback: useTempIPv4
                )
                let refreshRes = try await ssh.run(credentials: creds, command: refreshScript) { line in
                    if line != "DZ_APT_READY=1" {
                        callbacks.onLog(.info, .raw(line))
                    }
                }
                guard refreshRes.exitCode == 0, refreshRes.stdout.contains("DZ_APT_READY=1") else {
                    if createdTemporaryIPv4Fallback {
                        _ = try? await ssh.run(credentials: creds, command: HardeningScripts.buildAptCleanupTemporaryFallbackScript())
                    }
                    throw SSHError.userFacing(
                        UserFacingError.classifySSHStderr(
                            refreshRes.stderr,
                            exitCode: refreshRes.exitCode,
                            host: creds.host,
                            port: creds.port,
                            stdout: refreshRes.stdout
                        ),
                        rawDetail: refreshRes.stderr
                    )
                }
                continue
            }
            finalRes = res
            break
        }

        guard let res = finalRes, res.exitCode == 0 else {
            if createdTemporaryIPv4Fallback {
                _ = try? await ssh.run(credentials: creds, command: HardeningScripts.buildAptCleanupTemporaryFallbackScript())
            }
            let errRes = finalRes ?? SSHCommandResult(exitCode: 1, stdout: "", stderr: "")
            let errCombined = errRes.stdout + "\n" + errRes.stderr
            if errCombined.contains("DZ_INSTALLER_MISSING=1") {
                throw UserFacingError.incompleteManualInstallationRequiresCleanup
            }
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(
                    errRes.stderr,
                    exitCode: errRes.exitCode,
                    host: creds.host,
                    port: creds.port,
                    stdout: errRes.stdout
                ),
                rawDetail: errRes.stderr
            )
        }

        try await finalizeBaseArtifacts(config: config, creds: creds, callbacks: callbacks)
        callbacks.onLog(.success, .baseInstallerCompleted)
    }

    private func finalizeBaseArtifacts(
        config: DeployConfig,
        creds: SSHCredentials,
        callbacks: DeploymentCallbacks
    ) async throws {
        let trimmedDNS = config.clientDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        var scriptParts: [String] = ["set -euo pipefail"]
        if !trimmedDNS.isEmpty {
            guard let dnsCmd = HardeningScripts.buildUpdateClientDNSScript(dnsList: trimmedDNS),
                  !dnsCmd.isEmpty else {
                throw UserFacingError.invalidConfiguration
            }
            scriptParts.append(dnsCmd)
        }
        scriptParts.append(
            "rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf /root/deployzap/pending_reboot_1_boot_id /root/deployzap/pending_reboot_2_boot_id 2>/dev/null || true"
        )
        let combinedScript = scriptParts.joined(separator: "\n")
        let res = try await runWithRateLimitRetry(creds: creds, command: combinedScript, callbacks: callbacks)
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

        // Stage 6 (1 SSH call in happy path): create all requested client profiles and fetch their artifacts together.
        // On ambiguous transport drop (exit 255), verify live peer/conf/PSK state before retrying only missing clients.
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

        var downloaded: [DownloadedClientFiles] = []
        if initialRes.exitCode == 0 {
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

            var verifiedByName: [String: DownloadedClientFiles] = [:]
            var lastRecoveryError: SSHError = .userFacing(initialClassified, rawDetail: initialRes.stderr)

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

                let verifyFilter = BundleLogFilter()
                let verifyScript = HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: sanitizedNames)
                let verifyRes = try await runWithRateLimitRetry(creds: creds, command: verifyScript, callbacks: callbacks) { line in
                    if verifyFilter.shouldEmit(line) {
                        callbacks.onLog(.info, .raw(line))
                    }
                }
                guard verifyRes.exitCode == 0 else {
                    let cls = UserFacingError.classifySSHStderr(
                        verifyRes.stderr,
                        exitCode: verifyRes.exitCode,
                        host: creds.host,
                        port: creds.port
                    )
                    throw SSHError.userFacing(cls, rawDetail: verifyRes.stderr)
                }

                let statusMap = HardeningScripts.parseClientStatusOutput(verifyRes.stdout)
                let existingFiles = HardeningScripts.parseClientBundleOutput(verifyRes.stdout)
                var missingDevices: [ClientDevice] = []
                verifiedByName.removeAll()

                for device in config.clients {
                    let safeName = ClientDevice.sanitizeName(device.name)
                    let st = statusMap[safeName] ?? HardeningScripts.RemoteClientStatus(hasConf: false, isServerPeer: false, hasPSK: false)
                    if !st.hasConf && !st.isServerPeer {
                        missingDevices.append(device)
                        continue
                    }
                    guard st.hasConf, st.isServerPeer, st.hasPSK == !config.disablePSK else {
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
                    do {
                        try item.validate(
                            saveConf: config.saveConfFiles,
                            saveQRAndVpnURI: config.saveQRAndVpnURI,
                            throwConfigDownloadErrorOnMissingConf: true
                        )
                    } catch {
                        throw UserFacingError.clientStateMismatch(clientName: safeName)
                    }
                    verifiedByName[safeName] = item
                }

                if missingDevices.isEmpty {
                    break
                }

                let missingNames = missingDevices.map { ClientDevice.sanitizeName($0.name) }
                let missingScript = HardeningScripts.buildAddAndFetchClientsScript(
                    clientNames: missingNames,
                    disablePSK: config.disablePSK
                )
                let missingFilter = BundleLogFilter()
                let addRes = try await ssh.run(credentials: creds, command: missingScript, connectTimeoutSeconds: 15) { line in
                    if missingFilter.shouldEmit(line) {
                        callbacks.onLog(.info, .raw(line))
                    }
                }
                if addRes.exitCode == 0 {
                    let addedFiles = HardeningScripts.parseClientBundleOutput(addRes.stdout)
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
                    break
                }

                let addClassified = UserFacingError.classifySSHStderr(
                    addRes.stderr,
                    exitCode: addRes.exitCode,
                    host: creds.host,
                    port: creds.port
                )
                guard addRes.exitCode == 255 else {
                    throw SSHError.userFacing(addClassified, rawDetail: addRes.stderr)
                }
                switch addClassified {
                case .authenticationFailed, .hostKeyMismatch, .hostNotFound:
                    throw SSHError.userFacing(addClassified, rawDetail: addRes.stderr)
                default:
                    lastRecoveryError = .userFacing(addClassified, rawDetail: addRes.stderr)
                }
                if attempt == 2 {
                    throw lastRecoveryError
                }
            }

            for name in sanitizedNames {
                callbacks.onLog(.info, .downloadingClientConfigs(name: name))
            }
            for device in config.clients {
                let safeName = ClientDevice.sanitizeName(device.name)
                guard let item = verifiedByName[safeName] else {
                    throw UserFacingError.configDownloadFailed(clientName: safeName)
                }
                downloaded.append(item)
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
        var ufwPort22Present = true
        var parsedSubnetCIDR: String?
        var parsedAWGPort: Int?
        for line in stdout.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("DZ_AWG_ADDR=") {
                let raw = String(line.dropFirst("DZ_AWG_ADDR=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                let cidr = HardeningScripts.normalizeToNetworkCIDR(raw)
                if !raw.isEmpty && DeployConfig.isValidTunnelCIDR(cidr) {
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
        state.detectedAWGPort = validPort
        state.detectedAWGSubnetCIDR = validSubnet
        state.ufwCleanedPort22 = (activePort != 22) && ufwActive && !ufwPort22Present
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
            let waitSeconds = Double(attempt) * timing.rateLimitRetryBaseSeconds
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

    // MARK: - Reboot Polling Helpers

    public static func isValidBootID(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && !trimmed.contains(where: \.isWhitespace)
    }

    private func readBootID(creds: SSHCredentials) async throws -> String {
        let res = try await ssh.run(credentials: creds, command: "cat /proc/sys/kernel/random/boot_id", connectTimeoutSeconds: 10)
        guard res.exitCode == 0 else {
            throw SSHError.userFacing(
                UserFacingError.classifySSHStderr(res.stderr, exitCode: res.exitCode, host: creds.host, port: creds.port),
                rawDetail: res.stderr
            )
        }
        let trimmed = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidBootID(trimmed) else {
            throw UserFacingError.remoteStateReadFailed(path: "/proc/sys/kernel/random/boot_id")
        }
        return trimmed
    }

    private func probeCompletedInstallation(creds: SSHCredentials) async throws -> HardeningScripts.CompletedInstallProbeResult {
        let path = "/root/awg/manage_amneziawg.sh"
        let cmd = HardeningScripts.buildCompletedInstallProbeScript()
        let res: SSHCommandResult
        do {
            res = try await ssh.run(credentials: creds, command: cmd, connectTimeoutSeconds: 8)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        guard res.exitCode == 0,
              let parsed = HardeningScripts.parseCompletedInstallProbeOutput(res.stdout) else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        return parsed
    }

    private func verifyPostRebootState(
        creds: SSHCredentials,
        rebootNumber: Int,
        expectedSetupState: Int
    ) async throws {
        let setupState = try await readSetupState(creds: creds)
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
            let installStatus = try await probeCompletedInstallation(creds: creds)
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

    private func savePendingRebootBootID(creds: SSHCredentials, rebootNumber: Int, bootID: String) async throws {
        let path = pendingRebootMarkerPath(rebootNumber: rebootNumber)
        let trimmedBootID = bootID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedBootID.isEmpty else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        let tmpTemplate = "/root/deployzap/pending_reboot_\(rebootNumber)_boot_id.XXXXXX"
        let cmd = "mkdir -p /root/deployzap && umask 077 && TMP=$(mktemp \(HardeningScripts.shellQuote(tmpTemplate))) && printf '%s\\n' \(HardeningScripts.shellQuote(trimmedBootID)) > \"$TMP\" && mv -f \"$TMP\" \(HardeningScripts.shellQuote(path)) && test -s \(HardeningScripts.shellQuote(path)) && echo 'DZ_PENDING_REBOOT_SAVED=1'"
        let res: SSHCommandResult
        do {
            res = try await ssh.run(credentials: creds, command: cmd, connectTimeoutSeconds: 8)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        guard res.exitCode == 0, res.stdout.contains("DZ_PENDING_REBOOT_SAVED=1") else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
    }

    private func readPendingRebootBootID(
        creds: SSHCredentials,
        rebootNumber: Int,
        fallbackBivlkedStep2Path: String? = nil
    ) async throws -> RemoteMarkerReadResult {
        let path = pendingRebootMarkerPath(rebootNumber: rebootNumber)
        var cmd = "if [ -e \(HardeningScripts.shellQuote(path)) ]; then V=$(cat \(HardeningScripts.shellQuote(path))) && printf 'DZ_PENDING_REBOOT_BOOT=%s\\n' \"$V\";"
        if let fallback = fallbackBivlkedStep2Path {
            cmd += " elif [ -e \(HardeningScripts.shellQuote(fallback)) ]; then V=$(cat \(HardeningScripts.shellQuote(fallback))) && printf 'DZ_PENDING_REBOOT_BOOT=%s\\n' \"$V\";"
        }
        cmd += " else printf 'DZ_PENDING_REBOOT_ABSENT=1\\n'; fi"
        let res: SSHCommandResult
        do {
            res = try await ssh.run(credentials: creds, command: cmd, connectTimeoutSeconds: 8)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        guard res.exitCode == 0 else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        let lines = res.stdout.split(whereSeparator: \.isNewline).map(String.init)
        if lines.contains(where: { $0.trimmingCharacters(in: .whitespacesAndNewlines) == "DZ_PENDING_REBOOT_ABSENT=1" }) {
            return .absent
        }
        for line in lines where line.hasPrefix("DZ_PENDING_REBOOT_BOOT=") {
            let val = String(line.dropFirst("DZ_PENDING_REBOOT_BOOT=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !val.isEmpty else {
                throw UserFacingError.remoteStateReadFailed(path: path)
            }
            return .present(val)
        }
        throw UserFacingError.remoteStateReadFailed(path: path)
    }

    private func readSetupState(creds: SSHCredentials) async throws -> SetupStateReadResult {
        let path = "/root/awg/setup_state"
        let cmd = "if [ -e /root/awg/setup_state ]; then V=$(cat /root/awg/setup_state) && printf 'DZ_SETUP_STATE=%s\\n' \"$V\"; else printf 'DZ_SETUP_STATE_ABSENT=1\\n'; fi"
        let res: SSHCommandResult
        do {
            res = try await ssh.run(credentials: creds, command: cmd, connectTimeoutSeconds: 8)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        guard res.exitCode == 0 else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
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

    private func remoteFileExists(creds: SSHCredentials, path: String) async throws -> Bool {
        let cmd = "if [ -f \(HardeningScripts.shellQuote(path)) ]; then echo 'DZ_FILE_EXISTS=1'; else echo 'DZ_FILE_EXISTS=0'; fi"
        let res: SSHCommandResult
        do {
            res = try await ssh.run(credentials: creds, command: cmd, connectTimeoutSeconds: 8)
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        guard res.exitCode == 0 else {
            throw UserFacingError.remoteStateReadFailed(path: path)
        }
        let lines = res.stdout.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        if lines.contains("DZ_FILE_EXISTS=1") { return true }
        if lines.contains("DZ_FILE_EXISTS=0") { return false }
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

            if let res = try? await ssh.run(
                credentials: creds,
                command: "cat /proc/sys/kernel/random/boot_id",
                connectTimeoutSeconds: 6
            ), res.exitCode == 0 {
                let currentBootID = res.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
                if Self.isValidBootID(currentBootID) && currentBootID != previousBootID {
                    if timing.rebootStabilizeSeconds > 0 {
                        try await Task.sleep(for: .seconds(timing.rebootStabilizeSeconds))
                    }
                    try await verifyPostRebootState(
                        creds: creds,
                        rebootNumber: rebootNumber,
                        expectedSetupState: expectedSetupState
                    )
                    callbacks.onLog(.success, .rebootVerified(rebootNumber: rebootNumber))
                    return
                }
                if currentBootID == previousBootID {
                    sameBootStableCount += 1
                    // If SSH remained up with unchanged boot_id across 3 polls, verify whether installer actually
                    // reached reboot state and whether systemd is still running/degraded (reboot failed to start).
                    if sameBootStableCount >= 3 {
                        if let setupRes = try? await readSetupState(creds: creds) {
                            switch setupRes {
                            case .present(let st) where st < expectedSetupState:
                                throw UserFacingError.remoteCommandFailed(exitCode: 1)
                            case .absent:
                                if (try? await probeCompletedInstallation(creds: creds)) != .complete {
                                    throw UserFacingError.remoteCommandFailed(exitCode: 1)
                                }
                            case .present:
                                break
                            }
                        }
                        if let sysRes = try? await ssh.run(
                            credentials: creds,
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
