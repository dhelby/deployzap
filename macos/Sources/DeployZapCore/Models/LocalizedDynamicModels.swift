import Foundation

/// Typed user-facing errors so UI labels re-localize immediately on RU <-> EN toggle
/// and never expose raw OpenSSH stack traces to the user.
public enum UserFacingError: Equatable, Sendable, Error {
    case invalidIPAddress
    case hostNotFound
    case hostKeyMismatch(host: String, port: Int)
    case knownHostsReadFailed(path: String)
    case authenticationFailed
    case connectionRefused
    case connectionTimeout
    case networkUnreachable
    case connectionReset
    case notRootUser
    case thirdPartyAWGBlocked
    case existingInstallationRequiresCleanup
    case incompleteManualInstallationRequiresCleanup
    case sshPortInUse(port: Int)
    case sshPortReconnectFailed(port: Int)
    case sshPortBlockedRolledBack(port: Int, oldPort: Int)
    case sshRollbackFailed(reason: String, snapshotPath: String)
    case rebootRequiredBeforeResume(rebootNumber: Int)
    case rebootVerificationRequired(rebootNumber: Int)
    case rebootStateMismatch(rebootNumber: Int, expectedState: Int, actualState: Int)
    case incompleteInstallStateDetected
    case remoteStateReadFailed(path: String)
    case installerSignatureInvalid
    case installerUnsupportedVersion(version: String?)
    case aptRepositoryUnavailable
    case dnsUpdateFailed
    case bundledProfilesRemovalFailed
    case fail2banVerificationFailed
    case liveAWGConfigReadFailed(file: String, field: String)
    case ufwRuleConflict(ruleNumber: Int, portSpec: String)
    case ufwVerificationFailed
    case rebootTimeout(rebootNumber: Int)
    case configDownloadFailed(clientName: String)
    case clientStateMismatch(clientName: String)
    case exportFilesMissing(clientName: String)
    case localExportFailed(path: String)
    case localExportDestinationConflict(path: String)
    case localExportRollbackFailed(path: String, backupPath: String?, leftoverPaths: [String])
    case unsupportedOS(String)
    case invalidConfiguration
    case cancelled
    case sshOutputLimitExceeded
    case remoteCommandFailed(exitCode: Int32)
    case cleanupResidualArtifactsDetected(artifacts: [DetectedAWGArtifact])
    case connectionOther(String)

    /// Detects malformed numeric IPv4 candidates such as `123.122.442.11` or `10.0.0.999`
    /// while permitting valid IPv4 addresses, IPv6 addresses, and valid hostnames/FQDNs.
    public static func isMalformedIPv4(_ rawHost: String) -> Bool {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else { return false }
        // Ignore IPv6 literals
        if host.contains(":") { return false }
        // Only check strings composed exclusively of digits and dots
        let numericDotSet = CharacterSet(charactersIn: "0123456789.")
        guard host.unicodeScalars.allSatisfy({ numericDotSet.contains($0) }) else {
            return false
        }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return true }
        for part in parts {
            guard !part.isEmpty, part.count <= 3, let val = Int(part), (0...255).contains(val) else {
                return true
            }
        }
        return false
    }

    /// Classifies raw OpenSSH `stderr` (and optional command `stdout`) into a clean, localized user-facing error case.
    public static func classifySSHStderr(
        _ stderr: String,
        exitCode: Int32? = nil,
        host: String = "",
        port: Int = 22,
        stdout: String = ""
    ) -> UserFacingError {
        let combined = stdout.isEmpty ? stderr : "\(stdout)\n\(stderr)"

        // Non-255, non-0 exits occur after SSH succeeded: classify remote APT errors vs command failure
        // rather than misinterpreting remote stdout/stderr strings (e.g. chmod/curl/APT timeouts) as SSH auth/network failures.
        if let code = exitCode, code != 255, code != 0 {
            if HardeningScripts.isTransientAptRepositoryError(combined) {
                return .aptRepositoryUnavailable
            }
            return .remoteCommandFailed(exitCode: code)
        }

        let lower = stderr.lowercased()

        if lower.contains("remote host identification has changed")
            || lower.contains("host key verification failed")
            || lower.contains("offending") && lower.contains("key in") {
            return .hostKeyMismatch(host: host, port: port)
        }
        if lower.contains("permission denied")
            || lower.contains("authentication failed")
            || lower.contains("too many authentication failures")
            || lower.contains("keyboard-interactive") {
            return .authenticationFailed
        }
        if lower.contains("could not resolve hostname")
            || lower.contains("nodename nor servname")
            || lower.contains("name or service not known")
            || lower.contains("temporary failure in name resolution") {
            return .hostNotFound
        }
        if lower.contains("connection refused") {
            return .connectionRefused
        }
        if lower.contains("timed out") || lower.contains("operation timed out") {
            return .connectionTimeout
        }
        if lower.contains("no route to host")
            || lower.contains("network is unreachable")
            || lower.contains("host is down")
            || lower.contains("host is unreachable") {
            return .networkUnreachable
        }
        if lower.contains("connection reset")
            || lower.contains("connection closed")
            || lower.contains("closed by remote host")
            || lower.contains("broken pipe")
            || lower.contains("kex_exchange_identification") {
            return .connectionReset
        }
        if HardeningScripts.isTransientAptRepositoryError(combined) {
            return .aptRepositoryUnavailable
        }
        let clean = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        return .connectionOther(clean)
    }
}

public enum StageDetail: Equatable, Sendable {
    case waitingForReboot(port: Int, attempt: Int)
}

public enum ToastKind: Equatable, Sendable {
    case copiedSSH
    case copiedPassword
    case copiedVpn
    case copiedLog
    case serverCleaned
    case savedLogFile
    case hostKeyReset
}

/// Typed log events so all DeployZap orchestrator messages switch RU <-> EN live in the console,
/// while `.raw` preserves verbatim remote bash/installer stdout.
public enum LogMessage: Equatable, Sendable {
    case raw(String)
    case stageError(stageNumber: Int, error: UserFacingError)
    case connecting(user: String, host: String, port: Int)
    case connected(osPrettyName: String, arch: String)
    case detectedLocalIPv4(String)
    case unsupportedOSWarning(osID: String, osVersion: String)
    case vpsCleanConfirmed
    case previousBivlkedDetected(version: String?, protocolVersion: String?, incompleteStep: Int?)
    case thirdPartyAWGDetected(artifacts: [DetectedAWGArtifact])
    case targetSSHAlreadyActive(port: Int)
    case passwordAlreadyUpdatedResumingPort(port: Int)
    case updatingRootPassword(user: String)
    case rootPasswordUpdated
    case configuringSSHPort(port: Int)
    case verifyingSSHReconnect(port: Int)
    case rollingBackSSHPort(oldPort: Int, newPort: Int)
    case finalizingSSHPort(port: Int)
    case confirmingSSHPort(port: Int)
    case reconnectedSSHPort(port: Int)
    case sshPortUnchanged(port: Int)
    case skippingReboot1(setupState: Int)
    case resumingPendingReboot(rebootNumber: Int)
    case downloadingInstaller
    case installerSignatureVerified(trustedComment: String, scriptVersion: String? = nil, blake2b512Hex: String? = nil)
    case preparingAptSources
    case aptSourcesUpdated
    case retryingTransientAptError(attempt: Int, maxAttempts: Int, waitSeconds: Int)
    case retryingSSHRateLimit(attempt: Int, maxAttempts: Int, waitSeconds: Int)
    case retryingStateProbe(target: String, attempt: Int, maxAttempts: Int, reason: String, elapsedSeconds: Int, waitSeconds: Int)
    case runningInstallerStep1(args: String)
    case step1FinishedWaitingReboot1(exitCode: Int32)
    case skippingReboot2(setupState: Int)
    case resumingInstallerStep2
    case step2FinishedWaitingReboot2(exitCode: Int32)
    case finalizingBaseInstaller
    case baseInstallerCompleted
    case removingBundledProfiles
    case bundledProfilesCleaned(exitCode: Int32)
    case liveAWGConfig(protocolVersion: String, port: Int, subnetCIDR: String)
    case auditingUFWRules
    case ufwRulesVerified
    case configuringFail2ban(banTime: String, maxRetry: Int, findTime: String)
    case fail2banActive(exclusions: String)
    case creatingClients(names: [String])
    case downloadingClientConfigs(name: String)
    case savingFilesLocally(path: String)
    case allFilesSavedLocally
    case rebootVerified(rebootNumber: Int)
    case historyPersistenceWarning(String)
    case sessionLogWriteWarning(String)
}
