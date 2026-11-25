import Foundation
import CoreGraphics
import CryptoKit
import ImageIO
import Testing
import zlib
@testable import DeployZapCore

private func makeValidTestPNG(width: Int = 2, height: Int = 2) -> Data {
    let cs = CGColorSpaceCreateDeviceRGB()
    let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: width * 4,
        space: cs,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
    ctx.setFillColor(red: 0.1, green: 0.7, blue: 0.4, alpha: 1.0)
    ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
    let cgImage = ctx.makeImage()!
    let out = NSMutableData()
    let dest = CGImageDestinationCreateWithData(out, "public.png" as CFString, 1, nil)!
    CGImageDestinationAddImage(dest, cgImage, nil)
    CGImageDestinationFinalize(dest)
    return out as Data
}

private actor MockSSHTransport: SSHTransport {
    struct RecordedCall: Sendable {
        let port: Int
        let password: String
        let command: String
        let hostKeyPolicy: SSHHostKeyPolicy
    }

    var calls: [RecordedCall] = []
    var migratedPorts: [(host: String, from: Int, to: Int)] = []
    var pinnedHostKeys: Set<String> = []
    var inspectionToReturn: ServerInspection
    var handler: @Sendable (SSHCredentials, String, Data?, SSHHostKeyPolicy) async throws -> SSHCommandResult

    init(
        inspection: ServerInspection = ServerInspection(
            osID: "ubuntu",
            osVersion: "24.04",
            osPrettyName: "Ubuntu 24.04.2 LTS",
            kernel: "6.8.0-55-generic",
            arch: "x86_64",
            clientPublicIPv4: "91.198.174.192",
            isRootUser: true,
            existingInstallation: .clean
        ),
        pinnedInitial: [(String, Int)] = [],
        handler: @escaping @Sendable (SSHCredentials, String, Data?, SSHHostKeyPolicy) async throws -> SSHCommandResult
    ) {
        self.inspectionToReturn = inspection
        self.handler = handler
        for (h, p) in pinnedInitial {
            self.pinnedHostKeys.insert(KnownHostsStore.hostPattern(host: h, port: p))
        }
    }

    func run(
        credentials: SSHCredentials,
        command: String,
        stdinData: Data?,
        connectTimeoutSeconds: Int,
        hostKeyPolicy: SSHHostKeyPolicy,
        onOutputLine: (@Sendable (String) -> Void)?
    ) async throws -> SSHCommandResult {
        calls.append(RecordedCall(port: credentials.port, password: credentials.password, command: command, hostKeyPolicy: hostKeyPolicy))
        let res = try await handler(credentials, command, stdinData, hostKeyPolicy)
        if let onOutputLine {
            for line in res.stdout.split(whereSeparator: \.isNewline) {
                onOutputLine(String(line))
            }
        }
        return res
    }

    func inspectServer(credentials: SSHCredentials, allowTrustOnFirstUse: Bool) async throws -> ServerInspection {
        let key = KnownHostsStore.hostPattern(host: credentials.host, port: credentials.port)
        if allowTrustOnFirstUse {
            pinnedHostKeys.insert(key)
        }
        return inspectionToReturn
    }

    func migrateHostKey(host: String, fromPort: Int, toPort: Int) async throws {
        migratedPorts.append((host, fromPort, toPort))
        pinnedHostKeys.insert(KnownHostsStore.hostPattern(host: host, port: toPort))
    }

    func resetHostKey(host: String, port: Int) async throws {
        pinnedHostKeys.remove(KnownHostsStore.hostPattern(host: host, port: port))
    }

    func hasPinnedHostKey(host: String, port: Int) async throws -> Bool {
        pinnedHostKeys.contains(KnownHostsStore.hostPattern(host: host, port: port))
    }
}

private let fastTiming = OrchestratorTiming(
    sshPortVerifyDelaySeconds: 0,
    rebootInitialWaitSeconds: 0,
    rebootPollIntervalSeconds: 0,
    rebootStabilizeSeconds: 0,
    rebootTimeoutSeconds: 2,
    rateLimitRetryBaseSeconds: 0,
    aptRetryBaseSeconds: 0,
    maxAptRetries: 3
)

private let realBivlkedV637Blake2bHex = "9122ad15d35351997fc11666877b6c0f5d10b783e4a404660331b9b490a91e25dddd6c6614ec659d1d4b2ff8a578adf1ec482ddce11ee30687f70340f4cec632"

private let realBivlkedV637Minisig = """
untrusted comment: signature from minisign secret key
RUQXfpABHIpZPlUq/cR2m0/bRks+jgrnJLAJH1RDQvnUpYaeczHEVGdndbW6Zq+yW+nNJv9ZBlLy/rfbh426N+XwOqzefw1P5wQ=
trusted comment: amneziawg-installer v6.3.7 install_amneziawg.sh
gyfme1hHV0JNbmBOSn1bGrBTSN1/8BaBLECWjyl9RwT53CtMSUijMetaRF2LgF6SPTQP0cAqngqVukyeffyjDw==
"""

private func makeNoopCallbacks() -> DeploymentCallbacks {
    DeploymentCallbacks(onStageChanged: { _, _ in }, onLog: { _, _ in }, onInspection: { _ in })
}

@Suite("Security, Hardening & Recovery Tests")
struct SecurityAndRecoveryTests {

    // MARK: - Review #1: Isolated TOFU KnownHostsStore & Host Key Mismatch

    @Test("KnownHostsStore pins, migrates host key across SSH ports, and resets cleanly with 0600")
    func knownHostsStoreLifecycle() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZapKH-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let fileURL = dir.appendingPathComponent("known_hosts")
        let store = KnownHostsStore(fileURL: fileURL)
        try store.ensureFileExists()
        try SecureFileWriter.writePrivateText("203.0.113.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData\n", to: fileURL)

        #expect(try store.hasEntry(host: "203.0.113.10", port: 22) == true)
        #expect(try store.hasEntry(host: "203.0.113.10", port: 48291) == false)

        try store.migrateEntries(host: "203.0.113.10", fromPort: 22, toPort: 48291)
        #expect(try store.hasEntry(host: "203.0.113.10", port: 22) == true)
        #expect(try store.hasEntry(host: "203.0.113.10", port: 48291) == true)

        let raw = try String(contentsOf: fileURL, encoding: .utf8)
        #expect(raw.contains("[203.0.113.10]:48291 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyData"))

        let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)

        try store.removeEntries(host: "203.0.113.10", port: 22)
        #expect(try store.hasEntry(host: "203.0.113.10", port: 22) == false)
        #expect(try store.hasEntry(host: "203.0.113.10", port: 48291) == true)

        // Classify OpenSSH host key mismatch stderr
        let mismatch = UserFacingError.classifySSHStderr(
            "@@@@@@@@@@@@@@@@@@@@\n@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\nHost key verification failed.",
            exitCode: 255,
            host: "203.0.113.10",
            port: 22
        )
        #expect(mismatch == .hostKeyMismatch(host: "203.0.113.10", port: 22))
    }

    @Test("SSHService quotes Application Support known_hosts path and KnownHostsStore removes bracketed & hashed entries")
    func knownHostsPathWithSpacesAndHashedReset() throws {
        // 1. OpenSSH splits unquoted UserKnownHostsFile on spaces ("Application Support" -> two files).
        // Verify our SSH argument builder double-quotes the path and disables ~/.ssh/config & hashing.
        let spacedPath = "/Users/example/Library/Application Support/DeployZap/known_hosts"
        let creds = SSHCredentials(host: "198.51.100.16", port: 22, username: "root", password: "secret")
        let args = SSHService.buildSSHArguments(
            credentials: creds,
            knownHostsPath: spacedPath,
            connectTimeoutSeconds: 12,
            hostKeyPolicy: .acceptNew,
            includeKeepAlive: true,
            remoteCommand: "true"
        )
        #expect(args.contains("-F"))
        #expect(args.contains("/dev/null"))
        #expect(args.contains("HashKnownHosts=no"))
        #expect(args.contains("UserKnownHostsFile=\"\(spacedPath)\""))
        let endOfOptionsIdx = try #require(args.firstIndex(of: "--"))
        let targetIdx = try #require(args.firstIndex(of: "root@198.51.100.16"))
        #expect(targetIdx == endOfOptionsIdx + 1)

        // 2. Verify KnownHostsStore detects and clears both bracketed port-22 and OpenSSH hashed |1| entries
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZap Space \(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let fileURL = dir.appendingPathComponent("known_hosts")
        let store = KnownHostsStore(fileURL: fileURL)
        try store.ensureFileExists()

        let salt = Data([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20])
        let digest = Data(HMAC<Insecure.SHA1>.authenticationCode(for: Data("198.51.100.16".utf8), using: SymmetricKey(data: salt)))
        let hashedToken = "|1|\(salt.base64EncodedString())|\(digest.base64EncodedString())"

        let initialContent = """
        [198.51.100.16]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldKey1
        \(hashedToken) ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldKey2
        198.51.100.42 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherHostKey
        """ + "\n"
        try SecureFileWriter.writePrivateText(initialContent, to: fileURL)

        #expect(try store.hasEntry(host: "198.51.100.16", port: 22) == true)
        #expect(try store.hasEntry(host: "198.51.100.42", port: 22) == true)

        try store.removeEntries(host: "198.51.100.16", port: 22)
        #expect(try store.hasEntry(host: "198.51.100.16", port: 22) == false)
        #expect(try store.hasEntry(host: "198.51.100.42", port: 22) == true)

        let remaining = try String(contentsOf: fileURL, encoding: .utf8)
        #expect(!remaining.contains("198.51.100.16"))
        #expect(!remaining.contains(hashedToken))
        #expect(remaining.contains("198.51.100.42"))
    }

    // MARK: - Review #2: Two-Phase SSH Port Migration & Automatic Rollback on Blocked Port

    @Test("Blocked new SSH port from Mac triggers automatic rollback over still-open old port")
    func blockedNewSSHPortRollsBackCleanly() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.currentPassword = "OldPass123!"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = true
        cfg.newSSHPort = "48291"

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { creds, cmd, _, policy in
            if creds.port == 48291 {
                // Simulate upstream cloud firewall blocking port 48291 from Mac
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.10 port 48291: Operation timed out")
            }
            if cmd.contains("DZ_SSH_DUAL_LISTENING") {
                #expect(policy == .strict)
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_DUAL_LISTENING=22,48291\n", stderr: "")
            }
            if cmd.contains("DZ_SSH_PORT_ROLLED_BACK") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_ROLLED_BACK=22\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }

        let orchestrator = DeploymentOrchestrator(ssh: mock, timing: fastTiming)
        do {
            _ = try await orchestrator.run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .hardening,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected sshPortBlockedRolledBack error")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .sshPortBlockedRolledBack(port: 48291, oldPort: 22))
        }

        let calls = await mock.calls
        #expect(calls.contains { $0.port == 22 && $0.command.contains("DZ_SSH_DUAL_LISTENING") })
        #expect(calls.contains { $0.port == 48291 && $0.command.contains("DZ_RECONNECTED") && $0.hostKeyPolicy == .strict })
        #expect(calls.contains { $0.port == 22 && $0.command.contains("DZ_SSH_PORT_ROLLED_BACK") })
        #expect(!calls.contains { $0.command.contains("DZ_SSH_PORT_CHANGED") })
    }

    // MARK: - Review #3: Retry After chpasswd Before Port Move Uses (Old Port + New Password)

    @Test("Retry after chpasswd succeeded before port migration logs in with new password on old port")
    func retryAfterPasswordChangeBeforePortMove() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.currentPassword = "OldHostPass1!"
        cfg.changeRootPassword = true
        cfg.newRootPassword = "NewStrongPass99!"
        cfg.changeSSHPort = true
        cfg.newSSHPort = "48291"

        actor PortState {
            var dualOpen = false
            func openDual() { dualOpen = true }
            func isDualOpen() -> Bool { dualOpen }
        }
        let portState = PortState()

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { creds, cmd, _, _ in
            // Server already has NewStrongPass99! active on port 22, while port 48291 is not yet listening.
            if creds.password != "NewStrongPass99!" {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Permission denied, please try again.")
            }
            let dualOpen = await portState.isDualOpen()
            if creds.port == 48291 && !dualOpen {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.10 port 48291: Connection refused")
            }
            if cmd.contains("DZ_SSH_DUAL_LISTENING") {
                await portState.openDual()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_DUAL_LISTENING=22,48291\n", stderr: "")
            }
            if cmd.contains("DZ_RECONNECTED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_RECONNECTED\n", stderr: "")
            }
            if cmd.contains("DZ_SSH_PORT_CHANGED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CHANGED=48291\n", stderr: "")
            }
            if cmd.contains("cat /root/awg/setup_state") {
                // Stop right after hardening succeeds by simulating download failure on stage 2
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=0\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop after hardening test")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }

        let orchestrator = DeploymentOrchestrator(ssh: mock, timing: fastTiming)
        do {
            _ = try await orchestrator.run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .hardening,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected stop at stage 2 download")
        } catch let err as DeploymentError {
            // Hardening MUST have completed and moved on to Stage 2 (.baseStep1Reboot1)
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .baseStep1Reboot1)
            }
        }

        let calls = await mock.calls
        // Must have probed (22, NewStrongPass99!) and skipped chpasswd completely
        #expect(calls.contains { $0.port == 22 && $0.password == "NewStrongPass99!" && $0.command.contains("DZ_OK") })
        #expect(!calls.contains { $0.command == "chpasswd" })
        // Must have migrated host key and completed dual-listen -> verify -> finalize on 48291
        #expect(calls.contains { $0.port == 22 && $0.password == "NewStrongPass99!" && $0.command.contains("DZ_SSH_DUAL_LISTENING") })
        #expect(calls.contains { $0.port == 48291 && $0.password == "NewStrongPass99!" && $0.command.contains("DZ_SSH_PORT_CHANGED") })
        let migrations = await mock.migratedPorts
        #expect(migrations.contains { $0.from == 22 && $0.to == 48291 })
    }

    // MARK: - Review #4: Backup Failure Aborts Cleanup Before Deleting Configs

    @Test("Third-party cleanup verifies backup archive without ignoring errors and targets only amneziawg")
    func cleanupBackupFailureAbortsDeletion() throws {
        let report = ExistingInstallationReport(
            kind: .thirdPartyAWG,
            artifacts: [.interfaceAwg0, .serverConf]
        )
        let script = HardeningScripts.buildThirdPartyAWGCleanupScript(report: report)
        #expect(!script.contains("--ignore-failed-read"))
        #expect(script.contains("tar -tzf \"$BACKUP\""))
        #expect(script.contains("aborting without deleting configs"))
        #expect(script.contains("rm -rf /etc/amnezia/amneziawg"))
        #expect(!script.contains("rm -rf /etc/amnezia "))

        // Execute the exact backup guard logic in a real temp sandbox with a failing `tar` (simulating full disk)
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZapBackupTest-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let fakeConfig = tempDir.appendingPathComponent("awg0.conf")
        try "[Interface]\nPrivateKey = SECRET\n".write(to: fakeConfig, atomically: true, encoding: .utf8)

        let harness = """
        set -euo pipefail
        tar() { return 1; }
        BACKUP="\(tempDir.path)/backup.tar.gz"
        if ! tar -czf "$BACKUP" "\(fakeConfig.path)"; then
          rm -f "$BACKUP" 2>/dev/null || true
          exit 1
        fi
        rm -f "\(fakeConfig.path)"
        """
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = ["-c", harness]
        try proc.run()
        proc.waitUntilExit()

        #expect(proc.terminationStatus == 1)
        #expect(FileManager.default.fileExists(atPath: fakeConfig.path) == true)
    }

    // MARK: - Review #5: DNS Validation & Safe Write Without Shell/Sed Injection

    @Test("DNS validator rejects shell/sed injection and safe updater writes CLIENT_DNS accurately")
    func dnsValidationAndSafeScript() throws {
        #expect(DeployConfig.isValidDNSList("") == true)
        #expect(DeployConfig.isValidDNSList("1.1.1.1, 1.0.0.1") == true)
        #expect(DeployConfig.isValidDNSList("2606:4700:4700::1111, 1.1.1.1") == true)

        #expect(DeployConfig.isValidDNSList("1.1.1.1; rm -rf /") == false)
        #expect(DeployConfig.isValidDNSList("$(whoami)") == false)
        #expect(DeployConfig.isValidDNSList("1.1.1.1|id") == false)
        #expect(DeployConfig.isValidDNSList("1.1.1.1\nexport EVIL=1") == false)
        #expect(DeployConfig.isValidDNSList("999.1.1.1") == false)

        #expect(HardeningScripts.buildUpdateClientDNSScript(dnsList: "$(id)") == nil)
        let validScript = HardeningScripts.buildUpdateClientDNSScript(dnsList: "1.1.1.1, 8.8.8.8")
        #expect(validScript != nil)
        #expect(validScript?.contains("sed -i") == false)
        #expect(validScript?.contains("DZ_DNS_UPDATED=1") == true)

        // Verify Step 3 validation blocks invalid DNS
        var cfg = DeployConfig()
        cfg.clientDNS = "1.1.1.1; id"
        #expect(cfg.isStep3Valid == false)
        cfg.clientDNS = "1.1.1.1, 8.8.8.8"
        #expect(cfg.isStep3Valid == true)
    }

    // MARK: - Review #6: Preflight Gates Block Non-Root, Unsupported OS & Third-Party VPN

    @Test("Preflight blocks non-root user, unsupported OS, and third-party VPN before touching SSH")
    func preflightSafetyGates() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.currentPassword = "Pass123!"

        // Case A: Non-root user
        let nonRootMock = MockSSHTransport(
            inspection: ServerInspection(
                osID: "ubuntu", osVersion: "24.04", osPrettyName: "Ubuntu 24.04 LTS",
                kernel: "6.8.0", arch: "x86_64", clientPublicIPv4: "1.2.3.4", isRootUser: false
            )
        ) { _, _, _, _ in SSHCommandResult(exitCode: 0, stdout: "", stderr: "") }
        do {
            _ = try await DeploymentOrchestrator(ssh: nonRootMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .preflight, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected notRootUser")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .notRootUser)
        }
        #expect((await nonRootMock.calls).isEmpty)

        // Case B: Unsupported OS
        let debianMock = MockSSHTransport(
            inspection: ServerInspection(
                osID: "debian", osVersion: "12", osPrettyName: "Debian GNU/Linux 12",
                kernel: "6.1.0", arch: "x86_64", clientPublicIPv4: "1.2.3.4", isRootUser: true
            )
        ) { _, _, _, _ in SSHCommandResult(exitCode: 0, stdout: "", stderr: "") }
        do {
            _ = try await DeploymentOrchestrator(ssh: debianMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .preflight, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected unsupportedOS")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .unsupportedOS("Debian GNU/Linux 12"))
        }
        #expect((await debianMock.calls).isEmpty)

        // Case C: Third-party AWG
        let thirdPartyMock = MockSSHTransport(
            inspection: ServerInspection(
                osID: "ubuntu", osVersion: "24.04", osPrettyName: "Ubuntu 24.04 LTS",
                kernel: "6.8.0", arch: "x86_64", clientPublicIPv4: "1.2.3.4", isRootUser: true,
                existingInstallation: ExistingInstallationReport(kind: .thirdPartyAWG, artifacts: [.interfaceAwg0])
            )
        ) { _, _, _, _ in SSHCommandResult(exitCode: 0, stdout: "", stderr: "") }
        do {
            _ = try await DeploymentOrchestrator(ssh: thirdPartyMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .preflight, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected thirdPartyAWGBlocked")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .thirdPartyAWGBlocked)
        }
        #expect((await thirdPartyMock.calls).isEmpty)
    }

    // MARK: - Review #7: ServerHistoryStore Never Persists Passwords & Migrates Legacy Files

    @Test("ServerHistoryStore strips passwords on save and auto-scrubs legacy files on load")
    func historyStoreNeverPersistsPasswords() throws {
        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapNoPass-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let store = ServerHistoryStore(fileURL: tempFile)
        var cfg = DeployConfig()
        cfg.host = "198.51.100.55"
        cfg.currentPassword = "SuperSecretOldPassword!"
        cfg.newRootPassword = "SuperSecretNewPassword!"

        store.upsert(ServerHistoryEntry(
            status: .failed(stageRaw: PipelineStageID.hardening.rawValue),
            hardeningCompleted: false,
            passwordChanged: true,
            sshPortChanged: false,
            config: cfg
        ))

        let diskJSON = try String(contentsOf: tempFile, encoding: .utf8)
        #expect(!diskJSON.contains("SuperSecretOldPassword!"))
        #expect(!diskJSON.contains("SuperSecretNewPassword!"))

        let loaded = store.load()
        #expect(loaded.count == 1)
        #expect(loaded[0].config.currentPassword.isEmpty)
        #expect(loaded[0].config.newRootPassword.isEmpty)
        #expect(loaded[0].passwordChanged == true)
        #expect(loaded[0].sshPortChanged == false)

        // Simulate legacy JSON containing plaintext passwords and verify load() scrubs it on disk
        let legacyWithPassword = diskJSON.replacingOccurrences(
            of: "\"currentPassword\" : \"\"",
            with: "\"currentPassword\" : \"LegacyLeakedPass!\""
        )
        try legacyWithPassword.write(to: tempFile, atomically: true, encoding: .utf8)
        let migrated = store.load()
        #expect(migrated.first?.config.currentPassword.isEmpty == true)
        let resavedJSON = try String(contentsOf: tempFile, encoding: .utf8)
        #expect(!resavedJSON.contains("LegacyLeakedPass!"))
    }

    // MARK: - Review #8: Post-Hardening Verification Catches Failed UFW / Bundled Profile Removal

    @Test("Post-hardening fails explicitly if bundled profiles or UFW verification fail")
    func postHardeningVerificationFailsExplicitly() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.newSSHPort = "48291"
        cfg.currentPassword = "Pass123!"
        cfg.newRootPassword = "NewPass123!"

        let failUfwMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 48291)]) { _, cmd, _, _ in
            if cmd.contains("DZ_BUNDLED_REMOVED") && cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=51234\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=1\nDZ_F2B_ACTIVE=0\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_UFW_CLEANED") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "ERROR: stale port 22 rule remains in UFW")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: failUfwMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected ufwVerificationFailed")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .ufwVerificationFailed)
        }
    }

    // MARK: - Review #9: Resume Directly at Export Stage Reads Live Server State Instead of Defaults

    @Test("Resuming directly at Stage 7 probes live AWG port, UFW, and Fail2ban state before export")
    func resumeAtExportProbesLiveServerState() async throws {
        let tempExport = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZapResume-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempExport) }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.newSSHPort = "48291"
        cfg.currentPassword = "OldPass123!"
        cfg.newRootPassword = "NewPass123!"
        cfg.exportFolderPath = tempExport.path
        cfg.clients = [ClientDevice(name: "iphone_1", type: .ios)]

        let confB64 = Data("[Interface]\nPrivateKey = MOCK\n".utf8).base64EncodedString()
        let uriB64 = Data("vpn://MOCK_URI\n".utf8).base64EncodedString()
        let pngB64 = makeValidTestPNG().base64EncodedString()

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 48291)]) { _, cmd, _, _ in
            if cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: """
                    DZ_AWG_ADDR=10.10.20.1/24
                    DZ_AWG_PORT=51234
                    DZ_AWG_PROTO=3.1
                    DZ_CUR_SSH_CLIENT=91.198.174.192 54321 48291
                    DZ_UFW_ACTIVE=1
                    DZ_UFW_PORT22_PRESENT=0
                    DZ_F2B_ACTIVE=1
                    """,
                    stderr: ""
                )
            }
            if cmd.contains("manage_amneziawg.sh add") && cmd.contains("===DZ_BEGIN:") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: """
                    {"ok":true}
                    ===DZ_BUNDLE_START===
                    ===DZ_BEGIN:iphone_1:conf===
                    \(confB64)
                    ===DZ_END:iphone_1:conf===
                    ===DZ_BEGIN:iphone_1:vpnuri===
                    \(uriB64)
                    ===DZ_END:iphone_1:vpnuri===
                    ===DZ_BEGIN:iphone_1:png===
                    \(pngB64)
                    ===DZ_END:iphone_1:png===
                    """,
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        let result = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
            config: cfg,
            currentLanguage: { .ru },
            startFromStage: .clientsAndExport,
            callbacks: makeNoopCallbacks()
        )

        #expect(result.awgPort == 51234)
        #expect(result.awgSubnetCIDR == "10.10.20.0/24")
        #expect(result.ufwCleanedPort22 == true)
        #expect(result.fail2banActive == true)
        #expect(result.clientIPv4Whitelisted == "91.198.174.192")

        let accessText = try String(contentsOfFile: result.serverAccessFilePath!, encoding: .utf8)
        #expect(accessText.contains("51234"))
        #expect(accessText.contains("10.10.20.0/24"))
    }

    // MARK: - Review #10: Explicit Installer Failure vs Intentional request_reboot() Exit 1

    @Test("Explicit installer exit code 1 fails immediately without polling for reboot and hides raw minisig lines")
    func explicitInstallerFailureSkipsRebootWait() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        actor LogRecorder {
            var messages: [LogMessage] = []
            func append(_ m: LogMessage) { messages.append(m) }
            func all() -> [LogMessage] { messages }
        }
        let logRecorder = LogRecorder()
        let callbacks = DeploymentCallbacks(
            onStageChanged: { _, _ in },
            onLog: { _, msg in Task { await logRecorder.append(msg) } },
            onInspection: { _ in }
        )

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=boot-aaa-111\nSTATE=1\n", stderr: "")
            }
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=0\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.7\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd.contains("cat /proc/sys/kernel/random/boot_id") {
                return SSHCommandResult(exitCode: 0, stdout: "boot-aaa-111\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "DKMS build failed")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: callbacks
            )
            Issue.record("Expected remoteCommandFailed(exitCode: 1)")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }

        // Only 1 pre-step boot_id read + 1 single state-probe occurred; zero waitForReboot polling loops.
        let pureBootPolls = await mock.calls.filter { $0.command == "cat /proc/sys/kernel/random/boot_id" }
        #expect(pureBootPolls.count == 1)

        try await Task.sleep(for: .milliseconds(20))
        let recorded = await logRecorder.all()
        let rawLines = recorded.compactMap { msg -> String? in
            if case .raw(let s) = msg { return s }
            return nil
        }
        #expect(rawLines.contains("SCRIPT_VERSION=\"6.3.7\""))
        #expect(!rawLines.contains { $0.hasPrefix("RUQX") || $0.hasPrefix("gyfm") })
    }

    @Test("bivlked request_reboot exiting with code 1 and remote host close waits for reboot and succeeds")
    func installerRequestRebootExitOneProceedsToRebootWait() async throws {
        var cfg = DeployConfig()
        cfg.host = "198.51.100.16"
        cfg.currentSSHPort = "226"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        actor RebootSim {
            var bootReads = 0
            func nextBootID() -> String {
                bootReads += 1
                // 1st read: before step1; 2nd read (poll #1): rebooted!
                return bootReads == 1 ? "boot-before-1" : "boot-after-2"
            }
        }
        let sim = RebootSim()

        let mock = MockSSHTransport(pinnedInitial: [("198.51.100.16", 226)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                // Before Stage 3 -> 0; when Stage 4 starts -> force controlled failure so test finishes cleanly.
                let reads = await sim.bootReads
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=\(reads >= 2 ? 2 : 0)\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.7\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let id = await sim.nextBootID()
                return SSHCommandResult(exitCode: 0, stdout: "\(id)\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                if cmd.contains("--protocol=3.1") {
                    // Exact live bivlked behavior: request_reboot() logs reboot, runs `reboot`, then `exit 1`
                    return SSHCommandResult(
                        exitCode: 1,
                        stdout: "[2026-11-22 21:24:41] INFO: Состояние: следующий шаг - 2\n[2026-11-22 21:24:41] INFO: Инициирована перезагрузка...\n",
                        stderr: "Connection to 198.51.100.16 closed by remote host.\n"
                    )
                }
                // Stop on Stage 4 (.baseStep2Reboot2) to prove Stage 3 completed cleanly
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-4")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=boot-after-2\nSTATE=2\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected stop at Stage 4")
        } catch let err as DeploymentError {
            // Stage 3 (.baseStep1Reboot1) MUST have succeeded and progressed to Stage 4 (.baseStep2Reboot2)!
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .baseStep2Reboot2)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
    }

    // MARK: - Review #11: LocalExporter Validates Selected Formats & Sets 0600 on QR PNGs

    @Test("LocalExporter sets 0600 on QR PNGs and fails cleanly when selected QR/URI files are missing")
    func localExporterPermissionsAndSelectedFormats() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZapExpPerm-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.exportFolderPath = tempDir.path
        cfg.saveConfFiles = false
        cfg.saveQRAndVpnURI = true
        cfg.saveServerAccessFile = false

        // Missing QR/URI when user selected QR/URI only -> throws exportFilesMissing and leaves no empty folder
        let missingClient = DownloadedClientFiles(
            device: ClientDevice(name: "phone_only", type: .ios),
            confData: Data("[Interface]\n".utf8),
            confQRData: nil,
            vpnURIData: nil,
            vpnURIQRData: nil
        )
        do {
            _ = try LocalExporter.exportAll(
                config: cfg, language: .en, finalSSHPort: 48291, awgProtocol: "3.1", awgPort: 39743,
                awgSubnetCIDR: "10.9.9.0/24", clientIPv4Whitelisted: "1.2.3.4",
                ufwCleanedPort22: true, fail2banActive: true, downloadedClients: [missingClient]
            )
            Issue.record("Expected exportFilesMissing error")
        } catch let uf as UserFacingError {
            #expect(uf == .exportFilesMissing(clientName: "phone_only"))
        }
        #expect(!FileManager.default.fileExists(atPath: tempDir.appendingPathComponent("clients/phone_only").path))

        // Valid QR PNG files MUST be created with strict 0600 permissions
        let validPNG = makeValidTestPNG()
        let validClient = DownloadedClientFiles(
            device: ClientDevice(name: "phone_ok", type: .ios),
            confData: nil,
            confQRData: validPNG,
            vpnURIData: Data("vpn://SECRET_PAYLOAD\n".utf8),
            vpnURIQRData: validPNG
        )
        let res = try LocalExporter.exportAll(
            config: cfg, language: .en, finalSSHPort: 48291, awgProtocol: "3.1", awgPort: 39743,
            awgSubnetCIDR: "10.9.9.0/24", clientIPv4Whitelisted: "1.2.3.4",
            ufwCleanedPort22: true, fail2banActive: true, downloadedClients: [validClient]
        )

        let art = try #require(res.exportedClients.first)
        for path in [art.confQRPath, art.vpnURIPath, art.vpnURIQRPath].compactMap({ $0 }) {
            let attrs = try FileManager.default.attributesOfItem(atPath: path)
            let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
            #expect(perms == 0o600)
        }
    }

    // MARK: - Review #12: Native Minisign Verification for Latest bivlked Installer

    @Test("MinisignVerifier validates authentic bivlked v6.3.7 signature and rejects tampering")
    func minisignVerifierValidatesAuthenticSignatureAndRejectsTampering() {
        let valid = MinisignVerifier.verifyPrehashed(
            blake2b512Hex: realBivlkedV637Blake2bHex,
            minisigText: realBivlkedV637Minisig,
            requiredTrustedCommentSubstrings: ["amneziawg-installer ", " install_amneziawg.sh"]
        )
        #expect(valid == .valid(trustedComment: "amneziawg-installer v6.3.7 install_amneziawg.sh"))

        // Tampered hash (flip first hex digit)
        let tamperedHex = "0" + realBivlkedV637Blake2bHex.dropFirst()
        let badHash = MinisignVerifier.verifyPrehashed(
            blake2b512Hex: tamperedHex,
            minisigText: realBivlkedV637Minisig,
            requiredTrustedCommentSubstrings: ["amneziawg-installer ", " install_amneziawg.sh"]
        )
        #expect(badHash.isValid == false)

        // Tampered trusted comment
        let tamperedSig = realBivlkedV637Minisig.replacingOccurrences(of: "v6.3.7", with: "v9.9.9")
        let badComment = MinisignVerifier.verifyPrehashed(
            blake2b512Hex: realBivlkedV637Blake2bHex,
            minisigText: tamperedSig,
            requiredTrustedCommentSubstrings: ["amneziawg-installer ", " install_amneziawg.sh"]
        )
        #expect(badComment.isValid == false)
    }

    // MARK: - Review #13: Pre-Script APT Update, Resilience Drop-in & Launchpad 503 Auto-Recovery

    @Test("Pre-script apt update & resilience scripts pass bash syntax check and configure ForceIPv4 selectively")
    func aptPrepareScriptsSyntaxAndDirectives() throws {
        let scriptIPv4 = HardeningScripts.buildAptPrepareScript(forceIPv4: true, refreshLists: true)
        #expect(scriptIPv4.contains("/etc/apt/apt.conf.d/99-deployzap-resilience.conf"))
        #expect(scriptIPv4.contains("Acquire::Retries \"5\";"))
        #expect(scriptIPv4.contains("Acquire::http::Pipeline-Depth \"0\";"))
        #expect(scriptIPv4.contains("Acquire::https::Pipeline-Depth \"0\";"))
        #expect(scriptIPv4.contains("DPkg::Lock::Timeout \"300\";"))
        #expect(scriptIPv4.contains("Acquire::ForceIPv4 \"true\";"))
        #expect(scriptIPv4.contains("apt-get -o DPkg::Lock::Timeout=300 update"))

        let scriptDualStack = HardeningScripts.buildAptPrepareScript(forceIPv4: false, refreshLists: false)
        #expect(scriptDualStack.contains("Acquire::Retries \"5\";"))
        #expect(!scriptDualStack.contains("99-deployzap-ipv4-fallback.conf"))
        #expect(!scriptDualStack.contains("Acquire::ForceIPv4"))

        let scriptAutoremove = HardeningScripts.buildAptPrepareScript(
            forceIPv4: false,
            refreshLists: false,
            autoremoveOrphans: true
        )
        #expect(scriptAutoremove.contains("DPkg::Lock::Timeout=300 autoremove -y -qq"))
        #expect(!scriptAutoremove.contains("update --error-on=any"))

        // Validate real bash syntax (`bash -n`) for all generated scripts
        for script in [
            scriptIPv4,
            scriptDualStack,
            HardeningScripts.buildAptPrepareScript(forceIPv4: false, refreshLists: true, temporaryIPv4Fallback: true),
            scriptAutoremove
        ] {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/bash")
            proc.arguments = ["-n"]
            let pipe = Pipe()
            proc.standardInput = pipe
            try proc.run()
            pipe.fileHandleForWriting.write(Data(script.utf8))
            pipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)
        }
    }

    @Test("Stage 3 runs apt update before base script and Stage 4 auto-recovers from Launchpad 503 over IPv6")
    func preScriptAptUpdateAndLaunchpad503AutoRecovery() async throws {
        var cfg = DeployConfig()
        cfg.host = "198.51.100.16"
        cfg.currentSSHPort = "222"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"
        cfg.ipv6Policy = .allowHost // Verify temporary IPv4 fallback triggers on IPv6 503 and is cleaned up at Stage 5

        actor RunState {
            var stage4InstallerAttempts = 0
            var bootReads = 0
            func nextStage4Attempt() -> Int {
                stage4InstallerAttempts += 1
                return stage4InstallerAttempts
            }
            func nextBootID() -> String {
                bootReads += 1
                // 1: before Step 1, 2: after Reboot #1, 3: before Step 2, 4: after Reboot #2
                switch bootReads {
                case 1: return "boot-1"
                case 2, 3: return "boot-2"
                default: return "boot-3"
                }
            }
        }
        let state = RunState()

        let launchpad503Stdout = """
        Err:34 https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu resolute/main amd64 amneziawg-tools amd64 1.0.20210914
          503  Service Unavailable [IP: 2620:2d:4000:1009::15f 443]
        Error: Failed to fetch https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/pool/main/a/amneziawg/amneziawg-tools.deb  503  Service Unavailable [IP: 2620:2d:4000:1009::15f 443]
        Error: Unable to fetch some archives, maybe run apt update or try with --fix-missing?
        [2026-11-23 09:55:54] ERROR: КРИТИЧЕСКАЯ ОШИБКА: Ошибка установки пакетов.
        """
        #expect(HardeningScripts.isTransientAptRepositoryError(launchpad503Stdout) == true)
        #expect(HardeningScripts.containsIPv6RepositoryError(launchpad503Stdout) == true)
        #expect(HardeningScripts.isTransientAptRepositoryError("DKMS build failed: gcc error") == false)

        let mock = MockSSHTransport(pinnedInitial: [("198.51.100.16", 222)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                let reads = await state.bootReads
                let st = reads >= 4 ? 3 : (reads >= 2 ? 2 : 0)
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=\(st)\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.7\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let boot = await state.nextBootID()
                return SSHCommandResult(exitCode: 0, stdout: "\(boot)\n", stderr: "")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=boot-2\nSTATE=2\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                if cmd.contains("--protocol=3.1") {
                    // Stage 3 Step 1 triggers Reboot #1
                    return SSHCommandResult(exitCode: 1, stdout: "INFO: Инициирована перезагрузка...\n", stderr: "Connection closed by remote host.\n")
                }
                let attempt = await state.nextStage4Attempt()
                if attempt == 1 {
                    // First attempt of Stage 4 hits exact Launchpad IPv6 503 failure
                    return SSHCommandResult(exitCode: 1, stdout: launchpad503Stdout, stderr: "")
                }
                if attempt == 2 {
                    // Second attempt of Stage 4 succeeds and triggers Reboot #2
                    return SSHCommandResult(exitCode: 1, stdout: "INFO: Инициирована перезагрузка...\n", stderr: "Connection closed by remote host.\n")
                }
                // Stage 5 Finalize succeeds
                return SSHCommandResult(exitCode: 0, stdout: "INFO: Установка завершена.\n", stderr: "")
            }
            if cmd.contains("DZ_DNS_UPDATED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_DNS_UPDATED=1\n", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                // Stop cleanly at Stage 6 to verify Stages 3, 4, and 5 all passed!
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-6")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected controlled stop at Stage 6")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .postHardening)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }

        let calls = await mock.calls
        // 1. Pre-script resilience config ran strictly BEFORE Step 1 (without redundant pre-Pass-1 apt update),
        //    and Stage 3 ran orphan autoremove before Pass 2.
        let aptPrepIdx = try #require(calls.firstIndex {
            $0.command.contains("99-deployzap-resilience.conf") && !$0.command.contains("update --error-on=any")
        })
        let step1Idx = try #require(calls.firstIndex { $0.command.contains("bash /root/deployzap/install_amneziawg.sh ") && $0.command.contains("--protocol=3.1") })
        #expect(aptPrepIdx < step1Idx)

        let autoremoveIdx = try #require(calls.firstIndex {
            $0.command.contains("99-deployzap-resilience.conf")
                && $0.command.contains("autoremove -y -qq")
                && !$0.command.contains("update --error-on=any")
        })
        let pass2Idx = try #require(calls.firstIndex {
            $0.command.contains("bash /root/deployzap/install_amneziawg.sh ") && !$0.command.contains("--protocol=3.1")
        })
        #expect(autoremoveIdx < pass2Idx)

        // 2. Temporary IPv4 fallback drop-in was written after IPv6 503 and cleaned up in combined Stage 4 post-finalize
        #expect(calls.contains { $0.command.contains("99-deployzap-ipv4-fallback.conf") && $0.command.contains("Acquire::ForceIPv4") })
        #expect(calls.contains { $0.command.contains("rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf") })
    }

    @Test("Persistent Launchpad 503 after max retries classifies to localized aptRepositoryUnavailable")
    func persistentLaunchpad503ClassifiesToAptRepositoryUnavailable() async throws {
        var cfg = DeployConfig()
        cfg.host = "198.51.100.16"
        cfg.currentSSHPort = "222"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        actor Counter {
            var attempts = 0
            func inc() { attempts += 1 }
            func value() -> Int { attempts }
        }
        let counter = Counter()

        let mock = MockSSHTransport(pinnedInitial: [("198.51.100.16", 222)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-2\n", stderr: "")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=boot-2\nSTATE=2\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await counter.inc()
                return SSHCommandResult(
                    exitCode: 1,
                    stdout: "Error: Failed to fetch https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/pool/main/a/amneziawg/amneziawg.deb  503  Service Unavailable [IP: 2620:2d:4000:1009::15f 443]\nError: Unable to fetch some archives\n",
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected aptRepositoryUnavailable")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .aptRepositoryUnavailable)
        }

        // 1 initial attempt + 3 automatic retries = 4 total executions
        #expect(await counter.value() == 4)
        #expect(L10n(.ru).errorMessage(.aptRepositoryUnavailable).contains("503"))
        #expect(L10n(.en).errorMessage(.aptRepositoryUnavailable).contains("503"))
    }

    // MARK: - Review #14: Byte-Buffered UTF-8 Stream Collector, Step 3 Validators & Rotating Session Logs

    @Test("SSHLineStreamCollector preserves Cyrillic split across UTF-8 chunk boundaries, separates streams, and strips ANSI on flush")
    func sshLineStreamCollectorHandlesSplitUTF8CyrillicAndSeparateStreams() {
        final class SyncBox: @unchecked Sendable {
            let lock = NSLock()
            var lines: [String] = []
            func append(_ s: String) {
                lock.lock()
                lines.append(s)
                lock.unlock()
            }
        }
        let emitted = SyncBox()
        let collector = SSHLineStreamCollector { line in
            emitted.append(line)
        }

        let outBytes = Data("Шаг 1: Настройка\u{001B}[0m\n".utf8)
        // Split cleanly mid-character (index 3 cuts inside 2-byte UTF-8 Cyrillic character 'г'!).
        let chunk1 = outBytes.prefix(3)
        let chunk2 = outBytes.dropFirst(3)

        collector.appendStdout(Data(chunk1))
        // Interleave partial stderr before chunk2 finishes the stdout line.
        collector.appendStderr(Data("\u{001B}[33mWarning without newline".utf8))
        collector.appendStdout(Data(chunk2))
        collector.flushPendingLines()

        let finished = collector.finish()
        #expect(emitted.lines == ["Шаг 1: Настройка", "Warning without newline"])
        #expect(finished.stdout == "Шаг 1: Настройка\u{001B}[0m\n")
        #expect(finished.stderr == "\u{001B}[33mWarning without newline")
    }

    @Test("Step 1 dash-prefix guard, Step 3 CIDR/Fail2ban validators, and summary exclusions list")
    func step3ValidatorsAndFail2banExclusions() {
        var step1Cfg = DeployConfig()
        step1Cfg.host = "-oProxyCommand=evil"
        step1Cfg.currentPassword = "ValidPass1!"
        #expect(step1Cfg.isStep1Valid == false)

        step1Cfg.host = "203.0.113.10"
        step1Cfg.sshUser = "-oPermitLocalCommand=yes"
        #expect(step1Cfg.isStep1Valid == false)

        step1Cfg.sshUser = "root"
        #expect(step1Cfg.isStep1Valid == true)

        #expect(DeployConfig.isValidCustomRouteCIDRs("10.0.0.0/8, 192.168.1.0/24") == true)
        #expect(DeployConfig.isValidCustomRouteCIDRs("") == false)
        #expect(DeployConfig.isValidCustomRouteCIDRs("10.0.0.1, invalid") == false)

        #expect(DeployConfig.isValidFail2banDuration("1y") == true)
        #expect(DeployConfig.isValidFail2banDuration("2h") == true)
        #expect(DeployConfig.isValidFail2banDuration("-1") == true)
        #expect(DeployConfig.isValidFail2banDuration("2ч") == false)
        #expect(DeployConfig.isValidFail2banDuration("0h") == false)

        #expect(DeployConfig.isValidFail2banIgnoreList("") == true)
        #expect(DeployConfig.isValidFail2banIgnoreList("198.51.100.0/24 203.0.113.5, 2001:db8::/32") == true)
        #expect(DeployConfig.isValidFail2banIgnoreList("not-an-ip") == false)

        var step3Cfg = DeployConfig()
        step3Cfg.fail2banBanTime = "2ч"
        #expect(step3Cfg.isStep3Valid == false)
        step3Cfg.fail2banBanTime = "1y"
        step3Cfg.fail2banExtraIgnoreIPs = "198.51.100.0/24, 203.0.113.77"
        #expect(step3Cfg.isStep3Valid == true)

        let summary = LocalExporter.buildServerAccessSummary(
            config: step3Cfg,
            language: .en,
            finalSSHPort: 48291,
            awgProtocol: "3.1",
            awgPort: 39743,
            awgSubnetCIDR: "10.9.9.0/24",
            clientIPv4Whitelisted: "91.198.174.192",
            ufwCleanedPort22: true,
            fail2banActive: true,
            clients: []
        )
        #expect(summary.contains("127.0.0.1/8, ::1, 10.9.9.0/24, 91.198.174.192, 198.51.100.0/24, 203.0.113.77"))
    }

    @Test("SessionLogWriter creates 0700 dir, 0600 log files, appends lines, and rotates at cap")
    func sessionLogWriterPermissionsAndRotation() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapLogs-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let writer = SessionLogWriter(logsDirectory: dir, maxFiles: 20)
        var lastURL: URL?
        for idx in 1...23 {
            let url = await writer.startSession(host: "203.0.113.\(idx)")
            lastURL = url
            await writer.append(level: .info, text: "Event #\(idx)")
        }
        await writer.close()

        let finalURL = try #require(lastURL)
        let attrs = try FileManager.default.attributesOfItem(atPath: finalURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)

        let content = try String(contentsOf: finalURL, encoding: .utf8)
        #expect(content.contains("Event #23"))

        let remainingFiles = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("deploy_") && $0.lastPathComponent.hasSuffix(".txt") }
        #expect(remainingFiles.count == 20)
    }

    @Test("History entry logFilePath persistence, resume log continuation, and legacy log fallback")
    func historyLogFilePathResumeContinuationAndLegacyResolver() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapHistLogs-\(UUID().uuidString)", isDirectory: true)
        let storeFile = dir.appendingPathComponent("server_history.json")
        defer { try? FileManager.default.removeItem(at: dir) }

        let logsDir = dir.appendingPathComponent("logs", isDirectory: true)
        let writer = SessionLogWriter(logsDirectory: logsDir, maxFiles: 20)

        let startedURL = try #require(await writer.startSession(
            host: "198.51.100.16",
            headerText: "=== DeployZap — Deployment Log ===\nHost: 198.51.100.16",
            preludeLines: ["[STEP 1: SYSTEM UPDATE]", "apt update ok"]
        ))
        await writer.append(level: .info, text: "Stage 1 line")
        await writer.close()

        // Resume appends into the exact same A-to-Z file with a resume marker + footer
        let resumedURL = try #require(await writer.resumeSession(
            existingFileURL: startedURL,
            host: "198.51.100.16",
            stageNumber: 4
        ))
        #expect(resumedURL == startedURL)
        await writer.append(level: .success, text: "Stage 4 recovered")
        await writer.appendFooter("=== Deployment Completed ===")
        await writer.close()

        let fullLog = try String(contentsOf: startedURL, encoding: .utf8)
        #expect(fullLog.contains("[STEP 1: SYSTEM UPDATE]"))
        #expect(fullLog.contains("apt update ok"))
        #expect(fullLog.contains("Stage 1 line"))
        #expect(fullLog.contains("Resuming Deployment from Stage 4"))
        #expect(fullLog.contains("Stage 4 recovered"))
        #expect(fullLog.contains("=== Deployment Completed ==="))

        // ServerHistoryEntry persists logFilePath and remains backward-compatible with legacy JSON
        var cfg = DeployConfig()
        cfg.host = "198.51.100.16"
        let store = ServerHistoryStore(fileURL: storeFile)
        store.upsert(ServerHistoryEntry(
            status: .completed,
            hardeningCompleted: true,
            config: cfg,
            logFilePath: startedURL.path
        ))
        let loaded = store.load()
        #expect(loaded.first?.logFilePath == startedURL.path)

        // Legacy fallback resolution by host name when logFilePath is nil
        let resolvedPreferred = SessionLogWriter.resolveLogFileURL(
            preferredPath: startedURL.path,
            host: "198.51.100.16",
            logsDirectory: logsDir
        )
        #expect(resolvedPreferred == startedURL)

        let resolvedLegacy = try #require(SessionLogWriter.resolveLogFileURL(
            preferredPath: nil,
            host: "198.51.100.16",
            logsDirectory: logsDir
        ))
        #expect(resolvedLegacy.resolvingSymlinksInPath().path == startedURL.resolvingSymlinksInPath().path)

        let rawJSON = try String(contentsOf: storeFile, encoding: .utf8)
            .replacingOccurrences(of: "\"logFilePath\" : \"\(startedURL.path.replacingOccurrences(of: "/", with: "\\/"))\",\n", with: "")
        try rawJSON.write(to: storeFile, atomically: true, encoding: .utf8)
        let decodedLegacy = store.load()
        #expect(decodedLegacy.first?.displayHost == "198.51.100.16")

        // L10n strings present in RU & EN
        #expect(!L10n(.ru).historySubtitle.isEmpty)
        #expect(!L10n(.en).historySubtitle.isEmpty)
        #expect(!L10n(.ru).historyLogButton.isEmpty)
        #expect(!L10n(.en).historyLogButton.isEmpty)
    }

    // MARK: - Follow-Up Audit (24 Nov 2026): 6 Regression Tests

    @Test("P1 #1: PendingResumeTarget binds resume to the saved VPS host, preserves initial port, and overrides Step 1 port")
    func pendingResumeTargetInvalidatesOnHostChange() {
        var cfg = DeployConfig()
        cfg.host = "vpn.example.com"
        cfg.currentSSHPort = "226"
        cfg.newSSHPort = "222"

        let target = PendingResumeTarget(
            entryID: UUID(),
            host: "  VPN.Example.COM ",
            stage: .baseStep2Reboot2,
            activeSSHPortOverride: 222
        )
        #expect(target.matches(host: "vpn.example.com") == true)
        #expect(target.matches(host: " vpn.example.com\n") == true)
        #expect(target.effectiveStep1SSHPort(for: cfg) == 222)
        #expect(cfg.initialSSHPortNumber == 226)

        #expect(target.matches(host: "203.0.113.99") == false)
        cfg.host = "203.0.113.99"
        #expect(target.effectiveStep1SSHPort(for: cfg) == 226)
        #expect(target.matches(host: "") == false)

        let emptyTarget = PendingResumeTarget(entryID: UUID(), host: "   ", stage: .hardening)
        #expect(emptyTarget.matches(host: "") == false)
    }

    @Test("P1 #2: Interrupted dual-listen SSH migration finalizes and closes old port on resume")
    func recoveryAfterCrashDuringDualListenFinalizesOldSSHPort() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.newSSHPort = "48291"
        cfg.changeSSHPort = true
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { creds, cmd, _, _ in
            if cmd.contains("DZ_OLD_SSH_PORT_OPEN=") {
                #expect(creds.port == 48291)
                return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=1\n", stderr: "")
            }
            if cmd.contains("DZ_SSH_PORT_CHANGED=48291") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CHANGED=48291\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-2")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .hardening,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected stop at Stage 2")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .baseStep1Reboot1)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }

        let calls = await mock.calls
        #expect(calls.contains { $0.port == 48291 && $0.command.contains("DZ_OLD_SSH_PORT_OPEN=") })
        #expect(calls.contains { $0.port == 48291 && $0.command.contains("DZ_SSH_PORT_CHANGED=${NEW_PORT}") })
    }

    @Test("P1 #3: Inspection enumerates multiple tunnels explicitly and cleanup avoids broad systemd globs")
    func inspectionDetectsMultipleTunnelsAndCleanupAvoidsBroadSystemdGlob() throws {
        let raw = """
        DZ_OS_ID=ubuntu
        DZ_OS_VERSION=24.04
        DZ_OS_PRETTY=Ubuntu 24.04.2 LTS
        DZ_KERNEL=6.8.0-55-generic
        DZ_ARCH=x86_64
        DZ_UID=0
        DZ_AWG_IF=1
        DZ_AWG_CONF=1
        DZ_AWG_SVC=1
        DZ_AWG_TUNNELS=awg0,awg1
        """
        let inspection = HardeningScripts.parseInspectionOutput(raw)
        #expect(inspection.existingInstallation.detectedTunnels == ["awg0", "awg1"])
        #expect(inspection.existingInstallation.hasAdditionalTunnels == true)

        let ruMsg = L10n(.ru).p1CleanupConfirmMessage(inspection.existingInstallation)
        let enMsg = L10n(.en).p1CleanupConfirmMessage(inspection.existingInstallation)
        #expect(ruMsg.contains("awg0, awg1"))
        #expect(enMsg.contains("awg0, awg1"))

        let cleanup = HardeningScripts.buildThirdPartyAWGCleanupScript(report: inspection.existingInstallation)
        #expect(!cleanup.contains("'amneziawg*'"))
        #expect(!cleanup.contains("/etc/systemd/system/awg-quick@*.service"))
        #expect(!cleanup.contains("amneziawg*.service"))
        #expect(cleanup.contains("systemctl stop awg-quick@awg0"))
        #expect(cleanup.contains("amneziawg-ensure-module.service"))

        for script in [HardeningScripts.buildInspectionScript(), cleanup] {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/bash")
            proc.arguments = ["-n"]
            let pipe = Pipe()
            proc.standardInput = pipe
            try proc.run()
            pipe.fileHandleForWriting.write(Data(script.utf8))
            pipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)
        }
    }

    @Test("P2 #4: Non-standard SSH port migration uses ufw --force delete, verifies IPv4/IPv6 removal, and preserves UDP/DENY rules")
    func nonStandardSSHPortMigrationRemovesPreviousUFWRule() async throws {
        let finScript = HardeningScripts.buildSSHPortFinalizeScript(newPort: 222, oldPort: 226)
        let ufwScript = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 39743, previousSSHPort: 226)
        #expect(finScript.contains("OLD_PORT=226"))
        #expect(!finScript.contains("yes | ufw"))
        #expect(finScript.contains("ufw --force delete \"$NUM\""))
        #expect(finScript.contains("stale SSH port 226/tcp rule remains in UFW"))
        #expect(!ufwScript.contains("yes | ufw"))
        #expect(ufwScript.contains("ufw --force delete \"$NUM\""))
        #expect(ufwScript.contains("ufw --force delete limit \"226/tcp\""))
        #expect(ufwScript.contains("DZ_UFW_PREV_PORT_REMOVED=1"))

        for script in [finScript, ufwScript] {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/bash")
            proc.arguments = ["-n"]
            let pipe = Pipe()
            proc.standardInput = pipe
            try proc.run()
            pipe.fileHandleForWriting.write(Data(script.utf8))
            pipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)
        }

        // Execute the exact UFW numbered awk filter against UDP, DENY, REJECT, OUT, IPv4 & IPv6 rules
        let awkCheckPrev = """
        printf '[ 1] 226/tcp                    LIMIT IN    Anywhere\\n[ 2] 226/udp                    ALLOW IN    Anywhere\\n[ 3] 226/tcp                    DENY IN     198.51.100.0/24\\n[ 4] 226/tcp                    REJECT IN   Anywhere\\n[ 5] 226/tcp (v6)               ALLOW IN    Anywhere (v6)\\n[ 6] 226/tcp (v6)               DENY IN     Anywhere (v6)\\n[ 7] 226/tcp                    ALLOW OUT   Anywhere\\n[12] 222/tcp (v6)               LIMIT IN    Anywhere (v6)\\n' | awk '/^\\[[[:space:]]*[0-9]+\\][[:space:]]+226(\\/tcp)?([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\\[[[:space:]]*/, ""); sub(/\\].*$/, ""); print }'
        """
        let awkProc = Process()
        awkProc.executableURL = URL(fileURLWithPath: "/bin/bash")
        awkProc.arguments = ["-c", awkCheckPrev]
        let outPipe = Pipe()
        awkProc.standardOutput = outPipe
        try awkProc.run()
        awkProc.waitUntilExit()
        #expect(awkProc.terminationStatus == 0)
        let extracted = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .split(whereSeparator: \.isNewline)
            .map(String.init)
        #expect(extracted == ["1", "5"])

        let awkCheck22 = """
        printf '[ 1] 22/tcp                     DENY IN     203.0.113.0/24\\n[ 2] 22/tcp                     LIMIT IN    Anywhere\\n[ 3] 22/udp                     ALLOW IN    Anywhere\\n[10] OpenSSH (v6)               ALLOW IN    Anywhere (v6)\\n' | awk '/^\\[[[:space:]]*[0-9]+\\][[:space:]]+(22(\\/tcp)?|OpenSSH)([[:space:]]+\\(v6\\))?[[:space:]]+(ALLOW|LIMIT)[[:space:]]+IN([[:space:]]|$)/ { sub(/^\\[[[:space:]]*/, ""); sub(/\\].*$/, ""); print }'
        """
        let awkProc22 = Process()
        awkProc22.executableURL = URL(fileURLWithPath: "/bin/bash")
        awkProc22.arguments = ["-c", awkCheck22]
        let outPipe22 = Pipe()
        awkProc22.standardOutput = outPipe22
        try awkProc22.run()
        awkProc22.waitUntilExit()
        #expect(awkProc22.terminationStatus == 0)
        let extracted22 = String(decoding: outPipe22.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            .split(whereSeparator: \.isNewline)
            .map(String.init)
        #expect(extracted22 == ["2", "10"])

        var cfg = DeployConfig()
        cfg.host = "198.51.100.16"
        cfg.currentSSHPort = "226"
        cfg.newSSHPort = "222"
        cfg.changeSSHPort = true
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        let mock = MockSSHTransport(pinnedInitial: [("198.51.100.16", 222)]) { _, cmd, _, _ in
            if cmd.contains("DZ_BUNDLED_REMOVED") && cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_UFW_CLEANED=1") && cmd.contains("DZ_F2B_ACTIVE=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_UFW_PORT22_REMOVED=1\nDZ_UFW_PREV_PORT_REMOVED=1\nDZ_UFW_CLEANED=1\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("manage_amneziawg.sh add") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-after-post-hardening")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        _ = try? await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
            config: cfg,
            currentLanguage: { .en },
            startFromStage: .postHardening,
            callbacks: makeNoopCallbacks()
        )
        let ufwCalls = await mock.calls.filter { $0.command.contains("DZ_UFW_CLEANED=1") }
        #expect(ufwCalls.count == 1)
        #expect(ufwCalls.first?.command.contains("ufw --force delete limit \"226/tcp\"") == true)
    }

    @Test("P2 #5: Explicit reboot failure and non-stopping systemd abort immediately without 5-minute timeout")
    func explicitRebootFailureAndNonStoppingSystemAbortWithoutTimeout() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        // Case A: Explicit reboot failure even after "Инициирована перезагрузка..." banner
        let mockExplicitFail = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=0\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.7\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-same\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(
                    exitCode: 1,
                    stdout: "INFO: Инициирована перезагрузка...\nERROR: Failed to reboot: System has not been booted with systemd.\n",
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mockExplicitFail, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected immediate failure on explicit reboot error")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }
        let bootPollsA = await mockExplicitFail.calls.filter { $0.command == "cat /proc/sys/kernel/random/boot_id" }
        #expect(bootPollsA.count == 1)

        // Case B: Setup state advanced to 3, boot_id never changes, and systemd remains "running"
        actor Step2State {
            var installerRan = false
            func markRan() { installerRan = true }
            func didRun() -> Bool { installerRan }
        }
        let step2State = Step2State()

        let mockStuckRunning = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                let ran = await step2State.didRun()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=\(ran ? 3 : 2)\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-same\n", stderr: "")
            }
            if cmd.contains("systemctl is-system-running") {
                return SSHCommandResult(exitCode: 0, stdout: "running\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await step2State.markRan()
                return SSHCommandResult(exitCode: 1, stdout: "INFO: Инициирована перезагрузка...\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mockStuckRunning, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected early abort when systemd stays running instead of rebootTimeout")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }
        let sysPollsB = await mockStuckRunning.calls.filter { $0.command.contains("systemctl is-system-running") }
        #expect(sysPollsB.count == 1)
    }

    @Test("P2 #6: apt-get update uses --error-on=any and failed refresh stops blind installer retry")
    func aptUpdateUsesErrorOnAnyAndFailedRefreshSkipsBlindInstallerRetry() async throws {
        let prep = HardeningScripts.buildAptPrepareScript(forceIPv4: false, refreshLists: true)
        #expect(prep.contains("apt-get -o DPkg::Lock::Timeout=300 -o Acquire::ForceIPv4=true update --error-on=any"))
        #expect(prep.contains("apt-get -o DPkg::Lock::Timeout=300 update --error-on=any"))
        #expect(!prep.contains("APT::Update::Error-Mode"))

        for script in [prep] {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/bash")
            proc.arguments = ["-n"]
            let pipe = Pipe()
            proc.standardInput = pipe
            try proc.run()
            pipe.fileHandleForWriting.write(Data(script.utf8))
            pipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)
        }

        var cfg = DeployConfig()
        cfg.host = "198.51.100.16"
        cfg.currentSSHPort = "222"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"
        cfg.ipv6Policy = .allowHost

        actor AttemptCounter {
            var installerCalls = 0
            func inc() { installerCalls += 1 }
            func count() -> Int { installerCalls }
        }
        let counter = AttemptCounter()

        let mock = MockSSHTransport(pinnedInitial: [("198.51.100.16", 222)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-2\n", stderr: "")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=boot-2\nSTATE=2\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await counter.inc()
                return SSHCommandResult(
                    exitCode: 1,
                    stdout: "Error: Failed to fetch https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/pool/main/a/amneziawg/amneziawg.deb  503  Service Unavailable [IP: 2620:2d:4000:1009::15f 443]\n",
                    stderr: ""
                )
            }
            if cmd.contains("apt-get -o DPkg::Lock::Timeout=300 update --error-on=any") {
                return SSHCommandResult(
                    exitCode: 100,
                    stdout: "E: Some index files failed to download. 503 Service Unavailable\n",
                    stderr: "ERROR: apt-get update failed after 3 attempts"
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected aptRepositoryUnavailable when refreshScript fails")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .aptRepositoryUnavailable)
        }

        #expect(await counter.count() == 1)
        let calls = await mock.calls
        #expect(calls.contains { $0.command.contains("rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf") })
    }

    @Test("P2 #5 (v6.3.8): Exact reboot failure aborts over exit 255 drop while normal 255 drop with generic text waits for reboot")
    func v638ExactRebootFailureOverridesSSHDropWhileNormalDrop255WaitsForReboot() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        // Case 1: v6.3.8 "Инициирована перезагрузка..." + "Команда reboot не удалась." even accompanied by SSH exit 255 drop -> immediate fail!
        let mockExactDrop = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=0\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.8\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(
                    exitCode: 255,
                    stdout: "INFO: Инициирована перезагрузка...\nERROR: Команда reboot не удалась.\n",
                    stderr: "Connection to 203.0.113.10 closed by remote host.\n"
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mockExactDrop, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected immediate failure on v6.3.8 Команда reboot не удалась.")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }
        let bootPollsExact = await mockExactDrop.calls.filter { $0.command == "cat /proc/sys/kernel/random/boot_id" }
        #expect(bootPollsExact.count == 1)

        // Case 2: Normal SSH exit 255 reboot drop + unrelated generic "Failed to connect to bus" text -> must still wait for reboot & advance to Stage 4!
        actor RebootSim255 {
            var reads = 0
            func nextBootID() -> String {
                reads += 1
                return reads == 1 ? "boot-before" : "boot-after"
            }
        }
        let sim255 = RebootSim255()

        let mockGeneric255 = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                let reads = await sim255.reads
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=\(reads >= 2 ? 2 : 0)\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.8\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let id = await sim255.nextBootID()
                return SSHCommandResult(exitCode: 0, stdout: "\(id)\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                if cmd.contains("--protocol=3.1") {
                    return SSHCommandResult(
                        exitCode: 255,
                        stdout: "Warning: Failed to connect to bus\nINFO: Инициирована перезагрузка...\n",
                        stderr: "Connection to 203.0.113.10 closed by remote host.\n"
                    )
                }
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-4")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=boot-after\nSTATE=2\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mockGeneric255, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected stop at Stage 4")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .baseStep2Reboot2)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
    }

    @Test("P2 #5+#6: Mixed transient APT warning and exact reboot failure aborts immediately without APT retry or second installer run")
    func mixedTransientAptWarningAndExactRebootFailureAbortsWithoutAptRetry() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        actor MixedRunCounters {
            var installerRuns = 0
            var aptRefreshRuns = 0
            func incInstaller() { installerRuns += 1 }
            func incRefresh() { aptRefreshRuns += 1 }
            func snapshot() -> (installer: Int, refresh: Int) { (installerRuns, aptRefreshRuns) }
        }
        let counters = MixedRunCounters()

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-2\n", stderr: "")
            }
            if cmd.contains("apt-get -o DPkg::Lock::Timeout=300 update --error-on=any") {
                await counters.incRefresh()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await counters.incInstaller()
                // Output includes both an earlier transient APT 503 / Failed to fetch AND exact reboot failure
                return SSHCommandResult(
                    exitCode: 1,
                    stdout: """
                    Err:1 https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu noble/main amd64 Packages
                      503  Service Unavailable
                    E: Failed to fetch https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/pool/main/a/amneziawg/amneziawg.deb  503  Service Unavailable
                    INFO: Инициирована перезагрузка...
                    ERROR: Команда reboot не удалась.
                    """,
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .ru },
                startFromStage: .baseStep2Reboot2,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected immediate remoteCommandFailed on exact reboot failure even with prior APT error")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }

        let counts = await counters.snapshot()
        #expect(counts.installer == 1)
        #expect(counts.refresh == 0)
        let bootPolls = await mock.calls.filter { $0.command == "cat /proc/sys/kernel/random/boot_id" }
        #expect(bootPolls.count == 1)
    }

    // MARK: - Full Audit Closure (24 Nov 2026): 3 × P1 + 7 × P2 Regression Tests

    private func writeExecutableScript(_ content: String, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try content.write(to: url, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    private func rewriteScriptPathsForSandbox(_ script: String, fakeRoot: URL) -> String {
        let r = fakeRoot.path
        return script
            .replacingOccurrences(of: "/tmp/dz-", with: "\(r)/tmp/dz-")
            .replacingOccurrences(of: " /var/lib/amneziawg", with: " \(r)/var/lib/amneziawg")
            .replacingOccurrences(of: " /run/amneziawg", with: " \(r)/run/amneziawg")
            .replacingOccurrences(of: " /etc/", with: " \(r)/etc/")
            .replacingOccurrences(of: "\"/etc/", with: "\"\(r)/etc/")
            .replacingOccurrences(of: " /root/", with: " \(r)/root/")
            .replacingOccurrences(of: "\"/root/", with: "\"\(r)/root/")
    }

    private func runGeneratedBash(
        _ script: String,
        mockBin: URL,
        extraEnv: [String: String] = [:]
    ) throws -> (exitCode: Int32, stdout: String, stderr: String) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = ["-c", script]
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "\(mockBin.path):/usr/bin:/bin:/usr/sbin:/sbin"
        for (k, v) in extraEnv { env[k] = v }
        proc.environment = env
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()
        let stdout = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let stderr = String(decoding: errPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        return (proc.terminationStatus, stdout, stderr)
    }

    @Test("Audit P1 #1: Verified backup stages Docker container configs and aborts deletion if empty, incomplete, or tar fails")
    func cleanupRequiresVerifiedBackupForDockerAndBivlkedUninstall() throws {
        let bivUninstall = HardeningScripts.buildBivlkedUninstallScript()
        #expect(bivUninstall.contains("tar -tzf \"$BACKUP\""))
        #expect(!bivUninstall.contains("tar -tzf \"$BACKUP\" 2>/dev/null || true"))
        #expect(bivUninstall.contains("awg_bivlked_backup_"))

        let dockerReport = ExistingInstallationReport(
            kind: .thirdPartyAWG,
            artifacts: [.dockerContainer]
        )
        let dockerCleanup = HardeningScripts.buildThirdPartyAWGCleanupScript(report: dockerReport)
        #expect(dockerCleanup.contains("docker cp \"${cid}:/opt/amnezia\""))
        #expect(dockerCleanup.contains("docker rm -f \"$cid\""))
        #expect(!dockerCleanup.contains("tar -tzf \"$BACKUP\" 2>/dev/null || true"))

        for script in [bivUninstall, dockerCleanup] {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/bash")
            proc.arguments = ["-n"]
            let pipe = Pipe()
            proc.standardInput = pipe
            try proc.run()
            pipe.fileHandleForWriting.write(Data(script.utf8))
            pipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)
        }

        // Execute REAL generated Docker cleanup script against mock docker/tar/ip in temp paths
        func runDockerScenario(
            psOutput: String,
            failTarList: Bool = false,
            containersDirBuilder: (URL) throws -> Void
        ) throws -> (exitCode: Int32, stdout: String, stderr: String, psCount: Int, rmLog: String, fakeRoot: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapP11D-\(UUID().uuidString)", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("rootfs", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let containersDir = tempDir.appendingPathComponent("containers", isDirectory: true)
            let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("root"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: containersDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)
            defer {
                // Keep cleanup at caller or inside helper
            }

            try containersDirBuilder(containersDir)

            let dockerMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            STATE="\(stateDir.path)"
            CONTAINERS="\(containersDir.path)"
            if [ "$1" = "ps" ]; then
              CNT=0
              [ -f "$STATE/ps_count" ] && CNT=$(cat "$STATE/ps_count")
              echo $((CNT + 1)) > "$STATE/ps_count"
              printf '%s\\n' \(HardeningScripts.shellQuote(psOutput))
              exit 0
            fi
            if [ "$1" = "cp" ]; then
              CID="${2%%:*}"
              INNER="${2#*:}"
              DEST="$3"
              SRC="$CONTAINERS/$CID$INNER"
              if [ -e "$SRC" ]; then
                cp -a "$SRC" "$DEST"
                exit 0
              fi
              exit 1
            fi
            if [ "$1" = "rm" ]; then
              echo "$3" >> "$STATE/rm_log"
              exit 0
            fi
            exit 0
            """
            try writeExecutableScript(dockerMock, to: mockBin.appendingPathComponent("docker"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ip"))

            if failTarList {
                let tarMock = """
                #!/usr/bin/env bash
                if [ "$1" = "-tzf" ]; then
                  echo "./docker/partial.txt"
                  exit 2
                fi
                exec /usr/bin/tar "$@"
                """
                try writeExecutableScript(tarMock, to: mockBin.appendingPathComponent("tar"))
            }

            let rewritten = rewriteScriptPathsForSandbox(dockerCleanup, fakeRoot: fakeRoot)
            let res = try runGeneratedBash(rewritten, mockBin: mockBin)
            let psCount = Int((try? String(contentsOf: stateDir.appendingPathComponent("ps_count"), encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "0") ?? 0
            let rmLog = (try? String(contentsOf: stateDir.appendingPathComponent("rm_log"), encoding: .utf8)) ?? ""
            return (res.exitCode, res.stdout, res.stderr, psCount, rmLog, tempDir)
        }

        // Case 1: Container only has README -> aborts with container name, zero removals
        do {
            let r = try runDockerScenario(psOutput: "cid111 amnezia-awg-readme") { cdir in
                let opt = cdir.appendingPathComponent("cid111/opt/amnezia/awg", isDirectory: true)
                try FileManager.default.createDirectory(at: opt, withIntermediateDirectories: true)
                try "readme only".write(to: opt.appendingPathComponent("README.md"), atomically: true, encoding: .utf8)
            }
            defer { try? FileManager.default.removeItem(at: r.fakeRoot) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("amnezia-awg-readme"))
            #expect(r.rmLog.isEmpty)
        }

        // Case 2: Empty container -> aborts with container name, zero removals
        do {
            let r = try runDockerScenario(psOutput: "cid222 amnezia-awg-empty") { _ in }
            defer { try? FileManager.default.removeItem(at: r.fakeRoot) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("amnezia-awg-empty"))
            #expect(r.rmLog.isEmpty)
        }

        // Case 3: Two containers, first valid and second only has README -> aborts ALL deletions
        do {
            let r = try runDockerScenario(psOutput: "cid_good amnezia-awg-good\ncid_bad amnezia-awg-broken") { cdir in
                let goodDir = cdir.appendingPathComponent("cid_good/opt/amnezia/awg", isDirectory: true)
                try FileManager.default.createDirectory(at: goodDir, withIntermediateDirectories: true)
                try "[Interface]\nPrivateKey = GOOD_KEY\n".write(to: goodDir.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)

                let badDir = cdir.appendingPathComponent("cid_bad/opt/amnezia/awg", isDirectory: true)
                try FileManager.default.createDirectory(at: badDir, withIntermediateDirectories: true)
                try "only readme".write(to: badDir.appendingPathComponent("README"), atomically: true, encoding: .utf8)
            }
            defer { try? FileManager.default.removeItem(at: r.fakeRoot) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("amnezia-awg-broken"))
            #expect(r.rmLog.isEmpty)
        }

        // Case 4: Failing `tar -tzf` with non-empty stdout -> aborts, zero removals
        do {
            let r = try runDockerScenario(psOutput: "cid333 amnezia-awg", failTarList: true) { cdir in
                let opt = cdir.appendingPathComponent("cid333/opt/amnezia/awg", isDirectory: true)
                try FileManager.default.createDirectory(at: opt, withIntermediateDirectories: true)
                try "[Interface]\nPrivateKey = SECRET\n".write(to: opt.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)
            }
            defer { try? FileManager.default.removeItem(at: r.fakeRoot) }
            #expect(r.exitCode != 0)
            #expect(r.rmLog.isEmpty)
        }

        // Case 5: Valid containers -> docker ps called ONCE, same IDs used for cp and rm -f, 0600 backup created
        do {
            let r = try runDockerScenario(psOutput: "cid_a1 amnezia-awg\ncid_b2 amnezia-awg-two") { cdir in
                let d1 = cdir.appendingPathComponent("cid_a1/opt/amnezia/awg", isDirectory: true)
                try FileManager.default.createDirectory(at: d1, withIntermediateDirectories: true)
                try "[Interface]\nPrivateKey = KEY_ONE\n".write(to: d1.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)

                let d2 = cdir.appendingPathComponent("cid_b2/etc/wireguard", isDirectory: true)
                try FileManager.default.createDirectory(at: d2, withIntermediateDirectories: true)
                try "[Interface]\nAddress = 10.0.0.1/24\n".write(to: d2.appendingPathComponent("wg0.conf"), atomically: true, encoding: .utf8)
                try "SEPARATE_KEY_MATERIAL\n".write(to: d2.appendingPathComponent("server.key"), atomically: true, encoding: .utf8)
            }
            defer { try? FileManager.default.removeItem(at: r.fakeRoot) }
            #expect(r.exitCode == 0)
            #expect(r.stdout.contains("DZ_CLEANUP_OK=1"))
            #expect(r.psCount == 1)
            #expect(r.rmLog.contains("cid_a1"))
            #expect(r.rmLog.contains("cid_b2"))
        }

        // Execute REAL generated bivlked --uninstall script
        func runBivlkedScenario(
            populateFS: (URL) throws -> Void,
            failTarList: Bool = false
        ) throws -> (exitCode: Int32, stdout: String, stderr: String, uninstalled: Bool, tempDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapP11B-\(UUID().uuidString)", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("rootfs", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let deployDir = fakeRoot.appendingPathComponent("root/deployzap", isDirectory: true)
            let uninstallMarker = tempDir.appendingPathComponent("uninstalled")
            try FileManager.default.createDirectory(at: deployDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let fakeInstaller = """
            #!/usr/bin/env bash
            touch "\(uninstallMarker.path)"
            exit 0
            """
            try writeExecutableScript(fakeInstaller, to: deployDir.appendingPathComponent("install_amneziawg.sh"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("ip"))

            if failTarList {
                let tarMock = """
                #!/usr/bin/env bash
                if [ "$1" = "-tzf" ]; then
                  echo "./etc/amnezia/amneziawg/awg0.conf"
                  exit 2
                fi
                exec /usr/bin/tar "$@"
                """
                try writeExecutableScript(tarMock, to: mockBin.appendingPathComponent("tar"))
            }

            try populateFS(fakeRoot)
            let rewritten = rewriteScriptPathsForSandbox(bivUninstall, fakeRoot: fakeRoot)
            let res = try runGeneratedBash(rewritten, mockBin: mockBin)
            return (res.exitCode, res.stdout, res.stderr, FileManager.default.fileExists(atPath: uninstallMarker.path), tempDir)
        }

        // Bivlked Case 1: Completed install -> archive verified, --uninstall called
        do {
            let r = try runBivlkedScenario { fs in
                let dir = fs.appendingPathComponent("etc/amnezia/amneziawg", isDirectory: true)
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                try "[Interface]\nPrivateKey = BIV_KEY\n".write(to: dir.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)
            }
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode == 0)
            #expect(r.uninstalled == true)
            #expect(r.stdout.contains("DZ_CLEANUP_OK=1"))
        }

        // Bivlked Case 2: Empty config OR tar -tzf non-zero exit -> aborts BEFORE --uninstall
        do {
            let r = try runBivlkedScenario { fs in
                let dir = fs.appendingPathComponent("etc/amnezia/amneziawg", isDirectory: true)
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                try Data().write(to: dir.appendingPathComponent("awg0.conf"))
            }
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.uninstalled == false)

            let rTar = try runBivlkedScenario(populateFS: { fs in
                let dir = fs.appendingPathComponent("etc/amnezia/amneziawg", isDirectory: true)
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                try "[Interface]\nPrivateKey = BIV_KEY\n".write(to: dir.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)
            }, failTarList: true)
            defer { try? FileManager.default.removeItem(at: rTar.tempDir) }
            #expect(rTar.exitCode != 0)
            #expect(rTar.uninstalled == false)
        }

        // Bivlked Case 3: Incomplete setup_state=2 without configs -> verified archive with setup_state permits --uninstall
        do {
            let r = try runBivlkedScenario { fs in
                let awgDir = fs.appendingPathComponent("root/awg", isDirectory: true)
                try FileManager.default.createDirectory(at: awgDir, withIntermediateDirectories: true)
                try "2\n".write(to: awgDir.appendingPathComponent("setup_state"), atomically: true, encoding: .utf8)
            }
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode == 0)
            #expect(r.uninstalled == true)
        }
    }

    @Test("Audit P1 #2: DeploymentHostSession binds failedStage retry strictly to the same VPS host")
    func deploymentHostSessionBlocksRetryOnDifferentHost() {
        let session = DeploymentHostSession(host: "  198.51.100.10 ", failedStage: .postHardening)
        #expect(session.matches(host: "198.51.100.10") == true)
        #expect(session.resolvedRetryStage(for: "198.51.100.10") == .postHardening)

        #expect(session.matches(host: "198.51.100.20") == false)
        #expect(session.resolvedRetryStage(for: "198.51.100.20") == .preflight)
        #expect(session.resolvedRetryStage(for: "") == .preflight)
    }

    @Test("Audit P1 #3: Dual-listen SSH prechecks occupied port and rolls back config & socket in same session")
    func dualListenSSHPrechecksOccupiedPortAndRollsBackOnFailure() async throws {
        let dualScript = HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 48291)
        #expect(dualScript.contains("DZ_SSH_PORT_IN_USE"))
        #expect(dualScript.contains("ROLLBACK_STARTED=0"))
        #expect(dualScript.contains("trap 'rollback_dual_listen || true; exit 1' ERR"))

        let syntaxProc = Process()
        syntaxProc.executableURL = URL(fileURLWithPath: "/bin/bash")
        syntaxProc.arguments = ["-n"]
        let pipe = Pipe()
        syntaxProc.standardInput = pipe
        try syntaxProc.run()
        pipe.fileHandleForWriting.write(Data(dualScript.utf8))
        pipe.fileHandleForWriting.closeFile()
        syntaxProc.waitUntilExit()
        #expect(syntaxProc.terminationStatus == 0)

        // Behavioral harness executing REAL generated buildSSHPortDualListenScript
        func runDualListenBash(
            initialPorts: String,
            portsAfterApply: String,
            portsAfterRollback: String = "0.0.0.0:22\n[::]:22\n",
            socketActiveBefore: Bool = true,
            socketEnabledBefore: Bool = true,
            failFirstSocketRestart: Bool = false,
            failRollbackSocketRestart: Bool = false,
            failRollbackSSHDTest: Bool = false,
            invokeRollbackTwice: Bool = false
        ) throws -> (exitCode: Int32, stderr: String, overrideAfter: String, portConfExists: Bool, socketRestartsInRollback: Int, preservedSnaps: Int, tempDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapSSH-\(UUID().uuidString)", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("rootfs", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
            let sshdDir = fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d", isDirectory: true)
            let socketDir = fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d", isDirectory: true)
            try FileManager.default.createDirectory(at: sshdDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: socketDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)

            try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)
            let originalOverride = "[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n"
            try originalOverride.write(to: socketDir.appendingPathComponent("override.conf"), atomically: true, encoding: .utf8)
            try "initial".write(to: stateDir.appendingPathComponent("phase"), atomically: true, encoding: .utf8)
            if socketActiveBefore {
                try "1".write(to: stateDir.appendingPathComponent("sock_active"), atomically: true, encoding: .utf8)
            }

            let ssMock = """
            #!/usr/bin/env bash
            PHASE=$(cat "\(stateDir.path)/phase")
            case "$PHASE" in
              initial) printf '%s\\n' \(HardeningScripts.shellQuote(initialPorts)) ;;
              applied) printf '%s\\n' \(HardeningScripts.shellQuote(portsAfterApply)) ;;
              rolledback) printf '%s\\n' \(HardeningScripts.shellQuote(portsAfterRollback)) ;;
            esac
            """
            let sshdMock = """
            #!/usr/bin/env bash
            PHASE=$(cat "\(stateDir.path)/phase")
            if [ "\(failRollbackSSHDTest ? 1 : 0)" -eq 1 ] && [ "$PHASE" = "restoring" ]; then
              exit 1
            fi
            exit 0
            """
            let systemctlMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            STATE="\(stateDir.path)"
            if [ "$1" = "list-unit-files" ] && [ "$2" = "ssh.socket" ]; then exit 0; fi
            if [ "$1" = "is-active" ] && [ "$3" = "ssh.socket" ]; then
              [ -f "$STATE/sock_active" ] && exit 0 || exit 3
            fi
            if [ "$1" = "is-enabled" ] && [ "$3" = "ssh.socket" ]; then
              [ "\(socketEnabledBefore ? 1 : 0)" -eq 1 ] && exit 0 || exit 1
            fi
            if [ "$1" = "daemon-reload" ]; then
              CUR_PHASE=$(cat "$STATE/phase")
              if [ "$CUR_PHASE" != "initial" ]; then
                echo "restoring" > "$STATE/phase"
              fi
              exit 0
            fi
            if [ "$1" = "restart" ] && [ "$2" = "ssh.socket" ]; then
              CUR_PHASE=$(cat "$STATE/phase")
              if [ "$CUR_PHASE" = "initial" ]; then
                echo "applied" > "$STATE/phase"
                if [ "\(failFirstSocketRestart ? 1 : 0)" -eq 1 ]; then
                  rm -f "$STATE/sock_active"
                  echo "restoring" > "$STATE/phase"
                  exit 1
                fi
                exit 0
              fi
              echo "restoring" > "$STATE/phase"
              CNT=0
              [ -f "$STATE/rb_sock_count" ] && CNT=$(cat "$STATE/rb_sock_count")
              echo $((CNT + 1)) > "$STATE/rb_sock_count"
              if [ "\(failRollbackSocketRestart ? 1 : 0)" -eq 1 ]; then
                exit 1
              fi
              echo "rolledback" > "$STATE/phase"
              exit 0
            fi
            exit 0
            """
            let sedWrapper = """
            #!/usr/bin/env bash
            # Bridge Ubuntu GNU sed `-i -E` to macOS BSD sed `-i '' -E`
            if [ "${1:-}" = "-i" ] && [ "${2:-}" = "-E" ]; then
              shift 2
              exec /usr/bin/sed -i '' -E "$@"
            fi
            exec /usr/bin/sed "$@"
            """
            try writeExecutableScript(ssMock, to: mockBin.appendingPathComponent("ss"))
            try writeExecutableScript(sshdMock, to: mockBin.appendingPathComponent("sshd"))
            try writeExecutableScript(systemctlMock, to: mockBin.appendingPathComponent("systemctl"))
            try writeExecutableScript(sedWrapper, to: mockBin.appendingPathComponent("sed"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sleep"))

            var scriptToRun = rewriteScriptPathsForSandbox(dualScript, fakeRoot: fakeRoot)
            if invokeRollbackTwice {
                // Force an initial rollback via trap on port check then explicitly call rollback_dual_listen again
                scriptToRun = scriptToRun.replacingOccurrences(
                    of: "rollback_dual_listen || true\n  exit 1",
                    with: "rollback_dual_listen || true\n  rollback_dual_listen || true\n  exit 1"
                )
            }

            let res = try runGeneratedBash(scriptToRun, mockBin: mockBin)
            let overrideAfter = (try? String(contentsOf: socketDir.appendingPathComponent("override.conf"), encoding: .utf8)) ?? ""
            let portConfExists = FileManager.default.fileExists(atPath: sshdDir.appendingPathComponent("99-deployzap-port.conf").path)
            let rbCount = Int((try? String(contentsOf: stateDir.appendingPathComponent("rb_sock_count"), encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "0") ?? 0
            let tmpItems = (try? FileManager.default.contentsOfDirectory(atPath: fakeRoot.appendingPathComponent("tmp").path)) ?? []
            return (res.exitCode, res.stderr, overrideAfter, portConfExists, rbCount, tmpItems.filter { $0.hasPrefix("dz-ssh-snap.") }.count, tempDir)
        }

        // Subcase 1: systemctl restart ssh.socket succeeds, but OLD_PORT disappears -> rolls back override.conf cleanly
        do {
            let r = try runDualListenBash(initialPorts: "0.0.0.0:22", portsAfterApply: "0.0.0.0:48291")
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK=22"))
            #expect(r.overrideAfter.contains("0.0.0.0:22") && !r.overrideAfter.contains("48291"))
            #expect(r.portConfExists == false)
            #expect(r.preservedSnaps == 0)
        }

        // Subcase 2: active (not enabled) ssh.socket transitions to failed on restart -> rollback still restarts ssh.socket!
        do {
            let r = try runDualListenBash(
                initialPorts: "0.0.0.0:22",
                portsAfterApply: "0.0.0.0:22",
                socketActiveBefore: true,
                socketEnabledBefore: false,
                failFirstSocketRestart: true
            )
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK=22"))
            #expect(r.socketRestartsInRollback == 1)
            #expect(r.overrideAfter.contains("0.0.0.0:22") && !r.overrideAfter.contains("48291"))
        }

        // Subcase 3: re-entrant rollback_dual_listen does NOT execute restoration a second time
        do {
            let r = try runDualListenBash(
                initialPorts: "0.0.0.0:22",
                portsAfterApply: "0.0.0.0:22",
                invokeRollbackTwice: true
            )
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.socketRestartsInRollback == 1)
        }

        // Subcase 4: rollback fails (e.g. ssh.socket fails OR OLD_PORT missing after rollback) -> no DZ_SSH_DUAL_ROLLED_BACK, snapshot preserved!
        do {
            let r1 = try runDualListenBash(
                initialPorts: "0.0.0.0:22",
                portsAfterApply: "0.0.0.0:48291",
                failRollbackSocketRestart: true
            )
            defer { try? FileManager.default.removeItem(at: r1.tempDir) }
            #expect(r1.exitCode != 0)
            #expect(!r1.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK"))
            #expect(r1.stderr.contains("DZ_SSH_ROLLBACK_FAILED="))
            #expect(r1.preservedSnaps == 1)

            let r2 = try runDualListenBash(
                initialPorts: "0.0.0.0:22",
                portsAfterApply: "0.0.0.0:48291",
                portsAfterRollback: ""
            )
            defer { try? FileManager.default.removeItem(at: r2.tempDir) }
            #expect(r2.exitCode != 0)
            #expect(!r2.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK"))
            #expect(r2.stderr.contains("DZ_SSH_ROLLBACK_FAILED="))
            #expect(r2.preservedSnaps == 1)
        }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.newSSHPort = "48291"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = true
        cfg.currentPassword = "Pass123!"

        // Case A: newPort already occupied before config edits -> surfaces sshPortInUse without rollback
        let inUseMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { creds, cmd, _, _ in
            if creds.port == 48291 {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Permission denied")
            }
            if cmd.contains("DZ_SSH_PORT_IN_USE=") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "ERROR: Port 48291 is already in use\nDZ_SSH_PORT_IN_USE=48291\n")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: inUseMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected sshPortInUse error")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .sshPortInUse(port: 48291))
        }
        let inUseCalls = await inUseMock.calls
        #expect(!inUseCalls.contains { $0.command.contains("DZ_SSH_PORT_ROLLED_BACK") })

        // Case B: dual-listen fails after editing without DZ_SSH_DUAL_ROLLED_BACK -> orchestrator issues rollback over oldPort
        let failWithoutTrapMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { creds, cmd, _, _ in
            if creds.port == 48291 {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection refused")
            }
            if cmd.contains("DZ_SSH_DUAL_LISTENING=") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "Job for ssh.socket failed.")
            }
            if cmd.contains("DZ_SSH_PORT_ROLLED_BACK=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_ROLLED_BACK=22\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: failWithoutTrapMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected remoteCommandFailed error")
        } catch is DeploymentError {
            // expected
        }
        let rollbackCalls = await failWithoutTrapMock.calls
        #expect(rollbackCalls.contains { $0.port == 22 && $0.command.contains("DZ_SSH_PORT_ROLLED_BACK") })
    }

    @Test("Audit P2 #1: Retry after failed reboot refuses to skip stage while boot_id is unchanged")
    func retryAfterFailedRebootRefusesToSkipWhenBootIDUnchanged() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        actor BootState {
            var currentBoot = "boot-stuck"
            func setBoot(_ id: String) { currentBoot = id }
            func getBoot() -> String { currentBoot }
        }
        let bootState = BootState()

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-stuck\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let b = await bootState.getBoot()
                return SSHCommandResult(exitCode: 0, stdout: "\(b)\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-5")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        // Retry with unchanged boot_id MUST reject skipping reboot #2
        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected rebootRequiredBeforeResume(rebootNumber: 2)")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .rebootRequiredBeforeResume(rebootNumber: 2))
        }
        #expect(!(await mock.calls.contains { $0.command.contains("stop-at-stage-5") || $0.command.contains("--ssh-port=22") }))

        // Once VPS actually reboots (new boot_id), resume skips Step 2 and proceeds cleanly to Stage 5
        await bootState.setBoot("boot-fresh-after-reboot")
        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected controlled stop at Stage 5")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .baseFinalize)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
    }

    @Test("Audit P2 #2: Preflight rejects incomplete manual bivlked install without DeployZap installer")
    func preflightRejectsIncompleteManualBivlkedWithoutDeployZapInstaller() async throws {
        let parsedMissing = HardeningScripts.parseInspectionOutput("""
        DZ_OS_ID=ubuntu
        DZ_OS_VERSION=24.04
        DZ_OS_PRETTY=Ubuntu 24.04.2 LTS
        DZ_KERNEL=6.8.0-55-generic
        DZ_ARCH=x86_64
        DZ_UID=0
        DZ_BIV_INIT=1
        DZ_BIV_STATE=2
        DZ_INSTALLER_PRESENT=0
        """)
        #expect(parsedMissing.existingInstallation.kind == .bivlkedIncomplete)
        #expect(parsedMissing.existingInstallation.hasDeployZapInstaller == false)

        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.currentPassword = "Pass123!"

        let mock = MockSSHTransport(inspection: parsedMissing) { _, _, _, _ in
            SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .preflight, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected incompleteManualInstallationRequiresCleanup")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .incompleteManualInstallationRequiresCleanup)
        }
        #expect((await mock.calls).isEmpty)
    }

    @Test("Audit P2 #3: Cancelling a deployment run cleanly yields CancellationError without poisoning a subsequent run")
    func cancelledDeploymentRunCannotClobberSubsequentRun() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        let slowMock = MockSSHTransport { _, _, _, _ in
            try await Task.sleep(for: .milliseconds(250))
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        let orchestrator = DeploymentOrchestrator(ssh: slowMock, timing: fastTiming)
        let firstTask = Task {
            try await orchestrator.run(
                config: cfg, currentLanguage: { .en }, startFromStage: .preflight, callbacks: makeNoopCallbacks()
            )
        }
        try await Task.sleep(for: .milliseconds(20))
        firstTask.cancel()

        do {
            _ = try await firstTask.value
            Issue.record("Expected CancellationError on cancelled first run")
        } catch is CancellationError {
            // expected
        }

        // Second run on a fresh transport succeeds cleanly up to Stage 5 probe stop without any leftover state
        let fastMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-here")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        let secondTask = Task {
            try await DeploymentOrchestrator(ssh: fastMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
            )
        }
        do {
            _ = try await secondTask.value
            Issue.record("Expected stop-here")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .postHardening)
            }
        }
    }

    @Test("Audit P2 #4: Live probe rejects missing ListenPort or Address instead of falling back to 39743")
    func probeLiveServerStateRejectsMissingListenPortOrAddress() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "222"
        cfg.newSSHPort = "222"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        let missingPortMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 222)]) { _, cmd, _, _ in
            if cmd.contains("DZ_BUNDLED_REMOVED") && cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n",
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: missingPortMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected liveAWGConfigReadFailed for ListenPort")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .liveAWGConfigReadFailed(file: "/etc/amnezia/amneziawg/awg0.conf", field: "ListenPort"))
        }
        let calls = await missingPortMock.calls
        #expect(!calls.contains { $0.command.contains("DZ_UFW_CLEANED=1") })
    }

    @Test("Audit P2 #5: UFW verification detects shadowing broad DENY IN for lists, ranges, Anywhere, IPv6, and OpenSSH profile while allowing per-IP bans")
    func ufwVerificationDetectsShadowingDenyRuleWhileAllowingSingleIPBan() async throws {
        let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
        let procSyntax = Process()
        procSyntax.executableURL = URL(fileURLWithPath: "/bin/bash")
        procSyntax.arguments = ["-n"]
        let sPipe = Pipe()
        procSyntax.standardInput = sPipe
        try procSyntax.run()
        sPipe.fileHandleForWriting.write(Data(script.utf8))
        sPipe.fileHandleForWriting.closeFile()
        procSyntax.waitUntilExit()
        #expect(procSyntax.terminationStatus == 0)

        func runUFWScriptScenario(
            sshPort: Int = 222,
            awgPort: Int = 51234,
            statusNumbered: String,
            openSSHProfileInfo: String? = "Profile: OpenSSH\nTitle: Secure shell server\nPort: 22/tcp",
            openSSHProfileExitCode: Int32 = 0
        ) throws -> (exitCode: Int32, stdout: String, stderr: String, tempDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUFW-\(UUID().uuidString)", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwMock = """
            #!/usr/bin/env bash
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(statusNumbered))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              if [ "\(openSSHProfileExitCode)" -ne 0 ]; then
                echo "ERROR: Could not find profile 'OpenSSH'" >&2
                exit \(openSSHProfileExitCode)
              fi
              printf '%s\\n' \(HardeningScripts.shellQuote(openSSHProfileInfo ?? ""))
              exit 0
            fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ss"))

            let generated = HardeningScripts.buildUFWCleanupScript(activeSSHPort: sshPort, awgPort: awgPort, previousSSHPort: nil)
            let res = try runGeneratedBash(generated, mockBin: mockBin)
            return (res.exitCode, res.stdout, res.stderr, tempDir)
        }

        // 1. Broad DENY IN for port list 51234,51235/udp before ALLOW IN -> conflicts at #1
        do {
            let r = try runUFWScriptScenario(statusNumbered: """
            [ 1] 51234,51235/udp            DENY IN     Anywhere
            [ 2] 51234/udp                  ALLOW IN    Anywhere                   # AmneziaWG VPN
            [ 3] 222/tcp                    LIMIT IN    Anywhere                   # SSH Rate Limit
            """)
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("DZ_UFW_CONFLICT_RULE=1:51234/udp"))
        }

        // 2. Broad REJECT IN for port range 50000:52000/udp before ALLOW IN -> conflicts at #1
        do {
            let r = try runUFWScriptScenario(statusNumbered: """
            [ 1] 50000:52000/udp            REJECT IN   0.0.0.0/0
            [ 2] 51234/udp                  ALLOW IN    Anywhere
            [ 3] 222/tcp                    LIMIT IN    Anywhere
            """)
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("DZ_UFW_CONFLICT_RULE=1:51234/udp"))
        }

        // 3. Broad DENY IN for Anywhere before SSH allow -> conflicts at #1
        do {
            let r = try runUFWScriptScenario(statusNumbered: """
            [ 1] Anywhere/tcp               DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """)
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        }

        // 4. Separate IPv6 broad DENY IN (v6) before v6 ALLOW -> conflicts at #3 even when v4 is open
        do {
            let r = try runUFWScriptScenario(statusNumbered: """
            [ 1] 222/tcp                    LIMIT IN    Anywhere
            [ 2] 51234/udp                  ALLOW IN    Anywhere
            [ 3] 51234,51235/udp (v6)       DENY IN     Anywhere (v6)
            [ 4] 51234/udp (v6)             ALLOW IN    Anywhere (v6)
            """)
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("DZ_UFW_CONFLICT_RULE=3:51234/udp"))
        }

        // 5a. OpenSSH rule with custom `ufw app info OpenSSH` returning Port: 222/tcp -> DENY IN OpenSSH catches #1
        do {
            let r = try runUFWScriptScenario(
                sshPort: 222,
                statusNumbered: """
                [ 1] OpenSSH                    DENY IN     Anywhere
                [ 2] 222/tcp                    LIMIT IN    Anywhere
                [ 3] 51234/udp                  ALLOW IN    Anywhere
                """,
                openSSHProfileInfo: "Profile: OpenSSH\nTitle: Secure shell\nPort: 222/tcp",
                openSSHProfileExitCode: 0
            )
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        }

        // 5b. When an OpenSSH rule is present and `ufw app info OpenSSH` fails -> explicit profile read failure (NO 22/tcp assumption!)
        do {
            let r = try runUFWScriptScenario(
                sshPort: 22,
                statusNumbered: """
                [ 1] OpenSSH                    ALLOW IN    Anywhere
                [ 2] 51234/udp                  ALLOW IN    Anywhere
                """,
                openSSHProfileInfo: nil,
                openSSHProfileExitCode: 1
            )
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode != 0)
            #expect(r.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=OpenSSH"))
        }

        // 6. Per-IP ban before LIMIT IN AND later broad DENY after ALLOW IN -> passes cleanly!
        do {
            let r = try runUFWScriptScenario(statusNumbered: """
            [ 1] 222/tcp                    DENY IN     198.51.100.55
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            [ 4] 51234,51235/udp            DENY IN     Anywhere
            [ 5] 51234/udp (v6)             ALLOW IN    Anywhere (v6)
            """)
            defer { try? FileManager.default.removeItem(at: r.tempDir) }
            #expect(r.exitCode == 0)
            #expect(r.stdout.contains("DZ_UFW_CLEANED=1"))
        }

        // Verify orchestrator parses DZ_UFW_CONFLICT_RULE into typed ufwRuleConflict error
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "222"
        cfg.newSSHPort = "222"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        let conflictMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 222)]) { _, cmd, _, _ in
            if cmd.contains("DZ_BUNDLED_REMOVED") && cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=51234\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_UFW_CLEANED=1") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "ERROR: UFW rule #1 blocks 51234/udp before allow rule\nDZ_UFW_CONFLICT_RULE=1:51234/udp\n")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: conflictMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected ufwRuleConflict")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .ufwRuleConflict(ruleNumber: 1, portSpec: "51234/udp"))
        }
    }

    @Test("Audit P2 #6: Export rejects empty conf and missing vpn:// URI using unified per-device requirements")
    func exportRejectsEmptyConfAndMissingVpnURIUsingUnifiedDeviceRequirements() throws {
        #expect(ClientDeviceType.macos.exportRequirements(saveConf: true, saveQRAndVpnURI: true)
                == ClientDeviceType.ClientExportRequirements(requiresConf: true, requiresVpnURI: true, requiresQR: false))
        #expect(ClientDeviceType.ios.exportRequirements(saveConf: true, saveQRAndVpnURI: true)
                == ClientDeviceType.ClientExportRequirements(requiresConf: true, requiresVpnURI: true, requiresQR: true))
        #expect(ClientDeviceType.router.exportRequirements(saveConf: true, saveQRAndVpnURI: true)
                == ClientDeviceType.ClientExportRequirements(requiresConf: true, requiresVpnURI: false, requiresQR: false))

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapP26-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.exportFolderPath = tempDir.path
        cfg.saveConfFiles = true
        cfg.saveQRAndVpnURI = true
        cfg.saveServerAccessFile = false

        let validConf = Data("[Interface]\nPrivateKey = ABC\n".utf8)
        let validURI = Data("vpn://VALID_PAYLOAD\n".utf8)
        let validPNG = makeValidTestPNG()

        // 1. macOS with 0-byte conf + valid URI -> MUST fail!
        let macEmptyConf = DownloadedClientFiles(
            device: ClientDevice(name: "mac_empty", type: .macos),
            confData: Data(),
            confQRData: nil,
            vpnURIData: validURI,
            vpnURIQRData: nil
        )
        #expect(throws: UserFacingError.exportFilesMissing(clientName: "mac_empty")) {
            _ = try LocalExporter.exportAll(
                config: cfg, language: .en, finalSSHPort: 48291, awgProtocol: "3.1", awgPort: 39743,
                awgSubnetCIDR: "10.9.9.0/24", clientIPv4Whitelisted: "1.2.3.4",
                ufwCleanedPort22: true, fail2banActive: true, downloadedClients: [macEmptyConf]
            )
        }

        // 2. macOS with valid conf + missing vpn:// (even with PNG present) -> MUST fail!
        let macMissingURI = DownloadedClientFiles(
            device: ClientDevice(name: "mac_nouri", type: .macos),
            confData: validConf,
            confQRData: validPNG,
            vpnURIData: nil,
            vpnURIQRData: validPNG
        )
        #expect(throws: UserFacingError.exportFilesMissing(clientName: "mac_nouri")) {
            _ = try LocalExporter.exportAll(
                config: cfg, language: .en, finalSSHPort: 48291, awgProtocol: "3.1", awgPort: 39743,
                awgSubnetCIDR: "10.9.9.0/24", clientIPv4Whitelisted: "1.2.3.4",
                ufwCleanedPort22: true, fail2banActive: true, downloadedClients: [macMissingURI]
            )
        }

        // 3. iOS with valid conf + valid vpn:// + missing QR PNG -> MUST fail!
        let iosMissingQR = DownloadedClientFiles(
            device: ClientDevice(name: "ios_noqr", type: .ios),
            confData: validConf,
            confQRData: nil,
            vpnURIData: validURI,
            vpnURIQRData: nil
        )
        #expect(throws: UserFacingError.exportFilesMissing(clientName: "ios_noqr")) {
            _ = try LocalExporter.exportAll(
                config: cfg, language: .en, finalSSHPort: 48291, awgProtocol: "3.1", awgPort: 39743,
                awgSubnetCIDR: "10.9.9.0/24", clientIPv4Whitelisted: "1.2.3.4",
                ufwCleanedPort22: true, fail2banActive: true, downloadedClients: [iosMissingQR]
            )
        }

        // 4. Router with valid conf only (saveQRAndVpnURI=true) -> succeeds!
        let routerOK = DownloadedClientFiles(
            device: ClientDevice(name: "keenetic_1", type: .router),
            confData: validConf,
            confQRData: nil,
            vpnURIData: nil,
            vpnURIQRData: nil
        )
        let res = try LocalExporter.exportAll(
            config: cfg, language: .en, finalSSHPort: 48291, awgProtocol: "3.1", awgPort: 39743,
            awgSubnetCIDR: "10.9.9.0/24", clientIPv4Whitelisted: "1.2.3.4",
            ufwCleanedPort22: true, fail2banActive: true, downloadedClients: [routerOK]
        )
        #expect(res.exportedClients.count == 1)
    }

    @Test("Audit P2 #7: ServerHistoryStore propagates write errors and never reports unsaved entries")
    func serverHistoryStorePropagatesWriteErrorsAndPreservesOnDiskState() throws {
        let dirAsFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapHistoryDir-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dirAsFile, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dirAsFile) }

        let store = ServerHistoryStore(fileURL: dirAsFile)
        var cfg = DeployConfig()
        cfg.host = "198.51.100.77"
        let entry = ServerHistoryEntry(status: .failed(stageRaw: 5), hardeningCompleted: true, config: cfg)

        #expect(throws: (any Error).self) {
            _ = try store.upsertPersisting(entry)
        }
        #expect(throws: (any Error).self) {
            _ = try store.removePersisting(id: entry.id)
        }
        #expect(throws: (any Error).self) {
            try store.clearAllPersisting()
        }

        // Non-throwing compatibility APIs must reflect real disk state (empty), never the failed in-memory list
        #expect(store.upsert(entry).isEmpty)
    }

    // MARK: - Acceptance Tests (24 Nov 2026 Patch Plan): boot_id Marker Persistence & Strict PNG Validation

    @Test("P2 #3 Acceptance: boot_id markers persist until finalize, distinguish absent vs read failure, and handle already-finalized VPS")
    func bootIDPersistenceAndStateClassificationOnResume() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        // 1. Atomic save failure of pending_reboot_2_boot_id blocks running Step 2
        let saveFailMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-step2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "No space left on device")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: saveFailMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected remoteStateReadFailed when saving pending reboot marker fails")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteStateReadFailed(path: "/root/deployzap/pending_reboot_2_boot_id"))
        }
        #expect(!(await saveFailMock.calls.contains { $0.command.contains("install_amneziawg.sh") }))

        // 2. setup_state=3 + read error on marker -> blocks finalization cleanly (no boot_id skip!)
        let readErrMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "Permission denied")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: readErrMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected remoteStateReadFailed on marker read error")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteStateReadFailed(path: "/root/deployzap/pending_reboot_2_boot_id"))
        }
        #expect(!(await readErrMock.calls.contains { $0.command.contains("install_amneziawg.sh") }))

        // 3. Reboot marker stays intact if Stage 4 fails, protects retry, and is cleared only AFTER Stage 4 succeeds
        actor Stage4State {
            var bootID = "boot-after-step2"
            var marker2: String? = "boot-before-step2"
            var finalizeAttempts = 0
            func incFinalize() -> Int { finalizeAttempts += 1; return finalizeAttempts }
            func setBoot(_ id: String) { bootID = id }
            func saveMarker(_ val: String) { marker2 = val }
            func clearMarkers() { marker2 = nil }
        }
        let s4State = Stage4State()
        let retryPreservesMarkerMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                if let m = await s4State.marker2 {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=\(m)\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_ABSENT=1\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let b = await s4State.bootID
                return SSHCommandResult(exitCode: 0, stdout: "\(b)\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh") {
                let attempt = await s4State.incFinalize()
                if attempt == 1 {
                    return SSHCommandResult(exitCode: 1, stdout: "", stderr: "transient stage4 failure")
                }
                return SSHCommandResult(exitCode: 0, stdout: "INFO: Done.\n", stderr: "")
            }
            if cmd.contains("DZ_DNS_UPDATED") {
                if cmd.contains("rm -f") && cmd.contains("pending_reboot_") {
                    await s4State.clearMarkers()
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_DNS_UPDATED=1\n", stderr: "")
            }
            if cmd.contains("rm -f") && cmd.contains("pending_reboot_") {
                await s4State.clearMarkers()
                return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-post")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        // First attempt: Stage 3 sees boot-after-step2 != boot-before-step2, skips Stage 3, Stage 4 fails -> marker MUST still exist
        do {
            _ = try await DeploymentOrchestrator(ssh: retryPreservesMarkerMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected failure in Stage 4")
        } catch is DeploymentError {
            // expected
        }
        #expect(await s4State.marker2 == "boot-before-step2")

        // Retry from Stage 4 succeeds -> markers deleted AFTER Stage 4 succeeds
        do {
            _ = try await DeploymentOrchestrator(ssh: retryPreservesMarkerMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected stop at Stage 5")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .postHardening)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
        #expect(await s4State.marker2 == nil)

        // 4. Legacy install (setup_state=3, confirmed absent marker): saves current boot once, requires 1 manual reboot, passes after reboot
        actor LegacyState {
            var currentBoot = "boot-legacy-1"
            var savedMarker: String? = nil
            var saveCount = 0
            func setBoot(_ id: String) { currentBoot = id }
            func recordSave(_ id: String) {
                savedMarker = id
                saveCount += 1
            }
        }
        let legacy = LegacyState()
        let legacyMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                if let m = await legacy.savedMarker {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=\(m)\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                let b = await legacy.currentBoot
                await legacy.recordSave(b)
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let b = await legacy.currentBoot
                return SSHCommandResult(exitCode: 0, stdout: "\(b)\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh") {
                return SSHCommandResult(exitCode: 0, stdout: "INFO: Done.\n", stderr: "")
            }
            if cmd.contains("DZ_DNS_UPDATED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_DNS_UPDATED=1\n", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-post")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        // First retry: absent marker -> saves boot-legacy-1 once & throws rebootVerificationRequired(2)
        do {
            _ = try await DeploymentOrchestrator(ssh: legacyMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected rebootVerificationRequired(2)")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .rebootVerificationRequired(rebootNumber: 2))
        }
        #expect(await legacy.saveCount == 1)
        #expect(await legacy.savedMarker == "boot-legacy-1")

        // Second retry BEFORE rebooting -> does NOT overwrite marker, throws rebootRequiredBeforeResume(2)
        do {
            _ = try await DeploymentOrchestrator(ssh: legacyMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected rebootRequiredBeforeResume(2)")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .rebootRequiredBeforeResume(rebootNumber: 2))
        }
        #expect(await legacy.saveCount == 1)

        // Third retry AFTER one manual reboot -> advances cleanly to Stage 5
        await legacy.setBoot("boot-legacy-2")
        do {
            _ = try await DeploymentOrchestrator(ssh: legacyMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected Stage 5 stop")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .postHardening)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }

        // 5. setup_state read error vs confirmed absent on already-finalized VPS
        let stateErrMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "I/O error")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: stateErrMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected remoteStateReadFailed for setup_state")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteStateReadFailed(path: "/root/awg/setup_state"))
        }

        let alreadyFinalizedMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=1\nDZ_INSTALL_CONF=1\nDZ_INSTALL_SVC=1\nDZ_INSTALL_IFACE=1\n", stderr: "")
            }
            if cmd.contains("DZ_DNS_UPDATED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_DNS_UPDATED=1\n", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-post")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: alreadyFinalizedMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected skip Stage 4 and stop at Stage 5")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .postHardening)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
        #expect(!(await alreadyFinalizedMock.calls.contains { $0.command.contains("install_amneziawg.sh") }))
    }

    @Test("P2 #5 Acceptance: PNG validation enforces CRC, IHDR/IEND, complete zlib IDAT, and ImageIO pixel decode")
    func pngIntegrityRejectsTruncatedIENDCorruptCRCAndDamagedIDAT() throws {
        let validPNG = makeValidTestPNG(width: 4, height: 4)
        #expect(DownloadedClientFiles.isValidPNG(validPNG) == true)

        // 1. 4-byte signature only
        let sigOnly = Data([0x89, 0x50, 0x4E, 0x47])
        #expect(DownloadedClientFiles.isValidPNG(sigOnly) == false)

        // 2. Missing IEND (strip the trailing 12-byte IEND chunk)
        let missingIEND = Data(validPNG.dropLast(12))
        #expect(DownloadedClientFiles.isValidPNG(missingIEND) == false)

        // 3. Corrupted CRC on IHDR
        var badCRC = validPNG
        badCRC[31] ^= 0xFF
        #expect(DownloadedClientFiles.isValidPNG(badCRC) == false)

        // 4. Valid chunk framing and recomputed CRC, but damaged/truncated IDAT zlib stream
        func rebuildPNGWithReplacedIDAT(from original: Data, newIDATPayload: Data) -> Data {
            func appendUInt32BE(_ v: UInt32, to d: inout Data) {
                d.append(UInt8((v >> 24) & 0xFF))
                d.append(UInt8((v >> 16) & 0xFF))
                d.append(UInt8((v >> 8) & 0xFF))
                d.append(UInt8(v & 0xFF))
            }
            func makeChunk(type: [UInt8], payload: Data) -> Data {
                var c = Data()
                appendUInt32BE(UInt32(payload.count), to: &c)
                var crcInput = Data(type)
                crcInput.append(payload)
                let crcVal: UInt32 = crcInput.withUnsafeBytes { raw in
                    let p = raw.baseAddress!.assumingMemoryBound(to: UInt8.self)
                    return UInt32(truncatingIfNeeded: zlib.crc32(0, p, uInt(crcInput.count)))
                }
                c.append(contentsOf: type)
                c.append(payload)
                appendUInt32BE(crcVal, to: &c)
                return c
            }
            // Extract valid IHDR payload (13 bytes at offset 16..<29)
            let ihdrPayload = Data(original[16..<29])
            var out = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
            out.append(makeChunk(type: [0x49, 0x48, 0x44, 0x52], payload: ihdrPayload))
            out.append(makeChunk(type: [0x49, 0x44, 0x41, 0x54], payload: newIDATPayload))
            out.append(makeChunk(type: [0x49, 0x45, 0x4E, 0x44], payload: Data()))
            return out
        }
        // Zlib stream missing final block / Adler32 trailer -> valid CRC, broken IDAT!
        let truncatedZlibIDAT = Data([0x78, 0x9C, 0x63, 0x00, 0x00])
        let brokenIDATPNG = rebuildPNGWithReplacedIDAT(from: validPNG, newIDATPayload: truncatedZlibIDAT)
        #expect(DownloadedClientFiles.isValidPNG(brokenIDATPNG) == false)

        // Verify LocalExporter rejects all damaged PNGs and saves valid PNG with 0600
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapPNG-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.exportFolderPath = tempDir.path
        cfg.saveConfFiles = false
        cfg.saveQRAndVpnURI = true
        cfg.saveServerAccessFile = false

        for (idx, badQR) in [sigOnly, missingIEND, badCRC, brokenIDATPNG].enumerated() {
            let badClient = DownloadedClientFiles(
                device: ClientDevice(name: "bad_qr_\(idx)", type: .ios),
                confData: nil,
                confQRData: badQR,
                vpnURIData: Data("vpn://VALID\n".utf8),
                vpnURIQRData: badQR
            )
            #expect(throws: UserFacingError.exportFilesMissing(clientName: "bad_qr_\(idx)")) {
                _ = try LocalExporter.exportAll(
                    config: cfg, language: .en, finalSSHPort: 48291, awgProtocol: "3.1", awgPort: 39743,
                    awgSubnetCIDR: "10.9.9.0/24", clientIPv4Whitelisted: "1.2.3.4",
                    ufwCleanedPort22: true, fail2banActive: true, downloadedClients: [badClient]
                )
            }
        }

        let goodClient = DownloadedClientFiles(
            device: ClientDevice(name: "good_qr", type: .ios),
            confData: nil,
            confQRData: validPNG,
            vpnURIData: Data("vpn://VALID\n".utf8),
            vpnURIQRData: validPNG
        )
        let res = try LocalExporter.exportAll(
            config: cfg, language: .en, finalSSHPort: 48291, awgProtocol: "3.1", awgPort: 39743,
            awgSubnetCIDR: "10.9.9.0/24", clientIPv4Whitelisted: "1.2.3.4",
            ufwCleanedPort22: true, fail2banActive: true, downloadedClients: [goodClient]
        )
        let art = try #require(res.exportedClients.first)
        for p in [art.confQRPath, art.vpnURIQRPath].compactMap({ $0 }) {
            let perms = (try FileManager.default.attributesOfItem(atPath: p)[.posixPermissions] as? NSNumber)?.intValue
            #expect(perms == 0o600)
        }
    }

    // MARK: - Telemetry Fixes: Rate-Limit Retry, Batched Post-Finalize, Quiet UFW & CR Normalization

    @Test("Post-UFW stages retry exit 255 rate limits, batch Stage 4-6 into <=4 SSH calls, redact bundle logs, and log reboots as info")
    func rateLimitRetryBatchedPostFinalizeAndInfoRebootLogs() async throws {
        let tempExportA = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapStage46A-\(UUID().uuidString)", isDirectory: true)
        let tempExportB = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapStage46B-\(UUID().uuidString)", isDirectory: true)
        defer {
            try? FileManager.default.removeItem(at: tempExportA)
            try? FileManager.default.removeItem(at: tempExportB)
        }

        // Syntax-check buildAddAndFetchClientsScript
        let addFetchScript = HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["iphone_1", "router_1"], disablePSK: false)
        let addFetchProc = Process()
        addFetchProc.executableURL = URL(fileURLWithPath: "/bin/bash")
        addFetchProc.arguments = ["-n"]
        let addFetchPipe = Pipe()
        addFetchProc.standardInput = addFetchPipe
        try addFetchProc.run()
        addFetchPipe.fileHandleForWriting.write(Data(addFetchScript.utf8))
        addFetchPipe.fileHandleForWriting.closeFile()
        addFetchProc.waitUntilExit()
        #expect(addFetchProc.terminationStatus == 0)

        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "24635"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"
        cfg.clientDNS = "1.1.1.1, 1.0.0.1"
        cfg.exportFolderPath = tempExportA.path
        cfg.saveServerAccessFile = false
        cfg.clients = [ClientDevice(name: "iphone_1", type: .ios)]

        let secretConfText = "[Interface]\nPrivateKey = SUPER_SECRET_KEY_VALUE\nAddress = 10.9.9.2/32\n"
        let confB64 = Data(secretConfText.utf8).base64EncodedString()
        let uriB64 = Data("vpn://MOCK_URI\n".utf8).base64EncodedString()
        let pngB64 = makeValidTestPNG().base64EncodedString()
        let stage6BundleStdout = """
        {"ok":true}
        ===DZ_BUNDLE_START===
        ===DZ_BEGIN:iphone_1:conf===
        \(confB64)
        ===DZ_END:iphone_1:conf===
        ===DZ_BEGIN:iphone_1:vpnuri===
        \(uriB64)
        ===DZ_END:iphone_1:vpnuri===
        ===DZ_BEGIN:iphone_1:png===
        \(pngB64)
        ===DZ_END:iphone_1:png===
        """

        actor Stage56RateLimitState {
            var stage5aAttempts = 0
            var stage5bAttempts = 0
            var stage6Attempts = 0
            func next5a() -> Int { stage5aAttempts += 1; return stage5aAttempts }
            func next5b() -> Int { stage5bAttempts += 1; return stage5bAttempts }
            func next6() -> Int { stage6Attempts += 1; return stage6Attempts }
        }
        let state = Stage56RateLimitState()

        actor LogRecorder {
            var entries: [(LogLevel, LogMessage)] = []
            func append(_ level: LogLevel, _ msg: LogMessage) { entries.append((level, msg)) }
            func all() -> [(LogLevel, LogMessage)] { entries }
        }
        let recorder = LogRecorder()
        let callbacks = DeploymentCallbacks(
            onStageChanged: { _, _ in },
            onLog: { lvl, msg in Task { await recorder.append(lvl, msg) } },
            onInspection: { _ in }
        )

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 24635)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-1\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-2\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh") {
                return SSHCommandResult(exitCode: 0, stdout: "INFO: Done.\n", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") && cmd.contains("DZ_UFW_PORT22_PRESENT") {
                if await state.next5a() == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.10 port 24635: Operation timed out")
                }
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=12163\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=0\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_UFW_CLEANED=1") && cmd.contains("DZ_F2B_ACTIVE=1") {
                if await state.next5b() == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "kex_exchange_identification: Connection closed by remote host")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_UFW_PORT22_REMOVED=1\nDZ_UFW_CLEANED=1\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_CLIENT_STATUS:iphone_1:CONF=0:PEER=0:PSK=0\n===DZ_BUNDLE_START===\n", stderr: "")
            }
            if cmd.contains("manage_amneziawg.sh add") && cmd.contains("===DZ_BEGIN:") {
                if await state.next6() == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.10 port 24635: Connection refused")
                }
                return SSHCommandResult(exitCode: 0, stdout: stage6BundleStdout, stderr: "")
            }
            if cmd.contains("DZ_DNS_UPDATED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_DNS_UPDATED=1\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        let retryResult = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
            config: cfg,
            currentLanguage: { .en },
            startFromStage: .baseFinalize,
            callbacks: callbacks
        )
        #expect(retryResult.exportedClients.count == 1)

        // Wait briefly for fire-and-forget log Tasks
        try await Task.sleep(for: .milliseconds(50))
        let logged = await recorder.all()
        let rateLimitLogs = logged.filter {
            if case .retryingSSHRateLimit = $0.1 { return true }
            return false
        }
        #expect(rateLimitLogs.count == 3)
        #expect(rateLimitLogs.allSatisfy { $0.0 == .info })

        // Verify base64 private key bundle was NEVER logged
        let rawLogs = logged.compactMap { entry -> String? in
            if case .raw(let s) = entry.1 { return s }
            return nil
        }
        #expect(rawLogs.contains { $0.contains("{\"ok\":true}") })
        #expect(!rawLogs.contains { $0.contains("===DZ_BUNDLE_START===") || $0.contains("===DZ_BEGIN:") || $0.contains(confB64) })

        let calls = await mock.calls
        // Stage 4 post-finalize performed DNS + fallback cleanup + pending_reboot_1 + pending_reboot_2 in ONE call
        let postFinalizeCalls = calls.filter {
            $0.command.contains("DZ_DNS_UPDATED")
                && $0.command.contains("99-deployzap-ipv4-fallback.conf")
                && $0.command.contains("pending_reboot_1_boot_id")
                && $0.command.contains("pending_reboot_2_boot_id")
        }
        #expect(postFinalizeCalls.count == 1)
        #expect(await state.stage5aAttempts == 2)
        #expect(await state.stage5bAttempts == 2)
        #expect(await state.stage6Attempts == 2)

        // Clean run from baseFinalize -> clientsAndExport uses EXACTLY 4 post-UFW SSH connections (< 6/30s ufw limit)
        var cleanCfg = cfg
        cleanCfg.exportFolderPath = tempExportB.path
        let cleanMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 24635)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-1\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "boot-2\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh") {
                return SSHCommandResult(exitCode: 0, stdout: "INFO: Done.\n", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") && cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=12163\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=0\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_UFW_CLEANED=1") && cmd.contains("DZ_F2B_ACTIVE=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_UFW_PORT22_REMOVED=1\nDZ_UFW_CLEANED=1\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("manage_amneziawg.sh add") && cmd.contains("===DZ_BEGIN:") {
                return SSHCommandResult(exitCode: 0, stdout: stage6BundleStdout, stderr: "")
            }
            if cmd.contains("DZ_DNS_UPDATED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_DNS_UPDATED=1\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        _ = try await DeploymentOrchestrator(ssh: cleanMock, timing: fastTiming).run(
            config: cleanCfg, currentLanguage: { .en }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
        )
        let cleanCalls = await cleanMock.calls
        let pass3Idx = try #require(cleanCalls.firstIndex { $0.command.contains("bash /root/deployzap/install_amneziawg.sh") })
        let postUFWCalls = cleanCalls.suffix(from: pass3Idx + 1)
        #expect(postUFWCalls.count == 4)

        // Auth failure (exit 255 + Permission denied) must NOT trigger rate-limit retries
        actor AuthCalls { var count = 0; func inc() { count += 1 } }
        let authCalls = AuthCalls()
        let authMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 24635)]) { _, cmd, _, _ in
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                await authCalls.inc()
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Permission denied (publickey,password).")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: authMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected immediate failure on auth error")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .authenticationFailed)
        }
        #expect(await authCalls.count == 1)

        // Reboot #1 wait must be logged as .info (not .warning)
        let rebootRecorder = LogRecorder()
        let rebootCallbacks = DeploymentCallbacks(
            onStageChanged: { _, _ in },
            onLog: { lvl, msg in Task { await rebootRecorder.append(lvl, msg) } },
            onInspection: { _ in }
        )
        actor BootCounter {
            var reads = 0
            func next() -> String { reads += 1; return reads == 1 ? "boot-before" : "boot-after" }
        }
        let bootCounter = BootCounter()
        let rebootLogMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 24635)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                let reads = await bootCounter.reads
                let st = reads >= 2 ? 2 : 0
                return SSHCommandResult(exitCode: 0, stdout: st == 0 ? "DZ_SETUP_STATE_ABSENT=1\n" : "DZ_SETUP_STATE=\(st)\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=0\nDZ_INSTALL_CONF=0\nDZ_INSTALL_SVC=0\nDZ_INSTALL_IFACE=0\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.7\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let b = await bootCounter.next()
                return SSHCommandResult(exitCode: 0, stdout: "\(b)\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                if cmd.contains("--protocol=3.1") {
                    return SSHCommandResult(exitCode: 1, stdout: "INFO: Инициирована перезагрузка...\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-after-reboot1")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        _ = try? await DeploymentOrchestrator(ssh: rebootLogMock, timing: fastTiming).run(
            config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: rebootCallbacks
        )
        try await Task.sleep(for: .milliseconds(50))
        let rebootLogs = await rebootRecorder.all()
        let pass1WaitLog = try #require(rebootLogs.first {
            if case .step1FinishedWaitingReboot1 = $0.1 { return true }
            return false
        })
        #expect(pass1WaitLog.0 == .info)
    }

    @Test("Surgical UFW audit skips redundant limit/allow/delete/reload on clean VPS and deletes stale 22/tcp")
    func surgicalUFWCleanupSkipsNoOpCommands() throws {
        func runUFWAudit(initialStatus: String) throws -> (exitCode: Int32, stdout: String, stderr: String, ufwCalls: [String]) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapSurgicalUFW-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let stateFile = tempDir.appendingPathComponent("ufw.state")
            let logFile = tempDir.appendingPathComponent("ufw.log")
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try initialStatus.write(to: stateFile, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            printf '%s\\n' "$*" >> \(HardeningScripts.shellQuote(logFile.path))
            STATE_FILE=\(HardeningScripts.shellQuote(stateFile.path))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              cat "$STATE_FILE"
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then
              grep -vE '^\\[[[:space:]]*3\\]' "$STATE_FILE" > "${STATE_FILE}.tmp" || true
              mv "${STATE_FILE}.tmp" "$STATE_FILE"
              echo "Rule deleted"
              exit 0
            fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ss"))

            let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 24635, awgPort: 12163, previousSSHPort: 22)
            let res = try runGeneratedBash(script, mockBin: mockBin)
            let calls = ((try? String(contentsOf: logFile, encoding: .utf8)) ?? "")
                .split(whereSeparator: \.isNewline)
                .map(String.init)
            return (res.exitCode, res.stdout, res.stderr, calls)
        }

        // Case A: Already clean UFW (matches bivlked output) -> zero write/delete/reload operations
        let cleanStatus = """
        Status: active
             To                         Action      From
             --                         ------      ----
        [ 1] 24635/tcp                  LIMIT IN    Anywhere                   # SSH Rate Limit
        [ 2] 12163/udp                  ALLOW IN    Anywhere                   # AmneziaWG VPN
        [ 3] 24635/tcp (v6)             LIMIT IN    Anywhere (v6)              # SSH Rate Limit
        [ 4] 12163/udp (v6)             ALLOW IN    Anywhere (v6)              # AmneziaWG VPN
        """
        let cleanRes = try runUFWAudit(initialStatus: cleanStatus)
        #expect(cleanRes.exitCode == 0)
        #expect(cleanRes.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
        #expect(cleanRes.stdout.contains("DZ_UFW_CLEANED=1"))
        #expect(!cleanRes.ufwCalls.contains { $0.contains("limit ") || $0.contains("allow ") || $0.contains("delete ") || $0 == "reload" })

        // Case B: Stale 22/tcp rule present -> deletes it and calls ufw reload
        let dirtyStatus = """
        Status: active
             To                         Action      From
             --                         ------      ----
        [ 1] 24635/tcp                  LIMIT IN    Anywhere
        [ 2] 12163/udp                  ALLOW IN    Anywhere
        [ 3] 22/tcp                     ALLOW IN    Anywhere
        """
        let dirtyRes = try runUFWAudit(initialStatus: dirtyStatus)
        #expect(dirtyRes.exitCode == 0)
        #expect(dirtyRes.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
        #expect(dirtyRes.stdout.contains("DZ_UFW_CLEANED=1"))
        #expect(dirtyRes.ufwCalls.contains { $0.contains("--force delete") })
        #expect(dirtyRes.ufwCalls.contains("reload"))
    }

    @Test("SSHLineStreamCollector and SessionLogWriter collapse carriage-return progress lines cleanly")
    func carriageReturnProgressNormalization() async throws {
        actor CollectorLines {
            var items: [String] = []
            func add(_ s: String) { items.append(s) }
            func all() -> [String] { items }
        }
        let collected = CollectorLines()
        let collector = SSHLineStreamCollector { line in
            Task { await collected.add(line) }
        }

        let crRaw = "(Reading database… \r(Reading database… 5%\r(Reading database… 100%\r(Reading database… 137646 files installed.)\n"
        let bytes = Array(crRaw.utf8)
        collector.appendStdout(Data(bytes[..<25]))
        collector.appendStdout(Data(bytes[25...]))
        collector.flushPendingLines()
        try await Task.sleep(for: .milliseconds(30))

        let lines = await collected.all()
        #expect(lines == ["(Reading database… 137646 files installed.)"])
        #expect(!lines[0].contains("\r"))

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCRLogs-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let writer = SessionLogWriter(logsDirectory: tempDir)
        let logURL = try #require(await writer.startSession(
            host: "203.0.113.10",
            preludeLines: [crRaw.trimmingCharacters(in: .newlines)]
        ))
        await writer.append(level: .info, text: "Downloading \rDownloading 50%\rDownloading done")
        await writer.close()

        let content = try String(contentsOf: logURL, encoding: .utf8)
        #expect(!content.contains("\r"))
        #expect(content.contains("(Reading database… 137646 files installed.)"))
        #expect(content.contains("Downloading done"))
        #expect(!content.contains("(Reading database… 5%"))
    }

    // MARK: - Package A Regression Tests (Kimi Audit 3.1-3.6, 4.2, 4.5, 4.7)

    @Test("Kimi 3.1: Corrupted UTF-8 or unreadable known_hosts fails closed without enabling TOFU or erasing entries")
    func knownHostsCorruptedUTF8FailsClosed() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapKHCorrupt-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let khURL = dir.appendingPathComponent("known_hosts")
        // Write invalid UTF-8 bytes after a valid-looking prefix
        let invalidBytes = Data([0xFF, 0xFE, 0x80, 0x81, 0x0A])
        try invalidBytes.write(to: khURL)

        let store = KnownHostsStore(fileURL: khURL)
        #expect(throws: KnownHostsError.invalidUTF8(path: khURL.path)) {
            _ = try store.hasEntry(host: "203.0.113.10", port: 22)
        }
        #expect(throws: KnownHostsError.invalidUTF8(path: khURL.path)) {
            try store.migrateEntries(host: "203.0.113.10", fromPort: 22, toPort: 48291)
        }
        #expect(throws: KnownHostsError.invalidUTF8(path: khURL.path)) {
            try store.removeEntries(host: "203.0.113.10", port: 22)
        }

        // File must remain completely untouched after read failures
        let afterBytes = try Data(contentsOf: khURL)
        #expect(afterBytes == invalidBytes)

        // SSHService.inspectServer must refuse TOFU and fail cleanly with knownHostsReadFailed
        let ssh = SSHService(knownHosts: store)
        let creds = SSHCredentials(host: "203.0.113.10", port: 22, username: "root", password: "secret")
        do {
            _ = try await ssh.inspectServer(credentials: creds, allowTrustOnFirstUse: true)
            Issue.record("Expected knownHostsReadFailed when known_hosts contains invalid UTF-8")
        } catch let err as SSHError {
            #expect(err.userFacingError == .knownHostsReadFailed(path: khURL.path))
        }
    }

    @Test("Kimi 3.2: Resume on hardening boundary uses targetPort when sshPortChanged is true and handles password rotation")
    func resumeOnHardeningBoundaryUsesTargetPort() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.50"
        cfg.currentSSHPort = "22"
        cfg.currentPassword = "old-password-1"
        cfg.changeRootPassword = true
        cfg.newRootPassword = "new-password-2"
        cfg.changeSSHPort = true
        cfg.newSSHPort = "48291"

        // Entry interrupted on .hardening AFTER sshPortChanged became true
        let entry = ServerHistoryEntry(
            status: .inProgress(stageRaw: PipelineStageID.hardening.rawValue),
            hardeningCompleted: true,
            passwordChanged: false,
            sshPortChanged: true,
            config: cfg
        )
        #expect(PendingResumeTarget.resolvePortOverride(for: entry, resumeStage: .hardening) == 48291)

        // Orchestrator resuming at .hardening when port 22 is already closed and 48291 accepts old password -> rotates password on 48291 cleanly
        let tempExport = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapKimi32-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempExport) }
        cfg.exportFolderPath = tempExport.path
        cfg.clientDNS = ""
        cfg.clients = [ClientDevice(name: "iphone_1", type: .ios)]
        cfg.saveConfFiles = true
        cfg.saveQRAndVpnURI = false
        cfg.saveServerAccessFile = false

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.50", 48291)]) { creds, cmd, stdinData, _ in
            if creds.port == 22 {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.50 port 22: Connection refused")
            }
            if cmd.contains("DZ_OLD_SSH_PORT_OPEN") && creds.port == 48291 {
                if creds.password == "old-password-1" {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_OLD_SSH_PORT_OPEN=0\nDZ_OK\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Permission denied")
            }
            if cmd == "chpasswd" {
                let raw = stdinData.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                #expect(raw == "root:new-password-2\n")
                #expect(creds.port == 48291)
                return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
            }
            if cmd.contains("cat /root/awg/setup_state") {
                #expect(creds.port == 48291)
                #expect(creds.password == "new-password-2")
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=1\nDZ_INSTALL_CONF=1\nDZ_INSTALL_SVC=1\nDZ_INSTALL_IFACE=1\n", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage5")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .hardening,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected stop at postHardening")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .postHardening)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
        let chpasswdCalls = await mock.calls.filter { $0.command == "chpasswd" }
        #expect(chpasswdCalls.count == 1)
        #expect(chpasswdCalls.first?.port == 48291)
    }

    @Test("Kimi 3.3 & 3.4: Reboot requires expected setup_state, rejects empty boot_id, and requires full install markers")
    func rebootPostconditionsAndStrictCompletedInstallProbe() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.55"
        cfg.currentPassword = "pw"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.clientDNS = ""

        // Case 1: Empty boot_id must be rejected cleanly
        let emptyBootMock = MockSSHTransport(pinnedInitial: [("203.0.113.55", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=0\nDZ_INSTALL_CONF=0\nDZ_INSTALL_SVC=0\nDZ_INSTALL_IFACE=0\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(exitCode: 0, stdout: "SCRIPT_VERSION=\"6.3.8\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "   \n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: emptyBootMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected remoteStateReadFailed on empty boot_id")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteStateReadFailed(path: "/proc/sys/kernel/random/boot_id"))
        }

        // Case 2: New boot_id arrives, but setup_state remained 1 (< expected 2) -> rebootStateMismatch!
        actor BootPolls {
            var count = 0
            func next() -> Int { count += 1; return count }
        }
        let polls = BootPolls()
        let staleStateMock = MockSSHTransport(pinnedInitial: [("203.0.113.55", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(exitCode: 0, stdout: "SCRIPT_VERSION=\"6.3.8\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let n = await polls.next()
                return SSHCommandResult(exitCode: 0, stdout: n == 1 ? "boot-before\n" : "boot-after\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=boot-2\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh") {
                return SSHCommandResult(exitCode: 255, stdout: "Reboot initiated\n", stderr: "Connection closed by remote host")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: staleStateMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected rebootStateMismatch when boot_id changes without expected setup_state")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .rebootStateMismatch(rebootNumber: 1, expectedState: 2, actualState: 1))
        }

        // Case 3: manage_amneziawg.sh exists without active service/awg0.conf -> incompleteInstallStateDetected
        let partialMock = MockSSHTransport(pinnedInitial: [("203.0.113.55", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=1\nDZ_INSTALL_CONF=1\nDZ_INSTALL_SVC=0\nDZ_INSTALL_IFACE=0\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: partialMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected incompleteInstallStateDetected when manage script exists without active service")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .incompleteInstallStateDetected)
        }
    }

    @Test("Kimi 3.5: Stage 6 exit-255 verifies live peers, catches PSK/file mismatches, and creates only missing clients")
    func idempotentClientAddRecoveryOnExit255() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.60"
        cfg.currentPassword = "pw"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.clientDNS = ""
        cfg.disablePSK = false
        cfg.saveConfFiles = true
        cfg.saveQRAndVpnURI = false
        cfg.saveServerAccessFile = false
        cfg.clients = [
            ClientDevice(name: "iphone_1", type: .ios),
            ClientDevice(name: "router_1", type: .router)
        ]

        @Sendable func bundleBlock(_ name: String, confText: String) -> String {
            let b64 = Data(confText.utf8).base64EncodedString()
            return """
            ===DZ_BEGIN:\(name):conf===
            \(b64)
            ===DZ_END:\(name):conf===
            """
        }

        // Case 1: exit 255 after BOTH clients were actually created -> verify finds both, exports without re-running add!
        let export1 = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZap35A-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: export1) }
        cfg.exportFolderPath = export1.path

        let mockBothCreated = MockSSHTransport(pinnedInitial: [("203.0.113.60", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=1\nDZ_INSTALL_CONF=1\nDZ_INSTALL_SVC=1\nDZ_INSTALL_IFACE=1\n", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("DZ_UFW_CLEANED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_UFW_CLEANED=1\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("manage_amneziawg.sh add") {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection reset by peer")
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                let out = """
                DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=1
                DZ_CLIENT_STATUS:router_1:CONF=1:PEER=1:PSK=1
                ===DZ_BUNDLE_START===
                \(bundleBlock("iphone_1", confText: "[Interface]\nPrivateKey = A\nPresharedKey = P1\n"))
                \(bundleBlock("router_1", confText: "[Interface]\nPrivateKey = B\nPresharedKey = P2\n"))
                """
                return SSHCommandResult(exitCode: 0, stdout: out, stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        let res1 = try await DeploymentOrchestrator(ssh: mockBothCreated, timing: fastTiming).run(
            config: cfg, currentLanguage: { .en }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
        )
        #expect(res1.exportedClients.count == 2)
        let addCalls1 = await mockBothCreated.calls.filter { $0.command.contains("manage_amneziawg.sh add") }
        #expect(addCalls1.count == 1)

        // Case 2: Pre-existing profile has PSK=0 while disablePSK == false -> throws clientStateMismatch instead of exporting stale files
        let mockMismatch = MockSSHTransport(pinnedInitial: [("203.0.113.60", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_AWG_ADDR=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("manage_amneziawg.sh add") {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection closed by remote host")
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                let out = """
                DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=0
                DZ_CLIENT_STATUS:router_1:CONF=0:PEER=0:PSK=0
                ===DZ_BUNDLE_START===
                \(bundleBlock("iphone_1", confText: "[Interface]\nPrivateKey = A\n"))
                """
                return SSHCommandResult(exitCode: 0, stdout: out, stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: mockMismatch, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .clientsAndExport, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected clientStateMismatch on PSK mismatch")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .clientStateMismatch(clientName: "iphone_1"))
        }

        // Case 3: Only first client created before drop -> adds ONLY second client ("router_1") and exports both
        let export3 = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZap35C-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: export3) }
        cfg.exportFolderPath = export3.path

        actor PartialState {
            var addCount = 0
            func nextAdd() -> Int { addCount += 1; return addCount }
        }
        let partialState = PartialState()
        let mockPartial = MockSSHTransport(pinnedInitial: [("203.0.113.60", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_AWG_ADDR=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("manage_amneziawg.sh add") {
                if await partialState.nextAdd() == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection reset")
                }
                #expect(cmd.contains("'router_1'"))
                #expect(!cmd.contains("'iphone_1'"))
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "===DZ_BUNDLE_START===\n\(bundleBlock("router_1", confText: "[Interface]\nPrivateKey = B\nPresharedKey = P2\n"))\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                let out = """
                DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=1
                DZ_CLIENT_STATUS:router_1:CONF=0:PEER=0:PSK=0
                ===DZ_BUNDLE_START===
                \(bundleBlock("iphone_1", confText: "[Interface]\nPrivateKey = A\nPresharedKey = P1\n"))
                """
                return SSHCommandResult(exitCode: 0, stdout: out, stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        let res3 = try await DeploymentOrchestrator(ssh: mockPartial, timing: fastTiming).run(
            config: cfg, currentLanguage: { .en }, startFromStage: .clientsAndExport, callbacks: makeNoopCallbacks()
        )
        #expect(res3.exportedClients.map(\.name) == ["iphone_1", "router_1"])
    }

    @Test("Kimi 3.6, 4.2, 4.5, 4.7: Termination guard, SSH CancellationError, corrupted history lock, and strict Stage 4/5 postconditions")
    func terminationGuardSSHCancelHistoryLockAndStrictPostconditions() async throws {
        // Kimi 3.6: TerminationGuardPolicy
        #expect(TerminationGuardPolicy.shouldPromptBeforeExit(isDeploying: true, isCleaningServer: false) == true)
        #expect(TerminationGuardPolicy.shouldPromptBeforeExit(isDeploying: false, isCleaningServer: true) == true)
        #expect(TerminationGuardPolicy.shouldPromptBeforeExit(isDeploying: false, isCleaningServer: false) == false)
        let ru = L10n(.ru)
        #expect(!ru.quitDuringDeploymentTitle.isEmpty)
        #expect(ru.quitDuringDeploymentMessage(stageTitle: "Установка").contains("Установка"))

        // Kimi 4.5: Corrupted server_history.json blocks upsert/remove without destroying existing bytes
        let histDir = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZapHist-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: histDir) }
        try FileManager.default.createDirectory(at: histDir, withIntermediateDirectories: true)
        let histURL = histDir.appendingPathComponent("server_history.json")
        let corruptPayload = Data("{broken-json".utf8)
        try corruptPayload.write(to: histURL)

        let store = ServerHistoryStore(fileURL: histURL)
        let detailed = store.loadDetailed()
        #expect(detailed.entries.isEmpty)
        #expect(detailed.loadError == .corruptedJSON(path: histURL.path))
        var cfg = DeployConfig()
        cfg.host = "203.0.113.70"
        let entry = ServerHistoryEntry(status: .completed, hardeningCompleted: true, config: cfg)
        #expect(throws: ServerHistoryStoreError.corruptedJSON(path: histURL.path)) {
            _ = try store.upsertPersisting(entry)
        }
        #expect(try Data(contentsOf: histURL) == corruptPayload)

        // Kimi 4.2: Real SSHService cancellation throws CancellationError even when process terminates
        let sshDir = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZapSSHCancel-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: sshDir) }
        let ssh = SSHService(knownHosts: KnownHostsStore(fileURL: sshDir.appendingPathComponent("known_hosts")))
        let cancelTask = Task {
            try await ssh.runProcess(
                executableURL: URL(fileURLWithPath: "/bin/sleep"),
                arguments: ["5"],
                environment: ProcessInfo.processInfo.environment
            )
        }
        try await Task.sleep(for: .milliseconds(50))
        cancelTask.cancel()
        do {
            _ = try await cancelTask.value
            Issue.record("Expected CancellationError when SSH process Task is cancelled")
        } catch is CancellationError {
            // Expected
        }

        // Kimi 4.7: finalizeBaseArtifacts rejects non-zero exit with empty DNS, and Stage 5b rejects missing DZ_F2B_ACTIVE=1
        cfg.currentPassword = "pw"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.clientDNS = ""
        let finalizeFailMock = MockSSHTransport(pinnedInitial: [("203.0.113.70", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=1\nDZ_INSTALL_CONF=1\nDZ_INSTALL_SVC=1\nDZ_INSTALL_IFACE=1\n", stderr: "")
            }
            if cmd.contains("pending_reboot_1_boot_id") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "rm failed")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: finalizeFailMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected failure when finalizeBaseArtifacts fails with empty DNS")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }

        let f2bFailMock = MockSSHTransport(pinnedInitial: [("203.0.113.70", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=0\n", stderr: "")
            }
            if cmd.contains("DZ_UFW_CLEANED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_UFW_CLEANED=1\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: f2bFailMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected fail2banVerificationFailed when DZ_F2B_ACTIVE=1 is absent")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .fail2banVerificationFailed)
        }
    }

    // MARK: - Package B Regression Tests (Kimi 4.3, 4.6, UX & Local Improvements)

    @Test("Kimi 4.3: SSHLineStreamCollector and SSHService enforce bounded stdout/stderr output caps")
    func boundedSSHOutputCaps() async throws {
        actor HitCounter {
            var count = 0
            func inc() { count += 1 }
        }
        let hits = HitCounter()

        // 1. Total output byte limit
        let outCapCollector = SSHLineStreamCollector(maxOutputBytes: 64, maxLineBufferBytes: 1024, onLine: nil) {
            Task { await hits.inc() }
        }
        outCapCollector.appendStdout(Data(repeating: 0x41, count: 40))
        #expect(outCapCollector.didExceedLimit == false)
        outCapCollector.appendStdout(Data(repeating: 0x42, count: 40))
        #expect(outCapCollector.didExceedLimit == true)
        #expect(outCapCollector.finish().stdout.utf8.count == 64)

        // 2. Single unbounded line buffer limit (without newlines)
        let lineCapCollector = SSHLineStreamCollector(maxOutputBytes: 4096, maxLineBufferBytes: 32, onLine: { _ in }) {}
        lineCapCollector.appendStderr(Data(repeating: 0x43, count: 40))
        #expect(lineCapCollector.didExceedLimit == true)

        try await Task.sleep(for: .milliseconds(30))
        #expect(await hits.count == 1)

        // 3. Real process exceeding 16 MB default cap terminates cleanly with .sshOutputLimitExceeded
        let sshDir = FileManager.default.temporaryDirectory.appendingPathComponent("DeployZapOutCap-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: sshDir) }
        let ssh = SSHService(knownHosts: KnownHostsStore(fileURL: sshDir.appendingPathComponent("known_hosts")))
        do {
            _ = try await ssh.runProcess(
                executableURL: URL(fileURLWithPath: "/usr/bin/yes"),
                arguments: ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
                environment: ProcessInfo.processInfo.environment
            )
            Issue.record("Expected sshOutputLimitExceeded from unbounded output stream")
        } catch let err as SSHError {
            #expect(err.userFacingError == .sshOutputLimitExceeded)
        }
    }

    @Test("Kimi 4.6 & UX: Transactional LocalExporter leaves zero partial files, validates writeability, and snapshots DeploymentResult")
    func transactionalExportWriteabilityAndImmutableResult() throws {
        let baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapTxExport-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: baseDir) }
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)

        let exportDir = baseDir.appendingPathComponent("out", isDirectory: true)
        #expect(LocalExporter.isExportFolderWritable(exportDir.path) == true)

        // Existing regular file cannot serve as an export directory
        let regularFile = baseDir.appendingPathComponent("not-a-dir")
        try Data("x".utf8).write(to: regularFile)
        #expect(LocalExporter.isExportFolderWritable(regularFile.path) == false)
        #expect(LocalExporter.isExportFolderWritable("") == false)

        // Case 1: 1st client valid, 2nd client missing PNG -> destination directory must remain non-existent/empty
        var cfg = DeployConfig()
        cfg.host = "203.0.113.80"
        cfg.serverName = "Immutable Snapshot VPS"
        cfg.fail2banBanTime = "6m"
        cfg.fail2banFindTime = "1h"
        cfg.fail2banMaxRetry = 3
        cfg.fail2banExtraIgnoreIPs = "198.51.100.4"
        cfg.exportFolderPath = exportDir.path
        cfg.saveServerAccessFile = true
        cfg.saveConfFiles = true
        cfg.saveQRAndVpnURI = true

        let d1 = ClientDevice(name: "iphone_1", type: .ios)
        let d2 = ClientDevice(name: "android_2", type: .android)
        let validConf = Data("[Interface]\nPrivateKey = MOCK\n".utf8)
        let validURI = Data("vpn://TEST_URI\n".utf8)
        let validPNG = makeValidTestPNG()

        let partialBatch = [
            DownloadedClientFiles(device: d1, confData: validConf, confQRData: validPNG, vpnURIData: validURI, vpnURIQRData: validPNG),
            DownloadedClientFiles(device: d2, confData: validConf, confQRData: nil, vpnURIData: validURI, vpnURIQRData: Data("corrupt-png".utf8))
        ]
        #expect(throws: UserFacingError.exportFilesMissing(clientName: "android_2")) {
            _ = try LocalExporter.exportAll(
                config: cfg,
                language: .en,
                finalSSHPort: 48291,
                awgProtocol: "3.1",
                awgPort: 39743,
                awgSubnetCIDR: "10.9.9.0/24",
                clientIPv4Whitelisted: "198.51.100.1",
                ufwCleanedPort22: true,
                fail2banActive: true,
                downloadedClients: partialBatch
            )
        }
        #expect(!FileManager.default.fileExists(atPath: exportDir.path))

        // Case 2: Valid batch populates immutable DeploymentResult snapshot fields
        let validBatch = [
            DownloadedClientFiles(device: d1, confData: validConf, confQRData: validPNG, vpnURIData: validURI, vpnURIQRData: validPNG)
        ]
        let res = try LocalExporter.exportAll(
            config: cfg,
            language: .ru,
            finalSSHPort: 48291,
            awgProtocol: "3.1",
            awgPort: 39743,
            awgSubnetCIDR: "10.9.9.0/24",
            clientIPv4Whitelisted: "198.51.100.1",
            ufwCleanedPort22: true,
            fail2banActive: true,
            downloadedClients: validBatch
        )
        #expect(res.serverName == "Immutable Snapshot VPS")
        #expect(res.fail2banBanTime == "6m")
        #expect(res.fail2banFindTime == "1h")
        #expect(res.fail2banMaxRetry == 3)
        #expect(res.fail2banExtraIgnoreIPs == "198.51.100.4")
        #expect(res.savedConfFiles == true)
        #expect(res.savedQRAndVpnURI == true)
        #expect(FileManager.default.fileExists(atPath: exportDir.appendingPathComponent("server-access.txt").path))
        // Ensure no staging directories leaked
        let items = try FileManager.default.contentsOfDirectory(atPath: exportDir.path)
        #expect(!items.contains { $0.hasPrefix(".deployzap-staging-") })
    }

    // MARK: - Beta 3 Regression Tests (Kimi 12.2 P1/P2/P3 & Export Rollback)

    @Test("Kimi 12.2 P1: Client verify script rejects comment-name fallback and requires cryptographic PublicKey match")
    func clientVerifyRejectsCommentFallbackOnPublicKeyMismatch() async throws {
        let verifyScript = HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: ["macbook_1"])
        #expect(!verifyScript.contains("### begin"))
        #expect(!verifyScript.contains("# Client:"))
        #expect(verifyScript.contains("awk -F'=' -v pub=\"$PUB\""))

        var cfg = DeployConfig()
        cfg.host = "203.0.113.91"
        cfg.currentPassword = "pw"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.clients = [ClientDevice(name: "macbook_1", type: .macos)]

        // First batched add call disconnects ambiguously (exit 255); verify call finds CONF=1, PSK=1, but PEER=0 (mismatched PublicKey).
        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.91", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_AWG_ADDR=") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n",
                    stderr: ""
                )
            }
            if cmd.contains("manage_amneziawg.sh add") {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection reset by peer")
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_CLIENT_STATUS:macbook_1:CONF=1:PEER=0:PSK=1\n===DZ_BUNDLE_START===\n",
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .clientsAndExport,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected clientStateMismatch when client key does not match awg0.conf peer")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .clientStateMismatch(clientName: "macbook_1"))
        }
    }

    @Test("Kimi 12.2 P2: Completed install probe treats manage=0 with partial/active artifacts as inconsistent, not clean")
    func completedInstallProbeRejectsManageZeroWithActiveArtifacts() async throws {
        let partialActive = """
        DZ_INSTALL_MANAGE=0
        DZ_INSTALL_CONF=1
        DZ_INSTALL_SVC=1
        DZ_INSTALL_IFACE=1
        """
        #expect(HardeningScripts.parseCompletedInstallProbeOutput(partialActive) == .inconsistent)

        let partialConfOnly = """
        DZ_INSTALL_MANAGE=0
        DZ_INSTALL_CONF=1
        DZ_INSTALL_SVC=0
        DZ_INSTALL_IFACE=0
        """
        #expect(HardeningScripts.parseCompletedInstallProbeOutput(partialConfOnly) == .inconsistent)

        let trulyClean = """
        DZ_INSTALL_MANAGE=0
        DZ_INSTALL_CONF=0
        DZ_INSTALL_SVC=0
        DZ_INSTALL_IFACE=0
        """
        #expect(HardeningScripts.parseCompletedInstallProbeOutput(trulyClean) == .notInstalled)

        var cfg = DeployConfig()
        cfg.host = "203.0.113.92"
        cfg.currentPassword = "pw"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.92", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: partialActive, stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .baseStep1Reboot1,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected incompleteInstallStateDetected when manage=0 alongside active awg0")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .incompleteInstallStateDetected)
        }
    }

    @Test("Kimi 12.2 P2: LocalExporter mid-commit failure rolls back new files and restores overwritten destination files")
    func localExporterMidCommitRollbackRestoresOriginals() throws {
        let baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCommitRollback-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: baseDir) }

        let existingClientDir = baseDir.appendingPathComponent("clients/macbook_1", isDirectory: true)
        try FileManager.default.createDirectory(at: existingClientDir, withIntermediateDirectories: true)
        let existingConfURL = existingClientDir.appendingPathComponent("macbook_1.conf")
        let existingAccessURL = baseDir.appendingPathComponent("server-access.txt")
        try Data("OLD_CONF".utf8).write(to: existingConfURL)
        try Data("OLD_ACCESS".utf8).write(to: existingAccessURL)

        var cfg = DeployConfig()
        cfg.host = "203.0.113.93"
        cfg.exportFolderPath = baseDir.path
        cfg.saveServerAccessFile = true
        cfg.saveConfFiles = true
        cfg.saveQRAndVpnURI = false

        let c1 = ClientDevice(name: "macbook_1", type: .macos)
        let c2 = ClientDevice(name: "router_1", type: .router)
        let batch = [
            DownloadedClientFiles(device: c1, confData: Data("[Interface]\nPrivateKey = NEW_CONF_1\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil),
            DownloadedClientFiles(device: c2, confData: Data("[Interface]\nPrivateKey = NEW_CONF_2\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil)
        ]

        var commitAttempt = 0
        do {
            _ = try LocalExporter.exportAll(
                config: cfg,
                language: .en,
                finalSSHPort: 226,
                awgProtocol: "3.1",
                awgPort: 39743,
                awgSubnetCIDR: "10.9.9.0/24",
                clientIPv4Whitelisted: "198.51.100.1",
                ufwCleanedPort22: true,
                fail2banActive: true,
                downloadedClients: batch
            ) { src, dst in
                commitAttempt += 1
                if commitAttempt == 2 {
                    errno = EIO
                    return -1
                }
                return src.withCString { s in dst.withCString { d in Darwin.rename(s, d) } }
            }
            Issue.record("Expected SecureFileError.renameFailed on injected mid-commit failure")
        } catch let err as SecureFileError {
            if case .renameFailed(_, let code) = err {
                #expect(code == EIO)
            } else {
                Issue.record("Unexpected SecureFileError: \(err)")
            }
        }

        // Pre-existing files must be intact with original content; new router_1 folder and staging dirs must not exist
        #expect(try String(contentsOf: existingConfURL, encoding: .utf8) == "OLD_CONF")
        #expect(try String(contentsOf: existingAccessURL, encoding: .utf8) == "OLD_ACCESS")
        #expect(!FileManager.default.fileExists(atPath: baseDir.appendingPathComponent("clients/router_1").path))
        let topItems = try FileManager.default.contentsOfDirectory(atPath: baseDir.path)
        #expect(!topItems.contains { $0.hasPrefix(".deployzap-staging-") })
    }

    @Test("Kimi 12.2 P3: waitForReboot .absent setup_state branch uses full completed install probe")
    func waitForRebootAbsentBranchUsesFullCompletedInstallProbe() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.94"
        cfg.currentPassword = "pw"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false

        actor PassState {
            var installerStarted = false
            func markStarted() { installerStarted = true }
        }
        let passState = PassState()

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.94", 22)]) { _, cmd, _, _ in
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "same-boot-id\n", stderr: "")
            }
            if cmd.contains("cat /root/awg/setup_state") {
                if await passState.installerStarted {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                // Only manage script exists; conf/svc/iface missing -> must NOT be accepted as completed!
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=1\nDZ_INSTALL_CONF=0\nDZ_INSTALL_SVC=0\nDZ_INSTALL_IFACE=0\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_ABSENT=1\n", stderr: "")
            }
            if cmd.contains("99-deployzap-resilience.conf") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await passState.markStarted()
                return SSHCommandResult(exitCode: 1, stdout: "INFO: Инициирована перезагрузка...\n", stderr: "Connection closed by remote host.\n")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .baseStep2Reboot2,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected remoteCommandFailed when boot_id did not change and completed install probe is incomplete")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }

        let calls = await mock.calls
        #expect(calls.contains { $0.command.contains("DZ_INSTALL_MANAGE=") })
    }
}
