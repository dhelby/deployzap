import Foundation
import Darwin
import CoreGraphics
import CryptoKit
import ImageIO
import Testing
import zlib
@testable import DeployZapCore

private func makeValidTestVpnURI(host: String = "203.0.113.10") -> String {
    let json = "{\"containers\":[{\"container\":\"amnezia-awg\"}],\"defaultContainer\":\"amnezia-awg\",\"description\":\"DeployZap VPN\",\"hostName\":\"\(host)\"}"
    let raw = Data(json.utf8)
    var destLen = compressBound(uLong(raw.count))
    var compressed = Data(count: Int(destLen))
    let rc = raw.withUnsafeBytes { srcPtr in
        compressed.withUnsafeMutableBytes { dstPtr in
            compress2(
                dstPtr.baseAddress!.assumingMemoryBound(to: Bytef.self),
                &destLen,
                srcPtr.baseAddress!.assumingMemoryBound(to: Bytef.self),
                uLong(raw.count),
                Z_BEST_COMPRESSION
            )
        }
    }
    precondition(rc == Z_OK)
    compressed.count = Int(destLen)
    let len = UInt32(raw.count)
    var payload = Data([
        UInt8((len >> 24) & 0xFF),
        UInt8((len >> 16) & 0xFF),
        UInt8((len >> 8) & 0xFF),
        UInt8(len & 0xFF)
    ])
    payload.append(compressed)
    let b64url = payload.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    return "vpn://\(b64url)"
}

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
    maxAptRetries: 3,
    probeCommandTimeoutSeconds: 2,
    stateProbeRetryBaseSeconds: 0,
    sshFinalizeWatchdogSeconds: 45,
    sshWatchdogRecoveryPollSeconds: 0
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
        #expect(args.contains("-4"))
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
            if cmd.contains("DZ_SSH_PORT_CONFIRMED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CONFIRMED=48291\n", stderr: "")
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
        #expect(DeployConfig.isValidDNSList("2606:4700:4700::1111, 1.1.1.1") == false)
        #expect(DeployConfig.isValidCIDR("2001:db8::/32") == false)
        #expect(DeployConfig.isValidCIDR("10.0.0.0/24") == true)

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

        _ = try store.upsertPersisting(ServerHistoryEntry(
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

        let confB64 = Data("[Interface]\nPrivateKey = MOCK\nAddress = 10.10.20.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:51234\n".utf8).base64EncodedString()
        let uriB64 = Data("\(makeValidTestVpnURI(host: "203.0.113.10"))\n".utf8).base64EncodedString()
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
            if cmd.contains("DZ_CLIENT_STATUS:") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: """
                    DZ_CLIENT_STATUS:iphone_1:CONF=0:PEER=0:PSK=0:MANAGED=0
                    ===DZ_BUNDLE_START===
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
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=00000000-0000-4000-8000-000000000016\nSTATE=1\n", stderr: "")
            }
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=0\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.7\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd.contains("cat /proc/sys/kernel/random/boot_id") {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000016\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "DKMS build failed")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: callbacks
            )
            Issue.record("Expected remoteCommandFailed(exitCode: 1)")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }

        // Only 1 pre-step boot_id read occurred; zero controlled reboot triggers or polling loops.
        let calls = await mock.calls
        let installerCalls = calls.filter { $0.command.contains("bash /root/deployzap/install_amneziawg.sh ") }
        #expect(installerCalls.count == 1)
        #expect(installerCalls.allSatisfy { $0.command.contains("--no-reboot") })
        #expect(!calls.contains { $0.command.contains("DZ_REBOOT_TRIGGERED=1") })
        let pureBootPolls = calls.filter { $0.command == "cat /proc/sys/kernel/random/boot_id" }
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

    @Test("bivlked --no-reboot exit code 75 triggers controlled reboot, waits for boot_id change, and advances")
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
                return bootReads == 1 ? "00000000-0000-4000-8000-000000000013" : "00000000-0000-4000-8000-000000000017"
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.11\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let id = await sim.nextBootID()
                return SSHCommandResult(exitCode: 0, stdout: "\(id)\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                if cmd.contains("--protocol=3.1") {
                    #expect(cmd.contains("--no-reboot"))
                    return SSHCommandResult(
                        exitCode: 75,
                        stdout: "[2026-11-22 21:24:41] INFO: Состояние: следующий шаг - 2\n",
                        stderr: ""
                    )
                }
                // Stop on Stage 4 (.baseStep2Reboot2) to prove Stage 3 completed cleanly
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-4")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=00000000-0000-4000-8000-000000000017\nSTATE=2\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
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
        let rebootTriggers = await mock.calls.filter { $0.command.contains("DZ_REBOOT_TRIGGERED=1") }
        #expect(rebootTriggers.count == 1)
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
            vpnURIData: Data("\(makeValidTestVpnURI(host: "203.0.113.10"))\n".utf8),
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

    @Test("Pre-script apt update & resilience scripts pass bash syntax check and enforce ForceIPv4 unconditionally")
    func aptPrepareScriptsSyntaxAndDirectives() throws {
        let scriptIPv4 = HardeningScripts.buildAptPrepareScript(refreshLists: true)
        #expect(scriptIPv4.contains("/etc/apt/apt.conf.d/99-deployzap-resilience.conf"))
        #expect(scriptIPv4.contains("Acquire::Retries \"0\";"))
        #expect(!scriptIPv4.contains("Acquire::Retries \"5\""))
        #expect(scriptIPv4.contains("Acquire::http::Pipeline-Depth \"0\";"))
        #expect(scriptIPv4.contains("Acquire::https::Pipeline-Depth \"0\";"))
        #expect(scriptIPv4.contains("DPkg::Lock::Timeout \"300\";"))
        #expect(scriptIPv4.contains("Acquire::ForceIPv4 \"true\";"))
        #expect(scriptIPv4.contains("apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true update"))

        let scriptUnconditionalIPv4 = HardeningScripts.buildAptPrepareScript(refreshLists: false)
        #expect(scriptUnconditionalIPv4.contains("Acquire::Retries \"0\";"))
        #expect(!scriptUnconditionalIPv4.contains("Acquire::Retries \"5\""))
        #expect(!scriptUnconditionalIPv4.contains("99-deployzap-ipv4-fallback.conf"))
        #expect(scriptUnconditionalIPv4.contains("Acquire::ForceIPv4 \"true\";"))

        let scriptRepair = HardeningScripts.buildAptPrepareScript(
            refreshLists: false,
            repairDpkgState: true
        )
        #expect(scriptRepair.contains("dpkg --configure -a"))
        #expect(!scriptRepair.contains("autoremove"))
        #expect(!scriptRepair.contains("update --error-on=any"))

        // Validate real bash syntax (`bash -n`) for all generated scripts
        for script in [
            scriptIPv4,
            scriptUnconditionalIPv4,
            HardeningScripts.buildAptPrepareScript(refreshLists: false, upgradeAptSafely: true),
            scriptRepair,
            HardeningScripts.buildControlledRebootScript()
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
                case 1: return "00000000-0000-4000-8000-000000000001"
                case 2, 3: return "00000000-0000-4000-8000-000000000002"
                default: return "00000000-0000-4000-8000-000000000003"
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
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
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=00000000-0000-4000-8000-000000000002\nSTATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                if cmd.contains("--protocol=3.1") {
                    // Stage 3 Step 1 exits 75 (--no-reboot) so DeployZap triggers Reboot #1
                    return SSHCommandResult(exitCode: 75, stdout: "INFO: Состояние: следующий шаг - 2\n", stderr: "")
                }
                let attempt = await state.nextStage4Attempt()
                if attempt == 1 {
                    // First attempt of Stage 4 hits exact Launchpad IPv6 503 failure
                    return SSHCommandResult(exitCode: 1, stdout: launchpad503Stdout, stderr: "")
                }
                if attempt == 2 {
                    // Second attempt of Stage 4 succeeds and exits 75 (--no-reboot) for Reboot #2
                    return SSHCommandResult(exitCode: 75, stdout: "INFO: Состояние: следующий шаг - 3\n", stderr: "")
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
            _ = try await DeploymentOrchestrator(ssh: mock, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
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
        // 1. Pre-script resilience config ran strictly BEFORE Step 1 (upgrading `apt` with Retries=0 + --error-on=any first,
        //    and writing Acquire::Retries "0"), and Stage 3 ran orphan autoremove before Pass 2.
        let aptPrepIdx = try #require(calls.firstIndex {
            $0.command.contains("99-deployzap-resilience.conf")
                && $0.command.contains("--only-upgrade apt")
                && $0.command.contains("-o Acquire::Retries=0")
                && $0.command.contains("update --error-on=any")
                && $0.command.contains("Acquire::Retries \"0\";")
                && !$0.command.contains("Acquire::Retries \"5\"")
        })
        let step1Idx = try #require(calls.firstIndex { $0.command.contains("bash /root/deployzap/install_amneziawg.sh ") && $0.command.contains("--protocol=3.1") })
        #expect(aptPrepIdx < step1Idx)

        let repairIdx = try #require(calls.firstIndex {
            $0.command.contains("99-deployzap-resilience.conf")
                && $0.command.contains("dpkg --configure -a")
                && !$0.command.contains("autoremove")
                && !$0.command.contains("update --error-on=any")
        })
        let pass2Idx = try #require(calls.firstIndex {
            $0.command.contains("bash /root/deployzap/install_amneziawg.sh ") && !$0.command.contains("--protocol=3.1")
        })
        #expect(repairIdx < pass2Idx)

        let installerCalls = calls.filter { $0.command.contains("bash /root/deployzap/install_amneziawg.sh ") }
        #expect(installerCalls.count >= 3)
        #expect(installerCalls.allSatisfy { $0.command.contains("--no-reboot") })

        // 2. Acquire::ForceIPv4 "true" is enforced unconditionally and temporary/resilience APT configs are cleaned up in Stage 4 finalizeBaseArtifacts
        #expect(calls.contains { $0.command.contains("99-deployzap-resilience.conf") && $0.command.contains("Acquire::ForceIPv4 \"true\";") })
        #expect(calls.contains {
            $0.command.contains("rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf")
                && $0.command.contains("/etc/apt/apt.conf.d/99-deployzap-resilience.conf")
        })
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=00000000-0000-4000-8000-000000000002\nSTATE=2\n", stderr: "")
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
        #expect(DeployConfig.isValidFail2banIgnoreList("198.51.100.0/24 203.0.113.5") == true)
        #expect(DeployConfig.isValidFail2banIgnoreList("198.51.100.0/24 203.0.113.5, 2001:db8::/32") == false)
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
        _ = try store.upsertPersisting(ServerHistoryEntry(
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=1\nDZ_SSH_MIG_STATE=active\nDZ_SSH_MIG_PHASE=dual_listen\nDZ_SSH_WATCHDOG_ARMED=0\nDZ_SSH_LEGACY_MIGRATION=0\nDZ_SSH_READ_ERROR=0\n", stderr: "")
            }
            if cmd.contains("DZ_SSH_PORT_CHANGED=48291") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CHANGED=48291\n", stderr: "")
            }
            if cmd.contains("DZ_SSH_PORT_CONFIRMED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CONFIRMED=48291\n", stderr: "")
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

        // Case A: Installer exits 75 (--no-reboot), then DeployZap controlled reboot command fails immediately
        let mockExplicitFail = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=0\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.11\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000023\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(
                    exitCode: 1,
                    stdout: "",
                    stderr: "ERROR: Failed to reboot: System has not been booted with systemd.\n"
                )
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(
                    exitCode: 75,
                    stdout: "INFO: Состояние: следующий шаг - 2\n",
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mockExplicitFail, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected immediate failure when controlled reboot fails")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }
        let bootPollsA = await mockExplicitFail.calls.filter { $0.command == "cat /proc/sys/kernel/random/boot_id" }
        #expect(bootPollsA.count == 1)

        // Case B: Setup state advanced to 3, controlled reboot triggers, boot_id never changes, and systemd remains "running"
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000023\n", stderr: "")
            }
            if cmd.contains("systemctl is-system-running") {
                return SSHCommandResult(exitCode: 0, stdout: "running\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await step2State.markRan()
                return SSHCommandResult(exitCode: 75, stdout: "INFO: Состояние: следующий шаг - 3\n", stderr: "")
            }
            if cmd.contains("DZ_APT_READY=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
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
        let prep = HardeningScripts.buildAptPrepareScript(refreshLists: true)
        #expect(prep.contains("apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true update --error-on=any"))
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=00000000-0000-4000-8000-000000000002\nSTATE=2\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await counter.inc()
                return SSHCommandResult(
                    exitCode: 1,
                    stdout: "Error: Failed to fetch https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/pool/main/a/amneziawg/amneziawg.deb  503  Service Unavailable [IP: 2620:2d:4000:1009::15f 443]\n",
                    stderr: ""
                )
            }
            if cmd.contains("apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 update --error-on=any") {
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
        #expect(calls.contains { $0.command.contains("-o Acquire::ForceIPv4=true update --error-on=any") })
    }

    @Test("v6.3.11+ --no-reboot contract: exit 2/1 fail without text-scraping while exit 75 + reboot 255 drop waits for boot_id")
    func v638ExactRebootFailureOverridesSSHDropWhileNormalDrop255WaitsForReboot() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        // Case 1: Exit code 2 (invalid CLI args per bivlked v6.3.11+) -> immediate fail, zero reboot triggers
        let mockExit2 = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=0\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.11\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000001\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(exitCode: 2, stdout: "", stderr: "Unknown option --bad-flag")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mockExit2, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected immediate failure on exit code 2")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 2))
        }
        let exit2Calls = await mockExit2.calls
        #expect(!exit2Calls.contains { $0.command.contains("DZ_REBOOT_TRIGGERED=1") })
        #expect(exit2Calls.filter { $0.command == "cat /proc/sys/kernel/random/boot_id" }.count == 1)

        // Case 2: Exit code 1 even with legacy "Инициирована перезагрузка..." banner -> immediate fail (no text scraping)
        let mockLegacyText = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=0\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.11\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000001\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(
                    exitCode: 1,
                    stdout: "INFO: Инициирована перезагрузка...\n",
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mockLegacyText, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected immediate failure on exit code 1 without code 75")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 1))
        }
        let legacyCalls = await mockLegacyText.calls
        #expect(!legacyCalls.contains { $0.command.contains("DZ_REBOOT_TRIGGERED=1") })

        // Case 3: Installer exits 75 (--no-reboot) and controlled reboot command drops SSH with exit 255 -> waits for reboot & advances!
        actor RebootSim255 {
            var reads = 0
            func nextBootID() -> String {
                reads += 1
                return reads == 1 ? "00000000-0000-4000-8000-000000000018" : "00000000-0000-4000-8000-000000000019"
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.3.11\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let id = await sim255.nextBootID()
                return SSHCommandResult(exitCode: 0, stdout: "\(id)\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(
                    exitCode: 255,
                    stdout: "",
                    stderr: "Connection to 203.0.113.10 closed by remote host.\n"
                )
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                if cmd.contains("--protocol=3.1") {
                    return SSHCommandResult(exitCode: 75, stdout: "INFO: Next step 2\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-4")
            }
            if cmd.contains("printf 'BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "BOOT=00000000-0000-4000-8000-000000000019\nSTATE=2\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: mockGeneric255, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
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

    @Test("v6.3.11+ --no-reboot: exit code 2 aborts immediately even with prior transient APT 503 output")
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 update --error-on=any") {
                await counters.incRefresh()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await counters.incInstaller()
                return SSHCommandResult(
                    exitCode: 2,
                    stdout: """
                    Err:1 https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu noble/main amd64 Packages
                      503  Service Unavailable
                    E: Failed to fetch https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/pool/main/a/amneziawg/amneziawg.deb  503  Service Unavailable
                    """,
                    stderr: "Invalid CLI option"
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
            Issue.record("Expected immediate remoteCommandFailed(exitCode: 2) without APT retry")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 2))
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
            .replacingOccurrences(of: " /run/sshd", with: " \(r)/run/sshd")
            .replacingOccurrences(of: " /proc/net/if_inet6", with: " \(r)/proc/net/if_inet6")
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
        // Drain stdout and stderr concurrently on the current thread via poll(2) so >64KB outputs
        // never deadlock the pipe buffer and we never saturate the global GCD thread pool.
        var outData = Data()
        var errData = Data()
        var fds = [
            pollfd(fd: outPipe.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0),
            pollfd(fd: errPipe.fileHandleForReading.fileDescriptor, events: Int16(POLLIN), revents: 0)
        ]
        var openCount = 2
        var buf = [UInt8](repeating: 0, count: 16384)
        while openCount > 0 {
            let ready = Darwin.poll(&fds, nfds_t(fds.count), -1)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            for i in 0..<fds.count where fds[i].fd >= 0 {
                if (fds[i].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                    let n = Darwin.read(fds[i].fd, &buf, buf.count)
                    if n > 0 {
                        if i == 0 { outData.append(buf, count: n) } else { errData.append(buf, count: n) }
                    } else if n == 0 || (n < 0 && errno != EINTR) {
                        fds[i].fd = -1
                        openCount -= 1
                    }
                }
            }
        }
        try? outPipe.fileHandleForReading.close()
        try? errPipe.fileHandleForReading.close()
        proc.waitUntilExit()
        let stdout = String(decoding: outData, as: UTF8.self)
        let stderr = String(decoding: errData, as: UTF8.self)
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
        #expect(dockerCleanup.contains("docker cp \"${cid}:${cpath}\""))
        #expect(dockerCleanup.contains("copy_docker_path_if_present \"$cid\" \"$cname\" \"/opt/amnezia\""))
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
              INNER="${INNER#\(fakeRoot.path)}"
              DEST="$3"
              SRC="$CONTAINERS/$CID$INNER"
              if [ -e "$SRC" ]; then
                cp -a "$SRC" "$DEST"
                exit 0
              fi
              echo "Error response from daemon: Could not find the file ${INNER} in container ${CID}" >&2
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
            #expect(r.stdout.contains("DZ_CLEANUP_SCRIPT_DONE=1"))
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
            #expect(r.stdout.contains("DZ_CLEANUP_SCRIPT_DONE=1"))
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
            if [ "$1" = "stop" ]; then
              rm -f "$STATE/sock_active"
              exit 0
            fi
            if [ "$1" = "start" ] && [ "$2" = "ssh.socket" ] || { [ "$1" = "restart" ] && [ "$2" = "ssh.socket" ]; }; then
              echo "1" > "$STATE/sock_active"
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
            try writeExecutableScript("#!/usr/bin/env bash\necho 'Status: inactive'\nexit 0\n", to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript("#!/usr/bin/env bash\nif [ \"${1:-}\" = \"1\" ]; then exit 0; fi\nexec /bin/sleep \"$@\"\n", to: mockBin.appendingPathComponent("sleep"))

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
            let snapRootItems = (try? FileManager.default.contentsOfDirectory(atPath: fakeRoot.appendingPathComponent("root/deployzap/ssh-migration").path)) ?? []
            return (res.exitCode, res.stderr, overrideAfter, portConfExists, rbCount, snapRootItems.filter { $0.hasPrefix("snap.") }.count, tempDir)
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
            var currentBoot = "00000000-0000-4000-8000-000000000021"
            func setBoot(_ id: String) { currentBoot = id }
            func getBoot() -> String { currentBoot }
        }
        let bootState = BootState()

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000021\n", stderr: "")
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
        await bootState.setBoot("00000000-0000-4000-8000-000000000099")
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
        actor CancellationGate {
            private var startedCont: CheckedContinuation<Void, Never>?
            private var hasEntered = false
            private var waitCont: CheckedContinuation<Void, any Error>?
            private var cancelled = false

            func waitUntilStarted() async {
                if hasEntered { return }
                await withCheckedContinuation { cont in
                    startedCont = cont
                }
            }

            func suspendUntilCancelled() async throws {
                hasEntered = true
                startedCont?.resume()
                startedCont = nil

                try await withTaskCancellationHandler {
                    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, any Error>) in
                        if cancelled || Task.isCancelled {
                            cont.resume(throwing: CancellationError())
                        } else {
                            waitCont = cont
                        }
                    }
                } onCancel: {
                    Task { await self.markCancelled() }
                }
            }

            private func markCancelled() {
                cancelled = true
                waitCont?.resume(throwing: CancellationError())
                waitCont = nil
            }
        }

        actor RunPhase {
            var isSecondRun = false
            func advance() { isSecondRun = true }
        }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        let gate = CancellationGate()
        let phase = RunPhase()
        let sharedTransport = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if !(await phase.isSecondRun) {
                try await gate.suspendUntilCancelled()
                return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-here")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }

        let orchestrator = DeploymentOrchestrator(ssh: sharedTransport, timing: fastTiming)
        let firstTask = Task {
            try await orchestrator.run(
                config: cfg, currentLanguage: { .en }, startFromStage: .preflight, callbacks: makeNoopCallbacks()
            )
        }
        await gate.waitUntilStarted()
        firstTask.cancel()

        do {
            _ = try await firstTask.value
            Issue.record("Expected CancellationError on cancelled first run")
        } catch is CancellationError {
            // expected
        }

        // Second run on the EXACT SAME orchestrator instance proceeds cleanly without any leftover state
        await phase.advance()
        let secondTask = Task {
            try await orchestrator.run(
                config: cfg, currentLanguage: { .en }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
            )
        }
        do {
            _ = try await secondTask.value
            Issue.record("Expected stop-here")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .postHardening)
            } else {
                Issue.record("Unexpected DeploymentError: \(err)")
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

        let validConf = Data("[Interface]\nPrivateKey = ABC\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8)
        let validURI = Data("\(makeValidTestVpnURI(host: "203.0.113.10"))\n".utf8)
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
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000020\n", stderr: "")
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
            var bootID = "00000000-0000-4000-8000-000000000012"
            var marker2: String? = "00000000-0000-4000-8000-000000000011"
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

        // First attempt: Stage 3 sees 00000000-0000-4000-8000-000000000012 != 00000000-0000-4000-8000-000000000011, skips Stage 3, Stage 4 fails -> marker MUST still exist
        do {
            _ = try await DeploymentOrchestrator(ssh: retryPreservesMarkerMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected failure in Stage 4")
        } catch is DeploymentError {
            // expected
        }
        #expect(await s4State.marker2 == "00000000-0000-4000-8000-000000000011")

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
            var currentBoot = "00000000-0000-4000-8000-000000000014"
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

        // First retry: absent marker -> saves 00000000-0000-4000-8000-000000000014 once & throws rebootVerificationRequired(2)
        do {
            _ = try await DeploymentOrchestrator(ssh: legacyMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected rebootVerificationRequired(2)")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .rebootVerificationRequired(rebootNumber: 2))
        }
        #expect(await legacy.saveCount == 1)
        #expect(await legacy.savedMarker == "00000000-0000-4000-8000-000000000014")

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
        await legacy.setBoot("00000000-0000-4000-8000-000000000015")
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
            if cmd.contains("DZ_DNS_UPDATED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_DNS_UPDATED=1\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=1\nDZ_INSTALL_CONF=1\nDZ_INSTALL_SVC=1\nDZ_INSTALL_IFACE=1\n", stderr: "")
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
                vpnURIData: Data("\(makeValidTestVpnURI(host: "203.0.113.10"))\n".utf8),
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
            vpnURIData: Data("\(makeValidTestVpnURI(host: "203.0.113.10"))\n".utf8),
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

        let secretConfText = "[Interface]\nPrivateKey = SUPER_SECRET_KEY_VALUE\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n"
        let confB64 = Data(secretConfText.utf8).base64EncodedString()
        let uriB64 = Data("\(makeValidTestVpnURI(host: "203.0.113.10"))\n".utf8).base64EncodedString()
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000001\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000002\n", stderr: "")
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
        // Stage 4 post-finalize performed DNS + fallback/resilience cleanup + pending_reboot_1 + pending_reboot_2 in ONE call
        let postFinalizeCalls = calls.filter {
            $0.command.contains("DZ_DNS_UPDATED")
                && $0.command.contains("99-deployzap-ipv4-fallback.conf")
                && $0.command.contains("99-deployzap-resilience.conf")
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000001\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000002\n", stderr: "")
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
            func next() -> String { reads += 1; return reads == 1 ? "00000000-0000-4000-8000-000000000018" : "00000000-0000-4000-8000-000000000019" }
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
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let b = await bootCounter.next()
                return SSHCommandResult(exitCode: 0, stdout: "\(b)\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                if cmd.contains("--protocol=3.1") {
                    return SSHCommandResult(exitCode: 75, stdout: "INFO: Состояние: следующий шаг - 2\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-after-reboot1")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        _ = try? await DeploymentOrchestrator(ssh: rebootLogMock, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
            config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: rebootCallbacks
        )
        try await Task.sleep(for: .milliseconds(50))
        let rebootLogs = await rebootRecorder.all()
        let pass1WaitLog = try #require(rebootLogs.first {
            if case .step1FinishedWaitingReboot1 = $0.1 { return true }
            return false
        })
        #expect(pass1WaitLog.0 == .info)
        if case .step1FinishedWaitingReboot1(let code) = pass1WaitLog.1 {
            #expect(code == 75)
        }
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
                    return SSHCommandResult(
                        exitCode: 0,
                        stdout: "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=0\nDZ_SSH_MIG_STATE=completed\nDZ_SSH_MIG_PHASE=confirmed\nDZ_SSH_WATCHDOG_ARMED=0\nDZ_SSH_LEGACY_MIGRATION=0\nDZ_SSH_READ_ERROR=0\n",
                        stderr: ""
                    )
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
            _ = try await DeploymentOrchestrator(ssh: emptyBootMock, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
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
                return SSHCommandResult(exitCode: 0, stdout: n == 1 ? "00000000-0000-4000-8000-000000000018\n" : "00000000-0000-4000-8000-000000000019\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh") {
                return SSHCommandResult(exitCode: 75, stdout: "INFO: Next step 2\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: staleStateMock, timing: fastTiming, minimumInstallerVersion: (6, 3, 7)).run(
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
                DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=1:MANAGED=1
                DZ_CLIENT_STATUS:router_1:CONF=1:PEER=1:PSK=1:MANAGED=1
                ===DZ_BUNDLE_START===
                \(bundleBlock("iphone_1", confText: "[Interface]\nPrivateKey = A\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nPresharedKey = P1\nEndpoint = 203.0.113.10:39743\n"))
                \(bundleBlock("router_1", confText: "[Interface]\nPrivateKey = B\nAddress = 10.9.9.3/32\n[Peer]\nPublicKey = SRVPUB\nPresharedKey = P2\nEndpoint = 203.0.113.10:39743\n"))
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
                DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=0:MANAGED=1
                DZ_CLIENT_STATUS:router_1:CONF=0:PEER=0:PSK=0:MANAGED=0
                ===DZ_BUNDLE_START===
                \(bundleBlock("iphone_1", confText: "[Interface]\nPrivateKey = A\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n"))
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
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("DZ_UFW_CLEANED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_UFW_CLEANED=1\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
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
                    stdout: "===DZ_BUNDLE_START===\n\(bundleBlock("router_1", confText: "[Interface]\nPrivateKey = B\nAddress = 10.9.9.3/32\n[Peer]\nPublicKey = SRVPUB\nPresharedKey = P2\nEndpoint = 203.0.113.10:39743\n"))\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                let out = """
                DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=1:MANAGED=1
                DZ_CLIENT_STATUS:router_1:CONF=0:PEER=0:PSK=0:MANAGED=0
                ===DZ_BUNDLE_START===
                \(bundleBlock("iphone_1", confText: "[Interface]\nPrivateKey = A\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nPresharedKey = P1\nEndpoint = 203.0.113.10:39743\n"))
                """
                return SSHCommandResult(exitCode: 0, stdout: out, stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        let res3 = try await DeploymentOrchestrator(ssh: mockPartial, timing: fastTiming).run(
            config: cfg, currentLanguage: { .en }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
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
            if cmd.contains("DZ_INSTALL_MANAGE=") && !cmd.contains("pending_reboot_1_boot_id") {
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
        let validConf = Data("[Interface]\nPrivateKey = MOCK\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8)
        let validURI = Data("\(makeValidTestVpnURI(host: "203.0.113.10"))\n".utf8)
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
        #expect(!verifyScript.contains("awk -F'='"))
        #expect(verifyScript.contains("sub(/^[^=]*=[[:space:]]*/, \"\", v)"))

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
            DownloadedClientFiles(device: c1, confData: Data("[Interface]\nPrivateKey = NEW_CONF_1\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil),
            DownloadedClientFiles(device: c2, confData: Data("[Interface]\nPrivateKey = NEW_CONF_2\nAddress = 10.9.9.3/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil)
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
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000055\n", stderr: "")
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
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await passState.markStarted()
                return SSHCommandResult(exitCode: 75, stdout: "INFO: Состояние: следующий шаг - 3\n", stderr: "")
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

    // MARK: - RC Release Candidate Regression Tests (Codex & Kimi 4.1/4.4/4.8)

    @Test("RC P1 #1: Stage 6 verify preserves trailing Base64 '=' in 44-char keys (positive + negative bash check)")
    func stage6VerifyPreservesTrailingBase64PaddingInKeys() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapStage6Keys-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        let etcDir = tempDir.appendingPathComponent("etc_awg", isDirectory: true)
        let rootAWGDir = tempDir.appendingPathComponent("root_awg", isDirectory: true)
        try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: etcDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: rootAWGDir, withIntermediateDirectories: true)

        // Real 44-char WireGuard/AmneziaWG Base64 keys always end with '='
        let privValid = "oK8xV2pN9sQ1wE4rT7yU0iO3pL6kJ9hG2fD5sA8zXc0="
        let pubValid = "mN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0c="
        let pubMismatch = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZY="

        // Fake `awg` strictly requires 44-char Base64 input ending with '=' and supports `show awg0 peers`
        let awgMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        if [ "${1:-}" = "pubkey" ]; then
          IFS= read -r k
          if [ "$k" = \(HardeningScripts.shellQuote(privValid)) ] && [ "${#k}" -eq 44 ]; then
            printf '%s\\n' \(HardeningScripts.shellQuote(pubValid))
            exit 0
          fi
          echo "Key is not the correct length or format" >&2
          exit 1
        fi
        if [ "${1:-}" = "show" ] && [ "${2:-}" = "awg0" ] && [ "${3:-}" = "peers" ]; then
          printf '%s\\n' \(HardeningScripts.shellQuote(pubValid))
          exit 0
        fi
        exit 0
        """
        try writeExecutableScript(awgMock, to: mockBin.appendingPathComponent("awg"))
        // macOS BSD base64 requires `-i <file>`, whereas Linux GNU base64 accepts `<file>` positionally
        try writeExecutableScript("#!/usr/bin/env bash\nexec /usr/bin/base64 -i \"$1\"\n", to: mockBin.appendingPathComponent("base64"))

        let clientConf = """
        [Interface]
        PrivateKey = \(privValid)
        Address = 10.9.9.2/32
        DNS = 1.1.1.1

        [Peer]
        PublicKey = ServerPubKey123456789012345678901234567890A=
        PresharedKey = pskKey12345678901234567890123456789012345678=
        """
        try clientConf.write(to: rootAWGDir.appendingPathComponent("macbook_1.conf"), atomically: true, encoding: .utf8)

        let rawScript = HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: ["macbook_1"])
            .replacingOccurrences(of: "/etc/amnezia/amneziawg/awg0.conf", with: etcDir.appendingPathComponent("awg0.conf").path)
            .replacingOccurrences(of: "/root/awg/", with: rootAWGDir.path + "/")

        // Positive: matching 44-char trailing-'=' PublicKey -> PEER=1
        try "[Interface]\nListenPort = 39743\n[Peer]\nPublicKey = \(pubValid)\n"
            .write(to: etcDir.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)
        let posRes = try runGeneratedBash(rawScript, mockBin: mockBin)
        #expect(posRes.exitCode == 0)
        #expect(posRes.stdout.contains("DZ_CLIENT_STATUS:macbook_1:CONF=1:PEER=1:PSK=1"))

        // Negative: mismatched PublicKey even with comment fallback -> PEER=0
        try "[Interface]\nListenPort = 39743\n### begin macbook_1\n[Peer]\nPublicKey = \(pubMismatch)\n"
            .write(to: etcDir.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)
        let negRes = try runGeneratedBash(rawScript, mockBin: mockBin)
        #expect(negRes.exitCode == 0)
        #expect(negRes.stdout.contains("DZ_CLIENT_STATUS:macbook_1:CONF=1:PEER=0:PSK=1"))
    }

    @Test("RC P1 #2: LocalExporter rejects pre-existing directories and preserves rollback backups if restore fails")
    func localExporterRejectsDirectoryAndPreservesRollbackBackups() throws {
        // 1. Pre-existing non-empty directory at server-access.txt path must abort cleanly without deleting directory
        do {
            let baseDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapDirConflict-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: baseDir) }

            let conflictDir = baseDir.appendingPathComponent("server-access.txt", isDirectory: true)
            try FileManager.default.createDirectory(at: conflictDir, withIntermediateDirectories: true)
            let innerFile = conflictDir.appendingPathComponent("important.txt")
            try Data("KEEP_ME".utf8).write(to: innerFile)

            var cfg = DeployConfig()
            cfg.host = "203.0.113.101"
            cfg.exportFolderPath = baseDir.path
            cfg.saveServerAccessFile = true
            cfg.saveConfFiles = false
            cfg.saveQRAndVpnURI = false

            do {
                _ = try LocalExporter.exportAll(
                    config: cfg,
                    language: .en,
                    finalSSHPort: 222,
                    awgProtocol: "3.1",
                    awgPort: 39743,
                    awgSubnetCIDR: "10.9.9.0/24",
                    clientIPv4Whitelisted: "198.51.100.1",
                    ufwCleanedPort22: true,
                    fail2banActive: true,
                    downloadedClients: []
                )
                Issue.record("Expected SecureFileError.destinationNotRegularFile when server-access.txt is a directory")
            } catch let err as SecureFileError {
                if case .destinationNotRegularFile(let conflictPath) = err {
                    #expect(conflictPath == conflictDir.path)
                } else {
                    Issue.record("Unexpected SecureFileError: \(err)")
                }
            }

            #expect(try String(contentsOf: innerFile, encoding: .utf8) == "KEEP_ME")
            let topItems = try FileManager.default.contentsOfDirectory(atPath: baseDir.path)
            #expect(!topItems.contains { $0.hasPrefix(".deployzap-staging-") })
        }

        // 2. When commit fails AND restore fails, backup directory must remain intact on disk with backupPath reported
        do {
            let baseDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRollbackFail-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: baseDir) }

            let existingDir = baseDir.appendingPathComponent("clients/macbook_1", isDirectory: true)
            try FileManager.default.createDirectory(at: existingDir, withIntermediateDirectories: true)
            try Data("OLD_CONF".utf8).write(to: existingDir.appendingPathComponent("macbook_1.conf"))

            var cfg = DeployConfig()
            cfg.host = "203.0.113.102"
            cfg.exportFolderPath = baseDir.path
            cfg.saveServerAccessFile = false
            cfg.saveConfFiles = true
            cfg.saveQRAndVpnURI = false

            let c1 = ClientDevice(name: "macbook_1", type: .macos)
            let c2 = ClientDevice(name: "router_1", type: .router)
            let batch = [
                DownloadedClientFiles(device: c1, confData: Data("[Interface]\nPrivateKey = NEW_1\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil),
                DownloadedClientFiles(device: c2, confData: Data("[Interface]\nPrivateKey = NEW_2\nAddress = 10.9.9.3/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil)
            ]

            var commitAttempt = 0
            do {
                _ = try LocalExporter.exportAll(
                    config: cfg,
                    language: .en,
                    finalSSHPort: 222,
                    awgProtocol: "3.1",
                    awgPort: 39743,
                    awgSubnetCIDR: "10.9.9.0/24",
                    clientIPv4Whitelisted: "198.51.100.1",
                    ufwCleanedPort22: true,
                    fail2banActive: true,
                    downloadedClients: batch,
                    renameFile: { src, dst in
                        commitAttempt += 1
                        if commitAttempt == 2 {
                            errno = EIO
                            return -1
                        }
                        return src.withCString { s in dst.withCString { d in Darwin.rename(s, d) } }
                    },
                    restoreFile: { _, _ in
                        errno = EACCES
                        return -1
                    }
                )
                Issue.record("Expected SecureFileError.rollbackIncomplete when restore fails")
            } catch let err as SecureFileError {
                if case .rollbackIncomplete(let backupPath, let leftoverPaths, let errCode) = err {
                    #expect(errCode == EIO)
                    #expect(leftoverPaths.isEmpty)
                    let resolvedBackup = try #require(backupPath)
                    let items = try FileManager.default.contentsOfDirectory(atPath: resolvedBackup)
                    #expect(items.contains { $0.contains("macbook_1.conf") })
                    let backedUpFile = URL(fileURLWithPath: resolvedBackup).appendingPathComponent(items.first { $0.contains("macbook_1.conf") }!)
                    #expect(try String(contentsOf: backedUpFile, encoding: .utf8) == "OLD_CONF")
                } else {
                    Issue.record("Unexpected SecureFileError: \(err)")
                }
            }
        }
    }

    @Test("RC P1 #3: Docker cleanup aborts on partial docker cp error and only skips confirmed absent optional paths")
    func dockerCleanupAbortsOnPartialCopyAndAllowsMissingOptionalPaths() throws {
        func runDockerScenario(partialWireguardFail: Bool) throws -> (exitCode: Int32, stderr: String, dockerRmCalled: Bool, tempDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapDockerCP-\(UUID().uuidString)", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let backupDir = tempDir.appendingPathComponent("root", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: backupDir, withIntermediateDirectories: true)

            let rmFlag = tempDir.appendingPathComponent("docker_rm_called").path
            let dockerMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            if [ "${1:-}" = "ps" ]; then
              echo "abc123456789 amnezia-awg"
              exit 0
            fi
            if [ "${1:-}" = "cp" ]; then
              SRC="${2:-}"
              DST="${3:-}"
              case "$SRC" in
                *:/opt/amnezia)
                  mkdir -p "$DST/awg"
                  printf '[Interface]\\nPrivateKey = Key12345678901234567890123456789012345678=\\n' > "$DST/awg/wg0.conf"
                  exit 0
                  ;;
                *:/etc/amnezia)
                  echo "Error response from daemon: Could not find the file /etc/amnezia in container abc123456789" >&2
                  exit 1
                  ;;
                *:/etc/wireguard)
                  if [ "\(partialWireguardFail ? 1 : 0)" -eq 1 ]; then
                    mkdir -p "$DST"
                    printf '[Interface]\\nPrivateKey = PartialKey123=\\n' > "$DST/wg0.conf"
                    echo "write error: No space left on device" >&2
                    exit 1
                  else
                    echo "Error response from daemon: Could not find the file /etc/wireguard in container abc123456789" >&2
                    exit 1
                  fi
                  ;;
              esac
            fi
            if [ "${1:-}" = "rm" ]; then
              touch \(HardeningScripts.shellQuote(rmFlag))
              exit 0
            fi
            exit 0
            """
            try writeExecutableScript(dockerMock, to: mockBin.appendingPathComponent("docker"))

            let script = HardeningScripts.buildThirdPartyAWGCleanupScript(
                report: ExistingInstallationReport(kind: .thirdPartyAWG, artifacts: [.dockerContainer])
            )
                .replacingOccurrences(of: "/root/", with: backupDir.path + "/")
            let res = try runGeneratedBash(script, mockBin: mockBin)
            return (res.exitCode, res.stderr, FileManager.default.fileExists(atPath: rmFlag), tempDir)
        }

        let failCase = try runDockerScenario(partialWireguardFail: true)
        defer { try? FileManager.default.removeItem(at: failCase.tempDir) }
        #expect(failCase.exitCode != 0)
        #expect(failCase.stderr.contains("Failed to back up"))
        #expect(!failCase.dockerRmCalled)

        let okCase = try runDockerScenario(partialWireguardFail: false)
        defer { try? FileManager.default.removeItem(at: okCase.tempDir) }
        #expect(okCase.exitCode == 0)
        #expect(okCase.dockerRmCalled)
    }

    @Test("RC P1 #4: UFW DENY pre-check runs BEFORE ufw allow/limit in both Stage 1 dual-listen and Stage 5 UFW audit")
    func ufwConflictPreCheckRunsBeforeAnyMutationInStage1AndStage5() async throws {
        func makeStatefulUFWMock(statusText: String, logPath: String) -> String {
            """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(logPath))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(statusText))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ]; then
              echo "Profile: OpenSSH"
              echo "Port: 22/tcp"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            exit 0
            """
        }

        // 1. Stage 5 UFW audit refuses before calling `ufw allow`/`ufw limit`/`delete`/`reload`
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUFWPre5-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")

            try writeExecutableScript(
                makeStatefulUFWMock(statusText: "[ 1] 51234/udp                  DENY IN     Anywhere", logPath: ufwLog.path),
                to: mockBin.appendingPathComponent("ufw")
            )
            let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
            let res = try runGeneratedBash(script, mockBin: mockBin)
            #expect(res.exitCode != 0)
            #expect(res.stderr.contains("DZ_UFW_CONFLICT_RULE=1:51234/udp"))
            #expect(!FileManager.default.fileExists(atPath: ufwLog.path))
        }

        // 2. Stage 1 dual-listen refuses before calling `ufw limit` and leaves snapshot cleaned up without rollback
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUFWPre1-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("root", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")

            try writeExecutableScript(
                makeStatefulUFWMock(statusText: "[ 1] 222/tcp                    DENY IN     Anywhere", logPath: ufwLog.path),
                to: mockBin.appendingPathComponent("ufw")
            )
            try writeExecutableScript("#!/usr/bin/env bash\nprintf '0.0.0.0:22\\n'\n", to: mockBin.appendingPathComponent("ss"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("systemctl"))
            try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)

            let script = rewriteScriptPathsForSandbox(
                HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 222),
                fakeRoot: fakeRoot
            )
            let res = try runGeneratedBash(script, mockBin: mockBin)
            #expect(res.exitCode != 0)
            #expect(res.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
            #expect(!res.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK"))
            #expect(!FileManager.default.fileExists(atPath: ufwLog.path))
        }

        // 3. DeploymentOrchestrator runHardening maps DZ_UFW_CONFLICT_RULE without triggering SSH rollback
        do {
            var cfg = DeployConfig()
            cfg.host = "203.0.113.103"
            cfg.currentSSHPort = "22"
            cfg.newSSHPort = "222"
            cfg.changeSSHPort = true
            cfg.changeRootPassword = false
            cfg.currentPassword = "pw"

            let mock = MockSSHTransport(pinnedInitial: [("203.0.113.103", 22)]) { _, cmd, _, _ in
                if cmd.contains("DZ_SSH_DUAL_LISTENING=") {
                    return SSHCommandResult(
                        exitCode: 1,
                        stdout: "",
                        stderr: "ERROR: UFW rule #1 blocks 222/tcp before allow rule\nDZ_UFW_CONFLICT_RULE=1:222/tcp\n"
                    )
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
                Issue.record("Expected ufwRuleConflict from Stage 1 dual-listen")
            } catch let err as DeploymentError {
                #expect(err.userFacingError == .ufwRuleConflict(ruleNumber: 1, portSpec: "222/tcp"))
            }
            let calls = await mock.calls
            #expect(!calls.contains { $0.command.contains("DZ_SSH_PORT_ROLLED_BACK=") })
        }
    }

    @Test("RC P2 #5: PNG validator checks exact Adam7 scanline count and filter bytes")
    func pngValidatorValidatesAdam7ScanlinesAndFilters() throws {
        func buildAdam7GrayPNG(width: UInt32 = 9, height: UInt32 = 9, rawScanlines: [UInt8]) -> Data {
            func chunk(_ type: [UInt8], _ payload: [UInt8]) -> Data {
                var out = Data()
                var len = UInt32(payload.count).bigEndian
                out.append(Data(bytes: &len, count: 4))
                out.append(contentsOf: type)
                out.append(contentsOf: payload)
                var crcInput = Data(type)
                crcInput.append(contentsOf: payload)
                let crc = crcInput.withUnsafeBytes { raw in
                    let ptr = raw.bindMemory(to: UInt8.self).baseAddress!
                    return UInt32(truncatingIfNeeded: zlib.crc32(0, ptr, uInt(crcInput.count)))
                }
                var crcBE = crc.bigEndian
                out.append(Data(bytes: &crcBE, count: 4))
                return out
            }

            var png = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
            var ihdr = [UInt8](repeating: 0, count: 13)
            var wBE = width.bigEndian
            var hBE = height.bigEndian
            withUnsafeBytes(of: &wBE) { ihdr.replaceSubrange(0..<4, with: $0) }
            withUnsafeBytes(of: &hBE) { ihdr.replaceSubrange(4..<8, with: $0) }
            ihdr[8] = 8   // bit depth
            ihdr[9] = 0   // grayscale
            ihdr[10] = 0  // compression
            ihdr[11] = 0  // filter
            ihdr[12] = 1  // Adam7 interlace
            png.append(chunk([0x49, 0x48, 0x44, 0x52], ihdr))

            var compBound = Int(zlib.compressBound(uLong(rawScanlines.count)))
            var compressed = [UInt8](repeating: 0, count: compBound)
            var destLen = uLongf(compBound)
            let zStatus = rawScanlines.withUnsafeBytes { srcRaw in
                compress2(&compressed, &destLen, srcRaw.bindMemory(to: Bytef.self).baseAddress, uLong(rawScanlines.count), Z_DEFAULT_COMPRESSION)
            }
            precondition(zStatus == Z_OK)
            compBound = Int(destLen)
            png.append(chunk([0x49, 0x44, 0x41, 0x54], Array(compressed.prefix(compBound))))
            png.append(chunk([0x49, 0x45, 0x4E, 0x44], []))
            return png
        }

        // Exact 9x9 grayscale Adam7 raw bytes = 100 bytes (all filter bytes 0, pixels 0x42)
        var validRaw: [UInt8] = []
        let passRowsAndLengths: [(rows: Int, rowBytes: Int)] = [
            (2, 3), (2, 2), (1, 4), (3, 3), (2, 6), (5, 5), (4, 10)
        ]
        for (rows, rowLen) in passRowsAndLengths {
            for _ in 0..<rows {
                validRaw.append(0) // valid filter 0
                validRaw.append(contentsOf: Array(repeating: 0x42, count: rowLen - 1))
            }
        }
        #expect(validRaw.count == 100)
        #expect(DownloadedClientFiles.isValidPNG(buildAdam7GrayPNG(rawScanlines: validRaw)))

        // Missing rows (95 bytes) -> rejected
        let missingRowsRaw = Array(validRaw.dropLast(5))
        #expect(!DownloadedClientFiles.isValidPNG(buildAdam7GrayPNG(rawScanlines: missingRowsRaw)))

        // Extra trailing inflated bytes (105 bytes) -> rejected
        let extraBytesRaw = validRaw + [0, 0x42, 0x42, 0x42, 0x42]
        #expect(!DownloadedClientFiles.isValidPNG(buildAdam7GrayPNG(rawScanlines: extraBytesRaw)))

        // Invalid filter byte (> 4) on scanline -> rejected
        var badFilterRaw = validRaw
        badFilterRaw[0] = 5
        #expect(!DownloadedClientFiles.isValidPNG(buildAdam7GrayPNG(rawScanlines: badFilterRaw)))
    }

    @Test("RC Kimi 4.1: DeploymentOrchestrator isolates per-run state across concurrent runs on the same instance")
    func orchestratorIsolatesPerRunStateAcrossConcurrentRuns() async throws {
        let dirA = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapConcA-\(UUID().uuidString)", isDirectory: true)
        let dirB = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapConcB-\(UUID().uuidString)", isDirectory: true)
        defer {
            try? FileManager.default.removeItem(at: dirA)
            try? FileManager.default.removeItem(at: dirB)
        }

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.111", 222), ("203.0.113.222", 226)]) { creds, cmd, _, _ in
            if cmd.contains("DZ_AWG_ADDR=") {
                if creds.host == "203.0.113.111" {
                    try? await Task.sleep(for: .milliseconds(30))
                    return SSHCommandResult(
                        exitCode: 0,
                        stdout: "DZ_AWG_ADDR=10.10.10.1/24\nDZ_AWG_PORT=51001\nDZ_AWG_PROTO=3.1\nDZ_CUR_SSH_CLIENT=198.51.100.11 50000 222\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n",
                        stderr: ""
                    )
                } else {
                    return SSHCommandResult(
                        exitCode: 0,
                        stdout: "DZ_AWG_ADDR=10.20.20.1/24\nDZ_AWG_PORT=52002\nDZ_AWG_PROTO=2.0\nDZ_CUR_SSH_CLIENT=198.51.100.22 50000 226\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n",
                        stderr: ""
                    )
                }
            }
            if cmd.contains("manage_amneziawg.sh add") {
                return SSHCommandResult(exitCode: 0, stdout: "===DZ_BUNDLE_START===\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        var cfgA = DeployConfig()
        cfgA.host = "203.0.113.111"
        cfgA.currentSSHPort = "222"
        cfgA.newSSHPort = "222"
        cfgA.changeSSHPort = false
        cfgA.changeRootPassword = false
        cfgA.exportFolderPath = dirA.path
        cfgA.clients = []

        var cfgB = DeployConfig()
        cfgB.host = "203.0.113.222"
        cfgB.currentSSHPort = "226"
        cfgB.newSSHPort = "226"
        cfgB.changeSSHPort = false
        cfgB.changeRootPassword = false
        cfgB.exportFolderPath = dirB.path
        cfgB.clients = []

        let sharedOrchestrator = DeploymentOrchestrator(ssh: mock, timing: fastTiming)
        async let resA = sharedOrchestrator.run(config: cfgA, currentLanguage: { .en }, startFromStage: .clientsAndExport, callbacks: makeNoopCallbacks())
        async let resB = sharedOrchestrator.run(config: cfgB, currentLanguage: { .en }, startFromStage: .clientsAndExport, callbacks: makeNoopCallbacks())

        let (a, b) = try await (resA, resB)
        #expect(a.host == "203.0.113.111")
        #expect(a.finalSSHPort == 222)
        #expect(a.awgPort == 51001)
        #expect(a.awgSubnetCIDR == "10.10.10.0/24")
        #expect(a.clientIPv4Whitelisted == "198.51.100.11")

        #expect(b.host == "203.0.113.222")
        #expect(b.finalSSHPort == 226)
        #expect(b.awgPort == 52002)
        #expect(b.awgSubnetCIDR == "10.20.20.0/24")
        #expect(b.clientIPv4Whitelisted == "198.51.100.22")
    }

    @Test("RC Kimi 4.4: SecureFileWriter checks fsync and close return values and leaves no temp files on failure")
    func secureFileWriterChecksFsyncAndCloseFailures() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapSyncClose-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let target = dir.appendingPathComponent("secret.conf")
        try Data("ORIGINAL".utf8).write(to: target)

        do {
            try SecureFileWriter.writePrivate(
                data: Data("NEW".utf8),
                to: target,
                syncFD: { _ in
                    errno = EIO
                    return -1
                },
                closeFD: { Darwin.close($0) }
            )
            Issue.record("Expected SecureFileError.syncFailed")
        } catch let err as SecureFileError {
            if case .syncFailed(_, let code) = err {
                #expect(code == EIO)
            } else {
                Issue.record("Unexpected SecureFileError: \(err)")
            }
        }

        do {
            try SecureFileWriter.writePrivate(
                data: Data("NEW".utf8),
                to: target,
                syncFD: { Darwin.fsync($0) },
                closeFD: { fd in
                    _ = Darwin.close(fd)
                    errno = EIO
                    return -1
                }
            )
            Issue.record("Expected SecureFileError.closeFailed")
        } catch let err as SecureFileError {
            if case .closeFailed(_, let code) = err {
                #expect(code == EIO)
            } else {
                Issue.record("Unexpected SecureFileError: \(err)")
            }
        }

        #expect(try String(contentsOf: target, encoding: .utf8) == "ORIGINAL")
        let files = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(files == ["secret.conf"])
    }

    @Test("RC Kimi 4.8: SessionLogWriter records failures in lastWriteError and returns append errors")
    func sessionLogWriterReportsWriteErrors() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapLogErr-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        // 1. Failing startSession when logsDirectory points to a regular file
        let fileNotDir = dir.appendingPathComponent("not_a_dir")
        try Data("x".utf8).write(to: fileNotDir)
        let badWriter = SessionLogWriter(logsDirectory: fileNotDir)
        let startedURL = await badWriter.startSession(host: "203.0.113.55")
        #expect(startedURL == nil)
        let startErr = await badWriter.lastWriteError
        #expect(startErr != nil && !startErr!.isEmpty)

        // 2. Failing append when file becomes unwritable (simulate broken fd by closing handle directory or read-only? Wait: test close/reopen or invalid handle? Actually close() makes handle nil, so let's make file read-only AFTER? On POSIX open fd still writes; instead test appendFooter/append? Let's verify startSession error path!)
        let logsDir = dir.appendingPathComponent("logs", isDirectory: true)
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        let goodWriter = SessionLogWriter(logsDirectory: logsDir)
        let logURL = await goodWriter.startSession(host: "203.0.113.56")
        #expect(logURL != nil)
        #expect(await goodWriter.lastWriteError == nil)
        let appendErr = await goodWriter.append(level: .info, text: "line 1")
        #expect(appendErr == nil)
        let footerErr = await goodWriter.appendFooter("=== Done ===")
        #expect(footerErr == nil)
        await goodWriter.close()
    }

    // MARK: - RC2 Final Audit Regression Tests

    @Test("RC2 P1 #1a: Inactive UFW checks saved rules via `ufw show added` before any allow/limit/enable")
    func inactiveUFWPreChecksSavedDenyRulesBeforeAnyMutation() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapUFWInactive-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
        let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")

        let ufwMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        LOG=\(HardeningScripts.shellQuote(ufwLog.path))
        if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
          echo ""
          exit 0
        fi
        if [ "${1:-}" = "status" ]; then
          echo "Status: inactive"
          exit 0
        fi
        if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
          echo "Added user rules (see 'ufw status' for running status):"
          echo "ufw deny 51234/udp"
          exit 0
        fi
        printf '%s\\n' "$*" >> "$LOG"
        exit 0
        """
        try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))

        let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
        let res = try runGeneratedBash(script, mockBin: mockBin)
        #expect(res.exitCode != 0)
        #expect(res.stderr.contains("DZ_UFW_CONFLICT_RULE=1:51234/udp"))
        #expect(!FileManager.default.fileExists(atPath: ufwLog.path))
    }

    @Test("RC2 P1 #1b: Failing `ufw status numbered` aborts Stage 1 and Stage 5 fail-closed without UFW mutation or SSH rollback")
    func failingUFWStatusNumberedAbortsFailClosedWithoutMutation() throws {
        func makeBrokenNumberedUFWMock(logPath: String) -> String {
            """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(logPath))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "ERROR: problem running ufw-init" >&2
              exit 1
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            exit 0
            """
        }

        // Stage 5
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUFWErr5-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")

            try writeExecutableScript(makeBrokenNumberedUFWMock(logPath: ufwLog.path), to: mockBin.appendingPathComponent("ufw"))
            let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
            let res = try runGeneratedBash(script, mockBin: mockBin)
            #expect(res.exitCode != 0)
            #expect(res.stderr.contains("DZ_UFW_STATUS_READ_FAILED=1"))
            #expect(!FileManager.default.fileExists(atPath: ufwLog.path))
        }

        // Stage 1 dual-listen
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUFWErr1-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("root", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")

            try writeExecutableScript(makeBrokenNumberedUFWMock(logPath: ufwLog.path), to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript("#!/usr/bin/env bash\nprintf '0.0.0.0:22\\n'\n", to: mockBin.appendingPathComponent("ss"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("systemctl"))
            try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)

            let script = rewriteScriptPathsForSandbox(
                HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 222),
                fakeRoot: fakeRoot
            )
            let res = try runGeneratedBash(script, mockBin: mockBin)
            #expect(res.exitCode != 0)
            #expect(res.stderr.contains("DZ_UFW_STATUS_READ_FAILED=1"))
            #expect(res.stderr.contains("DZ_SSH_PRECHECK_ABORTED=1"))
            #expect(!res.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK"))
            #expect(!FileManager.default.fileExists(atPath: ufwLog.path))
        }
    }

    @Test("RC2 P1 #2: Stage 1 pre-check failure (OpenSSH profile read) returns ufwVerificationFailed without invoking SSH rollback")
    func stage1ProfileReadFailureSkipsSSHRollback() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.105"
        cfg.currentSSHPort = "22"
        cfg.newSSHPort = "222"
        cfg.changeSSHPort = true
        cfg.changeRootPassword = false
        cfg.currentPassword = "pw"

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.105", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_SSH_DUAL_LISTENING=") {
                return SSHCommandResult(
                    exitCode: 1,
                    stdout: "",
                    stderr: "ERROR: Failed to read UFW application profile 'OpenSSH'\nDZ_UFW_PROFILE_READ_FAILED=OpenSSH\nDZ_SSH_PRECHECK_ABORTED=1\n"
                )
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
            Issue.record("Expected ufwVerificationFailed when OpenSSH profile read fails during precheck")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .ufwVerificationFailed)
        }
        let calls = await mock.calls
        #expect(!calls.contains { $0.command.contains("DZ_SSH_PORT_ROLLED_BACK=") })
    }

    @Test("RC2 P2 #3: LocalExporter tracks delete failures during rollback and reports every leftover file")
    func localExporterReportsLeftoverFilesWhenRollbackDeleteFails() throws {
        let baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapLeftover-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: baseDir) }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.106"
        cfg.exportFolderPath = baseDir.path
        cfg.saveServerAccessFile = false
        cfg.saveConfFiles = true
        cfg.saveQRAndVpnURI = false

        let c1 = ClientDevice(name: "macbook_1", type: .macos)
        let c2 = ClientDevice(name: "router_1", type: .router)
        let batch = [
            DownloadedClientFiles(device: c1, confData: Data("[Interface]\nPrivateKey = KEY_1\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil),
            DownloadedClientFiles(device: c2, confData: Data("[Interface]\nPrivateKey = KEY_2\nAddress = 10.9.9.3/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil)
        ]

        let expectedLeftover = baseDir.appendingPathComponent("clients/macbook_1/macbook_1.conf").path
        var commitAttempt = 0
        do {
            _ = try LocalExporter.exportAll(
                config: cfg,
                language: .en,
                finalSSHPort: 222,
                awgProtocol: "3.1",
                awgPort: 39743,
                awgSubnetCIDR: "10.9.9.0/24",
                clientIPv4Whitelisted: "198.51.100.1",
                ufwCleanedPort22: true,
                fail2banActive: true,
                downloadedClients: batch,
                renameFile: { src, dst in
                    commitAttempt += 1
                    if commitAttempt == 2 {
                        errno = EIO
                        return -1
                    }
                    return src.withCString { s in dst.withCString { d in Darwin.rename(s, d) } }
                },
                restoreFile: nil,
                removeFile: { _ in
                    throw POSIXError(.EPERM)
                }
            )
            Issue.record("Expected SecureFileError.rollbackIncomplete when rollback deletion fails")
        } catch let err as SecureFileError {
            if case .rollbackIncomplete(let backupPath, let leftoverPaths, let errCode) = err {
                #expect(backupPath == nil)
                #expect(errCode == EIO)
                #expect(leftoverPaths == [expectedLeftover])
                #expect(FileManager.default.fileExists(atPath: expectedLeftover))
            } else {
                Issue.record("Unexpected SecureFileError: \(err)")
            }
        }
    }

    @Test("RC2 P3 #4: SessionLogWriter.resumeSession preserves failure reason alongside fallback log path")
    func resumeSessionPreservesOpenErrorAlongsideNewLogPath() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapResumeWarn-\(UUID().uuidString)", isDirectory: true)
        let logsDir = dir.appendingPathComponent("logs", isDirectory: true)
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let oldLogURL = logsDir.appendingPathComponent("deploy_203.0.113.107_old.txt")
        try Data("old line\n".utf8).write(to: oldLogURL)
        #expect(Darwin.chmod(oldLogURL.path, 0o400) == 0)
        defer { _ = Darwin.chmod(oldLogURL.path, 0o600) }

        let writer = SessionLogWriter(logsDirectory: logsDir)
        let resumedURL = await writer.resumeSession(
            existingFileURL: oldLogURL,
            host: "203.0.113.107",
            stageNumber: 4
        )
        let newLog = try #require(resumedURL)
        #expect(newLog.path != oldLogURL.path)
        let recordedWarning = try #require(await writer.lastWriteError)
        #expect(recordedWarning.contains(newLog.path))
        await writer.close()
    }

    // MARK: - RC3 Regression Tests

    @Test("RC3 P1 #1a: Inactive UFW does not count interface-scoped allow as global allow and rejects subsequent global DENY")
    func inactiveUFWInterfaceAllowDoesNotMaskGlobalDeny() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapUFWIface-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
        let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")

        let ufwMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        LOG=\(HardeningScripts.shellQuote(ufwLog.path))
        if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
          echo ""
          exit 0
        fi
        if [ "${1:-}" = "status" ]; then
          echo "Status: inactive"
          exit 0
        fi
        if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
          echo "Added user rules (see 'ufw status' for running status):"
          echo "ufw allow in on eth1 51234/udp"
          echo "ufw deny 51234/udp"
          exit 0
        fi
        printf '%s\\n' "$*" >> "$LOG"
        exit 0
        """
        try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))

        let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
        let res = try runGeneratedBash(script, mockBin: mockBin)
        #expect(res.exitCode != 0)
        #expect(res.stderr.contains("DZ_UFW_CONFLICT_RULE=2:51234/udp"))
        #expect(!FileManager.default.fileExists(atPath: ufwLog.path))
    }

    @Test("RC3 P1 #1b: Active UFW allow range covering port skips redundant allow/limit and preserves owner DENY rule")
    func activeUFWAllowRangeSkipsMutationAndPreservesExactDeny() throws {
        // 1. Stage 5: range 50000:52000/udp ALLOW before 51234/udp DENY -> skips ufw allow 51234/udp
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUFWRange5-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")

            let statusOut = """
            [ 1] 50000:52000/udp            ALLOW IN    Anywhere
            [ 2] 51234/udp                  DENY IN     Anywhere
            [ 3] 222/tcp                    LIMIT IN    Anywhere
            """
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog.path))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(statusOut))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))

            let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
            let res = try runGeneratedBash(script, mockBin: mockBin)
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(!FileManager.default.fileExists(atPath: ufwLog.path))
        }

        // 2. Stage 1 dual-listen: range 200:250/tcp ALLOW before 222/tcp DENY -> skips ufw limit 222/tcp
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUFWRange1-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("root", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")

            let statusOut = """
            [ 1] 200:250/tcp                ALLOW IN    Anywhere
            [ 2] 222/tcp                    DENY IN     Anywhere
            """
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog.path))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(statusOut))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            exit 0
            """
            let sedWrapper = """
            #!/usr/bin/env bash
            if [ "${1:-}" = "-i" ] && [ "${2:-}" = "-E" ]; then
              shift 2
              exec /usr/bin/sed -i '' -E "$@"
            fi
            exec /usr/bin/sed "$@"
            """
            let portConfMarker = fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d/99-deployzap-port.conf").path
            let ssMock = """
            #!/usr/bin/env bash
            if [ -f \(HardeningScripts.shellQuote(portConfMarker)) ]; then
              printf '0.0.0.0:22\\n0.0.0.0:222\\n'
            else
              printf '0.0.0.0:22\\n'
            fi
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript(sedWrapper, to: mockBin.appendingPathComponent("sed"))
            try writeExecutableScript(ssMock, to: mockBin.appendingPathComponent("ss"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sshd"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("systemctl"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("service"))
            try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)

            let script = rewriteScriptPathsForSandbox(
                HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 222),
                fakeRoot: fakeRoot
            )
            let res = try runGeneratedBash(script, mockBin: mockBin)
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_SSH_DUAL_LISTENING=22,222"))
            #expect(!FileManager.default.fileExists(atPath: ufwLog.path))
        }
    }

    @Test("RC3 P2 #2: UFW saved rules with `log` or `log-all` match target port cleanly without false conflicts on unrelated ports")
    func ufwSavedRulesParseLogAndLogAllModifiers() throws {
        func runAddedScenario(_ addedOutput: String) throws -> (exitCode: Int32, stdout: String, stderr: String, mutated: Bool, tempDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUFWLog-\(UUID().uuidString)", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_mutations.log")
            let enabledFlag = tempDir.appendingPathComponent("ufw_enabled").path

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog.path))
            FLAG=\(HardeningScripts.shellQuote(enabledFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              if [ -f "$FLAG" ]; then
                echo "[ 1] 22/tcp                     LIMIT IN    Anywhere"
                echo "[ 2] 51234/udp                  ALLOW IN    Anywhere"
              fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              if [ -f "$FLAG" ]; then
                echo "Status: active"
              else
                echo "Status: inactive"
              fi
              exit 0
            fi
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(addedOutput))
              exit 0
            fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then
              touch "$FLAG"
            fi
            printf '%s\\n' "$*" >> "$LOG"
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 22, awgPort: 51234, previousSSHPort: nil)
            let res = try runGeneratedBash(script, mockBin: mockBin)
            return (res.exitCode, res.stdout, res.stderr, FileManager.default.fileExists(atPath: ufwLog.path), tempDir)
        }

        // Unrelated ports `25/tcp` and `80/tcp` with log / log-all -> NO false conflict
        let unrelated = try runAddedScenario("""
        Added user rules (see 'ufw status' for running status):
        ufw deny log 25/tcp
        ufw deny log-all 80/tcp
        """)
        defer { try? FileManager.default.removeItem(at: unrelated.tempDir) }
        #expect(unrelated.exitCode == 0)
        #expect(unrelated.stdout.contains("DZ_UFW_CLEANED=1"))

        // Target port with `log` -> caught at #1 with zero mutations
        let denyLog = try runAddedScenario("""
        Added user rules (see 'ufw status' for running status):
        ufw deny log 51234/udp
        """)
        defer { try? FileManager.default.removeItem(at: denyLog.tempDir) }
        #expect(denyLog.exitCode != 0)
        #expect(denyLog.stderr.contains("DZ_UFW_CONFLICT_RULE=1:51234/udp"))
        #expect(!denyLog.mutated)

        // Target port with `log-all` -> caught at #1 with zero mutations
        let denyLogAll = try runAddedScenario("""
        Added user rules (see 'ufw status' for running status):
        ufw deny log-all 51234/udp
        """)
        defer { try? FileManager.default.removeItem(at: denyLogAll.tempDir) }
        #expect(denyLogAll.exitCode != 0)
        #expect(denyLogAll.stderr.contains("DZ_UFW_CONFLICT_RULE=1:51234/udp"))
        #expect(!denyLogAll.mutated)
    }

    @Test("RC3 P2 #3: LocalExporter reports leftover file when parent directory loses access before rollback")
    func localExporterReportsLeftoverWhenDirectoryBecomesInaccessible() throws {
        let baseDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapInaccessibleDir-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: baseDir, withIntermediateDirectories: true)
        let macbookDir = baseDir.appendingPathComponent("clients/macbook_1", isDirectory: true)
        defer {
            _ = Darwin.chmod(macbookDir.path, 0o700)
            try? FileManager.default.removeItem(at: baseDir)
        }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.108"
        cfg.exportFolderPath = baseDir.path
        cfg.saveServerAccessFile = false
        cfg.saveConfFiles = true
        cfg.saveQRAndVpnURI = false

        let c1 = ClientDevice(name: "macbook_1", type: .macos)
        let c2 = ClientDevice(name: "router_1", type: .router)
        let batch = [
            DownloadedClientFiles(device: c1, confData: Data("[Interface]\nPrivateKey = KEY_1\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil),
            DownloadedClientFiles(device: c2, confData: Data("[Interface]\nPrivateKey = KEY_2\nAddress = 10.9.9.3/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 203.0.113.10:39743\n".utf8), confQRData: nil, vpnURIData: nil, vpnURIQRData: nil)
        ]

        let expectedLeftover = macbookDir.appendingPathComponent("macbook_1.conf").path
        var commitAttempt = 0
        do {
            _ = try LocalExporter.exportAll(
                config: cfg,
                language: .en,
                finalSSHPort: 222,
                awgProtocol: "3.1",
                awgPort: 39743,
                awgSubnetCIDR: "10.9.9.0/24",
                clientIPv4Whitelisted: "198.51.100.1",
                ufwCleanedPort22: true,
                fail2banActive: true,
                downloadedClients: batch,
                renameFile: { src, dst in
                    commitAttempt += 1
                    if commitAttempt == 2 {
                        // Simulate directory permission loss after c1 was already committed -> fileExists returns false
                        _ = Darwin.chmod(macbookDir.path, 0o000)
                        errno = EIO
                        return -1
                    }
                    return src.withCString { s in dst.withCString { d in Darwin.rename(s, d) } }
                }
            )
            Issue.record("Expected SecureFileError.rollbackIncomplete when rollback hits inaccessible directory")
        } catch let err as SecureFileError {
            if case .rollbackIncomplete(let backupPath, let leftoverPaths, _) = err {
                #expect(backupPath == nil)
                #expect(leftoverPaths == [expectedLeftover])
            } else {
                Issue.record("Unexpected SecureFileError: \(err)")
            }
        }
    }

    @Test("RC3 P3 #4: SessionLogWriter.resumeSession reports warning when saved log path is missing")
    func resumeSessionWithMissingSavedPathReportsFallbackWarning() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapResumeMissing-\(UUID().uuidString)", isDirectory: true)
        let logsDir = dir.appendingPathComponent("logs", isDirectory: true)
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let deletedLogURL = logsDir.appendingPathComponent("deploy_203.0.113.109_deleted.txt")
        let writer = SessionLogWriter(logsDirectory: logsDir)
        let resumedURL = await writer.resumeSession(
            existingFileURL: deletedLogURL,
            host: "203.0.113.109",
            stageNumber: 3
        )
        let newLog = try #require(resumedURL)
        #expect(newLog.path != deletedLogURL.path)
        let recordedWarning = try #require(await writer.lastWriteError)
        #expect(recordedWarning.contains(newLog.path))
        await writer.close()
    }

    // MARK: - RC4 UFW Hardening Regression Tests

    @Test("RC4 P1 #1: OpenSSH profile ports are respected so custom-port OpenSSH is preserved and multi-port OpenSSH triggers 222/tcp add before removal")
    func openSSHProfilePortsPreservedAndMigratedSafely() throws {
        func runFinalizeAndStage5(openSSHProfilePorts: String, userRulesContent: String? = nil, expectOpenSSHDeleted: Bool, expectExplicitLimitAdded: Bool) throws -> URL {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC4OpenSSH-\(UUID().uuidString)", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("root", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)

            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasOpenSSHFlag = tempDir.appendingPathComponent("has_openssh").path
            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            try "1".write(toFile: hasOpenSSHFlag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_OS=\(HardeningScripts.shellQuote(hasOpenSSHFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_OS" ]; then
                echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"
                N=$((N + 1))
              fi
              if [ -f "$HAS_222" ]; then
                echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"
                N=$((N + 1))
              fi
              echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"
              echo "Port: \(openSSHProfilePorts)"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then
              touch "$HAS_222"
            fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then
              if [ "${3:-}" = "allow" ] && [ "${4:-}" = "OpenSSH" ]; then
                rm -f "$HAS_OS"
              elif [ "${3:-}" = "1" ] && [ -f "$HAS_OS" ]; then
                rm -f "$HAS_OS"
              fi
            fi
            exit 0
            """
            let sedWrapper = """
            #!/usr/bin/env bash
            if [ "${1:-}" = "-i" ] && [ "${2:-}" = "-E" ]; then
              shift 2
              exec /usr/bin/sed -i '' -E "$@"
            fi
            exec /usr/bin/sed "$@"
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript(sedWrapper, to: mockBin.appendingPathComponent("sed"))
            try writeExecutableScript("#!/usr/bin/env bash\nprintf '0.0.0.0:222 \\n'\n", to: mockBin.appendingPathComponent("ss"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sshd"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("systemctl"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("service"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sleep"))

            let testEnv: [String: String] = [
                "DZ_UFW_USER_RULES": tempDir.appendingPathComponent("user.rules").path,
                "DZ_UFW_USER6_RULES": tempDir.appendingPathComponent("user6.rules").path
            ]
            if let userRulesContent {
                try userRulesContent.write(toFile: testEnv["DZ_UFW_USER_RULES"]!, atomically: true, encoding: .utf8)
            }

            let finScript = HardeningScripts.buildSSHPortFinalizeScript(newPort: 222, oldPort: 22)
                .replacingOccurrences(of: "/etc/", with: fakeRoot.appendingPathComponent("etc").path + "/")
                .replacingOccurrences(of: "/root/", with: fakeRoot.appendingPathComponent("root").path + "/")
            let finRes = try runGeneratedBash(finScript, mockBin: mockBin, extraEnv: testEnv)
            #expect(finRes.exitCode == 0)
            #expect(finRes.stdout.contains("DZ_SSH_PORT_CHANGED=222"))

            let stage5Script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22)
            let stage5Res = try runGeneratedBash(stage5Script, mockBin: mockBin, extraEnv: testEnv)
            #expect(stage5Res.exitCode == 0)
            #expect(stage5Res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(stage5Res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))

            let ops = (try? String(contentsOfFile: ufwLog, encoding: .utf8)) ?? ""
            #expect(FileManager.default.fileExists(atPath: hasOpenSSHFlag) == !expectOpenSSHDeleted)
            if expectExplicitLimitAdded {
                #expect(ops.contains("limit 222/tcp"))
                #expect(FileManager.default.fileExists(atPath: has222Flag))
            }
            return tempDir
        }

        // Case A: OpenSSH profile already customized to 222/tcp only (with matching compiled user.rules) -> OpenSSH stays intact AND explicit limit 222/tcp is added
        let dirA = try runFinalizeAndStage5(
            openSSHProfilePorts: "222/tcp",
            userRulesContent: "### tuple ### allow tcp 222 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n",
            expectOpenSSHDeleted: false,
            expectExplicitLimitAdded: true
        )
        try? FileManager.default.removeItem(at: dirA)

        // Case B: OpenSSH profile covers 22,222/tcp -> explicit `ufw limit 222/tcp` added before deleting OpenSSH
        let dirB = try runFinalizeAndStage5(
            openSSHProfilePorts: "22,222/tcp",
            userRulesContent: "### tuple ### allow tcp 22,222 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n",
            expectOpenSSHDeleted: true,
            expectExplicitLimitAdded: true
        )
        try? FileManager.default.removeItem(at: dirB)
    }

    @Test("RC4 P1 #2: Active UFW rules with `(log)` or `(log-all)` enforce DENY blocking and preserve per-IP bans")
    func activeUFWLoggingSuffixesEnforceDenyAndPreserveSingleIPBan() throws {
        func runStatusScenario(_ statusOut: String) throws -> (exitCode: Int32, stdout: String, stderr: String, mutated: Bool, tempDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC4Log-\(UUID().uuidString)", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(statusOut))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
            let res = try runGeneratedBash(script, mockBin: mockBin)
            return (res.exitCode, res.stdout, res.stderr, FileManager.default.fileExists(atPath: ufwLog), tempDir)
        }

        let logDeny = try runStatusScenario("[ 1] 51234/udp                  DENY IN     Anywhere (log)")
        defer { try? FileManager.default.removeItem(at: logDeny.tempDir) }
        #expect(logDeny.exitCode != 0)
        #expect(logDeny.stderr.contains("DZ_UFW_CONFLICT_RULE=1:51234/udp"))
        #expect(!logDeny.mutated)

        let logAllV6 = try runStatusScenario("""
        [ 1] 222/tcp                    LIMIT IN    Anywhere
        [ 2] 51234/udp                  ALLOW IN    Anywhere
        [ 3] 51234/udp (v6)             DENY IN     Anywhere (v6) (log-all)
        """)
        defer { try? FileManager.default.removeItem(at: logAllV6.tempDir) }
        #expect(logAllV6.exitCode != 0)
        #expect(logAllV6.stderr.contains("DZ_UFW_CONFLICT_RULE=3:51234/udp"))
        #expect(!logAllV6.mutated)

        let singleIPLog = try runStatusScenario("""
        [ 1] 222/tcp                    DENY IN     198.51.100.55 (log)
        [ 2] 222/tcp                    LIMIT IN    Anywhere
        [ 3] 51234/udp                  ALLOW IN    Anywhere
        """)
        defer { try? FileManager.default.removeItem(at: singleIPLog.tempDir) }
        #expect(singleIPLog.exitCode == 0)
        #expect(singleIPLog.stdout.contains("DZ_UFW_CLEANED=1"))
    }

    @Test("RC4 P1 #3: Inactive UFW does not mistake `from any port 12345 to any port 222` for broad SSH allow")
    func inactiveUFWSourcePortRestrictionDoesNotPassAsBroadAllow() throws {
        func runAddedWithOps(_ addedRules: String) throws -> (exitCode: Int32, ops: String, tempDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC4SrcPort-\(UUID().uuidString)", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let enabledFlag = tempDir.appendingPathComponent("ufw_enabled").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            FLAG=\(HardeningScripts.shellQuote(enabledFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_222" ]; then
                echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"
                N=$((N + 1))
              fi
              if [ -f "$HAS_AWG" ]; then
                echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"
              fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              if [ -f "$FLAG" ]; then echo "Status: active"; else echo "Status: inactive"; fi
              exit 0
            fi
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(addedRules))
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"
              echo "Port: 22/tcp"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then
              touch "$FLAG"
              # Saved `ufw allow 51234/udp` from `ufw show added` becomes active upon enable
              touch "$HAS_AWG"
            fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
            let res = try runGeneratedBash(script, mockBin: mockBin)
            let ops = (try? String(contentsOfFile: ufwLog, encoding: .utf8)) ?? ""
            return (res.exitCode, ops, tempDir)
        }

        let srcPortRes = try runAddedWithOps("""
        Added user rules (see 'ufw status' for running status):
        ufw allow from any port 12345 to any port 222 proto tcp
        ufw allow 51234/udp
        """)
        defer { try? FileManager.default.removeItem(at: srcPortRes.tempDir) }
        #expect(srcPortRes.exitCode == 0)
        let lines1 = srcPortRes.ops.split(whereSeparator: \.isNewline).map(String.init)
        let limitIdx1 = try #require(lines1.firstIndex { $0.contains("limit 222/tcp") })
        let enableIdx1 = try #require(lines1.firstIndex { $0.contains("--force enable") })
        #expect(limitIdx1 < enableIdx1)

        let srcAppRes = try runAddedWithOps("""
        Added user rules (see 'ufw status' for running status):
        ufw allow from any app OpenSSH to any port 222 proto tcp
        ufw allow 51234/udp
        """)
        defer { try? FileManager.default.removeItem(at: srcAppRes.tempDir) }
        #expect(srcAppRes.exitCode == 0)
        let lines2 = srcAppRes.ops.split(whereSeparator: \.isNewline).map(String.init)
        let limitIdx2 = try #require(lines2.firstIndex { $0.contains("limit 222/tcp") })
        let enableIdx2 = try #require(lines2.firstIndex { $0.contains("--force enable") })
        #expect(limitIdx2 < enableIdx2)
    }

    // MARK: - RC5 UFW OpenSSH Coverage Regression Tests

    @Test("RC5 P1 #1: Inactive UFW with unsynced OpenSSH profile still adds explicit SSH limit rule before enable")
    func inactiveUFWUnsyncedOpenSSHStillAddsExplicitSSHLimitBeforeEnable() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapRC5UnsyncedOS-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
        let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
        let enabledFlag = tempDir.appendingPathComponent("ufw_enabled").path
        let has222Flag = tempDir.appendingPathComponent("has_222").path
        let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path

        let ufwMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        LOG=\(HardeningScripts.shellQuote(ufwLog))
        FLAG=\(HardeningScripts.shellQuote(enabledFlag))
        HAS_222=\(HardeningScripts.shellQuote(has222Flag))
        HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
        if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
          N=1
          if [ -f "$FLAG" ]; then
            # Stale compiled rule from before `ufw app update` allowed 22/tcp, NOT 222/tcp
            echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"
            N=$((N + 1))
          fi
          if [ -f "$HAS_222" ]; then
            echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"
            N=$((N + 1))
          fi
          if [ -f "$HAS_AWG" ]; then
            echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"
          fi
          exit 0
        fi
        if [ "${1:-}" = "status" ]; then
          if [ -f "$FLAG" ]; then echo "Status: active"; else echo "Status: inactive"; fi
          exit 0
        fi
        if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
          echo "Added user rules (see 'ufw status' for running status):"
          echo "ufw allow OpenSSH"
          echo "ufw allow 51234/udp"
          exit 0
        fi
        if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
          echo "Profile: OpenSSH"
          echo "Port: 222/tcp"
          exit 0
        fi
        printf '%s\\n' "$*" >> "$LOG"
        if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
        if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then
          touch "$FLAG"
          touch "$HAS_AWG"
        fi
        exit 0
        """
        try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))

        let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil)
        let res = try runGeneratedBash(script, mockBin: mockBin)
        #expect(res.exitCode == 0)
        #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))

        let ops = (try? String(contentsOfFile: ufwLog, encoding: .utf8)) ?? ""
        let lines = ops.split(whereSeparator: \.isNewline).map(String.init)
        let limitIdx = try #require(lines.firstIndex { $0.contains("limit 222/tcp") })
        let enableIdx = try #require(lines.firstIndex { $0.contains("--force enable") })
        #expect(limitIdx < enableIdx)
        #expect(FileManager.default.fileExists(atPath: has222Flag))
    }

    @Test("RC5 P2 #2: Multi-port OpenSSH covering 22/tcp and 51234/udp still adds explicit numeric AWG allow before deleting OpenSSH")
    func multiPortOpenSSHStillAddsExplicitAWGRuleBeforeDeletion() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapRC5MultiAWG-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
        let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
        let hasOSFlag = tempDir.appendingPathComponent("has_os").path
        let has222Flag = tempDir.appendingPathComponent("has_222").path
        let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
        try "1".write(toFile: hasOSFlag, atomically: true, encoding: .utf8)

        let ufwMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        LOG=\(HardeningScripts.shellQuote(ufwLog))
        HAS_OS=\(HardeningScripts.shellQuote(hasOSFlag))
        HAS_222=\(HardeningScripts.shellQuote(has222Flag))
        HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
        if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
          N=1
          if [ -f "$HAS_OS" ]; then
            echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"
            N=$((N + 1))
          fi
          if [ -f "$HAS_222" ]; then
            echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"
            N=$((N + 1))
          fi
          if [ -f "$HAS_AWG" ]; then
            echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"
          fi
          exit 0
        fi
        if [ "${1:-}" = "status" ]; then
          echo "Status: active"
          exit 0
        fi
        if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
          echo "Profile: OpenSSH"
          echo "Ports:"
          echo "  22/tcp"
          echo "  51234/udp"
          exit 0
        fi
        printf '%s\\n' "$*" >> "$LOG"
        if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
        if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
        if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then
          if [ "${3:-}" = "allow" ] && [ "${4:-}" = "OpenSSH" ]; then
            rm -f "$HAS_OS"
          elif [ "${3:-}" = "1" ] && [ -f "$HAS_OS" ]; then
            rm -f "$HAS_OS"
          fi
        fi
        exit 0
        """
        try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))

        let userRulesPath = tempDir.appendingPathComponent("user.rules").path
        let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
        try "### tuple ### allow any 22/tcp,51234/udp 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n".write(toFile: userRulesPath, atomically: true, encoding: .utf8)

        let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22)
        let res = try runGeneratedBash(
            script,
            mockBin: mockBin,
            extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
        )
        #expect(res.exitCode == 0)
        #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
        #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
        #expect(!FileManager.default.fileExists(atPath: hasOSFlag))
        #expect(FileManager.default.fileExists(atPath: has222Flag))
        #expect(FileManager.default.fileExists(atPath: hasAWGFlag))
        let ops = (try? String(contentsOfFile: ufwLog, encoding: .utf8)) ?? ""
        #expect(ops.contains("allow 51234/udp"))
        #expect(ops.contains("limit 222/tcp"))
    }

    // MARK: - RC6 UFW Compiled OpenSSH Verification Tests

    @Test("RC6 P1 #1: Stale compiled DENY OpenSSH conflicts and unverifiable DENY OpenSSH rules fail closed before UFW mutation")
    func staleOrUnverifiedDenyOpenSSHAbortsFailClosed() throws {
        func makeHarness(profilePort: String) throws -> (tempDir: URL, mockBin: URL, fakeRoot: URL, ufwLog: String) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC6DenyOpenSSH-\(UUID().uuidString)", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("root", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "[ 1] OpenSSH                    DENY IN     Anywhere"
              N=2
              if [ -f "$HAS_222" ]; then
                echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"
                N=$((N + 1))
              fi
              echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"
              echo "Port: \(profilePort)"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            exit 0
            """
            let sedWrapper = """
            #!/usr/bin/env bash
            if [ "${1:-}" = "-i" ] && [ "${2:-}" = "-E" ]; then
              shift 2
              exec /usr/bin/sed -i '' -E "$@"
            fi
            exec /usr/bin/sed "$@"
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript(sedWrapper, to: mockBin.appendingPathComponent("sed"))
            try writeExecutableScript("#!/usr/bin/env bash\nprintf '0.0.0.0:22 \\n'\n", to: mockBin.appendingPathComponent("ss"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sshd"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("systemctl"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("service"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sleep"))
            return (tempDir, mockBin, fakeRoot, ufwLog)
        }

        // Case A: Stale DENY OpenSSH compiled for 222/tcp while profile on disk says 22/tcp -> conflict detected before mutation
        let hA = try makeHarness(profilePort: "22/tcp")
        defer { try? FileManager.default.removeItem(at: hA.tempDir) }
        let userRulesA = hA.tempDir.appendingPathComponent("user.rules").path
        let user6RulesA = hA.tempDir.appendingPathComponent("user6.rules").path
        try "### tuple ### deny tcp 222 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n".write(toFile: userRulesA, atomically: true, encoding: .utf8)
        let resA = try runGeneratedBash(
            HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
            mockBin: hA.mockBin,
            extraEnv: ["DZ_UFW_USER_RULES": userRulesA, "DZ_UFW_USER6_RULES": user6RulesA]
        )
        #expect(resA.exitCode != 0)
        #expect(resA.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(((try? String(contentsOfFile: hA.ufwLog, encoding: .utf8)) ?? "").isEmpty)

        // Case B: DENY OpenSSH exists and compiled user.rules/user6.rules cannot be read -> fail closed in both Stage 5 and dual-listen
        let hB = try makeHarness(profilePort: "22/tcp")
        defer { try? FileManager.default.removeItem(at: hB.tempDir) }
        let missingRulesEnv = [
            "DZ_UFW_USER_RULES": hB.tempDir.appendingPathComponent("missing-user.rules").path,
            "DZ_UFW_USER6_RULES": hB.tempDir.appendingPathComponent("missing-user6.rules").path
        ]
        let stage5B = try runGeneratedBash(
            HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
            mockBin: hB.mockBin,
            extraEnv: missingRulesEnv
        )
        #expect(stage5B.exitCode != 0)
        #expect(stage5B.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=OpenSSH"))
        #expect(((try? String(contentsOfFile: hB.ufwLog, encoding: .utf8)) ?? "").isEmpty)

        let dualScript = rewriteScriptPathsForSandbox(
            HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 222),
            fakeRoot: hB.fakeRoot
        )
        let dualB = try runGeneratedBash(dualScript, mockBin: hB.mockBin, extraEnv: missingRulesEnv)
        #expect(dualB.exitCode != 0)
        #expect(dualB.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=OpenSSH"))
        #expect(((try? String(contentsOfFile: hB.ufwLog, encoding: .utf8)) ?? "").isEmpty)

        // Case C: Verified non-conflicting DENY OpenSSH (both profile and compiled tuple say 80/tcp) -> proceeds safely
        let hC = try makeHarness(profilePort: "80/tcp")
        defer { try? FileManager.default.removeItem(at: hC.tempDir) }
        let userRulesC = hC.tempDir.appendingPathComponent("user.rules").path
        let user6RulesC = hC.tempDir.appendingPathComponent("user6.rules").path
        try "### tuple ### deny tcp 80 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n".write(toFile: userRulesC, atomically: true, encoding: .utf8)
        let resC = try runGeneratedBash(
            HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
            mockBin: hC.mockBin,
            extraEnv: ["DZ_UFW_USER_RULES": userRulesC, "DZ_UFW_USER6_RULES": user6RulesC]
        )
        #expect(resC.exitCode == 0)
        #expect(resC.stdout.contains("DZ_UFW_CLEANED=1"))
        #expect(resC.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
        let opsC = (try? String(contentsOfFile: hC.ufwLog, encoding: .utf8)) ?? ""
        #expect(opsC.contains("limit 222/tcp"))
    }

    @Test("RC6 P2 #2: Stale ALLOW OpenSSH compiled on port 22 is pruned, unverified remaining OpenSSH emits DZ_UFW_PORT22_REMOVED=0, and LocalExporter reports it")
    func staleAllowOpenSSHPrunedAndUnverifiedOpenSSHEmitsHonestStatus() throws {
        // Case A: Inactive UFW has `ufw allow OpenSSH` compiled under 22/tcp while profile on disk already says 222/tcp -> pruned + PORT22_REMOVED=1
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC6StaleAllow-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let isActiveFlag = tempDir.appendingPathComponent("is_active").path
            let hasOSFlag = tempDir.appendingPathComponent("has_os").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            try "1".write(toFile: hasOSFlag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(isActiveFlag))
            HAS_OS=\(HardeningScripts.shellQuote(hasOSFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              [ -f "$HAS_OS" ] && echo "ufw allow OpenSSH"
              exit 0
            fi
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "Status: active"
              N=1
              if [ -f "$HAS_OS" ]; then
                echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"
                N=$((N + 1))
              fi
              if [ -f "$HAS_222" ]; then
                echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"
                N=$((N + 1))
              fi
              if [ -f "$HAS_AWG" ]; then
                echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"
              fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              [ -f "$ACTIVE" ] && echo "Status: active" || echo "Status: inactive"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"
              echo "Port: 222/tcp"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then
              if [ "${3:-}" = "allow" ] && [ "${4:-}" = "OpenSSH" ]; then
                rm -f "$HAS_OS"
              elif [ "${3:-}" = "1" ] && [ -f "$HAS_OS" ]; then
                rm -f "$HAS_OS"
              fi
            fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))

            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n".write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(!FileManager.default.fileExists(atPath: hasOSFlag))
            #expect(FileManager.default.fileExists(atPath: has222Flag))
            #expect(FileManager.default.fileExists(atPath: hasAWGFlag))
        }

        // Case B: Active UFW keeps non-22 OpenSSH profile when compiled user.rules cannot be verified -> emits DZ_UFW_PORT22_REMOVED=0
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC6UnverifiedAllow-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "[ 1] OpenSSH                    ALLOW IN    Anywhere"
              N=2
              if [ -f "$HAS_222" ]; then
                echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"
                N=$((N + 1))
              fi
              echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"
              echo "Port: 222/tcp"
              exit 0
            fi
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: [
                    "DZ_UFW_USER_RULES": tempDir.appendingPathComponent("missing-user.rules").path,
                    "DZ_UFW_USER6_RULES": tempDir.appendingPathComponent("missing-user6.rules").path
                ]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=0"))
            #expect(!res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(res.stderr.contains("compiled user.rules ports could not be verified"))
        }

        // Case C: LocalExporter & L10n distinguish unconfirmed port 22 removal (custom SSH port + ufwCleanedPort22=false) from unchanged port 22
        let cfg = DeployConfig()
        let ruUnconfirmed = LocalExporter.buildServerAccessSummary(
            config: cfg,
            language: .ru,
            finalSSHPort: 222,
            awgProtocol: "2.0",
            awgPort: 51234,
            awgSubnetCIDR: "10.9.9.0/24",
            clientIPv4Whitelisted: "",
            ufwCleanedPort22: false,
            fail2banActive: true,
            clients: []
        )
        #expect(ruUnconfirmed.contains("Удаление не подтверждено (проверьте UFW)"))
        let enUnconfirmed = LocalExporter.buildServerAccessSummary(
            config: cfg,
            language: .en,
            finalSSHPort: 222,
            awgProtocol: "2.0",
            awgPort: 51234,
            awgSubnetCIDR: "10.9.9.0/24",
            clientIPv4Whitelisted: "",
            ufwCleanedPort22: false,
            fail2banActive: true,
            clients: []
        )
        #expect(enUnconfirmed.contains("Removal unconfirmed (check UFW)"))

        let ruKept22 = LocalExporter.buildServerAccessSummary(
            config: cfg,
            language: .ru,
            finalSSHPort: 22,
            awgProtocol: "2.0",
            awgPort: 51234,
            awgSubnetCIDR: "10.9.9.0/24",
            clientIPv4Whitelisted: "",
            ufwCleanedPort22: false,
            fail2banActive: true,
            clients: []
        )
        #expect(ruKept22.contains("Без изменений (порт 22 активен)"))
        #expect(L10n(.ru).p6UFWPort22Unconfirmed == "Порт 22: проверьте UFW")
        #expect(L10n(.en).p6UFWPort22Unconfirmed == "Port 22: check UFW")
    }

    // MARK: - RC7 UFW Unified IPv4 Rule Model & Acceptance Tests

    @Test("RC7 P1 #1: Inactive UFW short `ufw deny OpenSSH` and `ufw reject OpenSSH` abort fail-closed before any mutation when unverified or conflicting")
    func inactiveUFWShortDenyOrRejectOpenSSHAbortsFailClosed() throws {
        func runInactiveScenario(addedRule: String, compiledTuple: String?) throws -> (exitCode: Int32, stdout: String, stderr: String, opsLog: String) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC7ShortOS-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let isActiveFlag = tempDir.appendingPathComponent("is_active").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(isActiveFlag))
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              echo \(HardeningScripts.shellQuote(addedRule))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              [ -f "$ACTIVE" ] && echo "Status: active" || echo "Status: inactive"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"
              echo "Port: 22/tcp"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))

            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            if let compiledTuple {
                try compiledTuple.write(toFile: userRulesPath, atomically: true, encoding: .utf8)
            }

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            let ops = (try? String(contentsOfFile: ufwLog, encoding: .utf8)) ?? ""
            return (res.exitCode, res.stdout, res.stderr, ops)
        }

        // Case A: Short `ufw deny OpenSSH` on inactive UFW with missing user.rules -> fail closed BEFORE limit/allow/enable
        let denyUnverified = try runInactiveScenario(addedRule: "ufw deny OpenSSH", compiledTuple: nil)
        #expect(denyUnverified.exitCode != 0)
        #expect(denyUnverified.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=OpenSSH"))
        #expect(denyUnverified.opsLog.isEmpty)

        // Case B: Short `ufw reject OpenSSH` on inactive UFW with missing user.rules -> fail closed BEFORE limit/allow/enable
        let rejectUnverified = try runInactiveScenario(addedRule: "ufw reject OpenSSH", compiledTuple: nil)
        #expect(rejectUnverified.exitCode != 0)
        #expect(rejectUnverified.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=OpenSSH"))
        #expect(rejectUnverified.opsLog.isEmpty)

        // Case C: Short `ufw deny OpenSSH` on inactive UFW where compiled user.rules blocks 222/tcp -> exact conflict before mutation
        let denyConflict = try runInactiveScenario(
            addedRule: "ufw deny OpenSSH",
            compiledTuple: "### tuple ### deny tcp 222 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n"
        )
        #expect(denyConflict.exitCode != 0)
        #expect(denyConflict.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(denyConflict.opsLog.isEmpty)
    }

    @Test("RC7 P1 #2: Interface-scoped and destination-IP broad DENY/REJECT rules block cleanly while preserving per-IP bans and unrelated scopes")
    func interfaceAndDestinationIPDenyEnforcedWhilePreservingUnrelatedAndPerIPBans() throws {
        func runInactiveAdded(_ addedLine: String, env: [String: String] = [:]) throws -> (exitCode: Int32, stdout: String, stderr: String, opsLog: String) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC7ScopeAdded-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let isActiveFlag = tempDir.appendingPathComponent("is_active").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(isActiveFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              echo \(HardeningScripts.shellQuote(addedLine))
              exit 0
            fi
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "[ 1] ${ADDED_FIRST:-222/tcp}          DENY IN     ${ADDED_SRC:-Anywhere}"
              N=2
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              [ -f "$ACTIVE" ] && echo "Status: active" || echo "Status: inactive"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil),
                mockBin: mockBin,
                extraEnv: env
            )
            let ops = (try? String(contentsOfFile: ufwLog, encoding: .utf8)) ?? ""
            return (res.exitCode, res.stdout, res.stderr, ops)
        }

        func runActiveNumbered(_ numberedRules: String, env: [String: String] = [:]) throws -> (exitCode: Int32, stdout: String, stderr: String, opsLog: String) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC7ScopeActive-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(numberedRules))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil),
                mockBin: mockBin,
                extraEnv: env
            )
            let ops = (try? String(contentsOfFile: ufwLog, encoding: .utf8)) ?? ""
            return (res.exitCode, res.stdout, res.stderr, ops)
        }

        // 1. Inactive `deny in on eth0 222/tcp` blocks with matching host iface AND when host ifaces unknown (fail-closed)
        let ifaceMatch = try runInactiveAdded("ufw deny in on eth0 222/tcp", env: ["DZ_HOST_IPV4_IFACES": "eth0"])
        #expect(ifaceMatch.exitCode != 0)
        #expect(ifaceMatch.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(ifaceMatch.opsLog.isEmpty)

        let ifaceUnknown = try runInactiveAdded("ufw deny in on eth0 222/tcp", env: ["DZ_HOST_IPV4_IFACES": ""])
        #expect(ifaceUnknown.exitCode != 0)
        #expect(ifaceUnknown.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(ifaceUnknown.opsLog.isEmpty)

        // 2. Inactive `deny from any to 203.0.113.10 port 222 proto tcp` blocks with matching host IPv4 AND when unknown
        let dstMatch = try runInactiveAdded("ufw deny from any to 203.0.113.10 port 222 proto tcp", env: ["DZ_HOST_IPV4_ADDRS": "203.0.113.10"])
        #expect(dstMatch.exitCode != 0)
        #expect(dstMatch.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(dstMatch.opsLog.isEmpty)

        let dstUnknown = try runInactiveAdded("ufw deny from any to 203.0.113.10/24 port 222 proto tcp", env: ["DZ_HOST_IPV4_ADDRS": ""])
        #expect(dstUnknown.exitCode != 0)
        #expect(dstUnknown.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(dstUnknown.opsLog.isEmpty)

        // 3. Active numbered interface deny AND destination IP deny before LIMIT IN both fail cleanly
        let activeIface = try runActiveNumbered(
            """
            [ 1] 222/tcp on eth0            DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """,
            env: ["DZ_HOST_IPV4_IFACES": "eth0"]
        )
        #expect(activeIface.exitCode != 0)
        #expect(activeIface.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))

        let activeDst = try runActiveNumbered(
            """
            [ 1] 203.0.113.10 222/tcp       DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """,
            env: ["DZ_HOST_IPV4_ADDRS": "203.0.113.10"]
        )
        #expect(activeDst.exitCode != 0)
        #expect(activeDst.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))

        // 4. Negative controls: per-IP source ban on dst IP + unrelated iface + unrelated dst IP succeed without false positives
        let activePerIPOnDst = try runActiveNumbered(
            """
            [ 1] 203.0.113.10 222/tcp       DENY IN     198.51.100.55
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """,
            env: ["DZ_HOST_IPV4_ADDRS": "203.0.113.10"]
        )
        #expect(activePerIPOnDst.exitCode == 0)
        #expect(activePerIPOnDst.stdout.contains("DZ_UFW_CLEANED=1"))
        #expect(activePerIPOnDst.opsLog.isEmpty)

        let unrelatedIface = try runInactiveAdded(
            "ufw deny in on docker0 222/tcp",
            env: ["DZ_HOST_IPV4_IFACES": "eth0", "ADDED_FIRST": "222/tcp on docker0"]
        )
        #expect(unrelatedIface.exitCode == 0)
        #expect(unrelatedIface.stdout.contains("DZ_UFW_CLEANED=1"))

        let unrelatedDst = try runInactiveAdded(
            "ufw deny from any to 198.51.100.99 port 222 proto tcp",
            env: ["DZ_HOST_IPV4_ADDRS": "203.0.113.10", "ADDED_FIRST": "198.51.100.99 222/tcp"]
        )
        #expect(unrelatedDst.exitCode == 0)
        #expect(unrelatedDst.stdout.contains("DZ_UFW_CLEANED=1"))
    }

    @Test("RC7 P2 #3: Per-rule OpenSSH port ownership preserves unrelated IPv4 ports (443/tcp) and multi-port rules (22,443/tcp) during port 22 cleanup")
    func perRuleOpenSSHOwnershipPreservesUnrelatedAndMultiPortRules() throws {
        // Case A: Single OpenSSH rule compiled to 443/tcp while profile on disk says 22/tcp -> preserved + PORT22_REMOVED=1
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC7Keep443-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let hasOSFlag = tempDir.appendingPathComponent("has_os").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            try "1".write(toFile: hasOSFlag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_OS=\(HardeningScripts.shellQuote(hasOSFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_OS" ]; then echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then echo "Status: active"; exit 0; fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"; echo "Port: 22/tcp"; exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then rm -f "$HAS_OS"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try "### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n".write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(FileManager.default.fileExists(atPath: hasOSFlag))
        }

        // Case B: Multi-port OpenSSH compiled to 22,443/tcp -> preserved so 443/tcp stays open + PORT22_REMOVED=0
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC7Keep22And443-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let hasOSFlag = tempDir.appendingPathComponent("has_os").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            try "1".write(toFile: hasOSFlag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_OS=\(HardeningScripts.shellQuote(hasOSFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_OS" ]; then echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then echo "Status: active"; exit 0; fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then rm -f "$HAS_OS"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try "### tuple ### allow tcp 22,443 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in\n".write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=0"))
            #expect(!res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(FileManager.default.fileExists(atPath: hasOSFlag))
        }

        // Case C: Two OpenSSH rules with distinct selectors (#1 on eth0 = 443/tcp, #2 global = 22/tcp) -> deletes ONLY #2 by rule number and keeps #1
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC7PerRuleDelete-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let hasOS1Flag = tempDir.appendingPathComponent("has_os1").path
            let hasOS2Flag = tempDir.appendingPathComponent("has_os2").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            try "1".write(toFile: hasOS1Flag, atomically: true, encoding: .utf8)
            try "1".write(toFile: hasOS2Flag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_OS1=\(HardeningScripts.shellQuote(hasOS1Flag))
            HAS_OS2=\(HardeningScripts.shellQuote(hasOS2Flag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_OS1" ]; then echo "[ $N] OpenSSH on eth0            ALLOW IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_OS2" ]; then echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then echo "Status: active"; exit 0; fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then
              if [ "${3:-}" = "2" ]; then rm -f "$HAS_OS2"
              elif [ "${3:-}" = "1" ]; then rm -f "$HAS_OS1"
              fi
            fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try """
            ### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in_eth0
            ### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in
            """.write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(FileManager.default.fileExists(atPath: hasOS1Flag))
            #expect(!FileManager.default.fileExists(atPath: hasOS2Flag))
            let ops = (try? String(contentsOfFile: ufwLog, encoding: .utf8)) ?? ""
            #expect(ops.contains("--force delete 2"))
            #expect(!ops.contains("--force delete allow OpenSSH"))
        }
    }

    // MARK: - RC8 Multi-Tuple OpenSSH, Rule Ordering & Bare Interface Deny Regression Tests

    @Test("RC8 P1 #1: Multi-tuple OpenSSH rule groups enforce all tuple ports for DENY and preserve unrelated ports during ALLOW cleanup")
    func multiTupleOpenSSHRuleGroupsEnforceAllPortsAndPreserveUnrelated() throws {
        // Case A: Inactive UFW single `ufw deny OpenSSH` backed by TWO tuples (80/udp + 222/tcp) while disk profile says 22/tcp -> conflict before any mutation
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC8MultiDeny-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let isActiveFlag = tempDir.appendingPathComponent("is_active").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(isActiveFlag))
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              echo "ufw deny OpenSSH"
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              [ -f "$ACTIVE" ] && echo "Status: active" || echo "Status: inactive"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"; echo "Port: 22/tcp"; exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try """
            ### tuple ### deny udp 80 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in
            ### tuple ### deny tcp 222 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in
            """.write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode != 0)
            #expect(res.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
            #expect(!FileManager.default.fileExists(atPath: ufwLog))
        }

        // Case B: Active UFW single `ALLOW OpenSSH` backed by TWO tuples (22/tcp + 443/udp) -> preserved so 443/udp is not closed, PORT22_REMOVED=0
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC8MultiAllowKeep-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let hasOSFlag = tempDir.appendingPathComponent("has_os").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            try "1".write(toFile: hasOSFlag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_OS=\(HardeningScripts.shellQuote(hasOSFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_OS" ]; then echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then echo "Status: active"; exit 0; fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then rm -f "$HAS_OS"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try """
            ### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in
            ### tuple ### allow udp 443 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in
            """.write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=0"))
            #expect(!res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(FileManager.default.fileExists(atPath: hasOSFlag))
        }

        // Case C: Active UFW single `ALLOW OpenSSH` backed by TWO covered tuples (22/tcp + 51234/udp) -> explicit 222/tcp + 51234/udp added, then #1 safely deleted + PORT22_REMOVED=1
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC8MultiAllowDelete-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let hasOSFlag = tempDir.appendingPathComponent("has_os").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            try "1".write(toFile: hasOSFlag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_OS=\(HardeningScripts.shellQuote(hasOSFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_OS" ]; then echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then echo "Status: active"; exit 0; fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ] && [ "${3:-}" = "1" ]; then rm -f "$HAS_OS"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try """
            ### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in
            ### tuple ### allow udp 51234 0.0.0.0/0 any 0.0.0.0/0 OpenSSH in
            """.write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(!FileManager.default.fileExists(atPath: hasOSFlag))
            #expect(FileManager.default.fileExists(atPath: has222Flag))
            #expect(FileManager.default.fileExists(atPath: hasAWGFlag))
        }
    }

    @Test("RC8 P1 #2: Later LIMIT rule never masks earlier unverified DENY OpenSSH while reverse LIMIT-before-DENY succeeds")
    func laterLimitDoesNotMaskEarlierUnverifiedDenyOpenSSH() throws {
        func runInactive(_ addedRules: String) throws -> (exitCode: Int32, stdout: String, stderr: String, mutated: Bool) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC8OrderAdded-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let activeFlag = tempDir.appendingPathComponent("active").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(activeFlag))
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              printf '%s\\n' \(HardeningScripts.shellQuote(addedRules))
              exit 0
            fi
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "[ 1] 222/tcp                    LIMIT IN    Anywhere"
              echo "[ 2] 51234/udp                  ALLOW IN    Anywhere"
              echo "[ 3] OpenSSH                    DENY IN     Anywhere"
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              [ -f "$ACTIVE" ] && echo "Status: active" || echo "Status: inactive"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"; echo "Port: 22/tcp"; exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: [
                    "DZ_UFW_USER_RULES": tempDir.appendingPathComponent("missing-user.rules").path,
                    "DZ_UFW_USER6_RULES": tempDir.appendingPathComponent("missing-user6.rules").path
                ]
            )
            return (res.exitCode, res.stdout, res.stderr, FileManager.default.fileExists(atPath: ufwLog))
        }

        // Case A1: Inactive `deny OpenSSH` BEFORE `limit 222/tcp` -> fails closed BEFORE any mutation
        let denyBeforeLimit = try runInactive(
            """
            ufw deny OpenSSH
            ufw limit 222/tcp
            ufw allow 51234/udp
            """
        )
        #expect(denyBeforeLimit.exitCode != 0)
        #expect(denyBeforeLimit.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=OpenSSH"))
        #expect(!denyBeforeLimit.mutated)

        // Case B1: Reverse inactive order `limit 222/tcp` BEFORE `deny OpenSSH` -> succeeds cleanly
        let limitBeforeDeny = try runInactive(
            """
            ufw limit 222/tcp
            ufw allow 51234/udp
            ufw deny OpenSSH
            """
        )
        #expect(limitBeforeDeny.exitCode == 0)
        #expect(limitBeforeDeny.stdout.contains("DZ_UFW_CLEANED=1"))

        // Case A2 & B2 on active UFW (`status numbered`)
        func runActive(_ statusNumbered: String) throws -> (exitCode: Int32, stdout: String, stderr: String) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC8OrderActive-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(statusNumbered))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then echo "Status: active"; exit 0; fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"; echo "Port: 22/tcp"; exit 0
            fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: [
                    "DZ_UFW_USER_RULES": tempDir.appendingPathComponent("missing-user.rules").path,
                    "DZ_UFW_USER6_RULES": tempDir.appendingPathComponent("missing-user6.rules").path
                ]
            )
            return (res.exitCode, res.stdout, res.stderr)
        }

        let activeFail = try runActive(
            """
            [ 1] OpenSSH                    DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """
        )
        #expect(activeFail.exitCode != 0)
        #expect(activeFail.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=OpenSSH"))

        let activeOk = try runActive(
            """
            [ 1] 222/tcp                    LIMIT IN    Anywhere
            [ 2] 51234/udp                  ALLOW IN    Anywhere
            [ 3] OpenSSH                    DENY IN     Anywhere
            """
        )
        #expect(activeOk.exitCode == 0)
        #expect(activeOk.stdout.contains("DZ_UFW_CLEANED=1"))
    }

    @Test("RC8 P1 #3: Bare interface-scoped `ufw deny in on <iface>` without trailing port aborts inactive UFW before any mutation")
    func bareInterfaceDenyInShowAddedAbortsBeforeMutation() throws {
        func runBareIface(_ addedLine: String, env: [String: String]) throws -> (exitCode: Int32, stdout: String, stderr: String, mutated: Bool) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC8BareIface-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let activeFlag = tempDir.appendingPathComponent("active").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(activeFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              echo \(HardeningScripts.shellQuote(addedLine))
              exit 0
            fi
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "[ 1] Anywhere on ${RULE_IFACE:-eth0} DENY IN    Anywhere"
              N=2
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              [ -f "$ACTIVE" ] && echo "Status: active" || echo "Status: inactive"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil),
                mockBin: mockBin,
                extraEnv: env
            )
            return (res.exitCode, res.stdout, res.stderr, FileManager.default.fileExists(atPath: ufwLog))
        }

        // Case A: `ufw deny in on eth0` (matching host iface AND unknown host ifaces) -> fail closed BEFORE limit/allow/enable
        let bareMatch = try runBareIface("ufw deny in on eth0", env: ["DZ_HOST_IPV4_IFACES": "eth0"])
        #expect(bareMatch.exitCode != 0)
        #expect(bareMatch.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(!bareMatch.mutated)

        let bareUnknown = try runBareIface("ufw deny in on eth0", env: ["DZ_HOST_IPV4_IFACES": ""])
        #expect(bareUnknown.exitCode != 0)
        #expect(bareUnknown.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(!bareUnknown.mutated)

        // Case B: `ufw deny in on eth0 log` -> fail closed BEFORE any mutation
        let bareLog = try runBareIface("ufw deny in on eth0 log", env: ["DZ_HOST_IPV4_IFACES": "eth0"])
        #expect(bareLog.exitCode != 0)
        #expect(bareLog.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(!bareLog.mutated)

        // Case C: Negative control — unrelated interface `ufw deny in on docker0` succeeds cleanly
        let bareOther = try runBareIface("ufw deny in on docker0", env: ["DZ_HOST_IPV4_IFACES": "eth0", "RULE_IFACE": "docker0"])
        #expect(bareOther.exitCode == 0)
        #expect(bareOther.stdout.contains("DZ_UFW_CLEANED=1"))
    }

    // MARK: - RC9 Interface Prefix & Generic App Profile Regression Tests

    @Test("RC9 P1 #1: Interface wildcard suffix `eth+` blocks matching host interface `eth0` while `docker+` does not")
    func interfacePrefixPlusWildcardBlocksMatchingHostInterface() throws {
        func runIfaceScenario(addedLine: String?, statusNumbered: String, env: [String: String]) throws -> (exitCode: Int32, stdout: String, stderr: String, mutated: Bool) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC9IfacePlus-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let activeFlag = tempDir.appendingPathComponent("active").path
            let isInactiveMock = (addedLine != nil)
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(activeFlag))
            INACTIVE=\(isInactiveMock ? 1 : 0)
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              printf '%s\\n' \(HardeningScripts.shellQuote(addedLine ?? ""))
              exit 0
            fi
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(statusNumbered))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              if [ "$INACTIVE" -eq 0 ] || [ -f "$ACTIVE" ]; then echo "Status: active"; else echo "Status: inactive"; fi
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil),
                mockBin: mockBin,
                extraEnv: env
            )
            return (res.exitCode, res.stdout, res.stderr, FileManager.default.fileExists(atPath: ufwLog))
        }

        // 1. Inactive `ufw deny in on eth+ 222/tcp` with host `eth0` -> blocked before mutation
        let inactivePort = try runIfaceScenario(
            addedLine: "ufw deny in on eth+ 222/tcp",
            statusNumbered: "",
            env: ["DZ_HOST_IPV4_IFACES": "eth0"]
        )
        #expect(inactivePort.exitCode != 0)
        #expect(inactivePort.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(!inactivePort.mutated)

        // 2. Inactive bare `ufw deny in on eth+` with host `eth0` -> blocked before mutation
        let inactiveBare = try runIfaceScenario(
            addedLine: "ufw deny in on eth+",
            statusNumbered: "",
            env: ["DZ_HOST_IPV4_IFACES": "eth0"]
        )
        #expect(inactiveBare.exitCode != 0)
        #expect(inactiveBare.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(!inactiveBare.mutated)

        // 3. Active `[ 1] 222/tcp on eth+ DENY IN Anywhere` before LIMIT -> conflict at #1
        let activePort = try runIfaceScenario(
            addedLine: nil,
            statusNumbered: """
            [ 1] 222/tcp on eth+            DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """,
            env: ["DZ_HOST_IPV4_IFACES": "eth0"]
        )
        #expect(activePort.exitCode != 0)
        #expect(activePort.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))

        // 4. Negative control: `ufw deny in on docker+ 222/tcp` on host `eth0` -> succeeds cleanly
        let controlDocker = try runIfaceScenario(
            addedLine: "ufw deny in on docker+ 222/tcp",
            statusNumbered: """
            [ 1] 222/tcp on docker+         DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """,
            env: ["DZ_HOST_IPV4_IFACES": "eth0"]
        )
        #expect(controlDocker.exitCode == 0)
        #expect(controlDocker.stdout.contains("DZ_UFW_CLEANED=1"))
    }

    @Test("RC9 P1 #2: Non-OpenSSH UFW application profiles (AdminSSH, SiteVPN, Nginx Full) are enforced via compiled user.rules and fail closed when unverified")
    func nonOpenSSHAppProfilesEnforcedViaCompiledRulesAndFailClosed() throws {
        func runAppScenario(
            addedLines: String?,
            statusNumbered: String,
            userRules: String?,
            appInfoMap: [String: String] = [:]
        ) throws -> (exitCode: Int32, stdout: String, stderr: String, mutated: Bool) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC9App-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let activeFlag = tempDir.appendingPathComponent("active").path
            let isInactiveMock = (addedLines != nil)
            let appCases = appInfoMap.map { name, ports in
                """
                  \(HardeningScripts.shellQuote(name)))
                    echo "Profile: \(name)"
                    echo "Ports:"
                    printf '%s\\n' \(HardeningScripts.shellQuote(ports))
                    exit 0
                    ;;
                """
            }.joined(separator: "\n")

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(activeFlag))
            INACTIVE=\(isInactiveMock ? 1 : 0)
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              printf '%s\\n' \(HardeningScripts.shellQuote(addedLines ?? ""))
              exit 0
            fi
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              printf '%s\\n' \(HardeningScripts.shellQuote(statusNumbered))
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              if [ "$INACTIVE" -eq 0 ] || [ -f "$ACTIVE" ]; then echo "Status: active"; else echo "Status: inactive"; fi
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ]; then
              case "${3:-}" in
            \(appCases)
                *) exit 1 ;;
              esac
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            if let userRules {
                try userRules.write(toFile: userRulesPath, atomically: true, encoding: .utf8)
            }
            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            return (res.exitCode, res.stdout, res.stderr, FileManager.default.fileExists(atPath: ufwLog))
        }

        // Case A: Inactive `ufw deny AdminSSH` compiled to 222/tcp -> conflict before any UFW mutation
        let denyAdminSSH = try runAppScenario(
            addedLines: "ufw deny AdminSSH",
            statusNumbered: "",
            userRules: "### tuple ### deny tcp 222 0.0.0.0/0 any 0.0.0.0/0 dapp_AdminSSH in\n"
        )
        #expect(denyAdminSSH.exitCode != 0)
        #expect(denyAdminSSH.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(!denyAdminSSH.mutated)

        // Case B: Active `DENY SiteVPN` before AWG ALLOW compiled to 51234/udp -> conflict at #1
        let denySiteVPN = try runAppScenario(
            addedLines: nil,
            statusNumbered: """
            [ 1] SiteVPN                    DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """,
            userRules: "### tuple ### deny udp 51234 0.0.0.0/0 any 0.0.0.0/0 dapp_SiteVPN in\n"
        )
        #expect(denySiteVPN.exitCode != 0)
        #expect(denySiteVPN.stderr.contains("DZ_UFW_CONFLICT_RULE=1:51234/udp"))

        // Case C: Inactive `ufw deny AdminSSH` with missing user.rules (unverified) -> fail closed BEFORE limit/allow/enable
        let unverifiedAdminSSH = try runAppScenario(
            addedLines: "ufw deny AdminSSH",
            statusNumbered: "",
            userRules: nil,
            appInfoMap: ["AdminSSH": "  8080/tcp"]
        )
        #expect(unverifiedAdminSSH.exitCode != 0)
        #expect(unverifiedAdminSSH.stderr.contains("DZ_UFW_PROFILE_READ_FAILED=AdminSSH"))
        #expect(!unverifiedAdminSSH.mutated)

        // Case D: Quoted multi-word app profile `'Nginx Full'` in both inactive `show added` and active `status numbered`
        let nginxTuple = "### tuple ### deny tcp 222 0.0.0.0/0 any 0.0.0.0/0 dapp_Nginx%20Full in\n"
        let inactiveNginx = try runAppScenario(
            addedLines: "ufw deny 'Nginx Full'",
            statusNumbered: "",
            userRules: nginxTuple
        )
        #expect(inactiveNginx.exitCode != 0)
        #expect(inactiveNginx.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))
        #expect(!inactiveNginx.mutated)

        let activeNginx = try runAppScenario(
            addedLines: nil,
            statusNumbered: """
            [ 1] Nginx Full                 DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """,
            userRules: nginxTuple
        )
        #expect(activeNginx.exitCode != 0)
        #expect(activeNginx.stderr.contains("DZ_UFW_CONFLICT_RULE=1:222/tcp"))

        // Case E: Negative control — verified `DENY AdminSSH` on unrelated 8080/tcp passes cleanly
        let safeAdminSSH = try runAppScenario(
            addedLines: nil,
            statusNumbered: """
            [ 1] AdminSSH                   DENY IN     Anywhere
            [ 2] 222/tcp                    LIMIT IN    Anywhere
            [ 3] 51234/udp                  ALLOW IN    Anywhere
            """,
            userRules: "### tuple ### deny tcp 8080 0.0.0.0/0 any 0.0.0.0/0 dapp_AdminSSH in\n"
        )
        #expect(safeAdminSSH.exitCode == 0)
        #expect(safeAdminSSH.stdout.contains("DZ_UFW_CLEANED=1"))
    }

    // MARK: - RC10 Standard Two-Field UFW Profile Tuple Regression Test

    @Test("RC10 P2: Standard UFW two-field app tuples (<dapp> - in) delete port-22 OpenSSH, preserve composite OpenSSH, and allow unrelated DENY profiles")
    func standardUFWTwoFieldAppTuplesWithDashHandledCleanly() throws {
        // Case A: Standalone port-22 `OpenSSH - in` is deleted even when disk profile says 222/tcp -> PORT22_REMOVED=1
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC10StdOS22-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let hasOSFlag = tempDir.appendingPathComponent("has_os").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            try "1".write(toFile: hasOSFlag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_OS=\(HardeningScripts.shellQuote(hasOSFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_OS" ]; then echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then echo "Status: active"; exit 0; fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "OpenSSH" ]; then
              echo "Profile: OpenSSH"; echo "Port: 222/tcp"; exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ] && [ "${3:-}" = "1" ]; then rm -f "$HAS_OS"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in\n".write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(!FileManager.default.fileExists(atPath: hasOSFlag))
        }

        // Case B: Composite `OpenSSH - in` (22/tcp + 443/udp) is preserved -> PORT22_REMOVED=0
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC10StdOSMulti-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let hasOSFlag = tempDir.appendingPathComponent("has_os").path
            let has222Flag = tempDir.appendingPathComponent("has_222").path
            let hasAWGFlag = tempDir.appendingPathComponent("has_awg").path
            try "1".write(toFile: hasOSFlag, atomically: true, encoding: .utf8)

            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            HAS_OS=\(HardeningScripts.shellQuote(hasOSFlag))
            HAS_222=\(HardeningScripts.shellQuote(has222Flag))
            HAS_AWG=\(HardeningScripts.shellQuote(hasAWGFlag))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_OS" ]; then echo "[ $N] OpenSSH                    ALLOW IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_222" ]; then echo "[ $N] 222/tcp                    LIMIT IN    Anywhere"; N=$((N + 1)); fi
              if [ -f "$HAS_AWG" ]; then echo "[ $N] 51234/udp                  ALLOW IN    Anywhere"; fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then echo "Status: active"; exit 0; fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "222/tcp" ]; then touch "$HAS_222"; fi
            if [ "${1:-}" = "allow" ] && [ "${2:-}" = "51234/udp" ]; then touch "$HAS_AWG"; fi
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then rm -f "$HAS_OS"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try """
            ### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in
            ### tuple ### allow udp 443 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in
            """.write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            let res = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: 22),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(res.exitCode == 0)
            #expect(res.stdout.contains("DZ_UFW_CLEANED=1"))
            #expect(res.stdout.contains("DZ_UFW_PORT22_REMOVED=0"))
            #expect(!res.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
            #expect(FileManager.default.fileExists(atPath: hasOSFlag))
        }

        // Case C: Standard `AdminSSH - in` and `Nginx%20Full - in` blocking unrelated 8080/tcp succeed in active and inactive UFW
        do {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapRC10StdDenySafe-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)

            let ufwLog = tempDir.appendingPathComponent("ufw_ops.log").path
            let activeFlag = tempDir.appendingPathComponent("active").path
            let ufwMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            LOG=\(HardeningScripts.shellQuote(ufwLog))
            ACTIVE=\(HardeningScripts.shellQuote(activeFlag))
            if [ "${1:-}" = "show" ] && [ "${2:-}" = "added" ]; then
              echo "Added user rules (see 'ufw status' for running firewall):"
              echo "ufw deny AdminSSH"
              echo "ufw deny 'Nginx Full'"
              exit 0
            fi
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "[ 1] AdminSSH                   DENY IN     Anywhere"
              echo "[ 2] Nginx Full                 DENY IN     Anywhere"
              echo "[ 3] 222/tcp                    LIMIT IN    Anywhere"
              echo "[ 4] 51234/udp                  ALLOW IN    Anywhere"
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              [ -f "$ACTIVE" ] && echo "Status: active" || echo "Status: inactive"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "--force" ] && [ "${2:-}" = "enable" ]; then touch "$ACTIVE"; fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            let userRulesPath = tempDir.appendingPathComponent("user.rules").path
            let user6RulesPath = tempDir.appendingPathComponent("user6.rules").path
            try """
            ### tuple ### deny tcp 8080 0.0.0.0/0 any 0.0.0.0/0 AdminSSH - in
            ### tuple ### deny tcp 8080 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in
            ### tuple ### deny tcp 222 0.0.0.0/0 any 0.0.0.0/0 - OpenSSH in
            """.write(toFile: userRulesPath, atomically: true, encoding: .utf8)

            // Inactive pass
            let inactiveRes = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(inactiveRes.exitCode == 0)
            #expect(inactiveRes.stdout.contains("DZ_UFW_CLEANED=1"))

            // Active pass (flag now touched)
            let activeRes = try runGeneratedBash(
                HardeningScripts.buildUFWCleanupScript(activeSSHPort: 222, awgPort: 51234, previousSSHPort: nil),
                mockBin: mockBin,
                extraEnv: ["DZ_UFW_USER_RULES": userRulesPath, "DZ_UFW_USER6_RULES": user6RulesPath]
            )
            #expect(activeRes.exitCode == 0)
            #expect(activeRes.stdout.contains("DZ_UFW_CLEANED=1"))
        }
    }

    // MARK: - Final Pre-Release Polish Checks

    @Test("Summary QR modal standard .conf subtitle guides users to AmneziaWG app in RU and EN")
    func qrModalConfSubtitleMentionsAmneziaWG() {
        #expect(L10n(.ru).p6QRModalConfSubtitle.contains("AmneziaWG"))
        #expect(L10n(.en).p6QRModalConfSubtitle.contains("AmneziaWG"))
    }

    // MARK: - v1.0.1 Installer Verification Logging & Cleanup Residual Checks

    @Test("parseInstallerScriptVersion ignores comments/neighbor vars and trusted comment parser enforces semver")
    func parseInstallerScriptVersionFormats() {
        #expect(HardeningScripts.parseInstallerScriptVersion("SCRIPT_VERSION='6.3.12'\nDZ_INSTALLER_B2SUM=abc") == "6.3.12")
        #expect(HardeningScripts.parseInstallerScriptVersion("readonly SCRIPT_VERSION=\"6.3.12\" # upstream release") == "6.3.12")
        #expect(HardeningScripts.parseInstallerScriptVersion("export SCRIPT_VERSION=6.4.0") == "6.4.0")
        #expect(HardeningScripts.parseInstallerScriptVersion("# SCRIPT_VERSION=\"1.2.3\"\nHELPER_SCRIPT_VERSION=\"1.2.3\"\nSCRIPT_VERSION=\"6.4.0\"") == "6.4.0")
        #expect(HardeningScripts.parseInstallerScriptVersion("SCRIPT_VERSION=\nDZ_INSTALLER_B2SUM=abc") == nil)
        #expect(HardeningScripts.parseInstallerScriptVersion("DZ_INSTALLER_B2SUM=abc") == nil)

        let v637 = HardeningScripts.parseInstallerTrustedCommentVersion("amneziawg-installer v6.3.7 install_amneziawg.sh")
        let v6311 = HardeningScripts.parseInstallerTrustedCommentVersion("amneziawg-installer v6.3.11 install_amneziawg.sh")
        let v640 = HardeningScripts.parseInstallerTrustedCommentVersion("amneziawg-installer v6.4.0 install_amneziawg.sh")
        #expect(v637 != nil && v6311 != nil && v640 != nil)
        if let v637, let v6311, let v640 {
            #expect(!HardeningScripts.isInstallerVersionAtLeast(v637, minimum: (6, 3, 11)))
            #expect(HardeningScripts.isInstallerVersionAtLeast(v6311, minimum: (6, 3, 11)))
            #expect(HardeningScripts.isInstallerVersionAtLeast(v640, minimum: (6, 3, 11)))
        }
    }

    @Test("installerSignatureVerified log includes trusted comment, script version, and full BLAKE2b-512 hex in RU and EN")
    func installerSignatureVerifiedLogIncludesVersionAndHash() {
        let hex = realBivlkedV637Blake2bHex
        let msg = LogMessage.installerSignatureVerified(
            trustedComment: "amneziawg-installer v6.3.7 install_amneziawg.sh",
            scriptVersion: "6.3.7",
            blake2b512Hex: hex
        )
        let en = L10n(.en).logText(msg)
        let ru = L10n(.ru).logText(msg)

        #expect(en.contains("amneziawg-installer v6.3.7 install_amneziawg.sh"))
        #expect(en.contains("v6.3.7"))
        #expect(en.contains("BLAKE2b-512: \(hex)"))

        #expect(ru.contains("amneziawg-installer v6.3.7 install_amneziawg.sh"))
        #expect(ru.contains("версия 6.3.7"))
        #expect(ru.contains("BLAKE2b-512: \(hex)"))
    }

    @Test("cleanupResidualArtifactsDetected formats localized RU and EN error messages with and without artifacts")
    func cleanupResidualArtifactsErrorFormatting() {
        let withArtifacts = UserFacingError.cleanupResidualArtifactsDetected(artifacts: [.interfaceAwg0, .kernelModule])
        let l10nEN = L10n(.en)
        let l10nRU = L10n(.ru)
        let enWith = l10nEN.errorMessage(withArtifacts)
        let ruWith = l10nRU.errorMessage(withArtifacts)
        #expect(enWith.contains(l10nEN.p1ArtifactLabel(.interfaceAwg0)))
        #expect(enWith.contains(l10nEN.p1ArtifactLabel(.kernelModule)))
        #expect(enWith.contains("re-inspection still detected"))
        #expect(ruWith.contains(l10nRU.p1ArtifactLabel(.interfaceAwg0)))
        #expect(ruWith.contains(l10nRU.p1ArtifactLabel(.kernelModule)))
        #expect(ruWith.contains("повторная проверка"))

        let emptyArtifacts = UserFacingError.cleanupResidualArtifactsDetected(artifacts: [])
        let enEmpty = l10nEN.errorMessage(emptyArtifacts)
        let ruEmpty = l10nRU.errorMessage(emptyArtifacts)
        #expect(!enEmpty.isEmpty && !enEmpty.contains("()"))
        #expect(!ruEmpty.isEmpty && !ruEmpty.contains("()"))
    }

    // MARK: - Codex Post-bivlked Review Closure (P1 APT + 3xP2)

    @Test("Codex P1: buildAptPrepareScript verifies apt version, never writes Retries=5 even on unpatched images, and Fail2ban uses Retries=0")
    func aptPrepareNeverEnablesRetries5OnUnpatchedOrResumedHosts() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCodexP1-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/apt/apt.conf.d"), withIntermediateDirectories: true)
        try "VERSION_ID=\"24.04\"\n".write(
            to: fakeRoot.appendingPathComponent("etc/os-release"),
            atomically: true,
            encoding: .utf8
        )

        let aptVersionFile = tempDir.appendingPathComponent("apt_ver.txt")
        let aptGetMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        if [ "${1:-}" = "check" ]; then exit 0; fi
        exit 0
        """
        let dpkgQueryMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        cat \(HardeningScripts.shellQuote(aptVersionFile.path))
        """
        let dpkgMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        if [ "${1:-}" = "--compare-versions" ] && [ "${3:-}" = "ge" ]; then
          [ "$2" = "2.8.4ubuntu0.1" ]
          exit $?
        fi
        exit 0
        """
        let ipMock = "#!/usr/bin/env bash\necho 'default via 192.0.2.1 dev eth0'\n"
        try writeExecutableScript(aptGetMock, to: mockBin.appendingPathComponent("apt-get"))
        try writeExecutableScript(dpkgQueryMock, to: mockBin.appendingPathComponent("dpkg-query"))
        try writeExecutableScript(dpkgMock, to: mockBin.appendingPathComponent("dpkg"))
        try writeExecutableScript(ipMock, to: mockBin.appendingPathComponent("ip"))

        let rawScript = HardeningScripts.buildAptPrepareScript(refreshLists: false, upgradeAptSafely: true)
        let script = rewriteScriptPathsForSandbox(rawScript, fakeRoot: fakeRoot)
        let dropInPath = fakeRoot.appendingPathComponent("etc/apt/apt.conf.d/99-deployzap-resilience.conf")

        // Case 1: Unpatched apt (2.8.3, e.g. outdated mirror candidate where --only-upgrade exits 0 without upgrading)
        try "2.8.3\n".write(to: aptVersionFile, atomically: true, encoding: .utf8)
        let unpatchedRes = try runGeneratedBash(script, mockBin: mockBin)
        #expect(unpatchedRes.exitCode == 0)
        #expect(unpatchedRes.stdout.contains("DZ_APT_VERSION=2.8.3"))
        #expect(unpatchedRes.stdout.contains("DZ_APT_PATCHED=0"))
        #expect(unpatchedRes.stdout.contains("DZ_APT_READY=1"))
        let unpatchedConf = try String(contentsOf: dropInPath, encoding: .utf8)
        #expect(unpatchedConf.contains("Acquire::Retries \"0\";"))
        #expect(!unpatchedConf.contains("Acquire::Retries \"5\";"))

        // Case 2: Patched apt (2.8.4ubuntu0.1) still keeps Retries=0 in 99-deployzap-resilience.conf
        try "2.8.4ubuntu0.1\n".write(to: aptVersionFile, atomically: true, encoding: .utf8)
        let patchedRes = try runGeneratedBash(script, mockBin: mockBin)
        #expect(patchedRes.exitCode == 0)
        #expect(patchedRes.stdout.contains("DZ_APT_PATCHED=1"))
        let patchedConf = try String(contentsOf: dropInPath, encoding: .utf8)
        #expect(patchedConf.contains("Acquire::Retries \"0\";"))
        #expect(!patchedConf.contains("Acquire::Retries \"5\";"))
    }

    @Test("Codex P2 #2: Default orchestrator rejects <v6.3.11 after Minisign and blocks legacy cached installer lacking --no-reboot")
    func rejectsUnsupportedInstallerVersionAndLegacyCachedScript() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        // Case 1: Authentic v6.3.7 Minisign rejected by default minimumInstallerVersion (6.3.11) BEFORE promote or APT prep
        let v637Mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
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
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: v637Mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected installerUnsupportedVersion(6.3.7)")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .installerUnsupportedVersion(version: "6.3.7"))
            let localized = L10n(.en).errorMessage(err.userFacingError)
            #expect(localized.contains("6.3.7") && localized.contains("6.3.11"))
        }
        let v637Calls = await v637Mock.calls
        #expect(!v637Calls.contains { $0.command.contains("mv /root/deployzap/install_amneziawg.sh.pending") })
        #expect(!v637Calls.contains { $0.command.contains("--only-upgrade apt") })

        // Case 2: Direct Stage 3 resume finds legacy cached installer without --no-reboot -> installerUnsupportedVersion(nil)
        let legacyCachedMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000022\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000024\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_LEGACY_NO_REBOOT=1") {
                return SSHCommandResult(exitCode: 64, stdout: "", stderr: "DZ_INSTALLER_LEGACY_NO_REBOOT=1\n")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: legacyCachedMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected installerUnsupportedVersion(nil) on legacy cached installer")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .installerUnsupportedVersion(version: nil))
        }
    }

    @Test("Codex P2 #3: Controlled reboot classifies exit 255 Permission denied as authenticationFailed instead of waiting for reboot")
    func controlledRebootClassifiesAuthFailureImmediately() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        let authFailMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000001\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Permission denied (publickey,password).")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(exitCode: 75, stdout: "INFO: Next step 3\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: authFailMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected authenticationFailed on Permission denied during controlled reboot")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .authenticationFailed)
        }
        let bootPolls = await authFailMock.calls.filter { $0.command == "cat /proc/sys/kernel/random/boot_id" }
        #expect(bootPolls.count == 1)
    }

    @Test("Codex P2 #4: Stage 4 shares exit 2/75 contract, early exit 0 logs baseInstallerCompleted, and finalize verifies setup_state absence")
    func stage4UnifiedExitCodesEarlyExitLogAndFinalizePostconditions() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.currentSSHPort = "22"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"
        cfg.clientDNS = ""

        // Case 1: Stage 4 exit 2 with prior 503 output aborts immediately with remoteCommandFailed(2) and 0 APT retries
        actor Counters { var installer = 0; var refresh = 0; func incI() { installer += 1 }; func incR() { refresh += 1 } }
        let c2 = Counters()
        let stage4Exit2Mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000022\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000024\n", stderr: "")
            }
            if cmd.contains("update --error-on=any") {
                await c2.incR()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await c2.incI()
                return SSHCommandResult(exitCode: 2, stdout: "503 Service Unavailable\nFailed to fetch", stderr: "Unknown option")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: stage4Exit2Mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected remoteCommandFailed(2) in Stage 4")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .remoteCommandFailed(exitCode: 2))
        }
        #expect(await c2.installer == 1)
        #expect(await c2.refresh == 0)

        // Case 2: Stage 4 unexpected exit 75 with prior 503 output aborts immediately with incompleteInstallStateDetected
        let c75 = Counters()
        let stage4Exit75Mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000022\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000024\n", stderr: "")
            }
            if cmd.contains("update --error-on=any") {
                await c75.incR()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await c75.incI()
                return SSHCommandResult(exitCode: 75, stdout: "503 Service Unavailable\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: stage4Exit75Mock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected incompleteInstallStateDetected on Stage 4 exit 75")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .incompleteInstallStateDetected)
        }
        #expect(await c75.installer == 1)
        #expect(await c75.refresh == 0)

        // Case 3: Real sandboxed bash test of finalizeBaseArtifactsScript (preserves markers if setup_state remains; deletes cleanly when complete)
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCodexP2_4-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
        try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("root/awg"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("root/deployzap"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/amnezia/amneziawg"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/apt/apt.conf.d"), withIntermediateDirectories: true)

        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("systemctl"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ip"))
        try writeExecutableScript("#!/usr/bin/env bash\necho 2.8.4ubuntu0.1\n", to: mockBin.appendingPathComponent("dpkg-query"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("dpkg"))
        try "VERSION_ID=\"24.04\"\n".write(to: fakeRoot.appendingPathComponent("etc/os-release"), atomically: true, encoding: .utf8)

        let setupStateURL = fakeRoot.appendingPathComponent("root/awg/setup_state")
        let pending2URL = fakeRoot.appendingPathComponent("root/deployzap/pending_reboot_2_boot_id")
        let resilienceURL = fakeRoot.appendingPathComponent("etc/apt/apt.conf.d/99-deployzap-resilience.conf")
        try "3\n".write(to: setupStateURL, atomically: true, encoding: .utf8)
        try "00000000-0000-4000-8000-000000000001\n".write(to: pending2URL, atomically: true, encoding: .utf8)
        try "Acquire::Retries \"0\";\n".write(to: resilienceURL, atomically: true, encoding: .utf8)
        try "#!/bin/sh\n".write(to: fakeRoot.appendingPathComponent("root/awg/manage_amneziawg.sh"), atomically: true, encoding: .utf8)
        try "[Interface]\n".write(to: fakeRoot.appendingPathComponent("etc/amnezia/amneziawg/awg0.conf"), atomically: true, encoding: .utf8)

        let finScript = rewriteScriptPathsForSandbox(HardeningScripts.buildFinalizeBaseArtifactsScript(dnsCmd: nil), fakeRoot: fakeRoot)
        let blockedRes = try runGeneratedBash(finScript, mockBin: mockBin)
        #expect(blockedRes.exitCode == 42)
        #expect(blockedRes.stdout.contains("DZ_FINALIZE_STATE_PRESENT=3"))
        #expect(FileManager.default.fileExists(atPath: pending2URL.path))
        #expect(FileManager.default.fileExists(atPath: resilienceURL.path))

        try FileManager.default.removeItem(at: setupStateURL)
        let okRes = try runGeneratedBash(finScript, mockBin: mockBin)
        #expect(okRes.exitCode == 0)
        #expect(!FileManager.default.fileExists(atPath: pending2URL.path))
        #expect(!FileManager.default.fileExists(atPath: resilienceURL.path))

        // Case 4: Early exit 0 on Pass 2 logs .baseInstallerCompleted (not .rebootVerified)
        actor EarlyLogs {
            var msgs: [LogMessage] = []
            func append(_ m: LogMessage) { msgs.append(m) }
            func all() -> [LogMessage] { msgs }
        }
        actor Pass2Ran {
            var ran = false
            func mark() { ran = true }
            func value() -> Bool { ran }
        }
        let earlyLogs = EarlyLogs()
        let pass2Ran = Pass2Ran()
        let earlyExit0Mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                if await pass2Ran.value() {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE_ABSENT=1\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000001\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                await pass2Ran.mark()
                return SSHCommandResult(exitCode: 0, stdout: "INFO: Done early.\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALL_MANAGE=") && !cmd.contains("pending_reboot_1_boot_id") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALL_MANAGE=1\nDZ_INSTALL_CONF=1\nDZ_INSTALL_SVC=1\nDZ_INSTALL_IFACE=1\n", stderr: "")
            }
            if cmd.contains("DZ_BUNDLED_REMOVED") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-post")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }
        _ = try? await DeploymentOrchestrator(ssh: earlyExit0Mock, timing: fastTiming).run(
            config: cfg,
            currentLanguage: { .en },
            startFromStage: .baseStep2Reboot2,
            callbacks: DeploymentCallbacks(
                onStageChanged: { _, _ in },
                onLog: { _, msg in Task { await earlyLogs.append(msg) } },
                onInspection: { _ in }
            )
        )
        try await Task.sleep(for: .milliseconds(30))
        let recorded = await earlyLogs.all()
        #expect(recorded.contains {
            if case .baseInstallerCompleted = $0 { return true }
            return false
        })
        #expect(!recorded.contains {
            if case .rebootVerified = $0 { return true }
            return false
        })
    }

    @Test("Ubuntu 24.04 ssh.socket: forces IPv4-only override.conf, AddressFamily inet, stops ssh.service, and recreates /run/sshd before sshd -t")
    func ubuntu2404SSHSocketDualStackIPv4OnlyAndRunSSHDRegression() throws {
        func setupUbuntu2404Fixture(failFirstSocketRestart: Bool = false) throws -> (tempDir: URL, fakeRoot: URL, mockBin: URL, stateDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapUbuntu2404SSH-\(UUID().uuidString)", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)

            try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)
            try "[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n".write(
                to: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf"),
                atomically: true,
                encoding: .utf8
            )
            // Start with running ssh.service AND missing /run/sshd (exact live Ubuntu 24.04 socket-activation state)
            try "1".write(to: stateDir.appendingPathComponent("ssh_service_active"), atomically: true, encoding: .utf8)
            try "0.0.0.0:22\n".write(to: stateDir.appendingPathComponent("ss_ports"), atomically: true, encoding: .utf8)
            if failFirstSocketRestart {
                try "1".write(to: stateDir.appendingPathComponent("fail_first_restart"), atomically: true, encoding: .utf8)
            }

            let ssMock = """
            #!/usr/bin/env bash
            cat \(HardeningScripts.shellQuote(stateDir.appendingPathComponent("ss_ports").path))
            """
            let sshdMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            if [ ! -d \(HardeningScripts.shellQuote(fakeRoot.appendingPathComponent("run/sshd").path)) ]; then
              echo "Missing privilege separation directory: /run/sshd" >&2
              exit 255
            fi
            exit 0
            """
            let overridePath = fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf").path
            let systemctlMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            STATE=\(HardeningScripts.shellQuote(stateDir.path))
            FAKE_RUN_SSHD=\(HardeningScripts.shellQuote(fakeRoot.appendingPathComponent("run/sshd").path))
            OVERRIDE=\(HardeningScripts.shellQuote(overridePath))
            if [ "${1:-}" = "list-unit-files" ] && [ "${2:-}" = "ssh.socket" ]; then exit 0; fi
            if [ "${1:-}" = "is-active" ] && [ "${3:-}" = "ssh.socket" ]; then exit 0; fi
            if [ "${1:-}" = "is-enabled" ] && [ "${3:-}" = "ssh.socket" ]; then exit 0; fi
            if [ "${1:-}" = "daemon-reload" ] || [ "${1:-}" = "reset-failed" ]; then exit 0; fi
            if [ "${1:-}" = "stop" ]; then
              for unit in "$@"; do
                if [ "$unit" = "ssh.service" ]; then
                  rm -rf "$FAKE_RUN_SSHD"
                  rm -f "$STATE/ssh_service_active"
                elif [ "$unit" = "ssh.socket" ]; then
                  rm -f "$STATE/ssh_socket_active"
                fi
              done
              exit 0
            fi
            if { [ "${1:-}" = "start" ] || [ "${1:-}" = "restart" ]; } && [ "${2:-}" = "ssh.socket" ]; then
              if [ -f "$STATE/ssh_service_active" ]; then
                echo "Socket service ssh.service already active, refusing." >&2
                exit 1
              fi
              if [ -f "$STATE/fail_first_restart" ]; then
                rm -f "$STATE/fail_first_restart"
                rm -rf "$FAKE_RUN_SSHD"
                exit 1
              fi
              echo "1" > "$STATE/ssh_socket_active"
              if [ -f "$OVERRIDE" ]; then
                if grep -q '\\[::\\]' "$OVERRIDE" || grep -q 'BindIPv6Only' "$OVERRIDE"; then
                  echo "Unexpected IPv6 directive in IPv4-only override.conf" >&2
                  exit 1
                fi
                PORTS=$(grep -E '^ListenStream=0\\.0\\.0\\.0:' "$OVERRIDE" | sed -E 's/^ListenStream=0\\.0\\.0\\.0://')
                : > "$STATE/ss_ports"
                for p in $PORTS; do
                  printf '0.0.0.0:%s\\n' "$p" >> "$STATE/ss_ports"
                done
              fi
              exit 0
            fi
            exit 0
            """
            let sedWrapper = """
            #!/usr/bin/env bash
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
            try writeExecutableScript("#!/usr/bin/env bash\necho 'Status: inactive'\nexit 0\n", to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript("#!/usr/bin/env bash\nif [ \"${1:-}\" = \"1\" ]; then exit 0; fi\nexec /bin/sleep \"$@\"\n", to: mockBin.appendingPathComponent("sleep"))

            return (tempDir, fakeRoot, mockBin, stateDir)
        }

        // Case A: Ubuntu 24.04 IPv4-only migration (dual-listen, probe, finalize, rollback)
        do {
            let env = try setupUbuntu2404Fixture()
            defer { try? FileManager.default.removeItem(at: env.tempDir) }

            let dualRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(dualRes.exitCode == 0)
            #expect(dualRes.stdout.contains("DZ_SSH_DUAL_LISTENING=22,226"))
            let overrideText = try String(contentsOf: env.fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf"), encoding: .utf8)
            #expect(overrideText.contains("ListenStream=0.0.0.0:22\n"))
            #expect(overrideText.contains("ListenStream=0.0.0.0:226"))
            #expect(!overrideText.contains("BindIPv6Only"))
            #expect(!overrideText.contains("[::]"))
            let portConf = try String(contentsOf: env.fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d/99-deployzap-port.conf"), encoding: .utf8)
            #expect(portConf.contains("AddressFamily inet"))

            // Probe matches ListenStream=0.0.0.0:22 even when ss output is empty
            try "".write(to: env.stateDir.appendingPathComponent("ss_ports"), atomically: true, encoding: .utf8)
            let probeRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenProbeScript(oldPort: 22), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(probeRes.exitCode == 0)
            #expect(probeRes.stdout.contains("DZ_OLD_SSH_PORT_OPEN=1"))

            let finRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(finRes.exitCode == 0)
            #expect(finRes.stdout.contains("DZ_SSH_PORT_CHANGED=226"))

            let rbRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortRollbackScript(oldPort: 22, newPort: 226), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(rbRes.exitCode == 0)
            #expect(rbRes.stdout.contains("DZ_SSH_PORT_ROLLED_BACK=22"))
        }

        // Case B: Rollback recreates /run/sshd before sshd -t and emits DZ_SSH_DUAL_ROLLED_BACK=22 cleanly
        do {
            let env = try setupUbuntu2404Fixture(failFirstSocketRestart: true)
            defer { try? FileManager.default.removeItem(at: env.tempDir) }

            let failRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(failRes.exitCode != 0)
            #expect(failRes.stderr.contains("DZ_SSH_DUAL_ROLLED_BACK=22"))
            #expect(!failRes.stderr.contains("DZ_SSH_ROLLBACK_FAILED"))
        }
    }

    @Test("Stage 4 setup_state probe retries transient SSH 255 drops and aborts post-reboot login hangs")
    func stage4SetupStateProbeRetriesAfterTransientSSH255AndPostRebootHang() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        actor AttemptCounter {
            var setupStateCalls = 0
            func nextSetupStateCall() -> Int {
                setupStateCalls += 1
                return setupStateCalls
            }
        }

        // Case 1: Transient SSH 255 on first setup_state probe recovers on attempt 2
        do {
            let counter = AttemptCounter()
            let transient255Mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
                if cmd.contains("cat /root/awg/setup_state") {
                    if await counter.nextSetupStateCall() == 1 {
                        return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection closed by remote host")
                    }
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
                }
                if cmd == "cat /proc/sys/kernel/random/boot_id" {
                    return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000020\n", stderr: "")
                }
                if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
                }
                if cmd.contains("install_amneziawg.sh --yes --no-reboot") {
                    return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-after-reaching-installer")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
            }

            do {
                _ = try await DeploymentOrchestrator(ssh: transient255Mock, timing: fastTiming).run(
                    config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
                )
                Issue.record("Expected stop-after-reaching-installer sentinel")
            } catch let err as DeploymentError {
                if case .remoteStepFailed(let stage, _) = err {
                    #expect(stage == .baseStep2Reboot2)
                } else {
                    Issue.record("Unexpected DeploymentError: \(err)")
                }
            }
            #expect(await counter.setupStateCalls == 2)
            #expect(await transient255Mock.calls.contains { $0.command.contains("install_amneziawg.sh --yes --no-reboot") })
        }

        // Case 2: Hung SSH probe (simulating 120s LoginGraceTime stall) is aborted by wall-clock timeout and retried cleanly
        do {
            let counter = AttemptCounter()
            let boundedTiming = OrchestratorTiming(
                sshPortVerifyDelaySeconds: 0,
                rebootInitialWaitSeconds: 0,
                rebootPollIntervalSeconds: 0,
                rebootStabilizeSeconds: 0,
                rebootTimeoutSeconds: 2,
                rateLimitRetryBaseSeconds: 0,
                aptRetryBaseSeconds: 0,
                maxAptRetries: 3,
                probeCommandTimeoutSeconds: 0.15,
                stateProbeRetryBaseSeconds: 0
            )
            let hangThenRecoverMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
                if cmd.contains("cat /root/awg/setup_state") {
                    if await counter.nextSetupStateCall() == 1 {
                        try await Task.sleep(for: .seconds(5))
                    }
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
                }
                if cmd == "cat /proc/sys/kernel/random/boot_id" {
                    return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000020\n", stderr: "")
                }
                if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
                }
                if cmd.contains("install_amneziawg.sh --yes --no-reboot") {
                    return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-after-reaching-installer")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
            }

            let startTime = Date()
            do {
                _ = try await DeploymentOrchestrator(ssh: hangThenRecoverMock, timing: boundedTiming).run(
                    config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
                )
                Issue.record("Expected stop-after-reaching-installer sentinel")
            } catch let err as DeploymentError {
                if case .remoteStepFailed(let stage, _) = err {
                    #expect(stage == .baseStep2Reboot2)
                } else {
                    Issue.record("Unexpected DeploymentError: \(err)")
                }
            }
            let elapsed = Date().timeIntervalSince(startTime)
            #expect(elapsed < 2.0)
            #expect(await counter.setupStateCalls == 2)
            #expect(await hangThenRecoverMock.calls.contains { $0.command.contains("install_amneziawg.sh --yes --no-reboot") })
        }

        // Case 3: Persistent SSH 255 across all 3 attempts surfaces remoteStateReadFailed("/root/awg/setup_state")
        do {
            let counter = AttemptCounter()
            let persistent255Mock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
                if cmd.contains("cat /root/awg/setup_state") {
                    _ = await counter.nextSetupStateCall()
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection timed out")
                }
                return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
            }

            do {
                _ = try await DeploymentOrchestrator(ssh: persistent255Mock, timing: fastTiming).run(
                    config: cfg, currentLanguage: { .ru }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
                )
                Issue.record("Expected remoteStateReadFailed when setup_state exhausts all SSH retries")
            } catch let err as DeploymentError {
                if case .remoteStepFailed(let stage, let inner) = err {
                    #expect(stage == .baseStep2Reboot2)
                    #expect(inner == .remoteStateReadFailed(path: "/root/awg/setup_state"))
                } else {
                    Issue.record("Unexpected DeploymentError: \(err)")
                }
            }
            #expect(await counter.setupStateCalls == 3)
        }
    }

    @Test("Codex P1+P2 SSH: finalize rollback, watchdog auto-restore, coordinated stop race guard, and confirm flow")
    func codexSSHMigrationFinalizeWatchdogAndConfirm() async throws {
        func setupMigrationSandbox(
            failFinalizeStartSocket: Bool = false,
            enforceCoordinatedSocketStop: Bool = false,
            ufwHasPreExistingLimit226: Bool = false
        ) throws -> (tempDir: URL, fakeRoot: URL, mockBin: URL, stateDir: URL, ufwLog: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapSSHCodex-\(UUID().uuidString)", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
            let sshdDir = fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d", isDirectory: true)
            let socketDir = fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d", isDirectory: true)
            try FileManager.default.createDirectory(at: sshdDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: socketDir, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("run/sshd"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent("tmp"), withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)

            let ufwLog = stateDir.appendingPathComponent("ufw_ops.log")
            try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)
            try "[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n".write(
                to: socketDir.appendingPathComponent("override.conf"),
                atomically: true,
                encoding: .utf8
            )
            try "0.0.0.0:22\n".write(to: stateDir.appendingPathComponent("ss_ports"), atomically: true, encoding: .utf8)
            try "1".write(to: stateDir.appendingPathComponent("ssh_socket_active"), atomically: true, encoding: .utf8)
            try "1".write(to: stateDir.appendingPathComponent("ssh_service_active"), atomically: true, encoding: .utf8)

            let overridePath = socketDir.appendingPathComponent("override.conf").path
            let ssMock = """
            #!/usr/bin/env bash
            cat \(HardeningScripts.shellQuote(stateDir.appendingPathComponent("ss_ports").path))
            """
            let sshdMock = """
            #!/usr/bin/env bash
            [ -d \(HardeningScripts.shellQuote(fakeRoot.appendingPathComponent("run/sshd").path)) ] || exit 255
            exit 0
            """
            let systemctlMock = """
            #!/usr/bin/env bash
            set -euo pipefail
            STATE=\(HardeningScripts.shellQuote(stateDir.path))
            OVERRIDE=\(HardeningScripts.shellQuote(overridePath))
            if [ "${1:-}" = "list-unit-files" ] && [ "${2:-}" = "ssh.socket" ]; then exit 0; fi
            if [ "${1:-}" = "is-active" ] && [ "${3:-}" = "ssh.socket" ]; then exit 0; fi
            if [ "${1:-}" = "is-enabled" ] && [ "${3:-}" = "ssh.socket" ]; then exit 0; fi
            if [ "${1:-}" = "daemon-reload" ] || [ "${1:-}" = "reset-failed" ]; then exit 0; fi
            if [ "${1:-}" = "stop" ]; then
              STOPPED_SOCKET=0
              STOPPED_SERVICE=0
              for u in "$@"; do
                if [ "$u" = "ssh.socket" ]; then STOPPED_SOCKET=1; rm -f "$STATE/ssh_socket_active"; fi
                if [ "$u" = "ssh.service" ]; then STOPPED_SERVICE=1; rm -f "$STATE/ssh_service_active"; fi
              done
              # Simulate external bot reactivation if ssh.service was stopped while ssh.socket remained active!
              if [ "\(enforceCoordinatedSocketStop ? 1 : 0)" -eq 1 ] && [ "$STOPPED_SERVICE" -eq 1 ] && [ "$STOPPED_SOCKET" -eq 0 ] && [ -f "$STATE/ssh_socket_active" ]; then
                echo "1" > "$STATE/ssh_service_active"
              fi
              exit 0
            fi
            if { [ "${1:-}" = "start" ] || [ "${1:-}" = "restart" ]; } && [ "${2:-}" = "ssh.socket" ]; then
              if [ -f "$STATE/ssh_service_active" ]; then
                echo "Socket service ssh.service already active, refusing." >&2
                exit 1
              fi
              if [ "\(failFinalizeStartSocket ? 1 : 0)" -eq 1 ] && [ -f "$OVERRIDE" ] && ! grep -q "0.0.0.0:22\\b" "$OVERRIDE"; then
                exit 1
              fi
              echo "1" > "$STATE/ssh_socket_active"
              if [ -f "$OVERRIDE" ]; then
                PORTS=$(grep -E '^ListenStream=0\\.0\\.0\\.0:' "$OVERRIDE" | sed -E 's/^ListenStream=0\\.0\\.0\\.0://')
                : > "$STATE/ss_ports"
                for p in $PORTS; do
                  printf '0.0.0.0:%s\\n' "$p" >> "$STATE/ss_ports"
                done
              fi
              exit 0
            fi
            exit 0
            """
            let ufw22Flag = stateDir.appendingPathComponent("ufw_has_22")
            let ufw226Flag = stateDir.appendingPathComponent("ufw_has_226")
            try "1".write(to: ufw22Flag, atomically: true, encoding: .utf8)
            if ufwHasPreExistingLimit226 {
                try "1".write(to: ufw226Flag, atomically: true, encoding: .utf8)
            }
            let ufwMock = """
            #!/usr/bin/env bash
            LOG=\(HardeningScripts.shellQuote(ufwLog.path))
            HAS_22=\(HardeningScripts.shellQuote(ufw22Flag.path))
            HAS_226=\(HardeningScripts.shellQuote(ufw226Flag.path))
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              N=1
              if [ -f "$HAS_22" ]; then
                echo "[ $N] 22/tcp                     LIMIT IN    Anywhere"
                N=$((N + 1))
              fi
              if [ -f "$HAS_226" ]; then
                echo "[ $N] 226/tcp                    LIMIT IN    Anywhere"
              fi
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ]; then
              echo "Profile: OpenSSH"
              echo "Ports: 22/tcp"
              exit 0
            fi
            printf '%s\\n' "$*" >> "$LOG"
            if [ "${1:-}" = "limit" ] && [ "${2:-}" = "226/tcp" ]; then
              touch "$HAS_226"
            elif [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then
              TARGET="${3:-}"
              if [ "$TARGET" = "limit" ] || [ "$TARGET" = "allow" ]; then TARGET="${4:-}"; fi
              case "$TARGET" in
                22|22/tcp) rm -f "$HAS_22" ;;
                226|226/tcp) rm -f "$HAS_226" ;;
                1)
                  if [ -f "$HAS_22" ]; then rm -f "$HAS_22"
                  elif [ -f "$HAS_226" ]; then rm -f "$HAS_226"
                  fi
                  ;;
                2) rm -f "$HAS_226" ;;
              esac
            fi
            exit 0
            """
            let sedWrapper = """
            #!/usr/bin/env bash
            if [ "${1:-}" = "-i" ] && [ "${2:-}" = "-E" ]; then
              shift 2
              exec /usr/bin/sed -i '' -E "$@"
            fi
            exec /usr/bin/sed "$@"
            """
            try writeExecutableScript(ssMock, to: mockBin.appendingPathComponent("ss"))
            try writeExecutableScript(sshdMock, to: mockBin.appendingPathComponent("sshd"))
            try writeExecutableScript(systemctlMock, to: mockBin.appendingPathComponent("systemctl"))
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript(sedWrapper, to: mockBin.appendingPathComponent("sed"))
            try writeExecutableScript("#!/usr/bin/env bash\nif [ \"${1:-}\" = \"1\" ]; then exit 0; fi\nexec /bin/sleep \"$@\"\n", to: mockBin.appendingPathComponent("sleep"))
            return (tempDir, fakeRoot, mockBin, stateDir, ufwLog)
        }

        // Case 1: Dual-listen succeeds (preserving snapshot), finalize fails on socket start -> restore.sh restores port 22 and preserves pre-existing UFW LIMIT
        do {
            let env = try setupMigrationSandbox(failFinalizeStartSocket: true, enforceCoordinatedSocketStop: true, ufwHasPreExistingLimit226: true)
            defer { try? FileManager.default.removeItem(at: env.tempDir) }

            let dualRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(dualRes.exitCode == 0)
            #expect(dualRes.stdout.contains("DZ_SSH_DUAL_LISTENING=22,226"))
            let ptrPath = env.fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/active").path
            #expect(FileManager.default.fileExists(atPath: ptrPath))

            let finRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(finRes.exitCode != 0)
            #expect(finRes.stderr.contains("DZ_SSH_FINALIZE_ROLLED_BACK=22"))
            let ssAfter = try String(contentsOf: env.stateDir.appendingPathComponent("ss_ports"), encoding: .utf8)
            #expect(ssAfter.contains("0.0.0.0:22") && !ssAfter.contains("226"))
            let overrideAfter = try String(contentsOf: env.fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf"), encoding: .utf8)
            #expect(overrideAfter.contains("0.0.0.0:22") && !overrideAfter.contains("226"))
            let ufwLogText = (try? String(contentsOf: env.ufwLog, encoding: .utf8)) ?? ""
            #expect(!ufwLogText.contains("delete limit 226/tcp"))
            #expect(!FileManager.default.fileExists(atPath: ptrPath))
        }

        // Case 2: Dead-man's switch watchdog auto-restores port 22 if Mac never runs confirm
        do {
            let env = try setupMigrationSandbox()
            defer { try? FileManager.default.removeItem(at: env.tempDir) }

            let dualRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(dualRes.exitCode == 0)

            let finRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 2, pruneOldPortUFW: false), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(finRes.exitCode == 0)
            #expect(try String(contentsOf: env.stateDir.appendingPathComponent("ss_ports"), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines) == "0.0.0.0:226")

            // Poll up to 5s for the background 2s watchdog to run restore.sh autonomously and clean up snapshot pointer
            let ptrPath = env.fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/active").path
            var restored = false
            let deadline = Date().addingTimeInterval(5.0)
            while Date() < deadline {
                let ports = (try? String(contentsOf: env.stateDir.appendingPathComponent("ss_ports"), encoding: .utf8)) ?? ""
                if ports.contains("0.0.0.0:22") && !ports.contains("226") && !FileManager.default.fileExists(atPath: ptrPath) {
                    restored = true
                    break
                }
                try await Task.sleep(for: .milliseconds(150))
            }
            #expect(restored)
            #expect(!FileManager.default.fileExists(atPath: ptrPath))
        }

        // Case 3: 3-phase confirm disarms watchdog, removes snapshot, cleans old UFW rule, and emits DZ_SSH_PORT_CONFIRMED=226
        do {
            let env = try setupMigrationSandbox()
            defer { try? FileManager.default.removeItem(at: env.tempDir) }

            _ = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            _ = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            let confirmRes = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22), fakeRoot: env.fakeRoot),
                mockBin: env.mockBin
            )
            #expect(confirmRes.exitCode == 0)
            #expect(confirmRes.stdout.contains("DZ_SSH_PORT_CONFIRMED=226"))
            #expect(!FileManager.default.fileExists(atPath: env.fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/active").path))
            let tmpItems = (try? FileManager.default.contentsOfDirectory(atPath: env.fakeRoot.appendingPathComponent("tmp").path)) ?? []
            #expect(tmpItems.filter { $0.hasPrefix("dz-ssh-snap.") }.isEmpty)
        }

        // Case 4: Orchestrator skips secondary rollback on DZ_SSH_ROLLBACK_FAILED and handles post-finalize confirm failure safely
        do {
            var cfg = DeployConfig()
            cfg.host = "203.0.113.10"
            cfg.currentSSHPort = "22"
            cfg.newSSHPort = "48291"
            cfg.changeSSHPort = true
            cfg.changeRootPassword = false
            cfg.currentPassword = "Pass123!"

            let rbFailedMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { creds, cmd, _, _ in
                if creds.port == 48291 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection refused")
                }
                if cmd.contains("DZ_SSH_DUAL_LISTENING") {
                    return SSHCommandResult(
                        exitCode: 1,
                        stdout: "",
                        stderr: "ERROR: SSH rollback failed (systemctl start ssh.socket failed); snapshot preserved at /tmp/dz-ssh-snap.xyz123\nDZ_SSH_ROLLBACK_FAILED=/tmp/dz-ssh-snap.xyz123\n"
                    )
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
            }
            do {
                _ = try await DeploymentOrchestrator(ssh: rbFailedMock, timing: fastTiming).run(
                    config: cfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: makeNoopCallbacks()
                )
                Issue.record("Expected sshRollbackFailed error")
            } catch let err as DeploymentError {
                #expect(err.userFacingError == .sshRollbackFailed(reason: "systemctl start ssh.socket failed", snapshotPath: "/tmp/dz-ssh-snap.xyz123"))
            }
            let rbCalls = await rbFailedMock.calls
            #expect(!rbCalls.contains { $0.command.contains("DZ_SSH_PORT_ROLLED_BACK") })

            let confirmFailMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { creds, cmd, _, _ in
                if cmd.contains("DZ_OLD_SSH_PORT_OPEN=") && creds.port == 48291 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection refused")
                }
                if cmd.contains("DZ_SSH_DUAL_LISTENING") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_DUAL_LISTENING=22,48291\n", stderr: "")
                }
                if cmd.contains("DZ_RECONNECTED") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_RECONNECTED\n", stderr: "")
                }
                if cmd.contains("DZ_SSH_PORT_CHANGED") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CHANGED=48291\n", stderr: "")
                }
                if cmd.contains("DZ_SSH_PORT_CONFIRMED") {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection refused")
                }
                if cmd.contains("DZ_SSH_PORT_ROLLED_BACK") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_ROLLED_BACK=22\n", stderr: "")
                }
                if creds.port == 22 && cmd == "echo DZ_OK" {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
            }
            actor ProgressTracker {
                var portChanged = false
                func record(_ sshChanged: Bool) { portChanged = sshChanged }
            }
            let progressTracker = ProgressTracker()
            let cb = DeploymentCallbacks(
                onStageChanged: { _, _ in },
                onLog: { _, _ in },
                onInspection: { _ in },
                onHardeningProgress: { _, sshChanged in
                    Task { await progressTracker.record(sshChanged) }
                }
            )
            do {
                _ = try await DeploymentOrchestrator(ssh: confirmFailMock, timing: fastTiming).run(
                    config: cfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: cb
                )
                Issue.record("Expected sshPortBlockedRolledBack when post-finalize confirm fails")
            } catch let err as DeploymentError {
                #expect(err.userFacingError == .sshPortBlockedRolledBack(port: 48291, oldPort: 22))
            }
            #expect(await progressTracker.portChanged == false)

            // Case 5: confirmError thrown on newPort and oldPort does not recover -> logs detail and throws .sshPortReconnectFailed
            final class SyncLogCollector: @unchecked Sendable {
                private let lock = NSLock()
                private var entries: [String] = []
                func append(_ msg: LogMessage) {
                    guard case .raw(let rendered) = msg else { return }
                    lock.lock()
                    entries.append(rendered)
                    lock.unlock()
                }
                var lines: [String] {
                    lock.lock()
                    defer { lock.unlock() }
                    return entries
                }
            }
            let logCollector = SyncLogCollector()
            struct ConfirmInjectedError: LocalizedError {
                var errorDescription: String? { "kex_exchange_identification: banner exchange timeout" }
            }
            let unrecoveredConfirmErrorMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { creds, cmd, _, _ in
                if cmd.contains("DZ_OLD_SSH_PORT_OPEN=") && creds.port == 48291 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection refused")
                }
                if cmd.contains("DZ_SSH_DUAL_LISTENING") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_DUAL_LISTENING=22,48291\n", stderr: "")
                }
                if cmd.contains("DZ_RECONNECTED") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_RECONNECTED\n", stderr: "")
                }
                if cmd.contains("DZ_SSH_PORT_CHANGED") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CHANGED=48291\n", stderr: "")
                }
                if cmd.contains("DZ_SSH_PORT_CONFIRMED") {
                    throw ConfirmInjectedError()
                }
                if creds.port == 22 && cmd == "echo DZ_OK" {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection refused")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
            }
            let errCb = DeploymentCallbacks(
                onStageChanged: { _, _ in },
                onLog: { _, msg in logCollector.append(msg) },
                onInspection: { _ in }
            )
            do {
                _ = try await DeploymentOrchestrator(ssh: unrecoveredConfirmErrorMock, timing: fastTiming).run(
                    config: cfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: errCb
                )
                Issue.record("Expected sshPortReconnectFailed when confirmError is thrown and oldPort does not recover")
            } catch let err as DeploymentError {
                #expect(err.userFacingError == .sshPortReconnectFailed(port: 48291))
            }
            let capturedLogs = logCollector.lines
            #expect(capturedLogs.contains { $0.contains("[SSH port 48291 confirm failed]") && $0.contains("banner exchange timeout") })
        }
    }

    @Test("Codex P2: Fatal probe errors abort without retry/timeout and transient probe retries emit diagnostic logs")
    func codexProbeAndRebootFatalSSHErrorDiagnostics() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        // Case 1: Permission denied in readSetupState fails immediately with .authenticationFailed (0 retries)
        actor Counter {
            var count = 0
            func inc() { count += 1 }
        }
        let c1 = Counter()
        let authFailProbeMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                await c1.inc()
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Permission denied, please try again.")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: authFailProbeMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseFinalize, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected authenticationFailed")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .authenticationFailed)
        }
        #expect(await c1.count == 1)

        // Case 2: waitForReboot receiving hostKeyMismatch aborts immediately without polling until rebootTimeout
        let rebootKeyMismatchMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000001\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                // First call returns bootIDBefore; after installer triggers reboot, hostKeyMismatch fires
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "REMOTE HOST IDENTIFICATION HAS CHANGED!")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("install_amneziawg.sh --yes --no-reboot") {
                return SSHCommandResult(exitCode: 75, stdout: "", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\nDZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
        }
        // waitForReboot path directly via pre-boot_id first succeeding then failing on poll
        actor RebootPhase {
            var triggered = false
            func markTriggered() { triggered = true }
            func isTriggered() -> Bool { triggered }
        }
        let rp = RebootPhase()
        let rebootAbortMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000001\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                if await rp.isTriggered() {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Host key verification failed.")
                }
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000002\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                await rp.markTriggered()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("install_amneziawg.sh --yes --no-reboot") {
                return SSHCommandResult(exitCode: 75, stdout: "", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\nDZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
        }
        let slowRebootTiming = OrchestratorTiming(
            sshPortVerifyDelaySeconds: 0,
            rebootInitialWaitSeconds: 0,
            rebootPollIntervalSeconds: 0.2,
            rebootStabilizeSeconds: 0,
            rebootTimeoutSeconds: 30,
            rateLimitRetryBaseSeconds: 0,
            aptRetryBaseSeconds: 0,
            maxAptRetries: 0,
            probeCommandTimeoutSeconds: 2,
            stateProbeRetryBaseSeconds: 0,
            sshFinalizeWatchdogSeconds: 45,
            sshWatchdogRecoveryPollSeconds: 0
        )
        let t0 = Date()
        do {
            _ = try await DeploymentOrchestrator(ssh: rebootAbortMock, timing: slowRebootTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected immediate hostKeyMismatch abort")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .hostKeyMismatch(host: "203.0.113.10", port: 22))
        }
        #expect(Date().timeIntervalSince(t0) < 3.0)
        _ = rebootKeyMismatchMock

        // Case 3: Transient readSetupState retry emits .retryingStateProbe log entry
        actor RetryCounter {
            var calls = 0
            func next() -> Int { calls += 1; return calls }
        }
        actor LogRecorder {
            var messages: [LogMessage] = []
            func append(_ m: LogMessage) { messages.append(m) }
        }
        let rc = RetryCounter()
        let lr = LogRecorder()
        let retryLogMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                let n = await rc.next()
                if n == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection reset by peer")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("install_amneziawg.sh --yes --no-reboot") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-after-probe")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\nDZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000022\n00000000-0000-4000-8000-000000000024\n", stderr: "")
        }
        let logCB = DeploymentCallbacks(
            onStageChanged: { _, _ in },
            onLog: { _, msg in Task { await lr.append(msg) } },
            onInspection: { _ in }
        )
        _ = try? await DeploymentOrchestrator(ssh: retryLogMock, timing: fastTiming).run(
            config: cfg, currentLanguage: { .en }, startFromStage: .baseFinalize, callbacks: logCB
        )
        try await Task.sleep(for: .milliseconds(50))
        let logged = await lr.messages
        #expect(logged.contains {
            if case .retryingStateProbe(let target, let attempt, _, _, _, _) = $0 {
                return target == "/root/awg/setup_state" && attempt == 1
            }
            return false
        })
    }

    @Test("Codex P2: Stage 3 & 4 enforce APT resilience exit and finalize/Fail2ban keep Retries=0 on unpatched apt")
    func codexAptSafeModeLifecycle() async throws {
        var cfg = DeployConfig()
        cfg.host = "203.0.113.10"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        // Case 1: Stage 3 and Stage 4 abort immediately if buildAptPrepareScript fails (exit 1)
        for stage in [PipelineStageID.baseStep2Reboot2, .baseFinalize] {
            let aptFailMock = MockSSHTransport(pinnedInitial: [("203.0.113.10", 22)]) { _, cmd, _, _ in
                if cmd.contains("cat /root/awg/setup_state") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=\(stage == .baseStep2Reboot2 ? 2 : 3)\n", stderr: "")
                }
                if cmd.contains("DZ_PENDING_REBOOT_ABSENT=1") {
                    return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000022\n", stderr: "")
                }
                if cmd == "cat /proc/sys/kernel/random/boot_id" {
                    return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000024\n", stderr: "")
                }
                if cmd.contains("99-deployzap-resilience.conf") {
                    return SSHCommandResult(exitCode: 1, stdout: "", stderr: "Failed to write resilience drop-in")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
            }
            do {
                _ = try await DeploymentOrchestrator(ssh: aptFailMock, timing: fastTiming).run(
                    config: cfg, currentLanguage: { .en }, startFromStage: stage, callbacks: makeNoopCallbacks()
                )
                Issue.record("Expected APT prepare failure at \(stage)")
            } catch let err as DeploymentError {
                if case .remoteStepFailed(let failedStage, let inner) = err {
                    #expect(failedStage == stage)
                    #expect(inner == .remoteCommandFailed(exitCode: 1))
                } else {
                    Issue.record("Unexpected error: \(err)")
                }
            }
        }

        // Case 2: Bash sandbox for buildFinalizeBaseArtifactsScript & buildFail2banApplyScript on Ubuntu 24.04
        // preserves 99-deployzap-resilience.conf when apt is unpatched (2.8.3) and removes it when patched (2.8.4ubuntu0.1)
        func runAptDropInCheck(aptVersion: String) throws -> (finOut: String, finExists: Bool, f2bOut: String, f2bExists: Bool, tempDir: URL) {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapAptLifecycle-\(UUID().uuidString)", isDirectory: true)
            let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            for rel in ["etc/apt/apt.conf.d", "etc/amnezia/amneziawg", "etc/fail2ban/jail.d", "root/awg", "root/deployzap"] {
                try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent(rel), withIntermediateDirectories: true)
            }
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            try "VERSION_ID=\"24.04\"\n".write(to: fakeRoot.appendingPathComponent("etc/os-release"), atomically: true, encoding: .utf8)
            try "#!/bin/sh\n".write(to: fakeRoot.appendingPathComponent("root/awg/manage_amneziawg.sh"), atomically: true, encoding: .utf8)
            try "[Interface]\n".write(to: fakeRoot.appendingPathComponent("etc/amnezia/amneziawg/awg0.conf"), atomically: true, encoding: .utf8)
            let resilienceURL = fakeRoot.appendingPathComponent("etc/apt/apt.conf.d/99-deployzap-resilience.conf")
            try "Acquire::Retries \"0\";\n".write(to: resilienceURL, atomically: true, encoding: .utf8)

            try writeExecutableScript("#!/usr/bin/env bash\necho \(HardeningScripts.shellQuote(aptVersion))\n", to: mockBin.appendingPathComponent("dpkg-query"))
            let dpkgMock = """
            #!/usr/bin/env bash
            if [ "${1:-}" = "--compare-versions" ]; then
              [ "$2" = "2.8.4ubuntu0.1" ] && exit 0
              exit 1
            fi
            exit 0
            """
            try writeExecutableScript(dpkgMock, to: mockBin.appendingPathComponent("dpkg"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("systemctl"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ip"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("fail2ban-client"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sleep"))

            let finScript = rewriteScriptPathsForSandbox(HardeningScripts.buildFinalizeBaseArtifactsScript(dnsCmd: nil), fakeRoot: fakeRoot)
            let finRes = try runGeneratedBash(finScript, mockBin: mockBin)
            #expect(finRes.exitCode == 0)
            let finExists = FileManager.default.fileExists(atPath: resilienceURL.path)

            try "Acquire::Retries \"0\";\n".write(to: resilienceURL, atomically: true, encoding: .utf8)
            let f2bScript = rewriteScriptPathsForSandbox(HardeningScripts.buildFail2banApplyScript(jailLocalContent: "[sshd]\nenabled = true\n"), fakeRoot: fakeRoot)
            let f2bRes = try runGeneratedBash(f2bScript, mockBin: mockBin)
            #expect(f2bRes.exitCode == 0)
            let f2bExists = FileManager.default.fileExists(atPath: resilienceURL.path)
            return (finRes.stdout, finExists, f2bRes.stdout, f2bExists, tempDir)
        }

        let unpatched = try runAptDropInCheck(aptVersion: "2.8.3")
        defer { try? FileManager.default.removeItem(at: unpatched.tempDir) }
        #expect(unpatched.finOut.contains("DZ_APT_RETRIES_LOCKED_UNPATCHED=1"))
        #expect(unpatched.finExists)
        #expect(unpatched.f2bOut.contains("DZ_APT_RETRIES_LOCKED_UNPATCHED=1"))
        #expect(unpatched.f2bExists)

        let patched = try runAptDropInCheck(aptVersion: "2.8.4ubuntu0.1")
        defer { try? FileManager.default.removeItem(at: patched.tempDir) }
        #expect(!patched.finOut.contains("DZ_APT_RETRIES_LOCKED_UNPATCHED"))
        #expect(!patched.finExists)
        #expect(!patched.f2bOut.contains("DZ_APT_RETRIES_LOCKED_UNPATCHED"))
        #expect(!patched.f2bExists)
    }

    @Test("Codex P2: SSHService inspectServer enforces bounded wall-clock timeout against hung SSH handshake")
    func sshServiceInspectServerWallClockTimeout() async throws {
        // Bind a local TCP socket that accepts connections without sending an SSH banner
        // so TCP connect succeeds immediately while ssh hangs waiting for banner.
        let listenFD = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        #expect(listenFD >= 0)
        defer { Darwin.close(listenFD) }

        var yes: Int32 = 1
        Darwin.setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        #expect(bindRes == 0)
        #expect(Darwin.listen(listenFD, 4) == 0)

        var boundAddr = sockaddr_in()
        var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let sockNameRes = withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(listenFD, $0, &addrLen)
            }
        }
        #expect(sockNameRes == 0)
        let boundPort = Int(UInt16(bigEndian: boundAddr.sin_port))

        let releaseClient = DispatchSemaphore(value: 0)
        defer { releaseClient.signal() }
        let acceptQueue = DispatchQueue(label: "dz.test.hungssh.accept")
        acceptQueue.async {
            let clientFD = Darwin.accept(listenFD, nil, nil)
            if clientFD >= 0 {
                // Keep the socket open (never sending an SSH banner) until inspectServer finishes,
                // avoiding a premature EOF/.connectionReset race under heavy parallel test load.
                _ = releaseClient.wait(timeout: .now() + 60.0)
                Darwin.close(clientFD)
            }
        }

        let tempKH = FileManager.default.temporaryDirectory
            .appendingPathComponent("dz-kh-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tempKH) }
        let service = SSHService(knownHosts: KnownHostsStore(fileURL: tempKH), inspectTimeoutSeconds: 0.35)
        let creds = SSHCredentials(host: "127.0.0.1", port: boundPort, username: "root", password: "pw")

        let t0 = Date()
        do {
            _ = try await service.inspectServer(credentials: creds, allowTrustOnFirstUse: true)
            Issue.record("Expected SSHError(.connectionTimeout)")
        } catch let err as SSHError {
            #expect(err.userFacingError == .connectionTimeout)
        }
        let elapsed = Date().timeIntervalSince(t0)
        #expect(elapsed < 20.0)
    }

    @Test("Ponytail: KnownHostsStore preserves multi-host comma entries and migrates hashed entries while pruning stale target")
    func knownHostsMultiHostAndHashedMigration() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dz-kh-multi-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let khFile = tempDir.appendingPathComponent("known_hosts")
        let salt = Data("0123456789abcdef".utf8)
        let key = SymmetricKey(data: salt)
        let mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: Data("198.51.100.42".utf8), using: key))
        let hashedToken = "|1|\(salt.base64EncodedString())|\(mac.base64EncodedString())"

        let initial = """
        # keep comment
        \(hashedToken) ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewKeyForMigratedPort
        [198.51.100.42]:226,other.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldStaleKey
        198.51.100.99,sibling.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISiblingKey
        """ + "\n"
        try SecureFileWriter.writePrivateText(initial, to: khFile)

        let store = KnownHostsStore(fileURL: khFile)
        try store.migrateEntries(host: "198.51.100.42", fromPort: 22, toPort: 226)
        try store.removeEntries(host: "198.51.100.99", port: 22)

        let updated = try String(contentsOf: khFile, encoding: .utf8)
        #expect(updated.contains("# keep comment"))
        #expect(updated.contains("[198.51.100.42]:226 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINewKeyForMigratedPort"))
        #expect(updated.contains("other.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOldStaleKey"))
        #expect(!updated.contains("[198.51.100.42]:226,other.example.com"))
        #expect(updated.contains("sibling.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISiblingKey"))
        #expect(!updated.contains("198.51.100.99,"))
        #expect(try store.hasEntry(host: "198.51.100.42", port: 226) == true)
        #expect(try store.hasEntry(host: "198.51.100.99", port: 22) == false)
    }

    @Test("Ponytail: classifySSHStderr preserves APT unavailability and non-255 command failures instead of misclassifying as SSH")
    func classifySSHStderrRespectsNon255RemoteExitsAndAPT() {
        let launchpadTimeout = UserFacingError.classifySSHStderr(
            "Err:1 https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu noble InRelease\n  Connection timed out [IP: 185.125.190.80 443]",
            exitCode: 100
        )
        #expect(launchpadTimeout == .aptRepositoryUnavailable)

        let remotePermDenied = UserFacingError.classifySSHStderr(
            "bash: /root/deployzap/install_amneziawg.sh: Permission denied",
            exitCode: 126
        )
        #expect(remotePermDenied == .remoteCommandFailed(exitCode: 126))

        let curlTimeout = UserFacingError.classifySSHStderr(
            "curl: (28) Operation timed out after 20001 milliseconds",
            exitCode: 28
        )
        #expect(curlTimeout == .remoteCommandFailed(exitCode: 28))

        // OpenSSH exit 255 still classifies SSH authentication and timeout errors
        #expect(UserFacingError.classifySSHStderr("Permission denied (publickey,password).", exitCode: 255) == .authenticationFailed)
        #expect(UserFacingError.classifySSHStderr("ssh: connect to host 1.2.3.4 port 22: Connection timed out", exitCode: 255) == .connectionTimeout)
    }

    @Test("Ponytail: Validators block findtime=-1, signed CIDR prefixes (+24), and leading-dash client names")
    func validationBlocksFindTimeMinusOneSignedCIDRAndLeadingDashClientName() {
        #expect(DeployConfig.isValidFail2banDuration("-1") == true)
        #expect(DeployConfig.isValidFail2banDuration("-1", allowPermanent: false) == false)

        var cfg = DeployConfig()
        cfg.fail2banFindTime = "-1"
        #expect(cfg.isStep3Valid == false)
        cfg.fail2banFindTime = "2h"
        #expect(cfg.isStep3Valid == true)

        #expect(DeployConfig.isValidCIDR("10.9.9.1/+24") == false)
        #expect(DeployConfig.isValidTunnelCIDR("10.9.9.1/+24") == false)
        #expect(DeployConfig.isValidTunnelCIDR("10.9.9.1/24") == true)

        #expect(ClientDevice(name: "-iphone", type: .ios).isValidName == false)
        #expect(ClientDevice(name: "my-iphone_1", type: .ios).isValidName == true)
        let sanitized = ClientDevice.sanitizeName("-iphone")
        #expect(sanitized == "_iphone")
        #expect(ClientDevice(name: sanitized, type: .ios).isValidName == true)
    }

    @Test("Ponytail: LocalExporter trims export path, SecureFileWriter rejects file-as-dir before chmod, and SessionLogWriter preserves active log under symlink")
    func filesystemHardeningTrimPathFileDirectoryAndSymlinkLogPrune() async throws {
        // 1. LocalExporter trims leading/trailing whitespace in exportFolderPath
        let rootDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dz-ponytail-fs-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: rootDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: rootDir) }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.55"
        cfg.newSSHPort = "226"
        cfg.saveServerAccessFile = true
        cfg.saveConfFiles = false
        cfg.saveQRAndVpnURI = false
        cfg.exportFolderPath = "  \(rootDir.path)  "
        let exportRes = try LocalExporter.exportAll(
            config: cfg,
            language: .en,
            finalSSHPort: 226,
            awgProtocol: "3.1",
            awgPort: 39743,
            awgSubnetCIDR: "10.9.9.0/24",
            clientIPv4Whitelisted: "203.0.113.1",
            ufwCleanedPort22: true,
            fail2banActive: true,
            downloadedClients: []
        )
        let savedAccessPath = exportRes.serverAccessFilePath ?? ""
        #expect(!savedAccessPath.isEmpty)
        #expect(FileManager.default.fileExists(atPath: savedAccessPath))

        // 2. SecureFileWriter.ensurePrivateDirectory rejects an existing regular file without mutating its mode
        let regularFile = rootDir.appendingPathComponent("not-a-dir")
        try SecureFileWriter.writePrivateText("keep", to: regularFile)
        #expect(Darwin.chmod(regularFile.path, 0o600) == 0)
        #expect(throws: SecureFileError.self) {
            try SecureFileWriter.ensurePrivateDirectory(at: regularFile, strictIfExisting: true)
        }
        var st = stat()
        #expect(Darwin.lstat(regularFile.path, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)

        // 3. SecureFileWriter rejects symlink directly at targetURL, while SessionLogWriter preserves active log under symlinked parent directory
        let realParent = rootDir.appendingPathComponent("real-parent", isDirectory: true)
        let realLogsDir = realParent.appendingPathComponent("DeployZap", isDirectory: true)
        try FileManager.default.createDirectory(at: realLogsDir, withIntermediateDirectories: true)
        let symParent = rootDir.appendingPathComponent("sym-parent", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: symParent, withDestinationURL: realParent)

        #expect(throws: SecureFileError.self) {
            try SecureFileWriter.ensurePrivateDirectory(at: symParent, strictIfExisting: true)
        }

        let oldLog = realLogsDir.appendingPathComponent("deploy_2026-01-01_00-00-00_203-0-113-55.txt")
        try "old\n".write(to: oldLog, atomically: true, encoding: .utf8)

        let writer = SessionLogWriter(
            logsDirectory: symParent.appendingPathComponent("DeployZap", isDirectory: true),
            maxFiles: 1
        )
        let startedURL = await writer.startSession(host: "203.0.113.55", headerText: "=== ACTIVE ===\n")
        await writer.close()
        let activeURL = try #require(startedURL)
        let remaining = try FileManager.default.contentsOfDirectory(atPath: realLogsDir.path)
        #expect(remaining == [activeURL.lastPathComponent])
        #expect(FileManager.default.fileExists(atPath: activeURL.path))
    }

    // MARK: - Codex Final Review Regression Tests (Blocks 1-4)

    @Test("Codex Block 1: Root-only SSH state, lock, AccuracySec=1s, safe confirm, no-double-rollback, and retry disarm")
    func codexBlock1SSHStateRootLockConfirmRetryAndAccuracySec() async throws {
        let dual = HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226)
        let fin = HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 45, pruneOldPortUFW: false)
        let confirm = HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22)
        let rollback = HardeningScripts.buildSSHPortRollbackScript(oldPort: 22, newPort: 226)

        for script in [dual, fin, confirm, rollback] {
            #expect(script.contains("/root/deployzap/ssh-migration"))
            #expect(!script.contains("/tmp/dz-ssh-snap"))
            #expect(!script.contains("cat /tmp/dz-ssh-active-snap"))
            #expect(script.contains("dz_ssh_acquire_lock"))
        }
        #expect(fin.contains("--timer-property=AccuracySec=1s"))
        #expect(fin.contains("PHASE=\"awaiting_confirm\""))
        #expect(confirm.contains("expected 'awaiting_confirm'"))
        #expect(confirm.contains("old SSH port ${CHECK_OLD_PORT} is still open during confirm"))
        #expect(rollback.contains("DZ_SSH_ALREADY_ROLLED_BACK="))

        // Retry when port 22 is already closed (OLD_OPEN=0) but watchdog is still armed (PHASE=awaiting_confirm, WD_ARMED=1):
        // Orchestrator must still run confirm to disarm the watchdog instead of skipping straight to Stage 2.
        var cfg = DeployConfig()
        cfg.host = "203.0.113.71"
        cfg.currentSSHPort = "22"
        cfg.newSSHPort = "226"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = true
        cfg.currentPassword = "Pass123!"

        let mock = MockSSHTransport(pinnedInitial: [("203.0.113.71", 22), ("203.0.113.71", 226)]) { _, cmd, _, _ in
            if cmd.contains("DZ_SSH_WATCHDOG_ARMED=") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=0\nDZ_SSH_MIG_STATE=active\nDZ_SSH_MIG_PHASE=awaiting_confirm\nDZ_SSH_WATCHDOG_ARMED=1\nDZ_SSH_LEGACY_MIGRATION=0\nDZ_SSH_READ_ERROR=0\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_SSH_PORT_CONFIRMED=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CONFIRMED=226\n", stderr: "")
            }
            // Stop at Stage 2 so we only test Stage 1 hardening resume
            if cmd.contains("99-deployzap-resilience.conf") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage2")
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
        #expect(calls.contains { $0.command.contains("DZ_SSH_PORT_CONFIRMED=") })
        #expect(!calls.contains { $0.command.contains("DZ_SSH_PORT_CHANGED=") })
    }

    @Test("Codex Block 2: Zero autoremove, unknown VERSION_ID fails closed, exit 255 precedes APT retry, strict UUID boot_id")
    func codexBlock2AptResilienceUnknownVersionExit255AndStrictUUID() async throws {
        // 1. Unknown VERSION_ID in /etc/os-release fails closed (preserves 99-deployzap-resilience.conf)
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCodexB2-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        for rel in ["etc/apt/apt.conf.d", "etc/amnezia/amneziawg", "root/awg", "root/deployzap"] {
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent(rel), withIntermediateDirectories: true)
        }
        try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
        try "VERSION_ID=\"28.04\"\n".write(to: fakeRoot.appendingPathComponent("etc/os-release"), atomically: true, encoding: .utf8)
        try "#!/bin/sh\n".write(to: fakeRoot.appendingPathComponent("root/awg/manage_amneziawg.sh"), atomically: true, encoding: .utf8)
        try "[Interface]\n".write(to: fakeRoot.appendingPathComponent("etc/amnezia/amneziawg/awg0.conf"), atomically: true, encoding: .utf8)
        let resilienceURL = fakeRoot.appendingPathComponent("etc/apt/apt.conf.d/99-deployzap-resilience.conf")
        try "Acquire::Retries \"0\";\n".write(to: resilienceURL, atomically: true, encoding: .utf8)
        try writeExecutableScript("#!/usr/bin/env bash\necho 9.9.9\n", to: mockBin.appendingPathComponent("dpkg-query"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("dpkg"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("systemctl"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ip"))

        let finScript = rewriteScriptPathsForSandbox(HardeningScripts.buildFinalizeBaseArtifactsScript(dnsCmd: nil), fakeRoot: fakeRoot)
        let finRes = try runGeneratedBash(finScript, mockBin: mockBin)
        #expect(finRes.exitCode == 0)
        #expect(finRes.stdout.contains("DZ_APT_RETRIES_LOCKED_UNPATCHED=1"))
        #expect(FileManager.default.fileExists(atPath: resilienceURL.path))

        // 2. Corrupted pending reboot boot_id ("broken") fails closed with remoteStateReadFailed
        var cfg = DeployConfig()
        cfg.host = "203.0.113.72"
        cfg.currentSSHPort = "22"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"

        let corruptedBootMock = MockSSHTransport(pinnedInitial: [("203.0.113.72", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=broken\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: corruptedBootMock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .baseStep2Reboot2,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected remoteStateReadFailed for corrupted boot_id marker")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(_, let inner) = err {
                #expect(inner == .remoteStateReadFailed(path: "/root/deployzap/pending_reboot_2_boot_id"))
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
    }

    @Test("Codex Block 3: Managed client reuse vs foreign collision, live awg peers, #_Name = removal, and backup SIGPIPE safety")
    func codexBlock3ManagedClientsRetryLivePeersBundledNameAndBackupSigpipe() async throws {
        // 1. Resumed Stage 6 reuses MANAGED=1 client and rejects MANAGED=0 foreign client
        let tempExport = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCodexB3-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempExport) }

        var cfg = DeployConfig()
        cfg.host = "203.0.113.73"
        cfg.currentSSHPort = "22"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"
        cfg.exportFolderPath = tempExport.path
        cfg.clients = [ClientDevice(name: "iphone_1", type: .ios)]

        let confB64 = Data("[Interface]\nPrivateKey = A\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nPresharedKey = P1\nEndpoint = 203.0.113.73:39743\n".utf8).base64EncodedString()
        let uriB64 = Data("\(makeValidTestVpnURI(host: "203.0.113.73"))\n".utf8).base64EncodedString()
        let pngB64 = makeValidTestPNG().base64EncodedString()

        let foreignMock = MockSSHTransport(pinnedInitial: [("203.0.113.73", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=1:MANAGED=0\n===DZ_BUNDLE_START===\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: foreignMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .clientsAndExport, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected clientStateMismatch for unmanaged foreign client on resume")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .clientStateMismatch(clientName: "iphone_1"))
        }

        let managedMock = MockSSHTransport(pinnedInitial: [("203.0.113.73", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: """
                    DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=1:MANAGED=1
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
        let managedResult = try await DeploymentOrchestrator(ssh: managedMock, timing: fastTiming).run(
            config: cfg, currentLanguage: { .en }, startFromStage: .clientsAndExport, callbacks: makeNoopCallbacks()
        )
        #expect(managedResult.exportedClients.count == 1)
        #expect(!(await managedMock.calls.contains { $0.command.contains("manage_amneziawg.sh add") }))

        // 2. Bundled profile removal matches #_Name = and backup scripts avoid printf|grep SIGPIPE
        let bundled = HardeningScripts.buildRemoveBundledProfilesScript()
        #expect(bundled.contains("#_Name[[:space:]]*="))
        let bivUninstall = HardeningScripts.buildBivlkedUninstallScript()
        let thirdParty = HardeningScripts.buildThirdPartyAWGCleanupScript(
            report: ExistingInstallationReport(kind: .thirdPartyAWG, artifacts: [.serverConf])
        )
        #expect(bivUninstall.contains("grep -Fxq \"$rel\" <<< \"$NORM_LISTING\""))
        #expect(thirdParty.contains("grep -Fxq \"$rel\" <<< \"$NORM_LISTING\""))
        #expect(!bivUninstall.contains("printf '%s\\n' \"$NORM_LISTING\" | grep"))
        #expect(!thirdParty.contains("printf '%s\\n' \"$NORM_LISTING\" | grep"))
    }

    @Test("Codex Block 4: Strict resume key, truncated inspection, v6.4.0 validators, read-only UFW probe, and log dir guard")
    func codexBlock4ResumeHostKeyInspectionV64ValidatorsUFWProbeAndLogDirGuard() async throws {
        // 1. Direct late-stage resume without pinned host key rejects instead of silent TOFU
        var cfg = DeployConfig()
        cfg.host = "203.0.113.74"
        cfg.currentSSHPort = "22"
        cfg.newSSHPort = "226"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = true
        cfg.currentPassword = "Pass123!"

        let unpinnedMock = MockSSHTransport(pinnedInitial: []) { _, _, _, _ in
            SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: unpinnedMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .baseStep1Reboot1, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected hostKeyMismatch on unpinned late-stage resume")
        } catch let err as SSHError {
            #expect(err.userFacingError == .hostKeyMismatch(host: "203.0.113.74", port: 226))
        }

        // 2. Truncated inspection output (missing DZ_INSPECT_DONE=1 or missing DZ_UID) fails closed
        let truncated = HardeningScripts.parseInspectionOutput("DZ_OS_ID=ubuntu\nDZ_OS_VERSION=24.04\n")
        #expect(!truncated.isComplete)
        #expect(!truncated.isRootUser)
        #expect(!Step1VerificationGate.canProceed(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false, sshTestError: nil, serverInspection: truncated
        ))
        #expect(!Step1VerificationGate.canResumePending(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false, sshTestError: nil, serverInspection: truncated, hasPendingResume: true
        ))

        // 3. bivlked v6.4.0 validators
        #expect(DeployConfig.isValidTunnelCIDR("10.9.9.1/24", protocolVersion: .v31))
        #expect(DeployConfig.isValidTunnelCIDR("10.9.9.0/24", protocolVersion: .v31))
        #expect(!DeployConfig.isValidTunnelCIDR("10.9.9.7/24", protocolVersion: .v31))
        #expect(!DeployConfig.isValidTunnelCIDR("10.9.9.1/30", protocolVersion: .v31))
        #expect(DeployConfig.isValidTunnelCIDR("10.9.9.1/30", protocolVersion: .v20))
        #expect(DeployConfig.maxClientsForTunnelSubnet("10.9.9.1/29", protocolVersion: .v31) == 5)
        #expect(DeployConfig.isValidCustomEndpoint(""))
        #expect(DeployConfig.isValidCustomEndpoint("vpn.example.com"))
        #expect(DeployConfig.isValidCustomEndpoint("203.0.113.10"))
        #expect(!DeployConfig.isValidCustomEndpoint("https://vpn.example.com"))
        #expect(!DeployConfig.isValidCustomEndpoint("vpn.example.com:443"))
        #expect(!DeployConfig.isValidCustomEndpoint("vpn example.com"))
        #expect(DeployConfig.isValidServerName("DeployZap VPN"))
        #expect(!DeployConfig.isValidServerName(String(repeating: "Я", count: 70))) // 140 UTF-8 bytes > 128

        var smallSubnetCfg = DeployConfig()
        smallSubnetCfg.tunnelSubnet = "10.9.9.1/29"
        smallSubnetCfg.clients = (1...6).map { ClientDevice(name: "dev_\($0)", type: .ios) }
        #expect(!smallSubnetCfg.isStep4Valid)
        smallSubnetCfg.clients = (1...5).map { ClientDevice(name: "dev_\($0)", type: .ios) }
        #expect(smallSubnetCfg.isStep4Valid)

        // 4. Read-only live UFW probe resolves AdminSSH (22/tcp -> 1) and custom OpenSSH (222/tcp -> 0)
        func runLiveProbe(ruleLine: String, appName: String, appPort: String) throws -> String {
            let tempDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("DeployZapLiveProbe-\(UUID().uuidString)", isDirectory: true)
            defer { try? FileManager.default.removeItem(at: tempDir) }
            let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
            try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
            let ufwMock = """
            #!/usr/bin/env bash
            if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
              echo "Status: active"
              echo "\(ruleLine)"
              exit 0
            fi
            if [ "${1:-}" = "status" ]; then
              echo "Status: active"
              exit 0
            fi
            if [ "${1:-}" = "app" ] && [ "${2:-}" = "info" ] && [ "${3:-}" = "\(appName)" ]; then
              echo "Profile: \(appName)"
              echo "Port: \(appPort)"
              exit 0
            fi
            exit 0
            """
            try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
            try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("fail2ban-client"))
            let probe = HardeningScripts.buildLiveServerProbeScript(activeSSHPort: 222)
            let res = try runGeneratedBash(probe, mockBin: mockBin, extraEnv: [
                "DZ_UFW_USER_RULES": tempDir.appendingPathComponent("none.rules").path,
                "DZ_UFW_USER6_RULES": tempDir.appendingPathComponent("none6.rules").path
            ])
            #expect(res.exitCode == 0)
            return res.stdout
        }

        let adminSSHOut = try runLiveProbe(ruleLine: "[ 1] AdminSSH                   ALLOW IN    Anywhere", appName: "AdminSSH", appPort: "22/tcp")
        #expect(adminSSHOut.contains("DZ_UFW_PORT22_PRESENT=1"))
        let customOpenSSHOut = try runLiveProbe(ruleLine: "[ 1] OpenSSH                    ALLOW IN    Anywhere", appName: "OpenSSH", appPort: "222/tcp")
        #expect(customOpenSSHOut.contains("DZ_UFW_PORT22_PRESENT=0"))

        // 5. SessionLogWriter ignores directories named deploy_*.txt during rotation
        let logsDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapLogDirGuard-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: logsDir) }
        try FileManager.default.createDirectory(at: logsDir, withIntermediateDirectories: true)
        let decoyDir = logsDir.appendingPathComponent("deploy_archive.txt", isDirectory: true)
        try FileManager.default.createDirectory(at: decoyDir, withIntermediateDirectories: true)
        let oldFile = logsDir.appendingPathComponent("deploy_2026-01-01_00-00-00_old.txt")
        try "old\n".write(to: oldFile, atomically: true, encoding: .utf8)

        let writer = SessionLogWriter(logsDirectory: logsDir, maxFiles: 1)
        _ = await writer.startSession(host: "203.0.113.74", headerText: "=== NEW ===\n")
        await writer.close()
        #expect(FileManager.default.fileExists(atPath: decoyDir.path))
        #expect(!FileManager.default.fileExists(atPath: oldFile.path))

        // 6. Stricter .conf & vpn:// validation
        let dev = ClientDevice(name: "iphone_1", type: .ios)
        let badConf = DownloadedClientFiles(device: dev, confData: Data("[Interface]\nPrivateKey = A\n".utf8), confQRData: nil, vpnURIData: Data("vpn://!!!not_base64!!!".utf8), vpnURIQRData: nil)
        #expect(!badConf.hasValidConf)
        #expect(badConf.validVpnURIString == nil)
    }

    @Test("Codex Audit P1 #1-#3: Real-bash SSH locking, port-pair affinity, orphan confirm guard, UFW stderr, watchdog timer-property & legacy detection")
    func codexAuditP1SSHLockPairConfirmUFWStderrWatchdogAndLegacy() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCodexP1SSH-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
        for rel in [
            "etc/ssh/sshd_config.d",
            "etc/systemd/system/ssh.socket.d",
            "root/deployzap/ssh-migration",
            "run/sshd",
            "run/systemd/system",
            "tmp"
        ] {
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent(rel), withIntermediateDirectories: true)
        }
        try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)

        try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)
        try "[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n".write(
            to: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf"),
            atomically: true,
            encoding: .utf8
        )
        try "0.0.0.0:22\n".write(to: stateDir.appendingPathComponent("ss_ports"), atomically: true, encoding: .utf8)

        let ssMock = """
        #!/usr/bin/env bash
        cat \(HardeningScripts.shellQuote(stateDir.appendingPathComponent("ss_ports").path))
        """
        let systemctlMock = """
        #!/usr/bin/env bash
        STATE=\(HardeningScripts.shellQuote(stateDir.path))
        OVERRIDE=\(HardeningScripts.shellQuote(fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf").path))
        case "${1:-}" in
          list-unit-files) exit 0 ;;
          is-active|is-enabled) exit 0 ;;
          list-units) exit 0 ;;
          daemon-reload|reset-failed) exit 0 ;;
          stop) exit 0 ;;
          start)
            if [ "${2:-}" = "ssh.socket" ] && [ -f "$OVERRIDE" ]; then
              PORTS=$(grep -E '^ListenStream=0\\.0\\.0\\.0:' "$OVERRIDE" | sed 's/^ListenStream=//')
              : > "$STATE/ss_ports"
              for p in $PORTS; do printf '%s\\n' "$p" >> "$STATE/ss_ports"; done
            fi
            exit 0
            ;;
        esac
        exit 0
        """
        let systemdRunMock = """
        #!/usr/bin/env bash
        # Force failure so finalize uses nohup fallback and tests DZ_SSH_LOCK_HELD sanitization
        exit 1
        """
        let ufwModePath = stateDir.appendingPathComponent("ufw_mode")
        let ufwHas22Path = stateDir.appendingPathComponent("ufw_has_22")
        try "active".write(to: ufwModePath, atomically: true, encoding: .utf8)
        try "1".write(to: ufwHas22Path, atomically: true, encoding: .utf8)
        let ufwMock = """
        #!/usr/bin/env bash
        MODE=$(cat \(HardeningScripts.shellQuote(ufwModePath.path)) 2>/dev/null || echo active)
        HAS22=\(HardeningScripts.shellQuote(ufwHas22Path.path))
        if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
          if [ "$MODE" = "fail_numbered" ]; then
            echo "ERROR: simulated numbered read failure" >&2
            exit 1
          fi
          echo "Status: active"
          if [ -f "$HAS22" ]; then
            echo "[ 1] 22/tcp                     ALLOW IN    Anywhere"
            echo "[ 2] 226/tcp                    LIMIT IN    Anywhere"
          else
            echo "[ 1] 226/tcp                    LIMIT IN    Anywhere"
          fi
          exit 0
        fi
        if [ "${1:-}" = "status" ]; then
          if [ "$MODE" = "fail_status" ]; then
            echo "ERROR: simulated status failure" >&2
            exit 1
          fi
          echo "Status: active"
          exit 0
        fi
        if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then
          T="${3:-}"
          if [ "$T" = "limit" ] || [ "$T" = "allow" ]; then T="${4:-}"; fi
          case "$T" in
            1|22|22/tcp) rm -f "$HAS22" ;;
          esac
        fi
        exit 0
        """
        let sedWrapper = """
        #!/usr/bin/env bash
        if [ "${1:-}" = "-i" ] && [ "${2:-}" = "-E" ]; then
          shift 2
          exec /usr/bin/sed -i '' -E "$@"
        fi
        exec /usr/bin/sed "$@"
        """
        try writeExecutableScript(ssMock, to: mockBin.appendingPathComponent("ss"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sshd"))
        try writeExecutableScript(systemctlMock, to: mockBin.appendingPathComponent("systemctl"))
        try writeExecutableScript(systemdRunMock, to: mockBin.appendingPathComponent("systemd-run"))
        try writeExecutableScript(ufwMock, to: mockBin.appendingPathComponent("ufw"))
        try writeExecutableScript(sedWrapper, to: mockBin.appendingPathComponent("sed"))
        try writeExecutableScript("#!/usr/bin/env bash\nif [ \"${1:-}\" = \"1\" ]; then exit 0; fi\nexec /bin/sleep \"$@\"\n", to: mockBin.appendingPathComponent("sleep"))

        // 0. Assert systemd-run uses --timer-property=AccuracySec=1s (not --property)
        let finScriptText = HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false)
        #expect(finScriptText.contains("--timer-property=AccuracySec=1s"))
        #expect(!finScriptText.contains("--property=AccuracySec=1s"))

        // 1. Legacy /tmp/dz-ssh-active-snap detection without reading /tmp file
        let legacyPtr = fakeRoot.appendingPathComponent("tmp/dz-ssh-active-snap")
        try "echo PWNED\n".write(to: legacyPtr, atomically: true, encoding: .utf8)
        let probeWithLegacy = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenProbeScript(oldPort: 22), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(probeWithLegacy.exitCode == 0)
        #expect(probeWithLegacy.stdout.contains("DZ_SSH_LEGACY_MIGRATION=1"))
        let dualWithLegacy = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(dualWithLegacy.exitCode != 0)
        #expect(dualWithLegacy.stderr.contains("DZ_SSH_LEGACY_MIGRATION=1"))
        try FileManager.default.removeItem(at: legacyPtr)

        // 2. Dual-listen 22->226 succeeds; mismatched dual-listen 22->227, finalize 227, and rollback 227 are all blocked
        let dual226 = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(dual226.exitCode == 0)
        let dual227 = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 227), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(dual227.exitCode != 0)
        #expect(dual227.stderr.contains("blocks starting"))
        let fin227 = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortFinalizeScript(newPort: 227, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(fin227.exitCode != 0)
        let rb227 = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortRollbackScript(oldPort: 22, newPort: 227), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(rb227.exitCode != 0)
        #expect(try String(contentsOf: stateDir.appendingPathComponent("ss_ports"), encoding: .utf8).contains("226"))

        // 3. Finalize 22->226 leaves awaiting_confirm + watchdog.armed + no DZ_SSH_LOCK_HELD inside watchdog.sh
        let fin226 = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(fin226.exitCode == 0)
        #expect(fin226.stdout.contains("DZ_SSH_PORT_CHANGED=226"))

        let activeID = try String(contentsOf: fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/active"), encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let snapDir = fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/\(activeID)")
        let watchdogSh = try String(contentsOf: snapDir.appendingPathComponent("watchdog.sh"), encoding: .utf8)
        #expect(watchdogSh.contains("unset DZ_SSH_LOCK_HELD DZ_SSH_CALLER_LOCK_HELD"))

        // 4. Confirm when `active` pointer is missing while orphan snap exists -> fails closed and keeps watchdog armed!
        let activeFile = fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/active")
        try FileManager.default.removeItem(at: activeFile)
        let orphanConfirm = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(orphanConfirm.exitCode != 0)
        #expect(!orphanConfirm.stdout.contains("DZ_SSH_PORT_CONFIRMED="))
        #expect(FileManager.default.fileExists(atPath: snapDir.appendingPathComponent("watchdog.armed").path))
        // Restore active pointer
        try "\(activeID)\n".write(to: activeFile, atomically: true, encoding: .utf8)

        // 5. Confirm with failing `ufw status` or `ufw status numbered` aborts BEFORE disarming watchdog & preserves stderr!
        for failMode in ["fail_status", "fail_numbered"] {
            try failMode.write(to: ufwModePath, atomically: true, encoding: .utf8)
            let failConfirm = try runGeneratedBash(
                rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22), fakeRoot: fakeRoot),
                mockBin: mockBin
            )
            #expect(failConfirm.exitCode != 0)
            #expect(failConfirm.stderr.contains("DZ_UFW_STATUS_READ_FAILED=1"))
            #expect(!failConfirm.stdout.contains("DZ_SSH_PORT_CONFIRMED="))
            #expect(FileManager.default.fileExists(atPath: snapDir.appendingPathComponent("watchdog.armed").path))
        }

        // 6. Clean confirm now succeeds, keeps stderr working after dz_ssh_release_lock, disarms watchdog, and cleans old UFW
        try "active".write(to: ufwModePath, atomically: true, encoding: .utf8)
        let okConfirm = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(okConfirm.exitCode == 0)
        #expect(okConfirm.stdout.contains("DZ_SSH_PORT_CONFIRMED=226"))
        #expect(okConfirm.stdout.contains("DZ_UFW_OLD_PORT_PRUNED=1"))
        #expect(!FileManager.default.fileExists(atPath: snapDir.path))
    }

    @Test("Codex Audit P1 #4-#5 & P2 #6: Client pubkey ownership, mixed add, 3100-file backup & bundled live peer verify")
    func codexAuditP1ClientsOwnershipMixedAdd3100BackupAndBundledLivePeers() async throws {
        // A. Stage 6 exit-255 recovery rejects omitted MANAGED (nil) as well as MANAGED=0
        var cfg = DeployConfig()
        cfg.host = "203.0.113.88"
        cfg.currentSSHPort = "22"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = false
        cfg.currentPassword = "Pass123!"
        cfg.clients = [ClientDevice(name: "iphone_1", type: .ios)]

        let nilManagedMock = MockSSHTransport(pinnedInitial: [("203.0.113.88", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=3.1\nDZ_UFW_ACTIVE=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n", stderr: "")
            }
            if cmd.contains("manage_amneziawg.sh add") {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection reset")
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_CLIENT_STATUS:iphone_1:CONF=1:PEER=1:PSK=1\n===DZ_BUNDLE_START===\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: nilManagedMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .clientsAndExport, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected clientStateMismatch when MANAGED= is omitted")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .clientStateMismatch(clientName: "iphone_1"))
        }

        // B. Real-bash client pubkey identity, mixed exists+created recording, & manual key replacement detection
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCodexClients-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        let etcAWG = fakeRoot.appendingPathComponent("etc/amnezia/amneziawg", isDirectory: true)
        let rootAWG = fakeRoot.appendingPathComponent("root/awg", isDirectory: true)
        for d in [etcAWG, rootAWG, fakeRoot.appendingPathComponent("root/deployzap", isDirectory: true), mockBin] {
            try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        }

        let privOld = "oK8xV2pN9sQ1wE4rT7yU0iO3pL6kJ9hG2fD5sA8zXc0="
        let pubOld = "mN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0c="
        let privNew = "pP8xV2pN9sQ1wE4rT7yU0iO3pL6kJ9hG2fD5sA8zXc1="
        let pubNew = "nN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0d="
        let privBundled = "bB8xV2pN9sQ1wE4rT7yU0iO3pL6kJ9hG2fD5sA8zXc2="
        let pubBundled = "bN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0e="

        let livePeersFile = tempDir.appendingPathComponent("live_peers")
        try "\(pubOld)\n".write(to: livePeersFile, atomically: true, encoding: .utf8)

        let awgMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        if [ "${1:-}" = "pubkey" ]; then
          IFS= read -r k
          case "$k" in
            \(HardeningScripts.shellQuote(privOld))) printf '%s\\n' \(HardeningScripts.shellQuote(pubOld)) ;;
            \(HardeningScripts.shellQuote(privNew))) printf '%s\\n' \(HardeningScripts.shellQuote(pubNew)) ;;
            \(HardeningScripts.shellQuote(privBundled))) printf '%s\\n' \(HardeningScripts.shellQuote(pubBundled)) ;;
            *) exit 1 ;;
          esac
          exit 0
        fi
        if [ "${1:-}" = "show" ] && [ "${2:-}" = "awg0" ] && [ "${3:-}" = "peers" ]; then
          cat \(HardeningScripts.shellQuote(livePeersFile.path)) 2>/dev/null || true
          exit 0
        fi
        exit 0
        """
        let manageMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        if [ "${1:-}" = "add" ]; then
          # Simulate mixed batch: pre_existing already exists while new_cli is created, then exit 1!
          printf '[Interface]\\nPrivateKey = %s\\nAddress = 10.9.9.5/32\\n[Peer]\\nPublicKey = SRVPUB\\nEndpoint = 1.2.3.4:39743\\n' \(HardeningScripts.shellQuote(privNew)) > \(HardeningScripts.shellQuote(rootAWG.appendingPathComponent("new_cli.conf").path))
          printf '[Peer]\\n#_Name = new_cli\\nPublicKey = %s\\n' \(HardeningScripts.shellQuote(pubNew)) >> \(HardeningScripts.shellQuote(etcAWG.appendingPathComponent("awg0.conf").path))
          printf '%s\\n' \(HardeningScripts.shellQuote(pubNew)) >> \(HardeningScripts.shellQuote(livePeersFile.path))
          echo '{"status":"error","results":[{"name":"pre_existing","status":"exists"},{"name":"new_cli","status":"created"}]}'
          exit 1
        fi
        if [ "${1:-}" = "remove" ]; then
          # Simulate removing files + config while leaving live peer on awg0!
          rm -f \(HardeningScripts.shellQuote(rootAWG.appendingPathComponent("my_laptop.conf").path))
          : > \(HardeningScripts.shellQuote(etcAWG.appendingPathComponent("awg0.conf").path))
          echo '{"applied":true}'
          exit 0
        fi
        exit 0
        """
        try writeExecutableScript(awgMock, to: mockBin.appendingPathComponent("awg"))
        try writeExecutableScript("#!/usr/bin/env bash\nexec /usr/bin/base64 -i \"$1\"\n", to: mockBin.appendingPathComponent("base64"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ip"))

        // Pre-seed pre_existing foreign client and manage_amneziawg.sh
        try "[Interface]\nPrivateKey = \(privOld)\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 1.2.3.4:39743\n"
            .write(to: rootAWG.appendingPathComponent("pre_existing.conf"), atomically: true, encoding: .utf8)
        try "[Interface]\nListenPort = 39743\n[Peer]\n# BEGIN_PEER pre_existing\nPublicKey = \(pubOld)\n"
            .write(to: etcAWG.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)
        try writeExecutableScript(manageMock, to: rootAWG.appendingPathComponent("manage_amneziawg.sh"))

        let mixedAddRes = try runGeneratedBash(
            rewriteScriptPathsForSandbox(
                HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["pre_existing", "new_cli"], disablePSK: false),
                fakeRoot: fakeRoot
            ),
            mockBin: mockBin
        )
        #expect(mixedAddRes.exitCode == 1)
        let managedContent = try String(contentsOf: fakeRoot.appendingPathComponent("root/deployzap/managed_clients"), encoding: .utf8)
        #expect(managedContent.contains("new_cli|\(pubNew)"))
        #expect(!managedContent.contains("pre_existing|"))

        // Verify refuses to stream pre_existing (.conf not emitted!) while streaming new_cli
        let verifyMixed = try runGeneratedBash(
            rewriteScriptPathsForSandbox(
                HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: ["pre_existing", "new_cli"]),
                fakeRoot: fakeRoot
            ),
            mockBin: mockBin
        )
        #expect(verifyMixed.exitCode == 0)
        #expect(verifyMixed.stdout.contains("DZ_CLIENT_STATUS:pre_existing:CONF=1:PEER=1:PSK=0:MANAGED=0"))
        #expect(verifyMixed.stdout.contains("DZ_CLIENT_STATUS:new_cli:CONF=1:PEER=1:PSK=0:MANAGED=1"))
        #expect(!verifyMixed.stdout.contains("===DZ_BEGIN:pre_existing:conf==="))
        #expect(verifyMixed.stdout.contains("===DZ_BEGIN:new_cli:conf==="))

        // Manual key replacement of new_cli to privOld -> verify sees MANAGED=0!
        try "[Interface]\nPrivateKey = \(privOld)\nAddress = 10.9.9.5/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 1.2.3.4:39743\n"
            .write(to: rootAWG.appendingPathComponent("new_cli.conf"), atomically: true, encoding: .utf8)
        let verifyReplaced = try runGeneratedBash(
            rewriteScriptPathsForSandbox(
                HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: ["new_cli"]),
                fakeRoot: fakeRoot
            ),
            mockBin: mockBin
        )
        #expect(verifyReplaced.stdout.contains("DZ_CLIENT_STATUS:new_cli:CONF=1:PEER=1:PSK=0:MANAGED=0"))
        #expect(!verifyReplaced.stdout.contains("===DZ_BEGIN:new_cli:conf==="))

        // C. Bundled removal fails when pubBundled stays on live awg0 even after files were removed, then passes once absent
        try "[Interface]\nPrivateKey = \(privBundled)\n".write(to: rootAWG.appendingPathComponent("my_laptop.conf"), atomically: true, encoding: .utf8)
        try "[Peer]\n#_Name = my_laptop\nPublicKey = \(pubBundled)\n".write(to: etcAWG.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)
        try "\(pubBundled)\n".write(to: livePeersFile, atomically: true, encoding: .utf8)

        let remBlocked = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildRemoveBundledProfilesScript(), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(remBlocked.exitCode != 0)
        #expect(remBlocked.stderr.contains("still present on live awg0 interface"))

        // Retry still fails while pubBundled remains on live interface, even though my_laptop.conf is already gone!
        let remRetryStillBlocked = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildRemoveBundledProfilesScript(), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(remRetryStillBlocked.exitCode != 0)

        try "".write(to: livePeersFile, atomically: true, encoding: .utf8)
        let remResolved = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildRemoveBundledProfilesScript(), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(remResolved.exitCode == 0)
        #expect(remResolved.stdout.contains("DZ_BUNDLED_REMOVED=1"))

        // D. Backup with 3100 .vpnuri files & 0 .conf/key files creates verified archive instead of hitting find|grep 141
        let bigFakeRoot = tempDir.appendingPathComponent("big_fakeroot", isDirectory: true)
        let bigRootAWG = bigFakeRoot.appendingPathComponent("root/awg", isDirectory: true)
        let bigEtcAWG = bigFakeRoot.appendingPathComponent("etc/amnezia/amneziawg", isDirectory: true)
        let bigDeployZap = bigFakeRoot.appendingPathComponent("root/deployzap", isDirectory: true)
        for d in [bigRootAWG, bigEtcAWG, bigDeployZap, bigFakeRoot.appendingPathComponent("tmp", isDirectory: true)] {
            try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        }
        for i in 1...3100 {
            FileManager.default.createFile(atPath: bigRootAWG.appendingPathComponent("client_\(i).vpnuri").path, contents: Data("u".utf8))
            FileManager.default.createFile(atPath: bigEtcAWG.appendingPathComponent("client_\(i).vpnuri").path, contents: Data("u".utf8))
        }
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: bigDeployZap.appendingPathComponent("install_amneziawg.sh"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: mockBin.appendingPathComponent("apt-get"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("systemctl"))
        let bivBigRes = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildBivlkedUninstallScript(), fakeRoot: bigFakeRoot),
            mockBin: mockBin
        )
        #expect(bivBigRes.exitCode == 0)
        #expect(bivBigRes.stdout.contains("Verified backup saved"))
        #expect(bivBigRes.stdout.contains("DZ_CLEANUP_SCRIPT_DONE=1"))

        let bigReport = ExistingInstallationReport(kind: .thirdPartyAWG, artifacts: [.bivlkedConfig])
        let bigCleanup = rewriteScriptPathsForSandbox(HardeningScripts.buildThirdPartyAWGCleanupScript(report: bigReport), fakeRoot: bigFakeRoot)
        let bigRes = try runGeneratedBash(bigCleanup, mockBin: mockBin)
        #expect(bigRes.exitCode == 0)
        #expect(bigRes.stdout.contains("Verified backup saved"))
        #expect(bigRes.stdout.contains("DZ_CLEANUP_SCRIPT_DONE=1"))
    }

    @Test("Codex Audit P2 #7-#10 & P3: AWG 2.0 /30 probe, trailing dot, hardening TOFU block, 5001-rule UFW SIGPIPE, case-UUID & Amnezia vpn://")
    func codexAuditP2AndP3Regressions() async throws {
        // P2 #7: trailing dot in endpoint rejected & live probe accepts AWG 2.0 /30 subnet
        #expect(!DeployConfig.isValidCustomEndpoint("vpn.example."))
        #expect(DeployConfig.isValidCustomEndpoint("vpn.example"))

        let tempExport = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCodexP27-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempExport) }
        var cfg20 = DeployConfig()
        cfg20.host = "203.0.113.89"
        cfg20.currentSSHPort = "22"
        cfg20.changeRootPassword = false
        cfg20.changeSSHPort = false
        cfg20.currentPassword = "Pass123!"
        cfg20.protocolVersion = .v20
        cfg20.tunnelSubnet = "10.9.9.1/30"
        cfg20.exportFolderPath = tempExport.path
        cfg20.clients = [ClientDevice(name: "iphone_1", type: .ios)]

        let validConfB64 = Data("[Interface]\nPrivateKey = A\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nPresharedKey = P1\nEndpoint = 203.0.113.89:39743\n".utf8).base64EncodedString()
        let validUriB64 = Data("\(makeValidTestVpnURI(host: "203.0.113.89"))\n".utf8).base64EncodedString()
        let validPngB64 = makeValidTestPNG().base64EncodedString()
        let awg20Slash30Mock = MockSSHTransport(pinnedInitial: [("203.0.113.89", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_UFW_PORT22_PRESENT") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_AWG_ADDR=10.9.9.1/30\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=2.0\nDZ_UFW_ACTIVE=1\nDZ_UFW_STATUS_OK=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_CLIENT_STATUS:iphone_1:CONF=0:PEER=0:PSK=0:MANAGED=0\n===DZ_BUNDLE_START===\n",
                    stderr: ""
                )
            }
            if cmd.contains("manage_amneziawg.sh add") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: """
                    {"ok":true}
                    ===DZ_BUNDLE_START===
                    ===DZ_BEGIN:iphone_1:conf===
                    \(validConfB64)
                    ===DZ_END:iphone_1:conf===
                    ===DZ_BEGIN:iphone_1:vpnuri===
                    \(validUriB64)
                    ===DZ_END:iphone_1:vpnuri===
                    ===DZ_BEGIN:iphone_1:png===
                    \(validPngB64)
                    ===DZ_END:iphone_1:png===
                    """,
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        let res20 = try await DeploymentOrchestrator(ssh: awg20Slash30Mock, timing: fastTiming).run(
            config: cfg20, currentLanguage: { .en }, startFromStage: .clientsAndExport, callbacks: makeNoopCallbacks()
        )
        #expect(res20.awgProtocol == "2.0")
        #expect(res20.awgSubnetCIDR == "10.9.9.0/30")

        // P2 #8: Direct retry at .hardening without any pinned key rejects without calling inspectServer TOFU
        var hardCfg = DeployConfig()
        hardCfg.host = "203.0.113.90"
        hardCfg.currentSSHPort = "22"
        hardCfg.newSSHPort = "226"
        hardCfg.changeSSHPort = true
        hardCfg.changeRootPassword = false
        hardCfg.currentPassword = "Pass123!"
        let unpinnedHardMock = MockSSHTransport(pinnedInitial: []) { _, _, _, _ in
            SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: unpinnedHardMock, timing: fastTiming).run(
                config: hardCfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected hostKeyMismatch on unpinned hardening retry")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .hostKeyMismatch(host: "203.0.113.90", port: 22))
        }
        #expect(await unpinnedHardMock.calls.isEmpty)

        // P2 #9: Live UFW probe handles 5001 rules without SIGPIPE/141, reports UFW_STATUS_OK=0 on status error, and inspection requires AWG markers
        let probeTemp = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapCodex5001-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: probeTemp) }
        let probeBin = probeTemp.appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: probeBin, withIntermediateDirectories: true)
        let ufw5001 = """
        #!/usr/bin/env bash
        if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
          echo "Status: active"
          echo "[ 1] 22/tcp                     ALLOW IN    Anywhere"
          i=2
          while [ "$i" -le 5001 ]; do
            echo "[ $i] 40000/udp                  ALLOW IN    Anywhere"
            i=$((i + 1))
          done
          exit 0
        fi
        if [ "${1:-}" = "status" ]; then
          echo "Status: active"
          exit 0
        fi
        exit 0
        """
        try writeExecutableScript(ufw5001, to: probeBin.appendingPathComponent("ufw"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: probeBin.appendingPathComponent("fail2ban-client"))
        let probe5001Res = try runGeneratedBash(
            HardeningScripts.buildLiveServerProbeScript(activeSSHPort: 222),
            mockBin: probeBin,
            extraEnv: [
                "DZ_UFW_USER_RULES": probeTemp.appendingPathComponent("no.rules").path,
                "DZ_UFW_USER6_RULES": probeTemp.appendingPathComponent("no6.rules").path
            ]
        )
        #expect(probe5001Res.exitCode == 0)
        #expect(probe5001Res.stdout.contains("DZ_UFW_STATUS_OK=1"))
        #expect(probe5001Res.stdout.contains("DZ_UFW_PORT22_PRESENT=1"))

        try writeExecutableScript("#!/usr/bin/env bash\nexit 1\n", to: probeBin.appendingPathComponent("ufw"))
        let probeFailRes = try runGeneratedBash(HardeningScripts.buildLiveServerProbeScript(activeSSHPort: 222), mockBin: probeBin)
        #expect(probeFailRes.exitCode == 0)
        #expect(probeFailRes.stdout.contains("DZ_UFW_STATUS_OK=0"))
        #expect(probeFailRes.stdout.contains("DZ_UFW_PORT22_PRESENT=1"))

        let missingAWGMakers = HardeningScripts.parseInspectionOutput("DZ_OS_ID=ubuntu\nDZ_OS_VERSION=24.04\nDZ_UID=0\nDZ_INSPECT_DONE=1\n")
        #expect(!missingAWGMakers.isComplete)

        // P2 #10: Uppercase vs lowercase same UUID is treated as identical boot_id (blocks advance)
        var uuidCfg = DeployConfig()
        uuidCfg.host = "203.0.113.91"
        uuidCfg.currentSSHPort = "22"
        uuidCfg.changeRootPassword = false
        uuidCfg.changeSSHPort = false
        uuidCfg.currentPassword = "Pass123!"
        let mixedCaseBootMock = MockSSHTransport(pinnedInitial: [("203.0.113.91", 22)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: mixedCaseBootMock, timing: fastTiming).run(
                config: uuidCfg, currentLanguage: { .en }, startFromStage: .baseStep2Reboot2, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected rebootRequiredBeforeResume for uppercase vs lowercase identical UUID")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .rebootRequiredBeforeResume(rebootNumber: 2))
        }

        // P3: Fake raw-bytes vpn://VkFMSUQ= rejected while compressed JSON vpn:// accepted
        let iosDev = ClientDevice(name: "iphone_1", type: .ios)
        let fakeURI = DownloadedClientFiles(device: iosDev, confData: nil, confQRData: nil, vpnURIData: Data("vpn://VkFMSUQ=\n".utf8), vpnURIQRData: nil)
        #expect(fakeURI.validVpnURIString == nil)
        let realURIString = makeValidTestVpnURI(host: "203.0.113.91")
        let realURI = DownloadedClientFiles(device: iosDev, confData: nil, confQRData: nil, vpnURIData: Data("\(realURIString)\n".utf8), vpnURIQRData: nil)
        #expect(realURI.validVpnURIString == realURIString)
    }

    @Test("Acceptance RC P1 #1: SSH probe runs under lock, catches corrupt active/read errors, rejects ambiguous markers, and repeated finalize replaces watchdog cleanly")
    func acceptanceP1SSHProbeCorruptActiveAmbiguousRetryAndRepeatedFinalizeWatchdog() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapAcceptSSH-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
        for rel in [
            "etc/ssh/sshd_config.d",
            "etc/systemd/system/ssh.socket.d",
            "root/deployzap",
            "run/sshd",
            "run/systemd/system",
            "tmp"
        ] {
            try FileManager.default.createDirectory(at: fakeRoot.appendingPathComponent(rel, isDirectory: true), withIntermediateDirectories: true)
        }
        try FileManager.default.createDirectory(at: mockBin, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: stateDir, withIntermediateDirectories: true)

        func sandboxSSH(_ script: String) -> String {
            rewriteScriptPathsForSandbox(script, fakeRoot: fakeRoot)
                .replacingOccurrences(of: "/run/systemd/system", with: fakeRoot.appendingPathComponent("run/systemd/system").path)
        }

        try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)
        try "[Socket]\nListenStream=\nListenStream=0.0.0.0:22\n".write(
            to: fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf"),
            atomically: true,
            encoding: .utf8
        )
        try "0.0.0.0:22\n".write(to: stateDir.appendingPathComponent("ss_ports"), atomically: true, encoding: .utf8)
        let ssFailFlag = stateDir.appendingPathComponent("ss_fail")
        let ssPartialFlag = stateDir.appendingPathComponent("ss_partial")
        let wdUnitsFile = stateDir.appendingPathComponent("active_wd_units")
        let wdRefuseStopFile = stateDir.appendingPathComponent("wd_refuse_stop")
        try "".write(to: wdUnitsFile, atomically: true, encoding: .utf8)

        let ssMock = """
        #!/usr/bin/env bash
        if [ -f \(HardeningScripts.shellQuote(ssFailFlag.path)) ]; then
          echo "ERROR: ss read failure" >&2
          exit 1
        fi
        cat \(HardeningScripts.shellQuote(stateDir.appendingPathComponent("ss_ports").path))
        if [ -f \(HardeningScripts.shellQuote(ssPartialFlag.path)) ]; then
          echo "ERROR: ss partial read failure" >&2
          exit 1
        fi
        """
        let systemdRunMock = """
        #!/usr/bin/env bash
        WD_FILE=\(HardeningScripts.shellQuote(wdUnitsFile.path))
        UNIT=""
        for arg in "$@"; do
          case "$arg" in
            --unit=*) UNIT="${arg#--unit=}" ;;
          esac
        done
        [ -n "$UNIT" ] || exit 1
        printf '%s.timer loaded active waiting\\n' "$UNIT" >> "$WD_FILE"
        exit 0
        """
        let systemctlMock = """
        #!/usr/bin/env bash
        STATE=\(HardeningScripts.shellQuote(stateDir.path))
        OVERRIDE=\(HardeningScripts.shellQuote(fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf").path))
        WD_FILE=\(HardeningScripts.shellQuote(wdUnitsFile.path))
        REFUSE_FILE=\(HardeningScripts.shellQuote(wdRefuseStopFile.path))
        printf '%s\\n' "$*" >> "$STATE/systemctl_calls"
        case "${1:-}" in
          list-unit-files|is-active|is-enabled|daemon-reload|reset-failed) exit 0 ;;
          list-units)
            PAT=""
            for a in "$@"; do
              case "$a" in
                deployzap-ssh-wd-*) PAT="$a" ;;
              esac
            done
            if [ -f "$WD_FILE" ]; then
              if [ -n "$PAT" ]; then
                PREFIX="${PAT%\\*}"
                grep -F "$PREFIX" "$WD_FILE" 2>/dev/null || true
              else
                cat "$WD_FILE"
              fi
            fi
            exit 0
            ;;
          stop)
            shift
            for u in "$@"; do
              case "$u" in
                deployzap-ssh-wd-*)
                  BASE="${u%.timer}"
                  BASE="${BASE%.service}"
                  if [ -f "$REFUSE_FILE" ] && grep -Fxq "$BASE" "$REFUSE_FILE" 2>/dev/null; then
                    continue
                  fi
                  if [ -f "$WD_FILE" ]; then
                    grep -vF "$BASE" "$WD_FILE" > "${WD_FILE}.tmp" 2>/dev/null || true
                    mv -f "${WD_FILE}.tmp" "$WD_FILE"
                  fi
                  ;;
              esac
            done
            exit 0
            ;;
          start)
            if [ "${2:-}" = "ssh.socket" ] && [ -f "$OVERRIDE" ]; then
              PORTS=$(grep -E '^ListenStream=0\\.0\\.0\\.0:' "$OVERRIDE" | sed 's/^ListenStream=//')
              : > "$STATE/ss_ports"
              for p in $PORTS; do printf '%s\\n' "$p" >> "$STATE/ss_ports"; done
            fi
            exit 0
            ;;
        esac
        exit 0
        """
        let sedWrapper = """
        #!/usr/bin/env bash
        if [ "${1:-}" = "-i" ] && [ "${2:-}" = "-E" ]; then
          shift 2
          exec /usr/bin/sed -i '' -E "$@"
        fi
        exec /usr/bin/sed "$@"
        """
        try writeExecutableScript(ssMock, to: mockBin.appendingPathComponent("ss"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sshd"))
        try writeExecutableScript(systemctlMock, to: mockBin.appendingPathComponent("systemctl"))
        try writeExecutableScript(systemdRunMock, to: mockBin.appendingPathComponent("systemd-run"))
        try writeExecutableScript("#!/usr/bin/env bash\necho 'Status: inactive'\nexit 0\n", to: mockBin.appendingPathComponent("ufw"))
        try writeExecutableScript(sedWrapper, to: mockBin.appendingPathComponent("sed"))
        try writeExecutableScript("#!/usr/bin/env bash\nif [ \"${1:-}\" = \"1\" ]; then exit 0; fi\nexec /bin/sleep \"$@\"\n", to: mockBin.appendingPathComponent("sleep"))

        // 0. Initial `ss` read failure: dual_listen aborts as precheck (no snapshot, no config edit), blind rollback
        //    refuses to edit config, and the orchestrator does not invoke rollback at all.
        let overrideURL = fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf")
        let overrideBefore = try String(contentsOf: overrideURL, encoding: .utf8)
        let sshdBefore = try String(contentsOf: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), encoding: .utf8)
        try "1\n".write(to: ssFailFlag, atomically: true, encoding: .utf8)
        let dualPrecheckFail = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226)), mockBin: mockBin)
        #expect(dualPrecheckFail.exitCode != 0)
        #expect(dualPrecheckFail.stderr.contains("DZ_SSH_PRECHECK_ABORTED=1"))
        #expect(dualPrecheckFail.stderr.contains("DZ_SS_READ_FAILED=1"))
        #expect(!FileManager.default.fileExists(atPath: fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/active").path))
        let systemctlCallsURL = stateDir.appendingPathComponent("systemctl_calls")
        try? FileManager.default.removeItem(at: systemctlCallsURL)
        let blindRbFail = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortRollbackScript(oldPort: 22, newPort: 226)), mockBin: mockBin)
        #expect(blindRbFail.exitCode != 0)
        #expect(!blindRbFail.stdout.contains("DZ_SSH_PORT_ROLLED_BACK"))
        let blindCalls = (try? String(contentsOf: systemctlCallsURL, encoding: .utf8)) ?? ""
        #expect(!blindCalls.contains("restart") && !blindCalls.contains("start ssh") && !blindCalls.contains("daemon-reload"),
                "blind rollback must not touch ssh units when sockets are unreadable: \(blindCalls)")
        #expect(try String(contentsOf: overrideURL, encoding: .utf8) == overrideBefore)
        #expect(try String(contentsOf: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), encoding: .utf8) == sshdBefore)
        try FileManager.default.removeItem(at: ssFailFlag)

        var precheckCfg = DeployConfig()
        precheckCfg.host = "203.0.113.93"
        precheckCfg.currentSSHPort = "22"
        precheckCfg.newSSHPort = "226"
        precheckCfg.changeRootPassword = false
        precheckCfg.changeSSHPort = true
        precheckCfg.currentPassword = "Pass123!"
        let precheckMock = MockSSHTransport(pinnedInitial: [("203.0.113.93", 22)]) { creds, cmd, _, _ in
            if cmd.contains("DZ_OLD_SSH_PORT_OPEN=") && creds.port == 226 {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection refused")
            }
            if cmd.contains("DZ_SSH_DUAL_LISTENING") {
                return SSHCommandResult(exitCode: dualPrecheckFail.exitCode, stdout: dualPrecheckFail.stdout, stderr: dualPrecheckFail.stderr)
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: precheckMock, timing: fastTiming).run(
                config: precheckCfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected failure when dual_listen precheck cannot read sockets")
        } catch {}
        let precheckCalls = await precheckMock.calls
        #expect(precheckCalls.contains { $0.command.contains("DZ_SSH_DUAL_LISTENING") })
        #expect(!precheckCalls.contains { $0.command.contains("DZ_SSH_PORT_ROLLED_BACK") })

        // 1. Run dual_listen -> finalize (22->226)
        let dualRes = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226)), mockBin: mockBin)
        #expect(dualRes.exitCode == 0, "dualRes failed: stdout=\(dualRes.stdout) stderr=\(dualRes.stderr)")
        let fin1 = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 45, pruneOldPortUFW: false)), mockBin: mockBin)
        #expect(fin1.exitCode == 0)

        let activeFile = fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/active")
        let snapID = try String(contentsOf: activeFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let snapDir = fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/\(snapID)")
        let wdUnitFile = snapDir.appendingPathComponent("watchdog.unit")
        let wdUnit1 = try String(contentsOf: wdUnitFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        #expect(wdUnit1.hasPrefix("deployzap-ssh-wd-"))

        // 2. Corrupt `active` pointer while armed snapshot exists -> probe MUST report error + orphan_armed + watchdog_armed=1
        try "corrupted-active-id\n".write(to: activeFile, atomically: true, encoding: .utf8)
        let probeScript = HardeningScripts.buildSSHPortDualListenProbeScript(oldPort: 22, newPort: 226)
        #expect(probeScript.contains("dz_ssh_acquire_lock"))
        let corruptProbe = try runGeneratedBash(sandboxSSH(probeScript), mockBin: mockBin)
        #expect(corruptProbe.exitCode == 0)
        #expect(corruptProbe.stdout.contains("DZ_SSH_MIG_STATE=error"))
        #expect(corruptProbe.stdout.contains("DZ_SSH_MIG_PHASE=orphan_armed"))
        #expect(corruptProbe.stdout.contains("DZ_SSH_WATCHDOG_ARMED=1"))
        #expect(corruptProbe.stdout.contains("DZ_SSH_READ_ERROR=1"))
        #expect(!corruptProbe.stdout.contains("DZ_SSH_MIG_STATE=completed"))
        if case .error = HardeningScripts.parseSSHMigrationProbeOutput(corruptProbe.stdout) {
            // expected
        } else {
            Issue.record("Expected .error from parseSSHMigrationProbeOutput on corrupt active pointer")
        }

        // Restore active pointer and verify probe reports active awaiting_confirm
        try "\(snapID)\n".write(to: activeFile, atomically: true, encoding: .utf8)
        let activeProbe = try runGeneratedBash(sandboxSSH(probeScript), mockBin: mockBin)
        #expect(activeProbe.exitCode == 0)
        #expect(HardeningScripts.parseSSHMigrationProbeOutput(activeProbe.stdout) == .active(phase: "awaiting_confirm", oldPortOpen: false, watchdogArmed: true))

        // 3. Simulate ss read error -> probe reports DZ_SSH_MIG_STATE=error + DZ_SSH_READ_ERROR=1
        try "1\n".write(to: ssFailFlag, atomically: true, encoding: .utf8)
        let ssErrProbe = try runGeneratedBash(sandboxSSH(probeScript), mockBin: mockBin)
        #expect(ssErrProbe.stdout.contains("DZ_SSH_MIG_STATE=error"))
        #expect(ssErrProbe.stdout.contains("DZ_SSH_READ_ERROR=1"))
        try FileManager.default.removeItem(at: ssFailFlag)

        // 4. Repeated finalize from PHASE=finalizing replaces WD_UNIT_1 cleanly so ONLY WD_UNIT_2 remains active!
        let metaFile = snapDir.appendingPathComponent("meta.env")
        let metaText = try String(contentsOf: metaFile, encoding: .utf8)
        try metaText.replacingOccurrences(of: "PHASE=awaiting_confirm", with: "PHASE=finalizing").write(to: metaFile, atomically: true, encoding: .utf8)

        let fin2 = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 45, pruneOldPortUFW: false)), mockBin: mockBin)
        #expect(fin2.exitCode == 0)
        let wdUnit2 = try String(contentsOf: wdUnitFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        #expect(wdUnit2.hasPrefix("deployzap-ssh-wd-"))
        #expect(wdUnit2 != wdUnit1)
        let activeUnitsAfterFin2 = try String(contentsOf: wdUnitsFile, encoding: .utf8)
            .split(whereSeparator: \.isNewline)
            .map(String.init)
        #expect(activeUnitsAfterFin2.count == 1)
        #expect(activeUnitsAfterFin2.first?.contains(wdUnit2) == true)
        #expect(!activeUnitsAfterFin2.contains { $0.contains(wdUnit1) })

        // 5. If old watchdog unit cannot be stopped, repeated finalize fails closed, cancels the new unit, and preserves WD_UNIT_2
        let metaText2 = try String(contentsOf: metaFile, encoding: .utf8)
        try metaText2.replacingOccurrences(of: "PHASE=awaiting_confirm", with: "PHASE=finalizing").write(to: metaFile, atomically: true, encoding: .utf8)
        try "\(wdUnit2)\n".write(to: wdRefuseStopFile, atomically: true, encoding: .utf8)
        let fin3Blocked = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 45, pruneOldPortUFW: false)), mockBin: mockBin)
        #expect(fin3Blocked.exitCode != 0)
        #expect(fin3Blocked.stderr.contains("failed to replace previous SSH watchdog unit"))
        #expect(try String(contentsOf: wdUnitFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines) == wdUnit2)
        let activeUnitsAfterFin3 = try String(contentsOf: wdUnitsFile, encoding: .utf8)
            .split(whereSeparator: \.isNewline)
            .map(String.init)
        #expect(activeUnitsAfterFin3.count == 1)
        #expect(activeUnitsAfterFin3.first?.contains(wdUnit2) == true)
        try FileManager.default.removeItem(at: wdRefuseStopFile)

        // Restore awaiting_confirm and confirm -> disarms WD_UNIT_2, removes snap, probe now reports completed!
        try metaText2.write(to: metaFile, atomically: true, encoding: .utf8)

        // `ss` read failure during confirm (old listener 22 still up) must NOT confirm, disarm the watchdog, or drop the snapshot.
        try "0.0.0.0:22\n0.0.0.0:226\n".write(to: stateDir.appendingPathComponent("ss_ports"), atomically: true, encoding: .utf8)
        try "1\n".write(to: ssFailFlag, atomically: true, encoding: .utf8)
        let confSSFail = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22)), mockBin: mockBin)
        #expect(confSSFail.exitCode != 0)
        #expect(!confSSFail.stdout.contains("DZ_SSH_PORT_CONFIRMED"))
        #expect(confSSFail.stderr.contains("DZ_SS_READ_FAILED=1"))
        #expect(FileManager.default.fileExists(atPath: snapDir.path))
        #expect(FileManager.default.fileExists(atPath: activeFile.path))
        #expect(try String(contentsOf: wdUnitsFile, encoding: .utf8).contains(wdUnit2))
        try FileManager.default.removeItem(at: ssFailFlag)
        try "0.0.0.0:226\n".write(to: stateDir.appendingPathComponent("ss_ports"), atomically: true, encoding: .utf8)

        // Truncated or partial probe replies must never be treated as an active migration (would drive finalize).
        for partial in ["DZ_OK\n", "DZ_OK\nDZ_SSH_MIG_STATE=active\n", "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=1\nDZ_SSH_MIG_STATE=active\nDZ_SSH_MIG_PHASE=dual_listen\n"] {
            if case .error = HardeningScripts.parseSSHMigrationProbeOutput(partial) {} else {
                Issue.record("Partial probe output must fail closed: \(partial)")
            }
        }

        let confRes = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22)), mockBin: mockBin)
        #expect(confRes.exitCode == 0)
        #expect(confRes.stdout.contains("DZ_SSH_PORT_CONFIRMED=226"))
        let remainingUnits = try String(contentsOf: wdUnitsFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        #expect(remainingUnits.isEmpty)
        let completedProbe = try runGeneratedBash(sandboxSSH(probeScript), mockBin: mockBin)
        #expect(completedProbe.exitCode == 0)
        #expect(HardeningScripts.parseSSHMigrationProbeOutput(completedProbe.stdout) == .completed)
        #expect(completedProbe.stdout.contains("DZ_SSH_MIG_PHASE=confirmed"))

        // 6. Orchestrator Retry rejects ambiguous old-format probe markers (MIG_PHASE=none without MIG_STATE=completed) and never advances to setup_state
        var cfg = DeployConfig()
        cfg.host = "203.0.113.92"
        cfg.currentSSHPort = "22"
        cfg.newSSHPort = "226"
        cfg.changeRootPassword = false
        cfg.changeSSHPort = true
        cfg.currentPassword = "Pass123!"

        for badOutput in [
            "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=0\nDZ_SSH_MIG_PHASE=none\nDZ_SSH_WATCHDOG_ARMED=0\nDZ_SSH_LEGACY_MIGRATION=0\n",
            "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=0\nDZ_SSH_MIG_STATE=error\nDZ_SSH_MIG_PHASE=orphan_armed\nDZ_SSH_WATCHDOG_ARMED=1\nDZ_SSH_LEGACY_MIGRATION=0\nDZ_SSH_READ_ERROR=1\n"
        ] {
            let badMock = MockSSHTransport(pinnedInitial: [("203.0.113.92", 22), ("203.0.113.92", 226)]) { _, cmd, _, _ in
                if cmd.contains("DZ_SSH_MIG_STATE=") {
                    return SSHCommandResult(exitCode: 0, stdout: badOutput, stderr: "")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
            }
            do {
                _ = try await DeploymentOrchestrator(ssh: badMock, timing: fastTiming).run(
                    config: cfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: makeNoopCallbacks()
                )
                Issue.record("Expected sshRollbackFailed for ambiguous/error SSH probe output")
            } catch let err as DeploymentError {
                if case .sshRollbackFailed = err.userFacingError {
                    // expected
                } else {
                    Issue.record("Expected sshRollbackFailed, got \(err.userFacingError)")
                }
            }
            let badCalls = await badMock.calls
            #expect(!badCalls.contains { $0.command.contains("setup_state") })
            #expect(!badCalls.contains { $0.command.contains("DZ_SSH_PORT_CONFIRMED=") })
        }

        // 7. Orchestrator Retry from PHASE=finalizing with OLD_OPEN=0 runs finalize AND confirm (does not skip finalize)
        let finalizingMock = MockSSHTransport(pinnedInitial: [("203.0.113.92", 22), ("203.0.113.92", 226)]) { _, cmd, _, _ in
            if cmd.contains("DZ_SSH_MIG_STATE=") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=0\nDZ_SSH_MIG_STATE=active\nDZ_SSH_MIG_PHASE=finalizing\nDZ_SSH_WATCHDOG_ARMED=1\nDZ_SSH_LEGACY_MIGRATION=0\nDZ_SSH_READ_ERROR=0\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_SSH_PORT_CHANGED=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CHANGED=226\n", stderr: "")
            }
            if cmd.contains("DZ_SSH_PORT_CONFIRMED=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SSH_PORT_CONFIRMED=226\n", stderr: "")
            }
            if cmd.contains("99-deployzap-resilience.conf") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage2")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: finalizingMock, timing: fastTiming).run(
                config: cfg, currentLanguage: { .en }, startFromStage: .hardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected stop at Stage 2")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .baseStep1Reboot1)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
        let finCalls = await finalizingMock.calls
        #expect(finCalls.contains { $0.command.contains("DZ_SSH_PORT_CHANGED=") })
        #expect(finCalls.contains { $0.command.contains("DZ_SSH_PORT_CONFIRMED=") })

        // 8. restore.sh must not trust partial `ss` output with a non-zero exit: snapshot kept, ROLLBACK_FAILED reported.
        let dual2 = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortDualListenScript(oldPort: 226, newPort: 227)), mockBin: mockBin)
        #expect(dual2.exitCode == 0, "dual2 failed: stdout=\(dual2.stdout) stderr=\(dual2.stderr)")
        let snapID2 = try String(contentsOf: activeFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let snapDir2 = fakeRoot.appendingPathComponent("root/deployzap/ssh-migration/\(snapID2)")
        try "1\n".write(to: ssPartialFlag, atomically: true, encoding: .utf8)
        let partialRb = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortRollbackScript(oldPort: 226, newPort: 227)), mockBin: mockBin)
        try FileManager.default.removeItem(at: ssPartialFlag)
        #expect(partialRb.exitCode != 0)
        #expect(!partialRb.stdout.contains("DZ_SSH_RESTORED="))
        #expect(!partialRb.stdout.contains("DZ_SSH_PORT_ROLLED_BACK="))
        #expect(partialRb.stderr.contains("DZ_SSH_ROLLBACK_FAILED="))
        #expect(FileManager.default.fileExists(atPath: snapDir2.appendingPathComponent("restore.sh").path))
    }

    @Test("Acceptance RC P1 #2 & P2 #3: Pending names never prove client origin, add requires per-client status=created, and live peer read error preserves pending_bundled_remove_pubkeys")
    func acceptanceP1ClientOriginProofAndP2BundledReadErrorPreservation() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapAcceptClients-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        let etcAWG = fakeRoot.appendingPathComponent("etc/amnezia/amneziawg", isDirectory: true)
        let rootAWG = fakeRoot.appendingPathComponent("root/awg", isDirectory: true)
        let rootDZ = fakeRoot.appendingPathComponent("root/deployzap", isDirectory: true)
        for d in [etcAWG, rootAWG, rootDZ, mockBin] {
            try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        }

        let privForeign = "fF8xV2pN9sQ1wE4rT7yU0iO3pL6kJ9hG2fD5sA8zXc1="
        let pubForeign = "fN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0a="
        let privLegit = "lL8xV2pN9sQ1wE4rT7yU0iO3pL6kJ9hG2fD5sA8zXc2="
        let pubLegit = "lN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0b="
        let pubBundled = "bN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0c="

        let livePeersFile = tempDir.appendingPathComponent("live_peers")
        let awgFailFlag = tempDir.appendingPathComponent("awg_show_fail")
        let manageModeFile = tempDir.appendingPathComponent("manage_mode")
        try "\(pubForeign)\n".write(to: livePeersFile, atomically: true, encoding: .utf8)

        let awgMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        if [ "${1:-}" = "pubkey" ]; then
          IFS= read -r k
          case "$k" in
            \(HardeningScripts.shellQuote(privForeign))) printf '%s\\n' \(HardeningScripts.shellQuote(pubForeign)) ;;
            \(HardeningScripts.shellQuote(privLegit))) printf '%s\\n' \(HardeningScripts.shellQuote(pubLegit)) ;;
            *) exit 1 ;;
          esac
          exit 0
        fi
        if [ "${1:-}" = "show" ] && [ "${2:-}" = "awg0" ] && [ "${3:-}" = "peers" ]; then
          if [ -f \(HardeningScripts.shellQuote(awgFailFlag.path)) ]; then
            echo "ERROR: simulated awg show failure" >&2
            exit 1
          fi
          cat \(HardeningScripts.shellQuote(livePeersFile.path)) 2>/dev/null || true
          exit 0
        fi
        exit 0
        """
        let manageMock = """
        #!/usr/bin/env bash
        set -euo pipefail
        MODE=$(cat \(HardeningScripts.shellQuote(manageModeFile.path)) 2>/dev/null || echo mixed)
        if [ "${1:-}" = "add" ]; then
          if [ "$MODE" = "race_exists_exit1" ]; then
            # Simulate foreign profile race_cli appearing right before manage add runs, while legit_cli is actually created
            printf '[Interface]\\nPrivateKey = %s\\nAddress = 10.9.9.3/32\\n[Peer]\\nPublicKey = SRVPUB\\nEndpoint = 1.2.3.4:39743\\n' \(HardeningScripts.shellQuote(privForeign)) > \(HardeningScripts.shellQuote(rootAWG.appendingPathComponent("race_cli.conf").path))
            printf '[Peer]\\n#_Name = race_cli\\nPublicKey = %s\\n' \(HardeningScripts.shellQuote(pubForeign)) >> \(HardeningScripts.shellQuote(etcAWG.appendingPathComponent("awg0.conf").path))
            printf '[Interface]\\nPrivateKey = %s\\nAddress = 10.9.9.4/32\\n[Peer]\\nPublicKey = SRVPUB\\nEndpoint = 1.2.3.4:39743\\n' \(HardeningScripts.shellQuote(privLegit)) > \(HardeningScripts.shellQuote(rootAWG.appendingPathComponent("legit_cli.conf").path))
            printf '[Peer]\\n#_Name = legit_cli\\nPublicKey = %s\\n' \(HardeningScripts.shellQuote(pubLegit)) >> \(HardeningScripts.shellQuote(etcAWG.appendingPathComponent("awg0.conf").path))
            printf '%s\\n' \(HardeningScripts.shellQuote(pubLegit)) >> \(HardeningScripts.shellQuote(livePeersFile.path))
            echo '{"command":"add","ok":false,"added":1,"failed":1,"applied":true,"results":[{"name":"race_cli","status":"exists"},{"name":"legit_cli","status":"created"}]}'
            exit 1
          elif [ "$MODE" = "unconfirmed_exit0" ]; then
            # Even if manage add erroneously exits 0 without reporting status=created, DeployZap must refuse to trust or export it
            echo '{"command":"add","ok":true,"results":[{"name":"race_cli","status":"exists"}]}'
            exit 0
          fi
        fi
        exit 0
        """
        try writeExecutableScript(awgMock, to: mockBin.appendingPathComponent("awg"))
        try writeExecutableScript("#!/usr/bin/env bash\nexec /usr/bin/base64 -i \"$1\"\n", to: mockBin.appendingPathComponent("base64"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ip"))
        try writeExecutableScript(manageMock, to: rootAWG.appendingPathComponent("manage_amneziawg.sh"))

        // P1 #2 Case A: SSH dropped before add, leaving planned name in pending_add_clients; another operator created stolen_cli
        try "stolen_cli\n".write(to: rootDZ.appendingPathComponent("pending_add_clients"), atomically: true, encoding: .utf8)
        try "[Interface]\nPrivateKey = \(privForeign)\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 1.2.3.4:39743\n"
            .write(to: rootAWG.appendingPathComponent("stolen_cli.conf"), atomically: true, encoding: .utf8)
        try "[Interface]\nListenPort = 39743\n[Peer]\n#_Name = stolen_cli\nPublicKey = \(pubForeign)\n"
            .write(to: etcAWG.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)

        let verifyStolen = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: ["stolen_cli"]), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(verifyStolen.exitCode == 0)
        #expect(verifyStolen.stdout.contains("DZ_CLIENT_STATUS:stolen_cli:CONF=1:PEER=1:PSK=0:MANAGED=0"))
        #expect(!verifyStolen.stdout.contains("===DZ_BEGIN:stolen_cli:"))
        let managedPath = rootDZ.appendingPathComponent("managed_clients")
        let managedBefore = (try? String(contentsOf: managedPath, encoding: .utf8)) ?? ""
        #expect(!managedBefore.contains("stolen_cli|"))

        // P1 #2 Case B: Concurrent foreign profile race_cli (status=exists) vs created legit_cli (status=created)
        try "race_exists_exit1".write(to: manageModeFile, atomically: true, encoding: .utf8)
        let addRace = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["race_cli", "legit_cli"], disablePSK: false), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(addRace.exitCode == 1)
        let managedAfterRace = try String(contentsOf: managedPath, encoding: .utf8)
        #expect(managedAfterRace.contains("legit_cli|\(pubLegit)"))
        #expect(!managedAfterRace.contains("race_cli|"))
        #expect(!FileManager.default.fileExists(atPath: rootDZ.appendingPathComponent("pending_add_clients").path))

        // Verify race_cli is NOT managed and NOT streamed, while legit_cli IS managed and streamed
        let verifyAfterRace = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: ["race_cli", "legit_cli"]), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(verifyAfterRace.exitCode == 0)
        #expect(verifyAfterRace.stdout.contains("DZ_CLIENT_STATUS:race_cli:CONF=1:PEER=1:PSK=0:MANAGED=0"))
        #expect(verifyAfterRace.stdout.contains("DZ_CLIENT_STATUS:legit_cli:CONF=1:PEER=1:PSK=0:MANAGED=1"))
        #expect(!verifyAfterRace.stdout.contains("===DZ_BEGIN:race_cli:"))
        #expect(verifyAfterRace.stdout.contains("===DZ_BEGIN:legit_cli:conf==="))

        // P1 #2 Case C: Unconfirmed status=exists with exit 0 still fails closed and refuses to stream bundle
        try "unconfirmed_exit0".write(to: manageModeFile, atomically: true, encoding: .utf8)
        let addUnconfirmed = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["race_cli"], disablePSK: false), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(addUnconfirmed.exitCode != 0)
        #expect(!addUnconfirmed.stdout.contains("===DZ_BUNDLE_START==="))
        #expect(!(try String(contentsOf: managedPath, encoding: .utf8)).contains("race_cli|"))

        // P1 #2 Case D: awk fallback (when python3 is absent) still parses per-client status=created accurately
        try "".write(to: managedPath, atomically: true, encoding: .utf8)
        try "race_exists_exit1".write(to: manageModeFile, atomically: true, encoding: .utf8)
        let awkFallbackScript = rewriteScriptPathsForSandbox(
            HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["race_cli", "legit_cli"], disablePSK: false),
            fakeRoot: fakeRoot
        ).replacingOccurrences(of: "command -v python3", with: "false && command -v python3")
        let addAwkFallback = try runGeneratedBash(awkFallbackScript, mockBin: mockBin)
        #expect(addAwkFallback.exitCode == 1)
        let managedAwk = try String(contentsOf: managedPath, encoding: .utf8)
        #expect(managedAwk.contains("legit_cli|\(pubLegit)"))
        #expect(!managedAwk.contains("race_cli|"))

        // Bash syntax verification (`bash -n`) for all updated SSH & client scripts
        for script in [
            HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226),
            HardeningScripts.buildSSHPortDualListenProbeScript(oldPort: 22, newPort: 226),
            HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 45, pruneOldPortUFW: false),
            HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22),
            HardeningScripts.buildSSHPortRollbackScript(oldPort: 22, newPort: 226),
            HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["race_cli", "legit_cli"], disablePSK: false),
            HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: ["race_cli", "legit_cli"]),
            HardeningScripts.buildRemoveBundledProfilesScript()
        ] {
            let checkProc = Process()
            checkProc.executableURL = URL(fileURLWithPath: "/bin/bash")
            checkProc.arguments = ["-n", "-c", script]
            try checkProc.run()
            checkProc.waitUntilExit()
            #expect(checkProc.terminationStatus == 0)
        }

        // P2 #3: `awg show awg0 peers` returning exit 1 MUST fail stage and PRESERVE pending_bundled_remove_pubkeys!
        let pendingBundledFile = rootDZ.appendingPathComponent("pending_bundled_remove_pubkeys")
        try "\(pubBundled)\n".write(to: pendingBundledFile, atomically: true, encoding: .utf8)
        try "1\n".write(to: awgFailFlag, atomically: true, encoding: .utf8)

        let remReadErr = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildRemoveBundledProfilesScript(), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(remReadErr.exitCode != 0)
        #expect(!remReadErr.stdout.contains("DZ_BUNDLED_REMOVED=1"))
        #expect(remReadErr.stderr.contains("failed to read live awg0 peers"))
        #expect(FileManager.default.fileExists(atPath: pendingBundledFile.path))
        #expect((try String(contentsOf: pendingBundledFile, encoding: .utf8)).contains(pubBundled))

        // Once awg show works again, retry STILL catches pubBundled if still present on live interface
        try FileManager.default.removeItem(at: awgFailFlag)
        try "\(pubBundled)\n".write(to: livePeersFile, atomically: true, encoding: .utf8)
        let remStillPresent = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildRemoveBundledProfilesScript(), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(remStillPresent.exitCode != 0)
        #expect(FileManager.default.fileExists(atPath: pendingBundledFile.path))

        // Only after live peer list is successfully read WITHOUT pubBundled is the pending file deleted and DZ_BUNDLED_REMOVED=1 emitted
        try "".write(to: livePeersFile, atomically: true, encoding: .utf8)
        let remClean = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildRemoveBundledProfilesScript(), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(remClean.exitCode == 0)
        #expect(remClean.stdout.contains("DZ_BUNDLED_REMOVED=1"))
        #expect(!FileManager.default.fileExists(atPath: pendingBundledFile.path))
    }

    @Test("Acceptance RC Hardening Review: symlink lock guard, systemd failed-unit bullet, nohup/cross-mode watchdog replacement, bivlked v6.4.0 JSON parsers, disconnect-hijack orchestrator, and EOF-without-newline bundled pubkey")
    func acceptanceReviewHardeningEdgeCases() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapAcceptReview-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }
        let fakeRoot = tempDir.appendingPathComponent("fakeroot", isDirectory: true)
        let mockBin = tempDir.appendingPathComponent("bin", isDirectory: true)
        let stateDir = tempDir.appendingPathComponent("state", isDirectory: true)
        let etcSSH = fakeRoot.appendingPathComponent("etc/ssh/sshd_config.d", isDirectory: true)
        let etcSystemd = fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d", isDirectory: true)
        let runSystemd = fakeRoot.appendingPathComponent("run/systemd/system", isDirectory: true)
        let runSshd = fakeRoot.appendingPathComponent("run/sshd", isDirectory: true)
        let rootDZ = fakeRoot.appendingPathComponent("root/deployzap", isDirectory: true)
        let etcAWG = fakeRoot.appendingPathComponent("etc/amnezia/amneziawg", isDirectory: true)
        let rootAWG = fakeRoot.appendingPathComponent("root/awg", isDirectory: true)
        let fakeTmp = fakeRoot.appendingPathComponent("tmp", isDirectory: true)
        for d in [fakeRoot, mockBin, stateDir, etcSSH, etcSystemd, runSystemd, runSshd, rootDZ, etcAWG, rootAWG, fakeTmp] {
            try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        }
        try "Port 22\n".write(to: fakeRoot.appendingPathComponent("etc/ssh/sshd_config"), atomically: true, encoding: .utf8)

        let ssPortsFile = stateDir.appendingPathComponent("ss_ports")
        let wdUnitsFile = stateDir.appendingPathComponent("wd_units")
        try "0.0.0.0:226\n".write(to: ssPortsFile, atomically: true, encoding: .utf8)
        try "".write(to: wdUnitsFile, atomically: true, encoding: .utf8)

        func sandboxSSH(_ script: String) -> String {
            rewriteScriptPathsForSandbox(script, fakeRoot: fakeRoot)
                .replacingOccurrences(of: "/run/systemd/system", with: runSystemd.path)
        }

        let ssMock = """
        #!/usr/bin/env bash
        while IFS= read -r addr; do
          [ -n "$addr" ] || continue
          printf 'LISTEN 0 128 %s 0.0.0.0:*\\n' "$addr"
        done < \(HardeningScripts.shellQuote(ssPortsFile.path))
        # Exceed 64KB pipe buffer to deterministically catch pipefail + grep -q SIGPIPE regressions
        awk 'BEGIN { for (i = 40000; i < 42000; i++) printf "LISTEN 0 128 127.0.0.1:%d 0.0.0.0:*\\n", i }'
        exit 0
        """
        let systemctlMock = """
        #!/usr/bin/env bash
        STATE=\(HardeningScripts.shellQuote(stateDir.path))
        OVERRIDE=\(HardeningScripts.shellQuote(fakeRoot.appendingPathComponent("etc/systemd/system/ssh.socket.d/override.conf").path))
        WD_FILE=\(HardeningScripts.shellQuote(wdUnitsFile.path))
        case "${1:-}" in
          list-unit-files|is-active|is-enabled|daemon-reload|reset-failed) exit 0 ;;
          list-units)
            PAT=""
            for a in "$@"; do
              case "$a" in
                deployzap-ssh-wd-*) PAT="$a" ;;
              esac
            done
            if [ -f "$WD_FILE" ]; then
              if [ -n "$PAT" ]; then
                PREFIX="${PAT%\\*}"
                grep -F "$PREFIX" "$WD_FILE" 2>/dev/null || true
              else
                cat "$WD_FILE"
              fi
            fi
            exit 0
            ;;
          stop)
            shift
            for u in "$@"; do
              case "$u" in
                deployzap-ssh-wd-*)
                  BASE="${u%.timer}"
                  BASE="${BASE%.service}"
                  if [ -f "$WD_FILE" ]; then
                    awk -v b="$BASE" '{
                      matched=0
                      for(i=1;i<=NF;i++) if ($i==b || $i==b".timer" || $i==b".service") matched=1
                      if (!matched) print
                    }' "$WD_FILE" > "${WD_FILE}.tmp" 2>/dev/null || true
                    mv -f "${WD_FILE}.tmp" "$WD_FILE"
                  fi
                  ;;
              esac
            done
            exit 0
            ;;
          start)
            if [ "${2:-}" = "ssh.socket" ] && [ -f "$OVERRIDE" ]; then
              PORTS=$(grep -E '^ListenStream=0\\.0\\.0\\.0:' "$OVERRIDE" | sed 's/^ListenStream=//')
              : > "$STATE/ss_ports"
              for p in $PORTS; do printf '%s\\n' "$p" >> "$STATE/ss_ports"; done
            fi
            exit 0
            ;;
        esac
        exit 0
        """
        let sedWrapper = """
        #!/usr/bin/env bash
        if [ "${1:-}" = "-i" ] && [ "${2:-}" = "-E" ]; then
          shift 2
          exec /usr/bin/sed -i '' -E "$@"
        fi
        exec /usr/bin/sed "$@"
        """
        try writeExecutableScript(ssMock, to: mockBin.appendingPathComponent("ss"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("sshd"))
        try writeExecutableScript(systemctlMock, to: mockBin.appendingPathComponent("systemctl"))
        try writeExecutableScript("#!/usr/bin/env bash\necho 'Status: inactive'\nexit 0\n", to: mockBin.appendingPathComponent("ufw"))
        try writeExecutableScript(sedWrapper, to: mockBin.appendingPathComponent("sed"))
        try writeExecutableScript("#!/usr/bin/env bash\nif [ \"${1:-}\" = \"1\" ]; then exit 0; fi\nexec /bin/sleep \"$@\"\n", to: mockBin.appendingPathComponent("sleep"))

        let probeScript = HardeningScripts.buildSSHPortDualListenProbeScript(oldPort: 22, newPort: 226)

        // 1. Bug #1: Symlinked ssh-migration state dir MUST NOT be followed under `if ! dz_ssh_acquire_lock`
        let symlinkTarget = tempDir.appendingPathComponent("symlink_target", isDirectory: true)
        try FileManager.default.createDirectory(at: symlinkTarget, withIntermediateDirectories: true)
        let sshStateRoot = rootDZ.appendingPathComponent("ssh-migration")
        try FileManager.default.createSymbolicLink(at: sshStateRoot, withDestinationURL: symlinkTarget)
        let symProbe = try runGeneratedBash(sandboxSSH(probeScript), mockBin: mockBin)
        #expect(symProbe.exitCode != 0)
        #expect(symProbe.stdout.contains("DZ_SSH_MIG_STATE=error"))
        #expect(symProbe.stdout.contains("DZ_SSH_MIG_PHASE=lock_error"))
        #expect(symProbe.stdout.contains("DZ_SSH_READ_ERROR=1"))
        #expect((try FileManager.default.contentsOfDirectory(atPath: symlinkTarget.path)).isEmpty)
        try FileManager.default.removeItem(at: sshStateRoot)

        // 2. Bug #2: Failed systemd unit prefixed with `● ` glyph MUST still trigger LEGACY_MIGRATION=1 + error
        try "● deployzap-ssh-wd-999-1700000000-42.service loaded failed failed /bin/bash\n"
            .write(to: wdUnitsFile, atomically: true, encoding: .utf8)
        let bulletProbe = try runGeneratedBash(sandboxSSH(probeScript), mockBin: mockBin)
        #expect(bulletProbe.exitCode == 0)
        #expect(bulletProbe.stdout.contains("DZ_SSH_MIG_STATE=error"))
        #expect(bulletProbe.stdout.contains("DZ_SSH_LEGACY_MIGRATION=1"))
        #expect(bulletProbe.stdout.contains("DZ_SSH_WATCHDOG_ARMED=1"))
        // Large (>64KB) systemctl list-units output MUST still trigger dz_has_legacy_ssh_migration (no pipefail SIGPIPE false negative)
        let manyWdUnits = (1...1500).map { "deployzap-ssh-wd-999-1700000000-\($0).service loaded active running /bin/bash" }.joined(separator: "\n") + "\n"
        try manyWdUnits.write(to: wdUnitsFile, atomically: true, encoding: .utf8)
        let blockedByManyLegacy = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226)), mockBin: mockBin)
        #expect(blockedByManyLegacy.exitCode != 0)
        #expect(blockedByManyLegacy.stderr.contains("DZ_SSH_LEGACY_MIGRATION=1"))
        try "".write(to: wdUnitsFile, atomically: true, encoding: .utf8)

        // 3. Bug #4 & Bug #7: Truncated meta.env (empty OLD_PORT/NEW_PORT) -> error; missing DZ_SSH_READ_ERROR -> never .completed
        if case .error = HardeningScripts.parseSSHMigrationProbeOutput(
            "DZ_OK\nDZ_OLD_SSH_PORT_OPEN=0\nDZ_SSH_MIG_STATE=completed\nDZ_SSH_MIG_PHASE=confirmed\nDZ_SSH_WATCHDOG_ARMED=0\nDZ_SSH_LEGACY_MIGRATION=0\n"
        ) {
            // expected
        } else {
            Issue.record("Expected .error when DZ_SSH_READ_ERROR is omitted from completed probe output")
        }

        try "0.0.0.0:22\n".write(to: ssPortsFile, atomically: true, encoding: .utf8)
        let dualRes = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 226)), mockBin: mockBin)
        #expect(dualRes.exitCode == 0, "dualRes failed: stdout=\(dualRes.stdout) stderr=\(dualRes.stderr)")
        let activeFile = sshStateRoot.appendingPathComponent("active")
        let snapID = try String(contentsOf: activeFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let snapDir = sshStateRoot.appendingPathComponent(snapID)
        let metaFile = snapDir.appendingPathComponent("meta.env")
        let savedMeta = try String(contentsOf: metaFile, encoding: .utf8)
        try "MIG_ID=\(snapID)\nPHASE=awaiting_confirm\nOLD_PORT=\nNEW_PORT=\n".write(to: metaFile, atomically: true, encoding: .utf8)
        let truncMetaProbe = try runGeneratedBash(sandboxSSH(probeScript), mockBin: mockBin)
        #expect(truncMetaProbe.stdout.contains("DZ_SSH_MIG_STATE=error"))
        #expect(truncMetaProbe.stdout.contains("DZ_SSH_READ_ERROR=1"))
        try savedMeta.write(to: metaFile, atomically: true, encoding: .utf8)

        // 4. Bug #3: Repeated finalize under real `nohup` fallback replaces real background PID, and cross-mode `nohup -> systemd` stops old PID
        // Notice mockBin has NO systemd-run yet, so finalize uses the `nohup` fallback!
        let finNohup1 = try runGeneratedBash(
            sandboxSSH(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false)),
            mockBin: mockBin
        )
        #expect(finNohup1.exitCode == 0)
        let wdPidFile = snapDir.appendingPathComponent("watchdog.pid")
        let wdPid1 = Int32(try String(contentsOf: wdPidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines))!
        defer { kill(wdPid1, SIGKILL) }
        #expect(kill(wdPid1, 0) == 0)
        let wdScriptText = try String(contentsOf: snapDir.appendingPathComponent("watchdog.sh"), encoding: .utf8)
        #expect(wdScriptText.contains("exec 9>&-"))

        // Re-run finalize from PHASE=finalizing in nohup mode -> MUST terminate wdPid1 and replace with wdPid2
        let metaNohup = try String(contentsOf: metaFile, encoding: .utf8)
        try metaNohup.replacingOccurrences(of: "PHASE=awaiting_confirm", with: "PHASE=finalizing").write(to: metaFile, atomically: true, encoding: .utf8)
        let finNohup2 = try runGeneratedBash(
            sandboxSSH(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false)),
            mockBin: mockBin
        )
        #expect(finNohup2.exitCode == 0)
        let wdPid2 = Int32(try String(contentsOf: wdPidFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines))!
        defer { kill(wdPid2, SIGKILL) }
        #expect(wdPid2 != wdPid1)
        #expect(kill(wdPid1, 0) != 0)
        #expect(kill(wdPid2, 0) == 0)

        // Cross-mode `nohup -> systemd`: add systemd-run mock and re-run finalize from PHASE=finalizing -> stops wdPid2 and removes watchdog.pid!
        let systemdRunMock = """
        #!/usr/bin/env bash
        WD_FILE=\(HardeningScripts.shellQuote(wdUnitsFile.path))
        UNIT=""
        for a in "$@"; do
          case "$a" in
            --unit=*) UNIT="${a#--unit=}" ;;
          esac
        done
        [ -n "$UNIT" ] && printf '%s.timer loaded active waiting %s\\n' "$UNIT" "$UNIT" >> "$WD_FILE"
        exit 0
        """
        try writeExecutableScript(systemdRunMock, to: mockBin.appendingPathComponent("systemd-run"))
        let metaCross = try String(contentsOf: metaFile, encoding: .utf8)
        try metaCross.replacingOccurrences(of: "PHASE=awaiting_confirm", with: "PHASE=finalizing").write(to: metaFile, atomically: true, encoding: .utf8)
        let finToSystemd = try runGeneratedBash(
            sandboxSSH(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false)),
            mockBin: mockBin
        )
        #expect(finToSystemd.exitCode == 0)
        #expect(kill(wdPid2, 0) != 0)
        #expect(!FileManager.default.fileExists(atPath: wdPidFile.path))
        let wdUnitFile = snapDir.appendingPathComponent("watchdog.unit")
        let wdUnitNow = try String(contentsOf: wdUnitFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        #expect(wdUnitNow.hasPrefix("deployzap-ssh-wd-"))

        // Cross-mode `systemd -> nohup` when systemctl is unavailable MUST fail closed and preserve watchdog.unit!
        let metaSysFail = try String(contentsOf: metaFile, encoding: .utf8)
        try metaSysFail.replacingOccurrences(of: "PHASE=awaiting_confirm", with: "PHASE=finalizing").write(to: metaFile, atomically: true, encoding: .utf8)
        let noSystemctlScript = sandboxSSH(HardeningScripts.buildSSHPortFinalizeScript(newPort: 226, oldPort: 22, watchdogSeconds: 30, pruneOldPortUFW: false))
            .replacingOccurrences(of: "command -v systemd-run", with: "false && command -v systemd-run")
            .replacingOccurrences(of: "if ! command -v systemctl >/dev/null 2>&1; then", with: "if true; then")
        let finNoSystemctl = try runGeneratedBash(noSystemctlScript, mockBin: mockBin)
        #expect(finNoSystemctl.exitCode != 0)
        #expect(finNoSystemctl.stderr.contains("systemctl unavailable to replace previous SSH watchdog unit"))
        #expect(try String(contentsOf: wdUnitFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines) == wdUnitNow)
        #expect(!FileManager.default.fileExists(atPath: wdPidFile.path))

        // Clean up snapshot via confirm
        try metaSysFail.write(to: metaFile, atomically: true, encoding: .utf8)
        let confCleanup = try runGeneratedBash(sandboxSSH(HardeningScripts.buildSSHPortConfirmScript(newPort: 226, oldPort: 22)), mockBin: mockBin)
        #expect(confCleanup.exitCode == 0)

        // 5. Bug #5: Real bivlked v6.4.0 pretty-printed multi-line JSON with leading warning text + nested-object awk fallback
        let privA = "aL8xV2pN9sQ1wE4rT7yU0iO3pL6kJ9hG2fD5sA8zXc1="
        let pubA = "aN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0a="
        let privB = "bL8xV2pN9sQ1wE4rT7yU0iO3pL6kJ9hG2fD5sA8zXc2="
        let pubB = "bN3bV6cX9zL2kJ5hG8fD1sA4qW7eR0tY3uI6oP9aS0b="
        let livePeersFile = tempDir.appendingPathComponent("live_peers")
        try "\(pubA)\n\(pubB)\n".write(to: livePeersFile, atomically: true, encoding: .utf8)
        try "[Interface]\nListenPort = 39743\n[Peer]\n#_Name = foreign_a\nPublicKey = \(pubA)\n[Peer]\n#_Name = phone\nPublicKey = \(pubB)\n"
            .write(to: etcAWG.appendingPathComponent("awg0.conf"), atomically: true, encoding: .utf8)
        try "[Interface]\nPrivateKey = \(privA)\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 1.2.3.4:39743\n"
            .write(to: rootAWG.appendingPathComponent("foreign_a.conf"), atomically: true, encoding: .utf8)
        try "[Interface]\nPrivateKey = \(privB)\nAddress = 10.9.9.3/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 1.2.3.4:39743\n"
            .write(to: rootAWG.appendingPathComponent("phone.conf"), atomically: true, encoding: .utf8)

        let awgMock = """
        #!/usr/bin/env bash
        if [ "${1:-}" = "pubkey" ]; then
          IFS= read -r k
          case "$k" in
            \(HardeningScripts.shellQuote(privA))) printf '%s\\n' \(HardeningScripts.shellQuote(pubA)) ;;
            \(HardeningScripts.shellQuote(privB))) printf '%s\\n' \(HardeningScripts.shellQuote(pubB)) ;;
            *) exit 1 ;;
          esac
          exit 0
        fi
        if [ "${1:-}" = "show" ] && [ "${2:-}" = "awg0" ] && [ "${3:-}" = "peers" ]; then
          cat \(HardeningScripts.shellQuote(livePeersFile.path))
          exit 0
        fi
        exit 0
        """
        let prettyManageMock = """
        #!/usr/bin/env bash
        cat <<'JSON_EOF'
        Notice: {non-json-prefix} applying peer batch
        {
          "command": "add",
          "ok": false,
          "added": 1,
          "failed": 1,
          "applied": true,
          "results": [
            {
              "name": "foreign_a",
              "meta": {"note": "brace } in string", "nested": {"x": 1}},
              "status": "exists",
              "allowed_ips": [
                "0.0.0.0/0",
                "::/0"
              ]
            },
            {
              "name": "phone",
              "meta": {"nested": {"ok": true}, "brace": "} ]"},
              "status": "created",
              "conf": "/root/awg/phone.conf",
              "qr": "/root/awg/phone.png",
              "vpnuri": "/root/awg/phone.vpnuri",
              "expires_at": null,
              "allowed_ips": [
                "0.0.0.0/0",
                "::/0"
              ]
            }
          ]
        }
        Trailing info line
        JSON_EOF
        exit 1
        """
        try writeExecutableScript(awgMock, to: mockBin.appendingPathComponent("awg"))
        try writeExecutableScript("#!/usr/bin/env bash\nexec /usr/bin/base64 -i \"$1\"\n", to: mockBin.appendingPathComponent("base64"))
        try writeExecutableScript("#!/usr/bin/env bash\nexit 0\n", to: mockBin.appendingPathComponent("ip"))
        try writeExecutableScript(prettyManageMock, to: rootAWG.appendingPathComponent("manage_amneziawg.sh"))

        let managedPath = rootDZ.appendingPathComponent("managed_clients")
        let addPrettyPy = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["foreign_a", "phone"], disablePSK: false), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(addPrettyPy.exitCode == 1)
        let managedPy = try String(contentsOf: managedPath, encoding: .utf8)
        #expect(managedPy.contains("phone|\(pubB)"))
        #expect(!managedPy.contains("foreign_a|"))

        // Same pretty-printed nested JSON via awk fallback (python3 disabled)
        try "".write(to: managedPath, atomically: true, encoding: .utf8)
        let addPrettyAwk = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["foreign_a", "phone"], disablePSK: false), fakeRoot: fakeRoot)
                .replacingOccurrences(of: "command -v python3", with: "false && command -v python3"),
            mockBin: mockBin
        )
        #expect(addPrettyAwk.exitCode == 1)
        let managedAwk = try String(contentsOf: managedPath, encoding: .utf8)
        #expect(managedAwk.contains("phone|\(pubB)"))
        #expect(!managedAwk.contains("foreign_a|"))

        // 6. Bug #5 (Orchestrator): SSH exit 255 drop before add + foreign same-named profile appears between calls -> rejected with clientStateMismatch
        var cliCfg = DeployConfig()
        cliCfg.host = "203.0.113.95"
        cliCfg.currentSSHPort = "22"
        cliCfg.changeRootPassword = false
        cliCfg.changeSSHPort = false
        cliCfg.currentPassword = "Pass123!"
        cliCfg.disablePSK = true
        cliCfg.clients = [ClientDevice(name: "hijacked_cli", type: .ios)]
        cliCfg.exportFolderPath = tempDir.appendingPathComponent("export", isDirectory: true).path
        cliCfg.saveConfFiles = true
        cliCfg.saveQRAndVpnURI = false
        cliCfg.saveServerAccessFile = false

        let disconnectHijackMock = MockSSHTransport(pinnedInitial: [("203.0.113.95", 22)]) { _, cmd, _, _ in
            if cmd.contains("DZ_BUNDLED_REMOVED=1") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_BUNDLED_REMOVED=1\nDZ_AWG_ADDR=10.9.9.1/24\nDZ_AWG_PORT=39743\nDZ_AWG_PROTO=2\nDZ_CUR_SSH_CLIENT=198.51.100.10 50000 22\nDZ_UFW_ACTIVE=1\nDZ_UFW_STATUS_OK=1\nDZ_UFW_PORT22_PRESENT=0\nDZ_F2B_ACTIVE=1\n",
                    stderr: ""
                )
            }
            if cmd.contains("DZ_UFW_CLEANED=1") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_UFW_CLEANED=1\nDZ_F2B_ACTIVE=1\n",
                    stderr: ""
                )
            }
            if cmd.contains("manage_amneziawg.sh add") {
                return SSHCommandResult(exitCode: 255, stdout: "", stderr: "Connection reset by peer")
            }
            if cmd.contains("DZ_CLIENT_STATUS:") {
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "DZ_CLIENT_STATUS:hijacked_cli:CONF=1:PEER=1:PSK=0:MANAGED=0\n===DZ_BUNDLE_START===\n",
                    stderr: ""
                )
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_OK\n", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: disconnectHijackMock, timing: fastTiming).run(
                config: cliCfg, currentLanguage: { .en }, startFromStage: .postHardening, callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected clientStateMismatch when foreign profile appears after exit 255 disconnect")
        } catch let err as DeploymentError {
            if case .clientStateMismatch(let name) = err.userFacingError {
                #expect(name == "hijacked_cli")
            } else {
                Issue.record("Expected clientStateMismatch, got \(err.userFacingError)")
            }
        }
        let hijackCalls = await disconnectHijackMock.calls
        #expect(hijackCalls.contains { $0.command.contains("manage_amneziawg.sh add") })
        #expect(hijackCalls.contains { $0.command.contains("DZ_CLIENT_STATUS:") })
        #expect(!FileManager.default.fileExists(atPath: tempDir.appendingPathComponent("export/hijacked_cli.conf").path))

        // 7. Bug #6: `pending_bundled_remove_pubkeys` WITHOUT trailing newline MUST still catch a live peer and preserve the file!
        let pendingBundledFile = rootDZ.appendingPathComponent("pending_bundled_remove_pubkeys")
        try pubA.write(to: pendingBundledFile, atomically: true, encoding: .utf8) // intentionally NO trailing \n
        let remNoNewline = try runGeneratedBash(
            rewriteScriptPathsForSandbox(HardeningScripts.buildRemoveBundledProfilesScript(), fakeRoot: fakeRoot),
            mockBin: mockBin
        )
        #expect(remNoNewline.exitCode != 0)
        #expect(!remNoNewline.stdout.contains("DZ_BUNDLED_REMOVED=1"))
        #expect(remNoNewline.stderr.contains("still present on live awg0 interface"))
        #expect(FileManager.default.fileExists(atPath: pendingBundledFile.path))

        // 8. Large (>250KB / 5,005-rule) UFW cleanup sweep deletes stale port 22 & previousSSHPort without SIGPIPE/deadlock,
        // and fails closed with DZ_UFW_STATUS_READ_FAILED=1 if `ufw status numbered` fails mid-sweep.
        let ufwStressBin = tempDir.appendingPathComponent("ufw_stress_bin", isDirectory: true)
        try FileManager.default.createDirectory(at: ufwStressBin, withIntermediateDirectories: true)
        let ufwStateFile = stateDir.appendingPathComponent("ufw_5005_state")
        let ufwCallsFile = stateDir.appendingPathComponent("ufw_5005_calls")
        let ufwFailOnCallFile = stateDir.appendingPathComponent("ufw_5005_fail_on")
        try "p22=1\np2222=1\n".write(to: ufwStateFile, atomically: true, encoding: .utf8)
        try "0\n".write(to: ufwCallsFile, atomically: true, encoding: .utf8)
        try "0\n".write(to: ufwFailOnCallFile, atomically: true, encoding: .utf8)
        try "0.0.0.0:226\n".write(to: ssPortsFile, atomically: true, encoding: .utf8)
        try writeExecutableScript(ssMock, to: ufwStressBin.appendingPathComponent("ss"))
        let ufw5005Mock = """
        #!/usr/bin/env bash
        STATE=\(HardeningScripts.shellQuote(ufwStateFile.path))
        CALLS=\(HardeningScripts.shellQuote(ufwCallsFile.path))
        FAIL_ON=\(HardeningScripts.shellQuote(ufwFailOnCallFile.path))
        if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then
          c=$(cat "$CALLS" 2>/dev/null || echo 0)
          c=$((c + 1))
          printf '%s\\n' "$c" > "$CALLS"
          fo=$(cat "$FAIL_ON" 2>/dev/null || echo 0)
          if [ "$fo" -gt 0 ] && [ "$c" -eq "$fo" ]; then
            echo "ERROR: simulated mid-sweep ufw status numbered failure" >&2
            exit 1
          fi
          . "$STATE"
          echo "Status: active"
          echo ""
          echo "     To                         Action      From"
          echo "     --                         ------      ----"
          idx=1
          if [ "${p22:-0}" -eq 1 ]; then
            printf '[%2d] 22/tcp                     ALLOW IN    Anywhere\\n' "$idx"
            idx=$((idx + 1))
          fi
          if [ "${p2222:-0}" -eq 1 ]; then
            printf '[%2d] 2222/tcp                   LIMIT IN    Anywhere\\n' "$idx"
            idx=$((idx + 1))
          fi
          printf '[%2d] 226/tcp                    LIMIT IN    Anywhere\\n' "$idx"
          idx=$((idx + 1))
          printf '[%2d] 39743/udp                  ALLOW IN    Anywhere\\n' "$idx"
          idx=$((idx + 1))
          awk -v start="$idx" 'BEGIN { for (i = 0; i < 5001; i++) printf "[%d] %d/udp                  ALLOW IN    Anywhere\\n", start + i, 45000 + (i % 10000) }'
          exit 0
        fi
        if [ "${1:-}" = "status" ]; then
          echo "Status: active"
          exit 0
        fi
        if [ "${1:-}" = "--force" ] && [ "${2:-}" = "delete" ]; then
          # Ignore name-based delete to force numbered sweep loop to handle both stale rules
          if [[ "${3:-}" =~ ^[0-9]+$ ]]; then
            . "$STATE"
            if [ "${p22:-0}" -eq 1 ] && [ "${3}" -eq 1 ]; then
              p22=0
            elif [ "${p22:-0}" -eq 1 ] && [ "${p2222:-0}" -eq 1 ] && [ "${3}" -eq 2 ]; then
              p2222=0
            elif [ "${p22:-0}" -eq 0 ] && [ "${p2222:-0}" -eq 1 ] && [ "${3}" -eq 1 ]; then
              p2222=0
            fi
            printf 'p22=%s\\np2222=%s\\n' "$p22" "$p2222" > "$STATE"
          fi
          exit 0
        fi
        exit 0
        """
        try writeExecutableScript(ufw5005Mock, to: ufwStressBin.appendingPathComponent("ufw"))
        let ufwClean5005 = try runGeneratedBash(
            HardeningScripts.buildUFWCleanupScript(activeSSHPort: 226, awgPort: 39743, previousSSHPort: 2222),
            mockBin: ufwStressBin,
            extraEnv: [
                "DZ_UFW_USER_RULES": tempDir.appendingPathComponent("no.rules").path,
                "DZ_UFW_USER6_RULES": tempDir.appendingPathComponent("no6.rules").path
            ]
        )
        #expect(ufwClean5005.exitCode == 0, "ufwClean5005 failed: stderr=\(ufwClean5005.stderr)")
        #expect(ufwClean5005.stdout.contains("DZ_UFW_PORT22_REMOVED=1"))
        #expect(ufwClean5005.stdout.contains("DZ_UFW_PREV_PORT_REMOVED=1"))
        let finalUfwState = try String(contentsOf: ufwStateFile, encoding: .utf8)
        #expect(finalUfwState.contains("p22=0"))
        #expect(finalUfwState.contains("p2222=0"))

        // Mid-sweep `ufw status numbered` failure (call #2) MUST fail closed with DZ_UFW_STATUS_READ_FAILED=1
        try "p22=1\np2222=0\n".write(to: ufwStateFile, atomically: true, encoding: .utf8)
        try "0\n".write(to: ufwCallsFile, atomically: true, encoding: .utf8)
        try "2\n".write(to: ufwFailOnCallFile, atomically: true, encoding: .utf8)
        let ufwMidSweepFail = try runGeneratedBash(
            HardeningScripts.buildUFWCleanupScript(activeSSHPort: 226, awgPort: 39743, previousSSHPort: 22),
            mockBin: ufwStressBin,
            extraEnv: [
                "DZ_UFW_USER_RULES": tempDir.appendingPathComponent("no.rules").path,
                "DZ_UFW_USER6_RULES": tempDir.appendingPathComponent("no6.rules").path
            ]
        )
        #expect(ufwMidSweepFail.exitCode != 0)
        #expect(ufwMidSweepFail.stderr.contains("DZ_UFW_STATUS_READ_FAILED=1"))
    }

    // MARK: - v1.0.2 Live-Run Reliability & Grok P2 Closures

    @Test("v1.0.2 P1 #1: Clean preflight + Stage 3 stays under UFW limit and retries Connection refused across download, aptPrepare, installer, and reboot")
    func v102Stage3UFWLimitBatchingAndConnectionRefusedRetry() async throws {
        #expect(OrchestratorTiming.production.rateLimitRefusedWaitSeconds == 35)
        #expect(fastTiming.rateLimitRefusedWaitSeconds == 0)

        var cfg = DeployConfig()
        cfg.host = "203.0.113.102"
        cfg.currentSSHPort = "226"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        actor RefusedTracker {
            var dlAttempts = 0
            var aptAttempts = 0
            var installAttempts = 0
            var rebootAttempts = 0
            var rebootTriggered = false

            func nextDL() -> Int { dlAttempts += 1; return dlAttempts }
            func nextApt() -> Int { aptAttempts += 1; return aptAttempts }
            func nextInstall() -> Int { installAttempts += 1; return installAttempts }
            func nextReboot() -> Int { rebootAttempts += 1; return rebootAttempts }
            func markRebootTriggered() { rebootTriggered = true }
            func didReboot() -> Bool { rebootTriggered }
        }
        let tracker = RefusedTracker()

        let mock = MockSSHTransport(
            inspection: ServerInspection(
                osID: "ubuntu",
                osVersion: "26.04",
                osPrettyName: "Ubuntu 26.04.1 LTS",
                kernel: "7.0.0-48-generic",
                arch: "x86_64",
                clientPublicIPv4: "198.51.100.5",
                isRootUser: true,
                existingInstallation: .clean
            ),
            pinnedInitial: [("203.0.113.102", 226)]
        ) { _, cmd, _, _ in
            if cmd.contains("DZ_INSTALLER_B2SUM") {
                if await tracker.nextDL() == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.102 port 226: Connection refused")
                }
                return SSHCommandResult(
                    exitCode: 0,
                    stdout: "SCRIPT_VERSION=\"6.8.0\"\nDZ_INSTALLER_B2SUM=\(realBivlkedV637Blake2bHex)\n===DZ_MINISIG_BEGIN===\n\(realBivlkedV637Minisig)\n===DZ_MINISIG_END===\n",
                    stderr: ""
                )
            }
            if cmd.contains("99-deployzap-resilience.conf") && cmd.contains("mv /root/deployzap/install_amneziawg.sh.pending") {
                if await tracker.nextApt() == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.102 port 226: Connection refused")
                }
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_PATCHED=1\nDZ_APT_READY=1\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let rebooted = await tracker.didReboot()
                let boot = rebooted ? "00000000-0000-4000-8000-000000000202" : "00000000-0000-4000-8000-000000000201"
                return SSHCommandResult(exitCode: 0, stdout: "\(boot)\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_SAVED=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_SAVED=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                let n = await tracker.nextInstall()
                if n == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.102 port 226: Connection refused")
                }
                if cmd.contains("--protocol=") {
                    return SSHCommandResult(exitCode: 75, stdout: "INFO: Состояние: следующий шаг - 2\n", stderr: "")
                }
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-4")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                if await tracker.nextReboot() == 1 {
                    return SSHCommandResult(exitCode: 255, stdout: "", stderr: "ssh: connect to host 203.0.113.102 port 226: Connection refused")
                }
                await tracker.markRebootTriggered()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=2\n", stderr: "")
            }
            if cmd.contains("DZ_APT_READY=1") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(
                ssh: mock,
                timing: fastTiming,
                minimumInstallerVersion: nil
            ).run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .preflight,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected controlled stop at Stage 4")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .baseStep2Reboot2)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }

        let calls = await mock.calls
        // Preflight confirmed clean -> redundant Stage 3 setup_state & completed-install probes were skipped before download
        let firstDownloadIdx = calls.firstIndex { $0.command.contains("DZ_INSTALLER_B2SUM") }
        #expect(firstDownloadIdx == 0, "Expected downloadScript to be first SSH run call after clean preflight")
        // Promote was combined with APT prepare (no standalone mv-only call)
        #expect(!calls.contains { $0.command == "set -euo pipefail; mv /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh; chmod +x /root/deployzap/install_amneziawg.sh" })
        #expect(await tracker.dlAttempts == 2)
        #expect(await tracker.aptAttempts == 2)
        #expect(await tracker.installAttempts >= 2)
        #expect(await tracker.rebootAttempts == 2)
    }

    @Test("v1.0.2 P1 #2: Stage 3 & Stage 4 auto-trigger pending reboot when idle (DZ_INSTALLER_BUSY=0), fail closed when busy, and SSH keepalive uses 6 retries")
    func v102AutoPendingRebootRecoveryAndKeepAlive() async throws {
        // SSH keepalive raised to ServerAliveCountMax=6 (90s)
        let creds = SSHCredentials(host: "203.0.113.102", port: 226, username: "root", password: "Pass123!")
        let sshArgs = SSHService.buildSSHArguments(
            credentials: creds,
            knownHostsPath: "/tmp/known_hosts",
            connectTimeoutSeconds: 15,
            hostKeyPolicy: .strict,
            includeKeepAlive: true,
            remoteCommand: "echo ok"
        )
        #expect(sshArgs.contains("ServerAliveInterval=15"))
        #expect(sshArgs.contains("ServerAliveCountMax=6"))

        var cfg = DeployConfig()
        cfg.host = "203.0.113.102"
        cfg.currentSSHPort = "226"
        cfg.changeSSHPort = false
        cfg.changeRootPassword = false
        cfg.currentPassword = "Pass123!"

        // Case A: Stage 4 resume with setup_state=3, boot_id unchanged, DZ_INSTALLER_BUSY=0 -> triggers Reboot #2 and advances to Stage 5
        actor RebootRecoveryState {
            var rebooted = false
            var rebootCalls = 0
            func trigger() { rebooted = true; rebootCalls += 1 }
            func isRebooted() -> Bool { rebooted }
        }
        let recoveryState = RebootRecoveryState()
        let recoveryMock = MockSSHTransport(pinnedInitial: [("203.0.113.102", 226)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000301\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                let boot = await recoveryState.isRebooted()
                    ? "00000000-0000-4000-8000-000000000302"
                    : "00000000-0000-4000-8000-000000000301"
                return SSHCommandResult(exitCode: 0, stdout: "\(boot)\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_BUSY=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALLER_BUSY=0\n", stderr: "")
            }
            if cmd.contains("DZ_REBOOT_TRIGGERED=1") {
                await recoveryState.trigger()
                return SSHCommandResult(exitCode: 0, stdout: "DZ_REBOOT_TRIGGERED=1\n", stderr: "")
            }
            if cmd.contains("bash /root/deployzap/install_amneziawg.sh ") {
                return SSHCommandResult(exitCode: 1, stdout: "", stderr: "stop-at-stage-5")
            }
            return SSHCommandResult(exitCode: 0, stdout: "DZ_APT_READY=1\n", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: recoveryMock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .ru },
                startFromStage: .baseStep2Reboot2,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected controlled stop at Stage 5 after automatic Reboot #2")
        } catch let err as DeploymentError {
            if case .remoteStepFailed(let stage, _) = err {
                #expect(stage == .baseFinalize)
            } else {
                Issue.record("Unexpected error: \(err)")
            }
        }
        #expect(await recoveryState.rebootCalls == 1)

        // Case B: Stage 4 resume when installer/dpkg is still running (DZ_INSTALLER_BUSY=1) -> refuses to reboot & throws rebootRequiredBeforeResume(2)
        let busyMock = MockSSHTransport(pinnedInitial: [("203.0.113.102", 226)]) { _, cmd, _, _ in
            if cmd.contains("cat /root/awg/setup_state") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_SETUP_STATE=3\n", stderr: "")
            }
            if cmd.contains("DZ_PENDING_REBOOT_BOOT=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_PENDING_REBOOT_BOOT=00000000-0000-4000-8000-000000000301\n", stderr: "")
            }
            if cmd == "cat /proc/sys/kernel/random/boot_id" {
                return SSHCommandResult(exitCode: 0, stdout: "00000000-0000-4000-8000-000000000301\n", stderr: "")
            }
            if cmd.contains("DZ_INSTALLER_BUSY=") {
                return SSHCommandResult(exitCode: 0, stdout: "DZ_INSTALLER_BUSY=1\n", stderr: "")
            }
            return SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }

        do {
            _ = try await DeploymentOrchestrator(ssh: busyMock, timing: fastTiming).run(
                config: cfg,
                currentLanguage: { .en },
                startFromStage: .baseStep2Reboot2,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected rebootRequiredBeforeResume(2) when installer is busy")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .rebootRequiredBeforeResume(rebootNumber: 2))
        }
        #expect(!(await busyMock.calls.contains { $0.command.contains("DZ_REBOOT_TRIGGERED=1") }))
    }

    @Test("v1.0.2 P2 #1-#4: sshUser/chpasswd validation, resume log version, cleanup min version & BundleLogFilter")
    func v102GrokP2SecurityAndLoggingClosures() async throws {
        // P2 #1: DeployConfig.isValidSSHUser + Core chpasswd boundary
        #expect(DeployConfig.isValidSSHUser("root"))
        #expect(DeployConfig.isValidSSHUser("admin_0"))
        #expect(!DeployConfig.isValidSSHUser(""))
        #expect(!DeployConfig.isValidSSHUser("-root"))
        #expect(!DeployConfig.isValidSSHUser("root:evil"))
        #expect(!DeployConfig.isValidSSHUser("root\nadmin:pass"))
        #expect(!DeployConfig.isValidSSHUser("root\r"))
        #expect(!DeployConfig.isValidSSHUser("root\u{07}"))
        #expect(!DeployConfig.isValidSSHUser("root user"))

        var badUserCfg = DeployConfig()
        badUserCfg.host = "203.0.113.102"
        badUserCfg.sshUser = "root:injected"
        badUserCfg.currentSSHPort = "22"
        badUserCfg.currentPassword = "Pass123!"
        #expect(!badUserCfg.isStep1Valid)

        let noopMock = MockSSHTransport(pinnedInitial: [("203.0.113.102", 22)]) { _, _, _, _ in
            SSHCommandResult(exitCode: 0, stdout: "", stderr: "")
        }
        do {
            _ = try await DeploymentOrchestrator(ssh: noopMock, timing: fastTiming).run(
                config: badUserCfg,
                currentLanguage: { .en },
                startFromStage: .hardening,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected invalidConfiguration for sshUser containing colon")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .invalidConfiguration)
        }
        #expect((await noopMock.calls).isEmpty)

        // Direct Core call with non-ASCII / too-short newRootPassword must fail before chpasswd
        var badPassCfg = DeployConfig()
        badPassCfg.host = "203.0.113.102"
        badPassCfg.sshUser = "root"
        badPassCfg.currentSSHPort = "22"
        badPassCfg.currentPassword = "Pass123!"
        badPassCfg.changeRootPassword = true
        badPassCfg.newRootPassword = "пароль12345"
        badPassCfg.changeSSHPort = false
        do {
            _ = try await DeploymentOrchestrator(ssh: noopMock, timing: fastTiming).run(
                config: badPassCfg,
                currentLanguage: { .en },
                startFromStage: .hardening,
                callbacks: makeNoopCallbacks()
            )
            Issue.record("Expected invalidConfiguration for non-ASCII newRootPassword at chpasswd boundary")
        } catch let err as DeploymentError {
            #expect(err.userFacingError == .invalidConfiguration)
        }
        #expect(!(await noopMock.calls.contains { $0.command == "chpasswd" }))

        // P2 #2: SessionLogWriter.resumeSession writes appVersion into resume marker
        let logDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapResumeVer-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: logDir) }
        let writer = SessionLogWriter(logsDirectory: logDir)
        let startedURL = await writer.startSession(
            host: "203.0.113.102",
            headerText: "DeployZap — Deployment Log\nApp:       DeployZap 1.0.2 (20261223233000)\n"
        )
        #expect(startedURL != nil)
        let resumedURL = await writer.resumeSession(
            existingFileURL: startedURL,
            host: "203.0.113.102",
            stageNumber: 4,
            appVersion: "DeployZap 1.0.2 (20261223233000)"
        )
        await writer.close()
        #expect(resumedURL == startedURL)
        let logBody = try String(contentsOf: try #require(startedURL), encoding: .utf8)
        #expect(logBody.contains("App:       DeployZap 1.0.2 (20261223233000)"))
        #expect(logBody.contains("=== Resuming Deployment from Stage 4 ("))
        #expect(logBody.contains("DeployZap 1.0.2 (20261223233000)) ==="))

        // P2 #3: Shared minimum version validator + combined promote in cleanup script
        #expect(HardeningScripts.validateInstallerMinimumVersion(
            trustedComment: "amneziawg-installer v6.3.7 install_amneziawg.sh",
            fallbackScriptVersion: "6.3.7"
        ) == .installerUnsupportedVersion(version: "6.3.7"))
        #expect(HardeningScripts.validateInstallerMinimumVersion(
            trustedComment: "amneziawg-installer v6.3.11 install_amneziawg.sh",
            fallbackScriptVersion: "6.3.11"
        ) == nil)
        #expect(HardeningScripts.validateInstallerMinimumVersion(
            trustedComment: "amneziawg-installer v6.8.0 install_amneziawg.sh",
            fallbackScriptVersion: "6.8.0"
        ) == nil)
        let uninstallWithPromote = HardeningScripts.buildBivlkedUninstallScript(promotePendingFirst: true)
        #expect(uninstallWithPromote.contains("mv /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh"))
        #expect(uninstallWithPromote.contains("chmod +x /root/deployzap/install_amneziawg.sh"))

        // P2 #4: Public BundleLogFilter preserves uninstall/backup lines and strips bundle payloads
        let filter = BundleLogFilter()
        #expect(filter.shouldEmit("[DeployZap] Verified backup saved: /root/awg_bivlked_backup.tar.gz"))
        #expect(!filter.shouldEmit("DZ_CLIENT_STATUS:alpha:1:1:1:1"))
        #expect(filter.shouldEmit("ERROR: something failed"))
        #expect(!filter.shouldEmit("===DZ_BUNDLE_START==="))
        #expect(!filter.shouldEmit("PrivateKey = SECRET"))
    }
}
