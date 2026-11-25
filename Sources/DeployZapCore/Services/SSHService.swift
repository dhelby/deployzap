import Foundation

public struct SSHCredentials: Sendable, Equatable {
    public let host: String
    public let port: Int
    public let username: String
    public let password: String

    public init(host: String, port: Int, username: String, password: String) {
        self.host = host
        self.port = port
        self.username = username
        self.password = password
    }
}

public struct SSHCommandResult: Sendable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String
}

public enum SSHError: LocalizedError, Sendable {
    case userFacing(UserFacingError, rawDetail: String = "")

    public var userFacingError: UserFacingError {
        switch self {
        case .userFacing(let err, _): return err
        }
    }

    public var errorDescription: String? {
        L10n(.en).errorMessage(userFacingError)
    }
}

public enum SSHHostKeyPolicy: Sendable, Equatable {
    /// Rejects unknown or changed host keys (`StrictHostKeyChecking=yes`).
    case strict
    /// Accepts and pins an unseen host key once, while rejecting any changed key (`StrictHostKeyChecking=accept-new`).
    case acceptNew
}

public protocol SSHTransport: Sendable {
    func run(
        credentials: SSHCredentials,
        command: String,
        stdinData: Data?,
        connectTimeoutSeconds: Int,
        hostKeyPolicy: SSHHostKeyPolicy,
        onOutputLine: (@Sendable (String) -> Void)?
    ) async throws -> SSHCommandResult

    func inspectServer(
        credentials: SSHCredentials,
        allowTrustOnFirstUse: Bool
    ) async throws -> ServerInspection

    func migrateHostKey(host: String, fromPort: Int, toPort: Int) async throws
    func resetHostKey(host: String, port: Int) async throws
    func hasPinnedHostKey(host: String, port: Int) async -> Bool
}

public extension SSHTransport {
    func run(
        credentials: SSHCredentials,
        command: String,
        stdinData: Data? = nil,
        connectTimeoutSeconds: Int = 15,
        hostKeyPolicy: SSHHostKeyPolicy = .strict,
        onOutputLine: (@Sendable (String) -> Void)? = nil
    ) async throws -> SSHCommandResult {
        try await run(
            credentials: credentials,
            command: command,
            stdinData: stdinData,
            connectTimeoutSeconds: connectTimeoutSeconds,
            hostKeyPolicy: hostKeyPolicy,
            onOutputLine: onOutputLine
        )
    }

    func inspectServer(
        credentials: SSHCredentials,
        allowTrustOnFirstUse: Bool = true
    ) async throws -> ServerInspection {
        try await inspectServer(credentials: credentials, allowTrustOnFirstUse: allowTrustOnFirstUse)
    }
}

/// Thread-safe OpenSSH wrapper using macOS `/usr/bin/ssh` with `SSH_ASKPASS_REQUIRE=force`
/// and DeployZap's isolated TOFU + strict `known_hosts` store.
/// Passwords are never exposed in process arguments or logs and temporary helper scripts are wiped immediately.
public actor SSHService: SSHTransport {
    public let knownHosts: KnownHostsStore

    public init(knownHosts: KnownHostsStore = KnownHostsStore()) {
        self.knownHosts = knownHosts
    }

    public func hasPinnedHostKey(host: String, port: Int) async -> Bool {
        knownHosts.hasEntry(host: host, port: port)
    }

    public func migrateHostKey(host: String, fromPort: Int, toPort: Int) async throws {
        try knownHosts.migrateEntries(host: host, fromPort: fromPort, toPort: toPort)
    }

    public func resetHostKey(host: String, port: Int) async throws {
        try knownHosts.removeEntries(host: host, port: port)
    }

    /// Quotes `UserKnownHostsFile` with OpenSSH double-quotes so macOS paths containing spaces
    /// (such as `~/Library/Application Support/DeployZap/known_hosts`) are parsed as a single path
    /// instead of being split on whitespace into two files (`~/Library/Application` + `Support/...`).
    public static func knownHostsFileOption(forPath path: String) -> String {
        let escaped = path.replacingOccurrences(of: "\"", with: "\\\"")
        return "UserKnownHostsFile=\"\(escaped)\""
    }

    public static func buildSSHArguments(
        credentials: SSHCredentials,
        knownHostsPath: String,
        connectTimeoutSeconds: Int,
        hostKeyPolicy: SSHHostKeyPolicy,
        includeKeepAlive: Bool,
        remoteCommand: String
    ) -> [String] {
        let strictOption = hostKeyPolicy == .acceptNew ? "accept-new" : "yes"
        var args: [String] = [
            "-F", "/dev/null",
            "-p", String(credentials.port),
            "-o", "BatchMode=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "PubkeyAuthentication=no",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "StrictHostKeyChecking=\(strictOption)",
            "-o", Self.knownHostsFileOption(forPath: knownHostsPath),
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "HashKnownHosts=no",
            "-o", "CheckHostIP=no",
            "-o", "ConnectTimeout=\(connectTimeoutSeconds)"
        ]
        if includeKeepAlive {
            args.append(contentsOf: [
                "-o", "ServerAliveInterval=15",
                "-o", "ServerAliveCountMax=3"
            ])
        }
        args.append(contentsOf: [
            "-o", "LogLevel=ERROR",
            "--",
            "\(credentials.username)@\(credentials.host)",
            remoteCommand
        ])
        return args
    }

    public func run(
        credentials: SSHCredentials,
        command: String,
        stdinData: Data? = nil,
        connectTimeoutSeconds: Int = 15,
        hostKeyPolicy: SSHHostKeyPolicy = .strict,
        onOutputLine: (@Sendable (String) -> Void)? = nil
    ) async throws -> SSHCommandResult {
        try Task.checkCancellation()
        try knownHosts.ensureFileExists()

        let askpassURL = try createEphemeralAskpassScript()
        defer { try? FileManager.default.removeItem(at: askpassURL) }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        process.arguments = Self.buildSSHArguments(
            credentials: credentials,
            knownHostsPath: knownHosts.fileURL.path,
            connectTimeoutSeconds: connectTimeoutSeconds,
            hostKeyPolicy: hostKeyPolicy,
            includeKeepAlive: true,
            remoteCommand: command
        )

        var env = ProcessInfo.processInfo.environment
        env["SSH_ASKPASS"] = askpassURL.path
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env["DISPLAY"] = "deployzap:0"
        env["DZ_SSH_PASS"] = credentials.password
        env["LC_ALL"] = "C.UTF-8"
        process.environment = env

        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        let stdinPipe: Pipe?
        if stdinData != nil {
            let p = Pipe()
            process.standardInput = p
            stdinPipe = p
        } else {
            process.standardInput = FileHandle.nullDevice
            stdinPipe = nil
        }

        let collector = SSHLineStreamCollector(onLine: onOutputLine)
        let cancelBox = SSHProcessCancellationBox(process: process)

        stdoutPipe.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if !data.isEmpty {
                collector.appendStdout(data)
            }
        }
        stderrPipe.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if !data.isEmpty {
                collector.appendStderr(data)
            }
        }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                process.terminationHandler = { proc in
                    stdoutPipe.fileHandleForReading.readabilityHandler = nil
                    stderrPipe.fileHandleForReading.readabilityHandler = nil

                    let remOut = (try? stdoutPipe.fileHandleForReading.readToEnd()) ?? Data()
                    if !remOut.isEmpty { collector.appendStdout(remOut) }
                    let remErr = (try? stderrPipe.fileHandleForReading.readToEnd()) ?? Data()
                    if !remErr.isEmpty { collector.appendStderr(remErr) }
                    try? stdoutPipe.fileHandleForReading.close()
                    try? stderrPipe.fileHandleForReading.close()
                    collector.flushPendingLines()

                    let snapshot = collector.finish()
                    let result = SSHCommandResult(
                        exitCode: proc.terminationStatus,
                        stdout: snapshot.stdout,
                        stderr: snapshot.stderr
                    )
                    continuation.resume(returning: result)
                }

                do {
                    guard try cancelBox.runIfNotCancelled() else {
                        stdoutPipe.fileHandleForReading.readabilityHandler = nil
                        stderrPipe.fileHandleForReading.readabilityHandler = nil
                        try? stdoutPipe.fileHandleForReading.close()
                        try? stderrPipe.fileHandleForReading.close()
                        try? stdinPipe?.fileHandleForWriting.close()
                        continuation.resume(throwing: CancellationError())
                        return
                    }
                    if let stdinData, let stdinPipe {
                        try? stdinPipe.fileHandleForWriting.write(contentsOf: stdinData)
                        try? stdinPipe.fileHandleForWriting.close()
                    }
                } catch {
                    stdoutPipe.fileHandleForReading.readabilityHandler = nil
                    stderrPipe.fileHandleForReading.readabilityHandler = nil
                    try? stdoutPipe.fileHandleForReading.close()
                    try? stderrPipe.fileHandleForReading.close()
                    try? stdinPipe?.fileHandleForWriting.close()
                    continuation.resume(throwing: SSHError.userFacing(.connectionOther(error.localizedDescription), rawDetail: error.localizedDescription))
                }
            }
        } onCancel: {
            cancelBox.cancel()
        }
    }

    /// Verifies credentials and inspects VPS OS, kernel, arch, UID, and caller IPv4.
    /// Uses TOFU (`accept-new`) only for an unseen `(host, port)` when `allowTrustOnFirstUse` is true,
    /// and strictly enforces the pinned host key on every subsequent connection.
    public func inspectServer(
        credentials: SSHCredentials,
        allowTrustOnFirstUse: Bool = true
    ) async throws -> ServerInspection {
        if UserFacingError.isMalformedIPv4(credentials.host) {
            throw SSHError.userFacing(.invalidIPAddress)
        }
        let policy: SSHHostKeyPolicy = (allowTrustOnFirstUse && !knownHosts.hasEntry(host: credentials.host, port: credentials.port))
            ? .acceptNew
            : .strict
        let result = try await run(
            credentials: credentials,
            command: HardeningScripts.buildInspectionScript(),
            connectTimeoutSeconds: 12,
            hostKeyPolicy: policy
        )
        if result.exitCode != 0 {
            let classified = UserFacingError.classifySSHStderr(
                result.stderr,
                exitCode: result.exitCode,
                host: credentials.host,
                port: credentials.port
            )
            throw SSHError.userFacing(classified, rawDetail: result.stderr)
        }
        return HardeningScripts.parseInspectionOutput(result.stdout)
    }

    private func createEphemeralAskpassScript() throws -> URL {
        let tempDir = FileManager.default.temporaryDirectory
        let fileURL = tempDir.appendingPathComponent("dz-askpass-\(UUID().uuidString).sh")
        let script = "#!/bin/sh\nprintf '%s\\n' \"$DZ_SSH_PASS\"\n"
        try SecureFileWriter.writePrivateText(script, to: fileURL)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fileURL.path)
        return fileURL
    }
}

private final class SSHProcessCancellationBox: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private let process: Process

    init(process: Process) {
        self.process = process
    }

    func runIfNotCancelled() throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !cancelled else { return false }
        try process.run()
        return true
    }

    func cancel() {
        lock.lock()
        cancelled = true
        let running = process.isRunning ? process : nil
        lock.unlock()
        running?.terminate()
    }
}

/// Thread-safe byte-buffered UTF-8 line splitter with independent stdout/stderr buffers
/// so multi-byte UTF-8 sequences split across Pipe chunks never drop lines.
public final class SSHLineStreamCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var stdoutData = Data()
    private var stderrData = Data()
    private var stdoutLineBuffer = Data()
    private var stderrLineBuffer = Data()
    private let onLine: (@Sendable (String) -> Void)?

    public init(onLine: (@Sendable (String) -> Void)?) {
        self.onLine = onLine
    }

    public func appendStdout(_ data: Data) {
        lock.lock()
        stdoutData.append(data)
        let lines = extractLinesLocked(from: data, buffer: &stdoutLineBuffer)
        lock.unlock()
        if let onLine {
            for line in lines { onLine(line) }
        }
    }

    public func appendStderr(_ data: Data) {
        lock.lock()
        stderrData.append(data)
        let lines = extractLinesLocked(from: data, buffer: &stderrLineBuffer)
        lock.unlock()
        if let onLine {
            for line in lines { onLine(line) }
        }
    }

    public func flushPendingLines() {
        lock.lock()
        let outLeftover = decodeCleanLine(stdoutLineBuffer)
        let errLeftover = decodeCleanLine(stderrLineBuffer)
        stdoutLineBuffer.removeAll(keepingCapacity: false)
        stderrLineBuffer.removeAll(keepingCapacity: false)
        lock.unlock()

        guard let onLine else { return }
        if let outLeftover { onLine(outLeftover) }
        if let errLeftover { onLine(errLeftover) }
    }

    public func finish() -> (stdout: String, stderr: String) {
        lock.lock()
        defer { lock.unlock() }
        return (
            String(decoding: stdoutData, as: UTF8.self),
            String(decoding: stderrData, as: UTF8.self)
        )
    }

    private func extractLinesLocked(from data: Data, buffer: inout Data) -> [String] {
        guard onLine != nil else { return [] }
        buffer.append(data)
        var emitted: [String] = []
        let newline: UInt8 = 0x0A
        while let nlIdx = buffer.firstIndex(of: newline) {
            let lineData = buffer[..<nlIdx]
            let nextStart = buffer.index(after: nlIdx)
            buffer.removeSubrange(buffer.startIndex..<nextStart)
            if let clean = decodeCleanLine(Data(lineData)) {
                emitted.append(clean)
            }
        }
        return emitted
    }

    private func decodeCleanLine(_ rawBytes: Data) -> String? {
        guard !rawBytes.isEmpty else { return nil }
        var bytes = rawBytes
        if bytes.last == 0x0D {
            bytes.removeLast()
        }
        let decoded = String(decoding: bytes, as: UTF8.self)
        let ansiCleaned = HardeningScripts.stripANSICodes(decoded)
        let cleaned: String
        if ansiCleaned.contains("\r") {
            let segments = ansiCleaned.split(separator: "\r", omittingEmptySubsequences: false)
            guard let lastNonEmpty = segments.reversed().first(where: {
                !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }) else {
                return nil
            }
            cleaned = String(lastNonEmpty)
        } else {
            cleaned = ansiCleaned
        }
        guard !cleaned.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return nil
        }
        return cleaned
    }
}
