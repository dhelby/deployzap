import Foundation
import CryptoKit

public enum KnownHostsError: LocalizedError, Equatable, Sendable {
    case readFailed(path: String, detail: String)
    case invalidUTF8(path: String)

    public var errorDescription: String? {
        switch self {
        case .readFailed(let path, let detail):
            return "Failed to read known_hosts at \(path): \(detail)"
        case .invalidUTF8(let path):
            return "Corrupted UTF-8 data in known_hosts at \(path)"
        }
    }
}

/// Manages DeployZap's isolated `known_hosts` file (0600) for TOFU host key pinning,
/// strict subsequent verification, seamless host-key migration across SSH port changes,
/// and explicit reset when the user reinstalls an OS on the same IP.
public struct KnownHostsStore: Sendable {
    public let fileURL: URL
    private let ownsParentDirectory: Bool

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
            self.ownsParentDirectory = false
        } else {
            let appSupport = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/DeployZap", isDirectory: true)
            self.fileURL = appSupport.appendingPathComponent("known_hosts")
            self.ownsParentDirectory = true
        }
    }

    public static func hostPattern(host: String, port: Int) -> String {
        let normalized = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if port == 22 {
            return normalized
        }
        return "[\(normalized)]:\(port)"
    }

    /// Returns all OpenSSH host patterns that can represent `(host, port)` in `known_hosts`
    /// (for port 22, OpenSSH normally writes `host` but some configs/tools write `[host]:22`).
    public static func hostPatterns(host: String, port: Int) -> [String] {
        let normalized = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if port == 22 {
            return [normalized, "[\(normalized)]:22"]
        }
        return ["[\(normalized)]:\(port)"]
    }

    /// Matches either a plain OpenSSH host token or a hashed `|1|<salt>|<hmac-sha1>` token.
    public static func tokenMatches(_ token: String, candidates: [String]) -> Bool {
        let lowered = token.lowercased()
        if candidates.contains(lowered) {
            return true
        }
        if token.hasPrefix("|1|") {
            let parts = token.split(separator: "|", omittingEmptySubsequences: false)
            if parts.count == 4,
               let saltData = Data(base64Encoded: String(parts[2])),
               let expectedDigest = Data(base64Encoded: String(parts[3])) {
                let key = SymmetricKey(data: saltData)
                for candidate in candidates {
                    let mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: Data(candidate.utf8), using: key))
                    if mac == expectedDigest {
                        return true
                    }
                }
            }
        }
        return false
    }

    public func ensureFileExists() throws {
        try SecureFileWriter.ensurePrivateDirectory(
            at: fileURL.deletingLastPathComponent(),
            strictIfExisting: ownsParentDirectory
        )
        if !FileManager.default.fileExists(atPath: fileURL.path) {
            try SecureFileWriter.writePrivateText("", to: fileURL)
        }
    }

    private func readExistingContent() throws -> String? {
        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch let nsError as NSError {
            if nsError.domain == NSCocoaErrorDomain && nsError.code == NSFileReadNoSuchFileError {
                return nil
            }
            if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError,
               underlying.domain == NSPOSIXErrorDomain && underlying.code == ENOENT {
                return nil
            }
            throw KnownHostsError.readFailed(path: fileURL.path, detail: nsError.localizedDescription)
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw KnownHostsError.invalidUTF8(path: fileURL.path)
        }
        return text
    }

    public func hasEntry(host: String, port: Int) throws -> Bool {
        guard let content = try readExistingContent() else { return false }
        let targets = Self.hostPatterns(host: host, port: port)
        return content.split(whereSeparator: \.isNewline).contains { rawLine in
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { return false }
            guard let firstField = line.split(whereSeparator: \.isWhitespace).first else { return false }
            return firstField.split(separator: ",").contains {
                Self.tokenMatches(String($0), candidates: targets)
            }
        }
    }

    /// Copies pinned host key entries from `(host, fromPort)` to `(host, toPort)` so that moving SSH
    /// to a new port enforces the exact same host identity under `StrictHostKeyChecking=yes`.
    public func migrateEntries(host: String, fromPort: Int, toPort: Int) throws {
        guard fromPort != toPort else { return }
        let existingContent = try readExistingContent()
        try ensureFileExists()
        let content = existingContent ?? ""
        let fromPatterns = Self.hostPatterns(host: host, port: fromPort)
        let toPatterns = Self.hostPatterns(host: host, port: toPort)
        let canonicalToPattern = Self.hostPattern(host: host, port: toPort)

        var preservedLines: [String] = []
        var migratedKeySuffixes: [String] = []

        for rawLine in content.split(whereSeparator: \.isNewline) {
            let line = String(rawLine)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else {
                preservedLines.append(line)
                continue
            }
            let parts = trimmed.split(maxSplits: 1, whereSeparator: \.isWhitespace)
            guard parts.count == 2 else {
                preservedLines.append(line)
                continue
            }
            let hostsField = String(parts[0])
            let keyRest = String(parts[1]).trimmingCharacters(in: .whitespaces)
            let rawTokens = hostsField.split(separator: ",").map(String.init)

            if rawTokens.contains(where: { Self.tokenMatches($0, candidates: fromPatterns) }) && !migratedKeySuffixes.contains(keyRest) {
                migratedKeySuffixes.append(keyRest)
            }

            // Drop any stale entry previously stored for `toPort` before adding migrated keys.
            if rawTokens.contains(where: { Self.tokenMatches($0, candidates: toPatterns) }) {
                let remaining = rawTokens.filter { !Self.tokenMatches($0, candidates: toPatterns) }
                if !remaining.isEmpty {
                    preservedLines.append("\(remaining.joined(separator: ",")) \(keyRest)")
                }
            } else {
                preservedLines.append(line)
            }
        }

        for keyRest in migratedKeySuffixes {
            preservedLines.append("\(canonicalToPattern) \(keyRest)")
        }

        let updated = preservedLines.isEmpty ? "" : (preservedLines.joined(separator: "\n") + "\n")
        try SecureFileWriter.writePrivateText(updated, to: fileURL)
    }

    /// Removes pinned host key entries for `(host, port)` when the user explicitly confirms a host OS reinstall.
    public func removeEntries(host: String, port: Int) throws {
        let existingContent = try readExistingContent()
        try ensureFileExists()
        let content = existingContent ?? ""
        let targets = Self.hostPatterns(host: host, port: port)

        var kept: [String] = []
        for rawLine in content.split(whereSeparator: \.isNewline) {
            let line = String(rawLine)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else {
                kept.append(line)
                continue
            }
            let parts = trimmed.split(maxSplits: 1, whereSeparator: \.isWhitespace)
            guard parts.count == 2 else {
                kept.append(line)
                continue
            }
            let hostsField = String(parts[0])
            let keyRest = String(parts[1]).trimmingCharacters(in: .whitespaces)
            let rawTokens = hostsField.split(separator: ",").map(String.init)
            if rawTokens.contains(where: { Self.tokenMatches($0, candidates: targets) }) {
                let remaining = rawTokens.filter { !Self.tokenMatches($0, candidates: targets) }
                if !remaining.isEmpty {
                    kept.append("\(remaining.joined(separator: ",")) \(keyRest)")
                }
            } else {
                kept.append(line)
            }
        }

        let updated = kept.isEmpty ? "" : (kept.joined(separator: "\n") + "\n")
        try SecureFileWriter.writePrivateText(updated, to: fileURL)
    }
}
