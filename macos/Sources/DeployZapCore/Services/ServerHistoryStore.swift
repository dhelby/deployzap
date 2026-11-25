import Foundation

public enum ServerHistoryStatus: Codable, Equatable, Sendable {
    case inProgress(stageRaw: Int)
    case failed(stageRaw: Int)
    case completed

    public var resumeStage: PipelineStageID? {
        switch self {
        case .inProgress(let raw), .failed(let raw):
            return PipelineStageID(rawValue: raw) ?? .preflight
        case .completed:
            return nil
        }
    }
}

public struct ServerHistoryEntry: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public var updatedAt: Date
    public var status: ServerHistoryStatus
    public var hardeningCompleted: Bool
    public var passwordChanged: Bool
    public var sshPortChanged: Bool
    public var config: DeployConfig
    public var logFilePath: String?

    public init(
        id: UUID = UUID(),
        updatedAt: Date = Date(),
        status: ServerHistoryStatus,
        hardeningCompleted: Bool,
        passwordChanged: Bool? = nil,
        sshPortChanged: Bool? = nil,
        config: DeployConfig,
        logFilePath: String? = nil
    ) {
        self.id = id
        self.updatedAt = updatedAt
        self.status = status
        self.hardeningCompleted = hardeningCompleted
        self.passwordChanged = passwordChanged ?? hardeningCompleted
        self.sshPortChanged = sshPortChanged ?? hardeningCompleted
        self.config = config.withoutPasswords()
        self.logFilePath = logFilePath
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case updatedAt
        case status
        case hardeningCompleted
        case passwordChanged
        case sshPortChanged
        case config
        case logFilePath
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        updatedAt = try c.decode(Date.self, forKey: .updatedAt)
        status = try c.decode(ServerHistoryStatus.self, forKey: .status)
        let hc = try c.decode(Bool.self, forKey: .hardeningCompleted)
        hardeningCompleted = hc
        passwordChanged = try c.decodeIfPresent(Bool.self, forKey: .passwordChanged) ?? hc
        sshPortChanged = try c.decodeIfPresent(Bool.self, forKey: .sshPortChanged) ?? hc
        config = try c.decode(DeployConfig.self, forKey: .config)
        logFilePath = try c.decodeIfPresent(String.self, forKey: .logFilePath)
    }

    public var displayHost: String {
        config.trimmedHost
    }

    public var activeSSHPortDisplay: String {
        if (sshPortChanged || hardeningCompleted), let target = config.targetSSHPortNumber {
            return String(target)
        }
        return config.initialSSHPortNumber.map(String.init) ?? config.currentSSHPort
    }
}

public enum ServerHistoryStoreError: LocalizedError, Equatable, Sendable {
    case unreadableFile(path: String, detail: String)
    case corruptedJSON(path: String)
    case legacyScrubFailed(path: String, detail: String)

    public var errorDescription: String? {
        switch self {
        case .unreadableFile(let path, let detail):
            return "Failed to read server history at \(path): \(detail)"
        case .corruptedJSON(let path):
            return "Corrupted JSON in server history at \(path)"
        case .legacyScrubFailed(let path, let detail):
            return "Failed to scrub legacy passwords from \(path): \(detail)"
        }
    }
}

public struct ServerHistoryLoadResult: Equatable, Sendable {
    public let entries: [ServerHistoryEntry]
    public let loadError: ServerHistoryStoreError?
    public let legacyScrubError: ServerHistoryStoreError?

    public init(
        entries: [ServerHistoryEntry],
        loadError: ServerHistoryStoreError? = nil,
        legacyScrubError: ServerHistoryStoreError? = nil
    ) {
        self.entries = entries
        self.loadError = loadError
        self.legacyScrubError = legacyScrubError
    }
}

/// Persists up to 5 recent VPS deployment configurations (strict `0600` permissions, NEVER storing root passwords)
/// so the user can reconnect and resume cleanly after a network drop or app restart.
public struct ServerHistoryStore: Sendable {
    public static let maxEntries = 5
    public let fileURL: URL
    private let ownsParentDirectory: Bool

    public init(fileURL: URL? = nil) {
        if let fileURL {
            self.fileURL = fileURL
            self.ownsParentDirectory = false
        } else {
            let appSupport = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/DeployZap", isDirectory: true)
            self.fileURL = appSupport.appendingPathComponent("server_history.json")
            self.ownsParentDirectory = true
        }
    }

    public func loadDetailed() -> ServerHistoryLoadResult {
        let data: Data
        do {
            data = try Data(contentsOf: fileURL)
        } catch let nsError as NSError {
            if nsError.domain == NSCocoaErrorDomain && nsError.code == NSFileReadNoSuchFileError {
                return ServerHistoryLoadResult(entries: [])
            }
            if let underlying = nsError.userInfo[NSUnderlyingErrorKey] as? NSError,
               underlying.domain == NSPOSIXErrorDomain && underlying.code == ENOENT {
                return ServerHistoryLoadResult(entries: [])
            }
            return ServerHistoryLoadResult(
                entries: [],
                loadError: .unreadableFile(path: fileURL.path, detail: nsError.localizedDescription)
            )
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let rawEntries: [ServerHistoryEntry]
        do {
            rawEntries = try decoder.decode([ServerHistoryEntry].self, from: data)
        } catch {
            return ServerHistoryLoadResult(
                entries: [],
                loadError: .corruptedJSON(path: fileURL.path)
            )
        }

        var hadLegacyPasswords = false
        let sanitized: [ServerHistoryEntry] = rawEntries.map { entry in
            if !entry.config.currentPassword.isEmpty || !entry.config.newRootPassword.isEmpty {
                hadLegacyPasswords = true
            }
            var copy = entry
            copy.config = entry.config.withoutPasswords()
            return copy
        }

        let sorted = Array(sanitized.sorted { $0.updatedAt > $1.updatedAt }.prefix(Self.maxEntries))
        // Auto-migrate legacy history files by immediately stripping any previously persisted passwords on disk.
        var scrubError: ServerHistoryStoreError?
        if hadLegacyPasswords {
            do {
                try save(sorted)
            } catch {
                scrubError = .legacyScrubFailed(path: fileURL.path, detail: error.localizedDescription)
            }
        }
        return ServerHistoryLoadResult(entries: sorted, loadError: nil, legacyScrubError: scrubError)
    }

    public func load() -> [ServerHistoryEntry] {
        loadDetailed().entries
    }

    @discardableResult
    public func upsert(_ entry: ServerHistoryEntry) -> [ServerHistoryEntry] {
        (try? upsertPersisting(entry)) ?? load()
    }

    @discardableResult
    public func upsertPersisting(_ entry: ServerHistoryEntry) throws -> [ServerHistoryEntry] {
        var sanitizedEntry = entry
        sanitizedEntry.config = entry.config.withoutPasswords()

        let loaded = loadDetailed()
        if let loadError = loaded.loadError {
            throw loadError
        }
        var list = loaded.entries
        let hostKey = sanitizedEntry.displayHost.lowercased()
        list.removeAll { $0.id == sanitizedEntry.id || (!hostKey.isEmpty && $0.displayHost.lowercased() == hostKey) }
        list.insert(sanitizedEntry, at: 0)
        if list.count > Self.maxEntries {
            list = Array(list.prefix(Self.maxEntries))
        }
        try save(list)
        return list
    }

    @discardableResult
    public func remove(id: UUID) -> [ServerHistoryEntry] {
        (try? removePersisting(id: id)) ?? load()
    }

    @discardableResult
    public func removePersisting(id: UUID) throws -> [ServerHistoryEntry] {
        let loaded = loadDetailed()
        if let loadError = loaded.loadError {
            throw loadError
        }
        var list = loaded.entries
        list.removeAll { $0.id == id }
        try save(list)
        return list
    }

    public func clearAll() {
        try? clearAllPersisting()
    }

    public func clearAllPersisting() throws {
        try save([])
    }

    private func save(_ entries: [ServerHistoryEntry]) throws {
        let stripped = entries.map { entry -> ServerHistoryEntry in
            var copy = entry
            copy.config = entry.config.withoutPasswords()
            return copy
        }
        try SecureFileWriter.ensurePrivateDirectory(
            at: fileURL.deletingLastPathComponent(),
            strictIfExisting: ownsParentDirectory
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(stripped)
        try SecureFileWriter.writePrivate(data: data, to: fileURL)
    }
}
