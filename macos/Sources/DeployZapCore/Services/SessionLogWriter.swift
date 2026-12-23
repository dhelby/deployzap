import Foundation

/// Writes private (`0600`) deployment session logs asynchronously off `@MainActor`,
/// keeping a persistent file handle and rotating old `deploy_*.txt` logs above `maxLogFiles`.
public actor SessionLogWriter {
    public static let maxLogFiles = 20

    public let logsDirectory: URL
    private let ownsDirectory: Bool
    private let maxFiles: Int
    private var currentFileHandle: FileHandle?
    public private(set) var lastWriteError: String? = nil

    private let fileTimestampFormatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd_HH-mm-ss"
        return df
    }()

    private let lineTimestampFormatter: DateFormatter = {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "HH:mm:ss"
        return df
    }()

    public init(logsDirectory: URL? = nil, maxFiles: Int = SessionLogWriter.maxLogFiles) {
        if let logsDirectory {
            self.logsDirectory = logsDirectory
            self.ownsDirectory = false
        } else {
            self.logsDirectory = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Logs/DeployZap", isDirectory: true)
            self.ownsDirectory = true
        }
        self.maxFiles = max(1, maxFiles)
    }

    public static func normalizeLine(_ text: String) -> String {
        guard text.contains("\r") else { return text }
        let segments = text.split(separator: "\r", omittingEmptySubsequences: false)
        for segment in segments.reversed() {
            if !segment.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                return String(segment)
            }
        }
        return ""
    }

    public static func sanitizedHostToken(_ host: String) -> String {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let safe = trimmed
            .replacingOccurrences(of: ":", with: "_")
            .replacingOccurrences(of: "/", with: "_")
        return safe.isEmpty ? "vps" : safe
    }

    public static func resolveLogFileURL(
        preferredPath: String?,
        host: String,
        logsDirectory: URL? = nil
    ) -> URL? {
        let fm = FileManager.default
        if let preferredPath, !preferredPath.isEmpty, fm.fileExists(atPath: preferredPath) {
            return URL(fileURLWithPath: preferredPath)
        }
        let dir = logsDirectory ?? fm.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/DeployZap", isDirectory: true)
        guard let urls = try? fm.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.contentModificationDateKey, .creationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return nil
        }

        let prefix = "deploy_\(sanitizedHostToken(host))_"
        let matching = urls.filter { url in
            let name = url.lastPathComponent
            return name.hasPrefix(prefix) && name.hasSuffix(".txt")
        }
        guard !matching.isEmpty else { return nil }

        return matching.sorted { a, b in
            let aVals = try? a.resourceValues(forKeys: [.contentModificationDateKey, .creationDateKey])
            let bVals = try? b.resourceValues(forKeys: [.contentModificationDateKey, .creationDateKey])
            let da = aVals?.contentModificationDate ?? aVals?.creationDate ?? .distantPast
            let db = bVals?.contentModificationDate ?? bVals?.creationDate ?? .distantPast
            if da != db { return da > db }
            return a.lastPathComponent > b.lastPathComponent
        }.first
    }

    @discardableResult
    public func startSession(
        host: String,
        headerText: String? = nil,
        preludeLines: [String] = []
    ) -> URL? {
        close()
        lastWriteError = nil
        do {
            try SecureFileWriter.ensurePrivateDirectory(
                at: logsDirectory,
                strictIfExisting: ownsDirectory
            )
            let stamp = fileTimestampFormatter.string(from: Date())
            let hostPart = Self.sanitizedHostToken(host)
            var fileURL = logsDirectory.appendingPathComponent("deploy_\(hostPart)_\(stamp).txt")
            if FileManager.default.fileExists(atPath: fileURL.path) {
                let suffix = UUID().uuidString.prefix(6)
                fileURL = logsDirectory.appendingPathComponent("deploy_\(hostPart)_\(stamp)_\(suffix).txt")
            }

            var initialContent = headerText ?? "=== DeployZap Log (\(stamp)) | Host: \(host) ===\n"
            if !initialContent.hasSuffix("\n") {
                initialContent.append("\n")
            }
            if !preludeLines.isEmpty {
                let normalizedPrelude = preludeLines.map { Self.normalizeLine($0) }
                initialContent.append(normalizedPrelude.joined(separator: "\n"))
                initialContent.append("\n")
            }
            try SecureFileWriter.writePrivateText(initialContent, to: fileURL)

            let handle = try FileHandle(forWritingTo: fileURL)
            try handle.seekToEnd()
            currentFileHandle = handle

            pruneOldLogsLocked(preserving: fileURL)
            return fileURL
        } catch {
            lastWriteError = error.localizedDescription
            currentFileHandle = nil
            return nil
        }
    }

    @discardableResult
    public func resumeSession(
        existingFileURL: URL?,
        host: String,
        stageNumber: Int,
        headerText: String? = nil,
        appVersion: String? = nil
    ) -> URL? {
        close()
        lastWriteError = nil
        var resumeFailureDetail: String? = nil
        if let existingFileURL {
            do {
                let handle = try FileHandle(forWritingTo: existingFileURL)
                try handle.seekToEnd()
                let stamp = fileTimestampFormatter.string(from: Date())
                let versionSuffix: String
                if let trimmed = appVersion?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty {
                    versionSuffix = ", \(trimmed)"
                } else {
                    versionSuffix = ""
                }
                let marker = "\n=== Resuming Deployment from Stage \(stageNumber) (\(stamp)\(versionSuffix)) ===\n"
                try handle.write(contentsOf: Data(marker.utf8))
                currentFileHandle = handle
                return existingFileURL
            } catch {
                resumeFailureDetail = error.localizedDescription
            }
        }
        let newURL = startSession(host: host, headerText: headerText)
        if let resumeFailureDetail {
            if let newURL {
                lastWriteError = "\(resumeFailureDetail) (new log: \(newURL.path))"
            } else if lastWriteError == nil {
                lastWriteError = resumeFailureDetail
            }
        }
        return newURL
    }

    @discardableResult
    public func append(level: LogLevel, text: String) -> String? {
        guard let handle = currentFileHandle else { return nil }
        let cleanText = Self.normalizeLine(text)
        let stamp = lineTimestampFormatter.string(from: Date())
        let line = "[\(stamp)] [\(level.rawValue.uppercased())] \(cleanText)\n"
        do {
            try handle.write(contentsOf: Data(line.utf8))
            return nil
        } catch {
            let detail = error.localizedDescription
            lastWriteError = detail
            return detail
        }
    }

    @discardableResult
    public func appendFooter(_ text: String) -> String? {
        guard let handle = currentFileHandle else { return nil }
        do {
            try handle.write(contentsOf: Data("\n\(text)\n".utf8))
            return nil
        } catch {
            let detail = error.localizedDescription
            lastWriteError = detail
            return detail
        }
    }

    public func close() {
        if let handle = currentFileHandle {
            do {
                try handle.close()
            } catch {
                lastWriteError = error.localizedDescription
            }
        }
        currentFileHandle = nil
    }

    private func pruneOldLogsLocked(preserving activeURL: URL) {
        let fm = FileManager.default
        guard let urls = try? fm.contentsOfDirectory(
            at: logsDirectory,
            includingPropertiesForKeys: [.creationDateKey, .contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else { return }

        let logFiles = urls.filter { url in
            let name = url.lastPathComponent
            guard name.hasPrefix("deploy_") && name.hasSuffix(".txt") else { return false }
            var st = stat()
            return Darwin.lstat(url.path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG
        }
        guard logFiles.count > maxFiles else { return }

        let sortedOldestFirst = logFiles.sorted { a, b in
            let aDate = (try? a.resourceValues(forKeys: [.contentModificationDateKey, .creationDateKey]))
            let bDate = (try? b.resourceValues(forKeys: [.contentModificationDateKey, .creationDateKey]))
            let da = aDate?.contentModificationDate ?? aDate?.creationDate ?? .distantPast
            let db = bDate?.contentModificationDate ?? bDate?.creationDate ?? .distantPast
            if da != db { return da < db }
            return a.lastPathComponent < b.lastPathComponent
        }

        var toDeleteCount = logFiles.count - maxFiles
        for url in sortedOldestFirst where toDeleteCount > 0 {
            if url.lastPathComponent == activeURL.lastPathComponent { continue }
            if (try? fm.removeItem(at: url)) != nil {
                toDeleteCount -= 1
            }
        }
    }
}
