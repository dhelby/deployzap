import Foundation
import Darwin

public enum SecureFileError: LocalizedError, Sendable {
    case createTempFailed(path: String, errnoValue: Int32)
    case writeFailed(path: String, errnoValue: Int32)
    case renameFailed(path: String, errnoValue: Int32)
    case chmodFailed(path: String, errnoValue: Int32)

    public var errorDescription: String? {
        switch self {
        case .createTempFailed(let path, let err):
            return "Failed to create private file at \(path) (errno \(err))"
        case .writeFailed(let path, let err):
            return "Failed to write private file at \(path) (errno \(err))"
        case .renameFailed(let path, let err):
            return "Failed to commit private file at \(path) (errno \(err))"
        case .chmodFailed(let path, let err):
            return "Failed to set private permissions on \(path) (errno \(err))"
        }
    }
}

/// Atomic file writer that creates sensitive files directly with POSIX mode `0600`
/// (eliminating any `0644` race window) and never silently ignores permission errors.
public enum SecureFileWriter {
    public static func ensurePrivateDirectory(at url: URL, strictIfExisting: Bool = true) throws {
        let fm = FileManager.default
        let existed = fm.fileExists(atPath: url.path)
        if !existed {
            try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        if !existed || strictIfExisting {
            if Darwin.chmod(url.path, 0o700) != 0 {
                throw SecureFileError.chmodFailed(path: url.path, errnoValue: errno)
            }
        }
    }

    public static func writePrivate(data: Data, to destination: URL) throws {
        let parent = destination.deletingLastPathComponent()
        let fm = FileManager.default
        if !fm.fileExists(atPath: parent.path) {
            try fm.createDirectory(at: parent, withIntermediateDirectories: true)
        }

        let tempURL = parent.appendingPathComponent(".\(destination.lastPathComponent).tmp-\(UUID().uuidString)")
        let flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW
        let fd = tempURL.path.withCString { Darwin.open($0, flags, mode_t(0o600)) }
        guard fd >= 0 else {
            throw SecureFileError.createTempFailed(path: tempURL.path, errnoValue: errno)
        }

        var cleanupTemp = true
        defer {
            if cleanupTemp {
                try? fm.removeItem(at: tempURL)
            }
        }

        do {
            try data.withUnsafeBytes { rawBuffer in
                guard let base = rawBuffer.baseAddress else { return }
                var written = 0
                while written < rawBuffer.count {
                    let count = Darwin.write(fd, base.advanced(by: written), rawBuffer.count - written)
                    if count < 0 {
                        if errno == EINTR { continue }
                        throw SecureFileError.writeFailed(path: tempURL.path, errnoValue: errno)
                    }
                    written += count
                }
            }
            if Darwin.fchmod(fd, 0o600) != 0 {
                throw SecureFileError.chmodFailed(path: tempURL.path, errnoValue: errno)
            }
            _ = Darwin.fsync(fd)
            _ = Darwin.close(fd)
        } catch {
            _ = Darwin.close(fd)
            throw error
        }

        let renamed = tempURL.path.withCString { src in
            destination.path.withCString { dst in
                Darwin.rename(src, dst)
            }
        }
        guard renamed == 0 else {
            throw SecureFileError.renameFailed(path: destination.path, errnoValue: errno)
        }
        cleanupTemp = false
    }

    public static func writePrivateText(_ text: String, to destination: URL) throws {
        try writePrivate(data: Data(text.utf8), to: destination)
    }
}
