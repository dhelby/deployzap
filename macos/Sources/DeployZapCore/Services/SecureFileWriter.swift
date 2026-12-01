import Foundation
import Darwin

public enum SecureFileError: LocalizedError, Sendable {
    case createTempFailed(path: String, errnoValue: Int32)
    case writeFailed(path: String, errnoValue: Int32)
    case syncFailed(path: String, errnoValue: Int32)
    case closeFailed(path: String, errnoValue: Int32)
    case renameFailed(path: String, errnoValue: Int32)
    case chmodFailed(path: String, errnoValue: Int32)
    case destinationNotRegularFile(path: String)
    case rollbackIncomplete(backupPath: String?, leftoverPaths: [String], errnoValue: Int32)

    public var errorDescription: String? {
        switch self {
        case .createTempFailed(let path, let err):
            return "Failed to create private file at \(path) (errno \(err))"
        case .writeFailed(let path, let err):
            return "Failed to write private file at \(path) (errno \(err))"
        case .syncFailed(let path, let err):
            return "Failed to flush private file to disk at \(path) (errno \(err))"
        case .closeFailed(let path, let err):
            return "Failed to close private file at \(path) (errno \(err))"
        case .renameFailed(let path, let err):
            return "Failed to commit private file at \(path) (errno \(err))"
        case .chmodFailed(let path, let err):
            return "Failed to set private permissions on \(path) (errno \(err))"
        case .destinationNotRegularFile(let path):
            return "Export destination conflicts with existing non-regular entry at \(path)"
        case .rollbackIncomplete(let backupPath, let leftoverPaths, let err):
            var parts: [String] = ["Export failed and rollback was incomplete (errno \(err))"]
            if let backupPath {
                parts.append("backups preserved at \(backupPath)")
            }
            if !leftoverPaths.isEmpty {
                parts.append("leftover files: \(leftoverPaths.joined(separator: ", "))")
            }
            return parts.joined(separator: "; ")
        }
    }
}

/// Atomic file writer that creates sensitive files directly with POSIX mode `0600`
/// (eliminating any `0644` race window) and never silently ignores permission errors.
public enum SecureFileWriter {
    internal static func isFileNotFoundError(_ error: Error) -> Bool {
        if let posixErr = error as? POSIXError, posixErr.code == .ENOENT {
            return true
        }
        let nsErr = error as NSError
        if nsErr.domain == NSCocoaErrorDomain &&
            (nsErr.code == NSFileNoSuchFileError || nsErr.code == NSFileReadNoSuchFileError) {
            return true
        }
        if nsErr.domain == NSPOSIXErrorDomain && nsErr.code == ENOENT {
            return true
        }
        if let underlying = nsErr.userInfo[NSUnderlyingErrorKey] as? Error {
            return isFileNotFoundError(underlying)
        }
        return false
    }

    public static func ensurePrivateDirectory(at url: URL, strictIfExisting: Bool = true) throws {
        let fm = FileManager.default
        var st = stat()
        let existed = Darwin.lstat(url.path, &st) == 0
        if existed {
            guard (st.st_mode & S_IFMT) == S_IFDIR else {
                throw SecureFileError.destinationNotRegularFile(path: url.path)
            }
        } else {
            try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        if !existed || strictIfExisting {
            if Darwin.chmod(url.path, 0o700) != 0 {
                throw SecureFileError.chmodFailed(path: url.path, errnoValue: errno)
            }
        }
    }

    public static func writePrivate(data: Data, to destination: URL) throws {
        try writePrivate(
            data: data,
            to: destination,
            syncFD: { Darwin.fsync($0) },
            closeFD: { Darwin.close($0) }
        )
    }

    internal static func writePrivate(
        data: Data,
        to destination: URL,
        syncFD: (Int32) -> Int32,
        closeFD: (Int32) -> Int32
    ) throws {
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

        var fdOpen = true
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
            while syncFD(fd) != 0 {
                if errno == EINTR { continue }
                throw SecureFileError.syncFailed(path: tempURL.path, errnoValue: errno)
            }
            fdOpen = false
            if closeFD(fd) != 0 {
                let err = errno
                if err != EINTR {
                    throw SecureFileError.closeFailed(path: tempURL.path, errnoValue: err)
                }
            }
        } catch {
            if fdOpen {
                _ = closeFD(fd)
            }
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
