import Foundation
import Darwin
import ImageIO
import zlib

public struct DownloadedClientFiles: Sendable {
    public let device: ClientDevice
    public let confData: Data?
    public let confQRData: Data?
    public let vpnURIData: Data?
    public let vpnURIQRData: Data?

    public init(
        device: ClientDevice,
        confData: Data?,
        confQRData: Data?,
        vpnURIData: Data?,
        vpnURIQRData: Data?
    ) {
        self.device = device
        self.confData = confData
        self.confQRData = confQRData
        self.vpnURIData = vpnURIData
        self.vpnURIQRData = vpnURIQRData
    }

    public static func isValidPNG(_ rawData: Data?) -> Bool {
        guard let rawData, rawData.count >= 45 else { return false }
        let data = rawData.startIndex == 0 ? rawData : Data(rawData)
        let signature: [UInt8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
        guard data.prefix(8).elementsEqual(signature) else { return false }

        @inline(__always)
        func readUInt32BE(_ buf: Data, at index: Int) -> UInt32 {
            (UInt32(buf[index]) << 24)
                | (UInt32(buf[index + 1]) << 16)
                | (UInt32(buf[index + 2]) << 8)
                | UInt32(buf[index + 3])
        }

        let ihdrType: [UInt8] = [0x49, 0x48, 0x44, 0x52]
        let idatType: [UInt8] = [0x49, 0x44, 0x41, 0x54]
        let iendType: [UInt8] = [0x49, 0x45, 0x4E, 0x44]
        let maxCompressedBytes = 16 * 1024 * 1024
        let maxInflatedBytes = 32 * 1024 * 1024
        let maxDimension: UInt32 = 16384

        var offset = 8
        var chunkIndex = 0
        var seenIHDR = false
        var ihdrWidth: UInt32 = 0
        var ihdrHeight: UInt32 = 0
        var ihdrBitDepth: UInt8 = 0
        var ihdrChannels = 0
        var ihdrInterlace: UInt8 = 0
        var seenIDAT = false
        var endedIDATRun = false
        var seenIEND = false
        var idatCompressed = Data()

        while offset < data.count {
            if seenIEND { return false }
            guard data.count - offset >= 12 else { return false }

            let length = readUInt32BE(data, at: offset)
            guard length <= UInt32(maxCompressedBytes),
                  Int(length) <= data.count - offset - 12 else {
                return false
            }

            let typeStart = offset + 4
            let payloadStart = offset + 8
            let payloadEnd = payloadStart + Int(length)
            let expectedCRC = readUInt32BE(data, at: payloadEnd)

            let actualCRC: UInt32 = data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return 0 }
                let ptr = base.assumingMemoryBound(to: UInt8.self).advanced(by: typeStart)
                return UInt32(truncatingIfNeeded: zlib.crc32(0, ptr, uInt(4 + Int(length))))
            }
            guard actualCRC == expectedCRC else { return false }

            let typeSlice = data[typeStart ..< payloadStart]
            if chunkIndex == 0 {
                guard typeSlice.elementsEqual(ihdrType), length == 13 else { return false }
                ihdrWidth = readUInt32BE(data, at: payloadStart)
                ihdrHeight = readUInt32BE(data, at: payloadStart + 4)
                guard ihdrWidth > 0, ihdrWidth <= maxDimension,
                      ihdrHeight > 0, ihdrHeight <= maxDimension else {
                    return false
                }
                ihdrBitDepth = data[payloadStart + 8]
                let colorType = data[payloadStart + 9]
                let compression = data[payloadStart + 10]
                let filter = data[payloadStart + 11]
                ihdrInterlace = data[payloadStart + 12]
                switch colorType {
                case 0:
                    guard [1, 2, 4, 8, 16].contains(ihdrBitDepth) else { return false }
                    ihdrChannels = 1
                case 2:
                    guard [8, 16].contains(ihdrBitDepth) else { return false }
                    ihdrChannels = 3
                case 3:
                    guard [1, 2, 4, 8].contains(ihdrBitDepth) else { return false }
                    ihdrChannels = 1
                case 4:
                    guard [8, 16].contains(ihdrBitDepth) else { return false }
                    ihdrChannels = 2
                case 6:
                    guard [8, 16].contains(ihdrBitDepth) else { return false }
                    ihdrChannels = 4
                default:
                    return false
                }
                guard compression == 0, filter == 0, ihdrInterlace <= 1 else { return false }
                seenIHDR = true
            } else if typeSlice.elementsEqual(ihdrType) {
                return false
            } else if typeSlice.elementsEqual(idatType) {
                if endedIDATRun { return false }
                seenIDAT = true
                guard idatCompressed.count + Int(length) <= maxCompressedBytes else { return false }
                idatCompressed.append(data[payloadStart ..< payloadEnd])
            } else if typeSlice.elementsEqual(iendType) {
                guard length == 0 else { return false }
                seenIEND = true
            } else if seenIDAT {
                endedIDATRun = true
            }

            offset = payloadEnd + 4
            chunkIndex += 1
        }

        guard seenIHDR, seenIDAT, !idatCompressed.isEmpty, seenIEND, offset == data.count else {
            return false
        }

        var passes: [(rows: Int, bytesPerScanline: Int)] = []
        if ihdrInterlace == 0 {
            let bitsPerRow = Int(ihdrWidth) * ihdrChannels * Int(ihdrBitDepth)
            let bytesPerScanline = 1 + ((bitsPerRow + 7) / 8)
            passes.append((rows: Int(ihdrHeight), bytesPerScanline: bytesPerScanline))
        } else {
            let adam7: [(x0: Int, dx: Int, y0: Int, dy: Int)] = [
                (0, 8, 0, 8),
                (4, 8, 0, 8),
                (0, 4, 4, 8),
                (2, 4, 0, 4),
                (0, 2, 2, 4),
                (1, 2, 0, 2),
                (0, 1, 1, 2)
            ]
            let w = Int(ihdrWidth)
            let h = Int(ihdrHeight)
            for p in adam7 {
                let passW = w > p.x0 ? ((w - 1 - p.x0) / p.dx + 1) : 0
                let passH = h > p.y0 ? ((h - 1 - p.y0) / p.dy + 1) : 0
                if passW > 0 && passH > 0 {
                    let bitsPerRow = passW * ihdrChannels * Int(ihdrBitDepth)
                    let bytesPerScanline = 1 + ((bitsPerRow + 7) / 8)
                    passes.append((rows: passH, bytesPerScanline: bytesPerScanline))
                }
            }
        }
        var expectedRawBytes = 0
        for pass in passes {
            let (prod, mulOverflow) = pass.rows.multipliedReportingOverflow(by: pass.bytesPerScanline)
            guard !mulOverflow else { return false }
            let (sum, addOverflow) = expectedRawBytes.addingReportingOverflow(prod)
            guard !addOverflow else { return false }
            expectedRawBytes = sum
        }
        guard expectedRawBytes > 0, expectedRawBytes <= maxInflatedBytes else { return false }

        // Verify the combined IDAT zlib stream decompresses cleanly to Z_STREAM_END with valid per-scanline filter bytes.
        var stream = z_stream()
        let initStatus = inflateInit_(&stream, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size))
        guard initStatus == Z_OK else { return false }
        defer { inflateEnd(&stream) }

        var totalInflated = 0
        var passIdx = 0
        var rowInPass = 0
        var byteInRow = 0
        var scratch = [UInt8](repeating: 0, count: 65536)
        let zlibValid = idatCompressed.withUnsafeBytes { rawBuf -> Bool in
            guard let srcBase = rawBuf.bindMemory(to: Bytef.self).baseAddress else { return false }
            stream.next_in = UnsafeMutablePointer<Bytef>(mutating: srcBase)
            stream.avail_in = uInt(idatCompressed.count)

            while true {
                let status: Int32 = scratch.withUnsafeMutableBufferPointer { dstBuf in
                    stream.next_out = dstBuf.baseAddress
                    stream.avail_out = uInt(dstBuf.count)
                    return inflate(&stream, Z_NO_FLUSH)
                }
                let produced = scratch.count - Int(stream.avail_out)
                totalInflated += produced
                if totalInflated > expectedRawBytes {
                    return false
                }
                var cursor = 0
                while cursor < produced {
                    guard passIdx < passes.count else { return false }
                    let rowLen = passes[passIdx].bytesPerScanline
                    if byteInRow == 0 {
                        guard scratch[cursor] <= 4 else { return false }
                    }
                    let step = min(produced - cursor, rowLen - byteInRow)
                    cursor += step
                    byteInRow += step
                    if byteInRow == rowLen {
                        byteInRow = 0
                        rowInPass += 1
                        if rowInPass == passes[passIdx].rows {
                            rowInPass = 0
                            passIdx += 1
                        }
                    }
                }
                if status == Z_STREAM_END {
                    return stream.avail_in == 0
                        && totalInflated == expectedRawBytes
                        && passIdx == passes.count
                        && rowInPass == 0
                        && byteInRow == 0
                }
                if status != Z_OK {
                    return false
                }
                if stream.avail_out != 0 && stream.avail_in == 0 {
                    return false
                }
            }
        }
        guard zlibValid else { return false }

        // Decode with ImageIO to ensure the rendered image matches IHDR dimensions and produces pixel data.
        let sourceOptions: [CFString: Any] = [
            kCGImageSourceTypeIdentifierHint: "public.png" as CFString,
            kCGImageSourceShouldCache: false
        ]
        guard let source = CGImageSourceCreateWithData(data as CFData, sourceOptions as CFDictionary),
              let uti = CGImageSourceGetType(source) as String?,
              uti == "public.png",
              CGImageSourceGetCount(source) >= 1,
              CGImageSourceGetStatus(source) == .statusComplete,
              CGImageSourceGetStatusAtIndex(source, 0) == .statusComplete else {
            return false
        }
        let decodeOptions: [CFString: Any] = [
            kCGImageSourceShouldCacheImmediately: true,
            kCGImageSourceShouldAllowFloat: false
        ]
        guard let image = CGImageSourceCreateImageAtIndex(source, 0, decodeOptions as CFDictionary),
              image.width == Int(ihdrWidth),
              image.height == Int(ihdrHeight),
              let providerData = image.dataProvider?.data,
              CFDataGetLength(providerData) > 0 else {
            return false
        }
        return true
    }

    public var hasValidConf: Bool {
        guard let confData,
              let text = String(data: confData, encoding: .utf8) else {
            return false
        }
        enum Section { case none, interface, peer, other }
        var section: Section = .none
        var sawInterface = false
        var sawPeer = false
        var hasPrivateKey = false
        var hasAddress = false
        var hasPublicKey = false
        var hasEndpoint = false

        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }
            if line == "[Interface]" {
                section = .interface
                sawInterface = true
                continue
            }
            if line == "[Peer]" {
                section = .peer
                sawPeer = true
                continue
            }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = .other
                continue
            }
            guard let eq = line.firstIndex(of: "=") else { continue }
            let key = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            let val = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            guard !val.isEmpty else { continue }
            switch section {
            case .interface:
                if key == "privatekey" { hasPrivateKey = true }
                else if key == "address" { hasAddress = true }
            case .peer:
                if key == "publickey" { hasPublicKey = true }
                else if key == "endpoint" { hasEndpoint = true }
            default:
                break
            }
        }
        return sawInterface && sawPeer && hasPrivateKey && hasAddress && hasPublicKey && hasEndpoint
    }

    public var validVpnURIString: String? {
        guard let vpnURIData,
              let text = String(data: vpnURIData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              text.hasPrefix("vpn://"),
              text.count > 6 else {
            return nil
        }
        let payload = String(text.dropFirst(6))
        guard (8...131072).contains(payload.utf8.count),
              payload.unicodeScalars.allSatisfy({ scalar in
                  let v = scalar.value
                  return (v >= 0x41 && v <= 0x5A) // A-Z
                      || (v >= 0x61 && v <= 0x7A) // a-z
                      || (v >= 0x30 && v <= 0x39) // 0-9
                      || v == 0x2B || v == 0x2F || v == 0x2D || v == 0x5F || v == 0x3D // + / - _ =
              }) else {
            return nil
        }
        var normalized = payload
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = normalized.count % 4
        if rem == 1 { return nil }
        if rem > 0 {
            normalized += String(repeating: "=", count: 4 - rem)
        }
        guard let decoded = Data(base64Encoded: normalized),
              (6...65536).contains(decoded.count) else {
            return nil
        }
        // Amnezia vpn:// payload uses Qt qCompress framing: 4-byte BE uncompressed size + zlib stream of JSON.
        let expectedLen = (UInt32(decoded[0]) << 24)
            | (UInt32(decoded[1]) << 16)
            | (UInt32(decoded[2]) << 8)
            | UInt32(decoded[3])
        guard (2...262144).contains(expectedLen) else {
            return nil
        }
        let compressed = Data(decoded.dropFirst(4))
        guard !compressed.isEmpty else { return nil }

        var stream = z_stream()
        guard inflateInit_(&stream, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            return nil
        }
        defer { inflateEnd(&stream) }

        var inflated = Data(count: Int(expectedLen))
        let inflateResult: Int32 = compressed.withUnsafeBytes { inRaw in
            guard let inBase = inRaw.baseAddress?.assumingMemoryBound(to: Bytef.self) else { return Z_DATA_ERROR }
            return inflated.withUnsafeMutableBytes { outRaw in
                guard let outBase = outRaw.baseAddress?.assumingMemoryBound(to: Bytef.self) else { return Z_DATA_ERROR }
                stream.next_in = UnsafeMutablePointer(mutating: inBase)
                stream.avail_in = uInt(compressed.count)
                stream.next_out = outBase
                stream.avail_out = uInt(expectedLen)
                return inflate(&stream, Z_FINISH)
            }
        }
        guard inflateResult == Z_STREAM_END,
              stream.avail_in == 0,
              stream.total_out == UInt(expectedLen) else {
            return nil
        }

        guard let obj = try? JSONSerialization.jsonObject(with: inflated, options: []) as? [String: Any],
              let containers = obj["containers"] as? [Any],
              !containers.isEmpty else {
            return nil
        }
        return text
    }

    public var hasValidQRImage: Bool {
        Self.isValidPNG(vpnURIQRData) || Self.isValidPNG(confQRData)
    }

    public func validate(
        saveConf: Bool,
        saveQRAndVpnURI: Bool,
        throwConfigDownloadErrorOnMissingConf: Bool = false
    ) throws {
        let safeName = ClientDevice.sanitizeName(device.name)
        let req = device.type.exportRequirements(saveConf: saveConf, saveQRAndVpnURI: saveQRAndVpnURI)
        if req.requiresConf && !hasValidConf {
            if throwConfigDownloadErrorOnMissingConf {
                throw UserFacingError.configDownloadFailed(clientName: safeName)
            }
            throw UserFacingError.exportFilesMissing(clientName: safeName)
        }
        if req.requiresVpnURI && validVpnURIString == nil {
            throw UserFacingError.exportFilesMissing(clientName: safeName)
        }
        if req.requiresQR && !hasValidQRImage {
            throw UserFacingError.exportFilesMissing(clientName: safeName)
        }
    }
}

public enum LocalExporter {
    public static func isExportFolderWritable(_ rawPath: String) -> Bool {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let expanded = (trimmed as NSString).expandingTildeInPath
        let fm = FileManager.default

        var isDir: ObjCBool = false
        if fm.fileExists(atPath: expanded, isDirectory: &isDir) {
            return isDir.boolValue && fm.isWritableFile(atPath: expanded)
        }

        var probeURL = URL(fileURLWithPath: expanded).standardizedFileURL
        while probeURL.path != "/" {
            probeURL.deleteLastPathComponent()
            var ancestorIsDir: ObjCBool = false
            if fm.fileExists(atPath: probeURL.path, isDirectory: &ancestorIsDir) {
                return ancestorIsDir.boolValue && fm.isWritableFile(atPath: probeURL.path)
            }
        }
        return fm.isWritableFile(atPath: "/")
    }

    /// Writes downloaded client files and `server-access.txt` (chmod 600) transactionally into a private staging
    /// directory before committing them into the user's selected folder, leaving no partial export on error.
    public static func exportAll(
        config: DeployConfig,
        language: AppLanguage,
        finalSSHPort: Int,
        awgProtocol: String,
        awgPort: Int,
        awgSubnetCIDR: String,
        clientIPv4Whitelisted: String,
        ufwCleanedPort22: Bool,
        fail2banActive: Bool,
        downloadedClients: [DownloadedClientFiles]
    ) throws -> DeploymentResult {
        try exportAll(
            config: config,
            language: language,
            finalSSHPort: finalSSHPort,
            awgProtocol: awgProtocol,
            awgPort: awgPort,
            awgSubnetCIDR: awgSubnetCIDR,
            clientIPv4Whitelisted: clientIPv4Whitelisted,
            ufwCleanedPort22: ufwCleanedPort22,
            fail2banActive: fail2banActive,
            downloadedClients: downloadedClients,
            renameFile: { src, dst in
                src.withCString { s in dst.withCString { d in Darwin.rename(s, d) } }
            }
        )
    }

    internal static func exportAll(
        config: DeployConfig,
        language: AppLanguage,
        finalSSHPort: Int,
        awgProtocol: String,
        awgPort: Int,
        awgSubnetCIDR: String,
        clientIPv4Whitelisted: String,
        ufwCleanedPort22: Bool,
        fail2banActive: Bool,
        downloadedClients: [DownloadedClientFiles],
        renameFile: (String, String) -> Int32,
        restoreFile: ((String, String) -> Int32)? = nil,
        removeFile: ((String) throws -> Void)? = nil
    ) throws -> DeploymentResult {
        let performRestore = restoreFile ?? { src, dst in
            src.withCString { s in dst.withCString { d in Darwin.rename(s, d) } }
        }
        let performRemove: (String) throws -> Void = removeFile ?? { path in
            try FileManager.default.removeItem(atPath: path)
        }
        // Pre-validate every requested client artifact before creating or modifying anything on disk.
        for item in downloadedClients {
            try item.validate(saveConf: config.saveConfFiles, saveQRAndVpnURI: config.saveQRAndVpnURI)
        }

        let fm = FileManager.default
        let trimmedExportPath = config.exportFolderPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedExportPath.isEmpty else {
            throw UserFacingError.invalidConfiguration
        }
        let baseURL = URL(fileURLWithPath: (trimmedExportPath as NSString).expandingTildeInPath, isDirectory: true)
        let baseExisted = fm.fileExists(atPath: baseURL.path)
        try fm.createDirectory(at: baseURL, withIntermediateDirectories: true)

        let stagingURL = baseURL.appendingPathComponent(".deployzap-staging-\(UUID().uuidString)", isDirectory: true)
        try SecureFileWriter.ensurePrivateDirectory(at: stagingURL, strictIfExisting: true)
        var commitSucceeded = false
        var preserveStaging = false
        defer {
            if !preserveStaging {
                try? fm.removeItem(at: stagingURL)
            }
            if !commitSucceeded && !baseExisted && !preserveStaging,
               let remaining = try? fm.contentsOfDirectory(atPath: baseURL.path),
               remaining.isEmpty {
                try? fm.removeItem(at: baseURL)
            }
        }

        var exportedArtifacts: [ExportedClientArtifact] = []
        let finalClientsDir = baseURL.appendingPathComponent("clients", isDirectory: true)
        let stagingClientsDir = stagingURL.appendingPathComponent("clients", isDirectory: true)
        let writeClientFiles = !downloadedClients.isEmpty && (config.saveConfFiles || config.saveQRAndVpnURI)
        if writeClientFiles {
            try SecureFileWriter.ensurePrivateDirectory(at: stagingClientsDir)
        }

        var stagedDeviceFolders: [(name: String, files: [String])] = []

        for item in downloadedClients {
            let safeName = ClientDevice.sanitizeName(item.device.name)
            let finalDeviceDir = finalClientsDir.appendingPathComponent(safeName, isDirectory: true)
            let stagingDeviceDir = stagingClientsDir.appendingPathComponent(safeName, isDirectory: true)
            var stagedFilenames: [String] = []
            if config.saveConfFiles || config.saveQRAndVpnURI {
                try SecureFileWriter.ensurePrivateDirectory(at: stagingDeviceDir)
            }

            var confPath: String?
            var confQRPath: String?
            var vpnURIPath: String?
            var vpnURIQRPath: String?
            let vpnURIContent = item.validVpnURIString

            if config.saveConfFiles, item.hasValidConf, let confData = item.confData {
                let filename = "\(safeName).conf"
                try SecureFileWriter.writePrivate(data: confData, to: stagingDeviceDir.appendingPathComponent(filename))
                stagedFilenames.append(filename)
                confPath = finalDeviceDir.appendingPathComponent(filename).path
            }

            if config.saveQRAndVpnURI {
                if DownloadedClientFiles.isValidPNG(item.confQRData), let qrData = item.confQRData {
                    let filename = "\(safeName)_conf_qr.png"
                    try SecureFileWriter.writePrivate(data: qrData, to: stagingDeviceDir.appendingPathComponent(filename))
                    stagedFilenames.append(filename)
                    confQRPath = finalDeviceDir.appendingPathComponent(filename).path
                }
                if let validURI = vpnURIContent {
                    let filename = "\(safeName).vpnuri.txt"
                    try SecureFileWriter.writePrivateText(validURI + "\n", to: stagingDeviceDir.appendingPathComponent(filename))
                    stagedFilenames.append(filename)
                    vpnURIPath = finalDeviceDir.appendingPathComponent(filename).path
                }
                if DownloadedClientFiles.isValidPNG(item.vpnURIQRData), let uriQRData = item.vpnURIQRData {
                    let filename = "\(safeName)_amnezia_qr.png"
                    try SecureFileWriter.writePrivate(data: uriQRData, to: stagingDeviceDir.appendingPathComponent(filename))
                    stagedFilenames.append(filename)
                    vpnURIQRPath = finalDeviceDir.appendingPathComponent(filename).path
                }
            }

            if !stagedFilenames.isEmpty {
                stagedDeviceFolders.append((name: safeName, files: stagedFilenames))
            }

            exportedArtifacts.append(
                ExportedClientArtifact(
                    name: safeName,
                    deviceType: item.device.type,
                    confPath: confPath,
                    confQRPath: confQRPath,
                    vpnURIPath: vpnURIPath,
                    vpnURIQRPath: vpnURIQRPath,
                    vpnURIContent: vpnURIContent
                )
            )
        }

        var accessFilePath: String?
        if config.saveServerAccessFile {
            let finalAccessURL = baseURL.appendingPathComponent("server-access.txt")
            let stagingAccessURL = stagingURL.appendingPathComponent("server-access.txt")
            let content = buildServerAccessSummary(
                config: config,
                language: language,
                finalSSHPort: finalSSHPort,
                awgProtocol: awgProtocol,
                awgPort: awgPort,
                awgSubnetCIDR: awgSubnetCIDR,
                clientIPv4Whitelisted: clientIPv4Whitelisted,
                ufwCleanedPort22: ufwCleanedPort22,
                fail2banActive: fail2banActive,
                clients: exportedArtifacts
            )
            try SecureFileWriter.writePrivateText(content, to: stagingAccessURL)
            accessFilePath = finalAccessURL.path
        }

        // All files staged cleanly — validate destination types first, then commit atomically with full rollback on error.
        func lstatMode(atPath path: String) throws -> mode_t? {
            var st = stat()
            if path.withCString({ Darwin.lstat($0, &st) }) == 0 {
                return st.st_mode & S_IFMT
            }
            if errno == ENOENT {
                return nil
            }
            throw SecureFileError.destinationNotRegularFile(path: path)
        }

        func verifyDestinationDir(_ dir: URL) throws {
            if let mode = try lstatMode(atPath: dir.path), mode != S_IFDIR {
                throw SecureFileError.destinationNotRegularFile(path: dir.path)
            }
        }

        func verifyDestinationRegularFile(_ dst: URL) throws {
            if let mode = try lstatMode(atPath: dst.path), mode != S_IFREG {
                throw SecureFileError.destinationNotRegularFile(path: dst.path)
            }
        }

        if writeClientFiles {
            try verifyDestinationDir(finalClientsDir)
            for folder in stagedDeviceFolders {
                let dstDeviceDir = finalClientsDir.appendingPathComponent(folder.name, isDirectory: true)
                try verifyDestinationDir(dstDeviceDir)
                for filename in folder.files {
                    try verifyDestinationRegularFile(dstDeviceDir.appendingPathComponent(filename))
                }
            }
        }
        if config.saveServerAccessFile {
            try verifyDestinationRegularFile(baseURL.appendingPathComponent("server-access.txt"))
        }

        let rollbackURL = stagingURL.appendingPathComponent(".rollback", isDirectory: true)
        try SecureFileWriter.ensurePrivateDirectory(at: rollbackURL)

        var committed: [(dst: URL, backup: URL?)] = []
        var createdDirs: [URL] = []
        var backupCounter = 0
        var partialCommitRestoreFailed = false

        func ensureTrackedDir(_ dir: URL) throws {
            let existed = fm.fileExists(atPath: dir.path)
            try SecureFileWriter.ensurePrivateDirectory(at: dir)
            if !existed {
                createdDirs.append(dir)
            }
        }

        func commitStagedFile(src: URL, dst: URL) throws {
            var backupURL: URL?
            if let mode = try lstatMode(atPath: dst.path) {
                guard mode == S_IFREG else {
                    throw SecureFileError.destinationNotRegularFile(path: dst.path)
                }
                backupCounter += 1
                let bak = rollbackURL.appendingPathComponent("bak_\(backupCounter)_\(dst.lastPathComponent)")
                let bakRC = bak.path.withCString { b in
                    dst.path.withCString { d in Darwin.rename(d, b) }
                }
                guard bakRC == 0 else {
                    throw SecureFileError.renameFailed(path: dst.path, errnoValue: errno)
                }
                backupURL = bak
            }

            let rc = renameFile(src.path, dst.path)
            guard rc == 0 else {
                let errCode = errno
                if let bak = backupURL {
                    if performRestore(bak.path, dst.path) != 0 {
                        partialCommitRestoreFailed = true
                    }
                }
                throw SecureFileError.renameFailed(path: dst.path, errnoValue: errCode)
            }
            committed.append((dst: dst, backup: backupURL))
        }

        do {
            if writeClientFiles {
                try ensureTrackedDir(finalClientsDir)
                for folder in stagedDeviceFolders {
                    let srcDeviceDir = stagingClientsDir.appendingPathComponent(folder.name, isDirectory: true)
                    let dstDeviceDir = finalClientsDir.appendingPathComponent(folder.name, isDirectory: true)
                    try ensureTrackedDir(dstDeviceDir)
                    for filename in folder.files {
                        let src = srcDeviceDir.appendingPathComponent(filename)
                        let dst = dstDeviceDir.appendingPathComponent(filename)
                        try commitStagedFile(src: src, dst: dst)
                    }
                }
            }

            if config.saveServerAccessFile {
                let srcAccess = stagingURL.appendingPathComponent("server-access.txt")
                let dstAccess = baseURL.appendingPathComponent("server-access.txt")
                try commitStagedFile(src: srcAccess, dst: dstAccess)
            }
        } catch {
            var anyRestoreFailed = partialCommitRestoreFailed
            var leftoverPaths: [String] = []
            for entry in committed.reversed() {
                var removedDst = true
                do {
                    try performRemove(entry.dst.path)
                } catch {
                    if !SecureFileWriter.isFileNotFoundError(error) {
                        removedDst = false
                        leftoverPaths.append(entry.dst.path)
                    }
                }
                if let bak = entry.backup {
                    if !removedDst || performRestore(bak.path, entry.dst.path) != 0 {
                        anyRestoreFailed = true
                    }
                }
            }
            for dir in createdDirs.reversed() {
                if let contents = try? fm.contentsOfDirectory(atPath: dir.path), contents.isEmpty {
                    try? fm.removeItem(at: dir)
                }
            }
            if anyRestoreFailed || !leftoverPaths.isEmpty {
                let underlyingErrno: Int32
                if case SecureFileError.renameFailed(_, let code) = error {
                    underlyingErrno = code
                } else {
                    underlyingErrno = errno
                }
                var preservedBackupPath: String? = nil
                if anyRestoreFailed {
                    let recoveryDir = baseURL.appendingPathComponent("deployzap-rollback-backup-\(UUID().uuidString.prefix(8))", isDirectory: true)
                    let moved = rollbackURL.path.withCString { src in
                        recoveryDir.path.withCString { dst in Darwin.rename(src, dst) }
                    } == 0
                    let preservedURL = moved ? recoveryDir : rollbackURL
                    if !moved {
                        preserveStaging = true
                    }
                    _ = Darwin.chmod(preservedURL.path, 0o700)
                    preservedBackupPath = preservedURL.path
                }
                throw SecureFileError.rollbackIncomplete(
                    backupPath: preservedBackupPath,
                    leftoverPaths: leftoverPaths,
                    errnoValue: underlyingErrno
                )
            }
            throw error
        }

        commitSucceeded = true

        return DeploymentResult(
            serverName: config.serverName,
            host: config.trimmedHost,
            finalSSHPort: finalSSHPort,
            rootUser: config.sshUser.trimmingCharacters(in: .whitespacesAndNewlines),
            finalRootPassword: config.activePasswordAfterHardening,
            awgProtocol: awgProtocol,
            awgPort: awgPort,
            awgSubnetCIDR: awgSubnetCIDR,
            clientIPv4Whitelisted: clientIPv4Whitelisted,
            ufwCleanedPort22: ufwCleanedPort22,
            fail2banActive: fail2banActive,
            fail2banBanTime: config.fail2banBanTime,
            fail2banFindTime: config.fail2banFindTime,
            fail2banMaxRetry: config.fail2banMaxRetry,
            fail2banExtraIgnoreIPs: config.fail2banExtraIgnoreIPs,
            savedConfFiles: config.saveConfFiles,
            savedQRAndVpnURI: config.saveQRAndVpnURI,
            exportDirectory: baseURL.path,
            serverAccessFilePath: accessFilePath,
            exportedClients: exportedArtifacts
        )
    }

    public static func buildServerAccessSummary(
        config: DeployConfig,
        language: AppLanguage,
        finalSSHPort: Int,
        awgProtocol: String,
        awgPort: Int,
        awgSubnetCIDR: String,
        clientIPv4Whitelisted: String,
        ufwCleanedPort22: Bool,
        fail2banActive: Bool,
        clients: [ExportedClientArtifact]
    ) -> String {
        let formatter = ISO8601DateFormatter()
        let dateStr = formatter.string(from: Date())
        let host = config.trimmedHost
        let user = config.sshUser.trimmingCharacters(in: .whitespacesAndNewlines)
        let password = config.activePasswordAfterHardening
        let sshCmd = "ssh -p \(finalSSHPort) \(user)@\(host)"

        let clientLines = clients.map { art in
            "  - \(art.name) (\(art.deviceType.label(lang: language)))"
        }.joined(separator: "\n")
        let extraExclusions = HardeningScripts.formatFail2banExclusions(
            awgSubnetCIDR: awgSubnetCIDR,
            clientIPv4: clientIPv4Whitelisted,
            extraIgnoreIPs: config.fail2banExtraIgnoreIPs
        )
        let exclusionsLine = extraExclusions.isEmpty ? "127.0.0.1/8, ::1" : "127.0.0.1/8, ::1, \(extraExclusions)"

        let ufwPort22RU: String
        let ufwPort22EN: String
        if ufwCleanedPort22 {
            ufwPort22RU = "Удалён"
            ufwPort22EN = "Removed"
        } else if finalSSHPort != 22 {
            ufwPort22RU = "Удаление не подтверждено (проверьте UFW)"
            ufwPort22EN = "Removal unconfirmed (check UFW)"
        } else {
            ufwPort22RU = "Без изменений (порт 22 активен)"
            ufwPort22EN = "Unchanged (port 22 active)"
        }

        if language == .ru {
            return """
            ============================================================
            DeployZap — Данные доступа к серверу и сводка настройки
            Дата: \(dateStr)
            ============================================================

            [ДОСТУП ПО SSH]
            Сервер (IP/Хост): \(host)
            Пользователь:     \(user)
            Пароль:           \(password)
            SSH-порт:         \(finalSSHPort)
            Команда входа:    \(sshCmd)

            [AMNEZIAWG VPN]
            Имя сервера:      \(config.serverName)
            Протокол:         AmneziaWG \(awgProtocol)
            UDP-порт:         \(awgPort)
            Подсеть туннеля:  \(awgSubnetCIDR)
            DNS клиентов:     \(config.clientDNS)

            [ЗАЩИТА (UFW + FAIL2BAN)]
            UFW порт 22:      \(ufwPort22RU)
            Fail2ban:         \(fail2banActive ? "Активен (/etc/fail2ban/jail.local)" : "Проверьте статус")
            Правило бана:     \(config.fail2banBanTime) через UFW после \(config.fail2banMaxRetry) ошибок за \(config.fail2banFindTime)
            Исключения:       \(exclusionsLine)

            [КЛИЕНТСКИЕ КОНФИГИ (\(clients.count))]
            \(clientLines)

            Храните этот файл в защищённом месте (права доступа: 600).
            """
        } else {
            return """
            ============================================================
            DeployZap — Server Access Credentials & Setup Summary
            Date: \(dateStr)
            ============================================================

            [SSH ACCESS]
            Server (IP/Host): \(host)
            Username:         \(user)
            Password:         \(password)
            SSH Port:         \(finalSSHPort)
            Connect Command:  \(sshCmd)

            [AMNEZIAWG VPN]
            Server Name:      \(config.serverName)
            Protocol:         AmneziaWG \(awgProtocol)
            UDP Port:         \(awgPort)
            Tunnel Subnet:    \(awgSubnetCIDR)
            Client DNS:       \(config.clientDNS)

            [SECURITY (UFW + FAIL2BAN)]
            UFW Port 22:      \(ufwPort22EN)
            Fail2ban:         \(fail2banActive ? "Active (/etc/fail2ban/jail.local)" : "Check status")
            Ban Policy:       \(config.fail2banBanTime) via UFW after \(config.fail2banMaxRetry) failures in \(config.fail2banFindTime)
            Exclusions:       \(exclusionsLine)

            [CLIENT CONFIGS (\(clients.count))]
            \(clientLines)

            Keep this file in a secure location (file mode: 600).
            """
        }
    }
}
