using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using DeployZap.Core.Models;

namespace DeployZap.Core.Services;

public sealed record DownloadedClientFiles(
    ClientDevice Device,
    byte[]? ConfData,
    byte[]? ConfQRData,
    byte[]? VpnURIData,
    byte[]? VpnURIQRData)
{
    public bool HasValidConf
    {
        get
        {
            if (ConfData is null) return false;
            try
            {
                var text = new UTF8Encoding(false, true).GetString(ConfData).Trim();
                return text.Length > 0 && text.Contains("[Interface]", StringComparison.Ordinal);
            }
            catch (DecoderFallbackException) { return false; }
        }
    }

    public string? ValidVpnURIString
    {
        get
        {
            if (VpnURIData is null) return null;
            try
            {
                var text = new UTF8Encoding(false, true).GetString(VpnURIData).Trim();
                return text.StartsWith("vpn://", StringComparison.Ordinal) && text.Length > 6 ? text : null;
            }
            catch (DecoderFallbackException) { return null; }
        }
    }

    public bool HasValidQRImage => IsValidPNG(VpnURIQRData) || IsValidPNG(ConfQRData);

    public void Validate(bool saveConf, bool saveQRAndVpnURI, bool throwConfigDownloadErrorOnMissingConf = false)
    {
        var safeName = ClientDevice.SanitizeName(Device.Name);
        var requirements = ClientDevice.ExportRequirements(Device.Type, saveConf, saveQRAndVpnURI);
        if (requirements.RequiresConf && !HasValidConf)
            throw new DeploymentException(new UserFacingError(
                throwConfigDownloadErrorOnMissingConf ? UserFacingErrorCode.ConfigDownloadFailed : UserFacingErrorCode.ExportFilesMissing,
                Detail: safeName));
        if (requirements.RequiresVpnUri && ValidVpnURIString is null)
            throw new DeploymentException(new UserFacingError(UserFacingErrorCode.ExportFilesMissing, Detail: safeName));
        if (requirements.RequiresQr && !HasValidQRImage)
            throw new DeploymentException(new UserFacingError(UserFacingErrorCode.ExportFilesMissing, Detail: safeName));
    }

    public static bool IsValidPNG(byte[]? rawData)
    {
        if (rawData is null || rawData.Length < 45) return false;
        byte[] signature = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
        if (!rawData.AsSpan(0, 8).SequenceEqual(signature)) return false;
        const int maxCompressedBytes = 16 * 1024 * 1024;
        const int maxInflatedBytes = 32 * 1024 * 1024;
        const uint maxDimension = 16384;
        var offset = 8;
        var chunkIndex = 0;
        var seenIHDR = false;
        var seenIDAT = false;
        var endedIDATRun = false;
        var seenIEND = false;
        uint width = 0, height = 0;
        byte bitDepth = 0, interlace = 0;
        var channels = 0;
        using var compressed = new MemoryStream();

        while (offset < rawData.Length)
        {
            if (seenIEND || rawData.Length - offset < 12) return false;
            var length = BinaryPrimitives.ReadUInt32BigEndian(rawData.AsSpan(offset, 4));
            if (length > maxCompressedBytes || (ulong)length > (ulong)(rawData.Length - offset - 12)) return false;
            var typeStart = offset + 4;
            var payloadStart = offset + 8;
            var payloadEnd = payloadStart + (int)length;
            var expectedCRC = BinaryPrimitives.ReadUInt32BigEndian(rawData.AsSpan(payloadEnd, 4));
            if (Crc32(rawData.AsSpan(typeStart, 4 + (int)length)) != expectedCRC) return false;
            var type = rawData.AsSpan(typeStart, 4);
            if (chunkIndex == 0)
            {
                if (!type.SequenceEqual("IHDR"u8) || length != 13) return false;
                width = BinaryPrimitives.ReadUInt32BigEndian(rawData.AsSpan(payloadStart, 4));
                height = BinaryPrimitives.ReadUInt32BigEndian(rawData.AsSpan(payloadStart + 4, 4));
                if (width == 0 || width > maxDimension || height == 0 || height > maxDimension) return false;
                bitDepth = rawData[payloadStart + 8];
                var colorType = rawData[payloadStart + 9];
                var compression = rawData[payloadStart + 10];
                var filter = rawData[payloadStart + 11];
                interlace = rawData[payloadStart + 12];
                channels = colorType switch
                {
                    0 when bitDepth is 1 or 2 or 4 or 8 or 16 => 1,
                    2 when bitDepth is 8 or 16 => 3,
                    3 when bitDepth is 1 or 2 or 4 or 8 => 1,
                    4 when bitDepth is 8 or 16 => 2,
                    6 when bitDepth is 8 or 16 => 4,
                    _ => 0
                };
                if (channels == 0 || compression != 0 || filter != 0 || interlace > 1) return false;
                seenIHDR = true;
            }
            else if (type.SequenceEqual("IHDR"u8)) return false;
            else if (type.SequenceEqual("IDAT"u8))
            {
                if (endedIDATRun || compressed.Length + length > maxCompressedBytes) return false;
                seenIDAT = true;
                compressed.Write(rawData, payloadStart, (int)length);
            }
            else if (type.SequenceEqual("IEND"u8))
            {
                if (length != 0) return false;
                seenIEND = true;
            }
            else if (seenIDAT) endedIDATRun = true;
            offset = payloadEnd + 4;
            chunkIndex++;
        }
        if (!seenIHDR || !seenIDAT || compressed.Length == 0 || !seenIEND || offset != rawData.Length) return false;

        var passes = new List<(int Rows, int BytesPerScanline)>();
        if (interlace == 0)
        {
            passes.Add(((int)height, 1 + ((int)width * channels * bitDepth + 7) / 8));
        }
        else
        {
            (int X0, int DX, int Y0, int DY)[] adam7 = [(0, 8, 0, 8), (4, 8, 0, 8), (0, 4, 4, 8),
                (2, 4, 0, 4), (0, 2, 2, 4), (1, 2, 0, 2), (0, 1, 1, 2)];
            foreach (var pass in adam7)
            {
                var passWidth = (int)width > pass.X0 ? ((int)width - 1 - pass.X0) / pass.DX + 1 : 0;
                var passHeight = (int)height > pass.Y0 ? ((int)height - 1 - pass.Y0) / pass.DY + 1 : 0;
                if (passWidth > 0 && passHeight > 0)
                    passes.Add((passHeight, 1 + (passWidth * channels * bitDepth + 7) / 8));
            }
        }
        long expectedRawBytes = passes.Sum(pass => (long)pass.Rows * pass.BytesPerScanline);
        if (expectedRawBytes <= 0 || expectedRawBytes > maxInflatedBytes) return false;

        try
        {
            compressed.Position = 0;
            using var zlib = new ZLibStream(compressed, CompressionMode.Decompress, leaveOpen: false);
            var scratch = new byte[65536];
            long total = 0;
            var passIndex = 0;
            var rowInPass = 0;
            var byteInRow = 0;
            uint adler = 1;
            while (true)
            {
                var produced = zlib.Read(scratch, 0, scratch.Length);
                if (produced == 0) break;
                adler = Adler32(adler, scratch.AsSpan(0, produced));
                total += produced;
                if (total > expectedRawBytes) return false;
                var cursor = 0;
                while (cursor < produced)
                {
                    if (passIndex >= passes.Count) return false;
                    var rowLength = passes[passIndex].BytesPerScanline;
                    if (byteInRow == 0 && scratch[cursor] > 4) return false;
                    var step = Math.Min(produced - cursor, rowLength - byteInRow);
                    cursor += step;
                    byteInRow += step;
                    if (byteInRow != rowLength) continue;
                    byteInRow = 0;
                    rowInPass++;
                    if (rowInPass != passes[passIndex].Rows) continue;
                    rowInPass = 0;
                    passIndex++;
                }
            }
            if (total != expectedRawBytes || passIndex != passes.Count || rowInPass != 0 || byteInRow != 0) return false;
            if (compressed.Position != compressed.Length || compressed.Length < 6) return false;
            var footerAt = (int)compressed.Length - 4;
            var footer = BinaryPrimitives.ReadUInt32BigEndian(compressed.GetBuffer().AsSpan(footerAt, 4));
            return footer == adler;
        }
        catch (InvalidDataException) { return false; }
    }

    private static uint Crc32(ReadOnlySpan<byte> data)
    {
        var crc = uint.MaxValue;
        foreach (var value in data)
        {
            crc ^= value;
            for (var bit = 0; bit < 8; bit++) crc = (crc >> 1) ^ (0xedb88320U & (uint)-(int)(crc & 1));
        }
        return ~crc;
    }

    private static uint Adler32(uint checksum, ReadOnlySpan<byte> data)
    {
        const uint modulus = 65521;
        var s1 = checksum & 0xffff;
        var s2 = checksum >> 16;
        foreach (var value in data)
        {
            s1 += value;
            if (s1 >= modulus) s1 -= modulus;
            s2 += s1;
            if (s2 >= modulus) s2 -= modulus;
        }
        return (s2 << 16) | s1;
    }
}

public static class LocalExporter
{
    private sealed record StagedFile(string Source, string Destination);
    private sealed record CommittedFile(string Destination, string? Backup);

    public static string ResolveExportDirectory(DeployConfig config)
    {
        var selected = config.ExportFolderPath.Trim();
        if (selected.Length == 0) throw new IOException("Export folder is empty.");
        return Path.GetFullPath(selected);
    }

    public static bool IsExportFolderWritable(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return false;
        var probeFile = string.Empty;
        try
        {
            var path = Path.GetFullPath(rawPath.Trim());
            var directory = Directory.Exists(path) ? path : Path.GetDirectoryName(path);
            while (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
                directory = Path.GetDirectoryName(directory);
            if (string.IsNullOrEmpty(directory)) return false;

            // Windows sets ReadOnly on ordinary folders such as Desktop. That flag does not block creating files.
            probeFile = Path.Combine(directory, ".deployzap-write-" + Guid.NewGuid().ToString("N"));
            using (new FileStream(probeFile, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose))
            {
            }
            return true;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        { return false; }
        finally
        {
            try
            {
                if (probeFile.Length > 0 && File.Exists(probeFile)) File.Delete(probeFile);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    public static DeploymentResult ExportAll(DeployConfig config, AppLanguage language, int finalSSHPort,
        string awgProtocol, int awgPort, string awgSubnetCIDR, string clientIPv4Whitelisted,
        bool ufwCleanedPort22, bool fail2banActive, IReadOnlyList<DownloadedClientFiles> downloadedClients)
    {
        foreach (var item in downloadedClients) item.Validate(config.SaveConfFiles, config.SaveQRAndVpnURI);
        string exportDirectory;
        try
        {
            exportDirectory = ResolveExportDirectory(config);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        { throw ExportError(UserFacingErrorCode.LocalExportFailed, config.ExportFolderPath, error); }

        var exportExisted = Directory.Exists(exportDirectory);
        try
        {
            // Lock the folder only when this export creates it. An existing folder the user picked keeps its ACL.
            SecureFileWriter.RejectReparsePoints(exportDirectory, true);
            if (File.Exists(exportDirectory))
                throw ExportError(UserFacingErrorCode.LocalExportDestinationConflict, exportDirectory);
            if (!exportExisted) SecureFileWriter.EnsurePrivateDirectory(exportDirectory);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { throw ExportError(UserFacingErrorCode.LocalExportFailed, exportDirectory, error); }

        var staging = Path.Combine(exportDirectory, $".deployzap-staging-{Guid.NewGuid():N}");
        var preserveStaging = false;
        var commitSucceeded = false;
        try
        {
            SecureFileWriter.EnsurePrivateDirectory(staging);
            var writeClients = downloadedClients.Count > 0 && (config.SaveConfFiles || config.SaveQRAndVpnURI);
            var stagedFiles = new List<StagedFile>();
            var exported = new List<ExportedClientArtifact>();

            foreach (var item in downloadedClients)
            {
                var safeName = ClientDevice.SanitizeName(item.Device.Name);
                var finalDirectory = Path.Combine(exportDirectory, safeName);
                var stagingDirectory = Path.Combine(staging, safeName);
                if (config.SaveConfFiles || config.SaveQRAndVpnURI) SecureFileWriter.EnsurePrivateDirectory(stagingDirectory);
                string? confPath = null, confQRPath = null, vpnURIPath = null, vpnURIQRPath = null;
                var vpnURI = item.ValidVpnURIString;

                void Stage(byte[] data, string filename, Action<string> assign)
                {
                    var source = Path.Combine(stagingDirectory, filename);
                    var destination = Path.Combine(finalDirectory, filename);
                    SecureFileWriter.WritePrivate(data, source);
                    stagedFiles.Add(new StagedFile(source, destination));
                    assign(destination);
                }

                if (config.SaveConfFiles && item.HasValidConf && item.ConfData is not null)
                    Stage(item.ConfData, safeName + ".conf", path => confPath = path);
                if (config.SaveQRAndVpnURI)
                {
                    if (IsValid(item.ConfQRData)) Stage(item.ConfQRData!, safeName + "_conf_qr.png", path => confQRPath = path);
                    if (vpnURI is not null) Stage(Encoding.UTF8.GetBytes(vpnURI + "\n"), safeName + ".vpnuri.txt", path => vpnURIPath = path);
                    if (IsValid(item.VpnURIQRData)) Stage(item.VpnURIQRData!, safeName + "_amnezia_qr.png", path => vpnURIQRPath = path);
                }
                exported.Add(new ExportedClientArtifact(safeName, item.Device.Type, confPath, confQRPath,
                    vpnURIPath, vpnURIQRPath, vpnURI));
            }

            string? accessPath = null;
            if (config.SaveServerAccessFile)
            {
                var source = Path.Combine(staging, "server-access.txt");
                accessPath = Path.Combine(exportDirectory, "server-access.txt");
                var content = BuildServerAccessSummary(config, language, finalSSHPort, awgProtocol, awgPort,
                    awgSubnetCIDR, clientIPv4Whitelisted, ufwCleanedPort22, fail2banActive, exported);
                SecureFileWriter.WritePrivateText(content, source);
                stagedFiles.Add(new StagedFile(source, accessPath));
            }

            var destinations = new List<string> { exportDirectory };
            if (writeClients)
            {
                destinations.AddRange(downloadedClients.Select(item =>
                    Path.Combine(exportDirectory, ClientDevice.SanitizeName(item.Device.Name))));
            }
            VerifyDestinations(stagedFiles, destinations);
            var rollback = Path.Combine(staging, ".rollback");
            SecureFileWriter.EnsurePrivateDirectory(rollback);
            var committed = new List<CommittedFile>();
            var createdDirectories = new List<string>();
            var backupCounter = 0;
            try
            {
                foreach (var group in stagedFiles.GroupBy(file => Path.GetDirectoryName(file.Destination)!))
                {
                    EnsureTrackedDirectory(group.Key, createdDirectories);
                    foreach (var file in group)
                    {
                        SecureFileWriter.RejectReparsePoints(file.Destination, true);
                        string? backup = null;
                        if (File.Exists(file.Destination))
                        {
                            backup = Path.Combine(rollback, $"bak_{++backupCounter}_{Path.GetFileName(file.Destination)}");
                            File.Move(file.Destination, backup);
                        }
                        // Register before the new file lands so a failed restore still keeps this backup.
                        committed.Add(new CommittedFile(file.Destination, backup));
                        File.Move(file.Source, file.Destination);
                    }
                }
            }
            catch (Exception error)
            {
                var restoreFailed = false;
                var leftovers = new List<string>();
                foreach (var file in committed.AsEnumerable().Reverse())
                {
                    try { if (File.Exists(file.Destination)) File.Delete(file.Destination); }
                    catch { leftovers.Add(file.Destination); }
                    if (file.Backup is null) continue;
                    try
                    {
                        if (File.Exists(file.Destination)) throw new IOException("Destination still exists");
                        File.Move(file.Backup, file.Destination);
                    }
                    catch { restoreFailed = true; }
                }
                foreach (var directory in createdDirectories.AsEnumerable().Reverse())
                {
                    try { if (Directory.Exists(directory) && !Directory.EnumerateFileSystemEntries(directory).Any()) Directory.Delete(directory); }
                    catch { }
                }
                if (restoreFailed || leftovers.Count > 0)
                {
                    var recovery = Path.Combine(exportDirectory, $"deployzap-rollback-backup-{Guid.NewGuid():N}"[..^24]);
                    try { Directory.Move(rollback, recovery); }
                    catch { recovery = rollback; preserveStaging = true; }
                    throw new DeploymentException(new UserFacingError(UserFacingErrorCode.LocalExportRollbackFailed,
                        Path: exportDirectory, Detail: recovery, Leftovers: leftovers), null, error);
                }
                throw;
            }
            commitSucceeded = true;
            return new DeploymentResult(config.TrimmedHost, finalSSHPort, config.SshUser.Trim(),
                config.ActivePasswordAfterHardening, awgProtocol, awgPort, awgSubnetCIDR, clientIPv4Whitelisted,
                ufwCleanedPort22, fail2banActive, exportDirectory, exported, config.ServerName, config.Fail2banBanTime,
                config.Fail2banFindTime, config.Fail2banMaxRetry, config.Fail2banExtraIgnoreIPs,
                config.SaveConfFiles, config.SaveQRAndVpnURI, accessPath);
        }
        catch (DeploymentException) { throw; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        { throw ExportError(UserFacingErrorCode.LocalExportFailed, exportDirectory, error); }
        finally
        {
            if (!preserveStaging) TryDeleteDirectory(staging);
            if (!commitSucceeded && !preserveStaging && !exportExisted)
            {
                try
                {
                    if (Directory.Exists(exportDirectory) && !Directory.EnumerateFileSystemEntries(exportDirectory).Any())
                        Directory.Delete(exportDirectory);
                }
                catch { }
            }
        }

        static bool IsValid(byte[]? data) => DownloadedClientFiles.IsValidPNG(data);
    }

    private static void VerifyDestinations(IEnumerable<StagedFile> files, IEnumerable<string> directories)
    {
        foreach (var directory in directories)
        {
            if (File.Exists(directory))
                throw ExportError(UserFacingErrorCode.LocalExportDestinationConflict, directory);
        }
        foreach (var file in files)
        {
            SecureFileWriter.RejectReparsePoints(file.Destination, true);
            if (Directory.Exists(file.Destination) || (File.Exists(file.Destination) && SecureFileWriter.IsReparsePoint(file.Destination)))
                throw ExportError(UserFacingErrorCode.LocalExportDestinationConflict, file.Destination);
        }
    }

    private static void EnsureTrackedDirectory(string path, List<string> created)
    {
        var existed = Directory.Exists(path);
        if (File.Exists(path)) throw ExportError(UserFacingErrorCode.LocalExportDestinationConflict, path);
        SecureFileWriter.EnsurePrivateDirectory(path);
        if (!existed) created.Add(path);
    }

    private static DeploymentException ExportError(UserFacingErrorCode code, string path, Exception? inner = null) =>
        new(new UserFacingError(code, Path: path, Detail: inner?.Message), null, inner);

    private static void TryDeleteDirectory(string path)
    {
        try { if (Directory.Exists(path)) Directory.Delete(path, true); } catch { }
    }

    public static string BuildServerAccessSummary(DeployConfig config, AppLanguage language, int finalSSHPort,
        string awgProtocol, int awgPort, string awgSubnetCIDR, string clientIPv4Whitelisted,
        bool ufwCleanedPort22, bool fail2banActive, IReadOnlyList<ExportedClientArtifact> clients)
    {
        var date = DateTimeOffset.Now.ToString("yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture);
        var host = config.TrimmedHost;
        var user = config.SshUser.Trim();
        var clientLines = string.Join('\n', clients.Select(item => $"  - {item.Name} ({item.DeviceType.Label(language)})"));
        var extra = HardeningScripts.FormatFail2banExclusions(awgSubnetCIDR, clientIPv4Whitelisted, config.Fail2banExtraIgnoreIPs);
        var exclusions = extra.Length == 0 ? "127.0.0.1/8, ::1" : "127.0.0.1/8, ::1, " + extra;
        var port22 = ufwCleanedPort22 ? (language == AppLanguage.Ru ? "Удалён" : "Removed")
            : finalSSHPort != 22 ? (language == AppLanguage.Ru ? "Удаление не подтверждено (проверьте UFW)" : "Removal unconfirmed (check UFW)")
            : (language == AppLanguage.Ru ? "Без изменений (порт 22 активен)" : "Unchanged (port 22 active)");
        if (language == AppLanguage.Ru)
            return $"""
                ============================================================
                DeployZap — Данные доступа к серверу и сводка настройки
                Дата: {date}
                ============================================================

                [ДОСТУП ПО SSH]
                Сервер (IP/Хост): {host}
                Пользователь:     {user}
                Пароль:           {config.ActivePasswordAfterHardening}
                SSH-порт:         {finalSSHPort}
                Команда входа:    ssh -p {finalSSHPort} {user}@{host}

                [AMNEZIAWG VPN]
                Имя сервера:      {config.ServerName}
                Протокол:         AmneziaWG {awgProtocol}
                UDP-порт:         {awgPort}
                Подсеть туннеля:  {awgSubnetCIDR}
                DNS клиентов:     {config.ClientDNS}

                [ЗАЩИТА (UFW + FAIL2BAN)]
                UFW порт 22:      {port22}
                Fail2ban:         {(fail2banActive ? "Активен (/etc/fail2ban/jail.local)" : "Проверьте статус")}
                Правило бана:     {config.Fail2banBanTime} через UFW после {config.Fail2banMaxRetry} ошибок за {config.Fail2banFindTime}
                Исключения:       {exclusions}

                [КЛИЕНТСКИЕ КОНФИГИ ({clients.Count})]
                {clientLines}

                Храните этот файл в защищённом месте.
                """ + "\n";
        return $"""
            ============================================================
            DeployZap — Server Access Credentials & Setup Summary
            Date: {date}
            ============================================================

            [SSH ACCESS]
            Server (IP/Host): {host}
            Username:         {user}
            Password:         {config.ActivePasswordAfterHardening}
            SSH Port:         {finalSSHPort}
            Connect Command:  ssh -p {finalSSHPort} {user}@{host}

            [AMNEZIAWG VPN]
            Server Name:      {config.ServerName}
            Protocol:         AmneziaWG {awgProtocol}
            UDP Port:         {awgPort}
            Tunnel Subnet:    {awgSubnetCIDR}
            Client DNS:       {config.ClientDNS}

            [SECURITY (UFW + FAIL2BAN)]
            UFW Port 22:      {port22}
            Fail2ban:         {(fail2banActive ? "Active (/etc/fail2ban/jail.local)" : "Check status")}
            Ban Policy:       {config.Fail2banBanTime} via UFW after {config.Fail2banMaxRetry} failures in {config.Fail2banFindTime}
            Exclusions:       {exclusions}

            [CLIENT CONFIGS ({clients.Count})]
            {clientLines}

            Keep this file in a secure location.
            """ + "\n";
    }
}
