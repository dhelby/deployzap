using System.Globalization;
using System.Text;
using DeployZap.Core.Models;

namespace DeployZap.Core.Services;

public sealed class SessionLogWriter : IDisposable
{
    public const int MaxLogFiles = 20;
    private readonly int _maxFiles;
    private readonly bool _ownsDirectory;
    private FileStream? _stream;
    private readonly object _sync = new();

    public SessionLogWriter(string? logsDirectory = null, int maxFiles = MaxLogFiles)
    {
        LogsDirectory = logsDirectory ?? Path.Combine(SecureFileWriter.DefaultDataDirectory, "Logs");
        _ownsDirectory = logsDirectory is null;
        _maxFiles = Math.Max(1, maxFiles);
    }

    public string LogsDirectory { get; }
    public string? LastWriteError { get; private set; }

    public static string NormalizeLine(string text)
    {
        if (!text.Contains('\r')) return text;
        return text.Split('\r').LastOrDefault(segment => !string.IsNullOrWhiteSpace(segment))?.TrimEnd('\n') ?? string.Empty;
    }

    public static string SanitizedHostToken(string host)
    {
        var safe = host.Trim().Replace(':', '_').Replace('/', '_').Replace('\\', '_');
        foreach (var invalid in Path.GetInvalidFileNameChars()) safe = safe.Replace(invalid, '_');
        return safe.Length == 0 ? "vps" : safe;
    }

    public static string? ResolveLogFilePath(string? preferredPath, string host, string? logsDirectory = null)
    {
        if (!string.IsNullOrEmpty(preferredPath) && File.Exists(preferredPath)) return preferredPath;
        var directory = logsDirectory ?? Path.Combine(SecureFileWriter.DefaultDataDirectory, "Logs");
        if (!Directory.Exists(directory)) return null;
        var prefix = $"deploy_{SanitizedHostToken(host)}_";
        return new DirectoryInfo(directory).EnumerateFiles("deploy_*.txt")
            .Where(file => file.Name.StartsWith(prefix, StringComparison.Ordinal) && file.Name.EndsWith(".txt", StringComparison.Ordinal))
            .OrderByDescending(file => file.LastWriteTimeUtc).ThenByDescending(file => file.Name, StringComparer.Ordinal)
            .FirstOrDefault()?.FullName;
    }

    public string? StartSession(string host, string? headerText = null, IEnumerable<string>? preludeLines = null)
    {
        lock (_sync)
        {
            CloseLocked();
            LastWriteError = null;
            try
            {
                SecureFileWriter.EnsurePrivateDirectory(LogsDirectory, _ownsDirectory);
                var stamp = DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss", CultureInfo.InvariantCulture);
                var path = Path.Combine(LogsDirectory, $"deploy_{SanitizedHostToken(host)}_{stamp}.txt");
                if (File.Exists(path)) path = Path.Combine(LogsDirectory,
                    $"deploy_{SanitizedHostToken(host)}_{stamp}_{Guid.NewGuid().ToString("N")[..6]}.txt");
                var content = new StringBuilder(headerText ?? $"=== DeployZap Log ({stamp}) | Host: {host} ===\n");
                if (content.Length == 0 || content[^1] != '\n') content.Append('\n');
                if (preludeLines is not null)
                {
                    content.Append(string.Join('\n', preludeLines.Select(NormalizeLine))).Append('\n');
                }
                SecureFileWriter.WritePrivateText(content.ToString(), path);
                _stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read, 81920, FileOptions.WriteThrough);
                PruneOldLogs(path);
                return path;
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                LastWriteError = error.Message;
                return null;
            }
        }
    }

    public string? ResumeSession(string? existingFilePath, string host, int stageNumber, string? headerText = null)
    {
        lock (_sync)
        {
            CloseLocked();
            LastWriteError = null;
            string? resumeError = null;
            if (!string.IsNullOrEmpty(existingFilePath))
            {
                try
                {
                    SecureFileWriter.RejectReparsePoints(existingFilePath, false);
                    _stream = new FileStream(existingFilePath, FileMode.Append, FileAccess.Write, FileShare.Read, 81920, FileOptions.WriteThrough);
                    var marker = $"\n=== Resuming Deployment from Stage {stageNumber} ({DateTime.Now:yyyy-MM-dd_HH-mm-ss}) ===\n";
                    WriteLocked(marker);
                    return existingFilePath;
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException)
                {
                    resumeError = error.Message;
                    _stream?.Dispose();
                    _stream = null;
                }
            }
            var newPath = StartSession(host, headerText);
            if (resumeError is not null) LastWriteError = newPath is null ? resumeError : $"{resumeError} (new log: {newPath})";
            return newPath;
        }
    }

    public string? Append(LogLevel level, string text)
    {
        lock (_sync)
        {
            if (_stream is null) return null;
            var line = $"[{DateTime.Now:HH:mm:ss}] [{level.ToString().ToUpperInvariant()}] {NormalizeLine(text)}\n";
            return WriteLocked(line);
        }
    }

    public string? AppendFooter(string text)
    {
        lock (_sync) return _stream is null ? null : WriteLocked($"\n{text}\n");
    }

    private string? WriteLocked(string text)
    {
        try
        {
            var bytes = Encoding.UTF8.GetBytes(text);
            _stream!.Write(bytes);
            _stream.Flush(true);
            return null;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            LastWriteError = error.Message;
            return error.Message;
        }
    }

    private void PruneOldLogs(string activePath)
    {
        var files = new DirectoryInfo(LogsDirectory).EnumerateFiles("deploy_*.txt")
            .OrderBy(file => file.LastWriteTimeUtc).ThenBy(file => file.Name, StringComparer.Ordinal).ToArray();
        var remaining = files.Length - _maxFiles;
        foreach (var file in files)
        {
            if (remaining <= 0) break;
            if (string.Equals(file.FullName, activePath, StringComparison.OrdinalIgnoreCase)) continue;
            try { file.Delete(); remaining--; } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private void CloseLocked()
    {
        try { _stream?.Dispose(); }
        catch (Exception error) when (error is IOException or ObjectDisposedException) { LastWriteError = error.Message; }
        _stream = null;
    }

    public void Close() { lock (_sync) CloseLocked(); }
    public void Dispose() => Close();
}
