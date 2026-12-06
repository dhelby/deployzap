using System.Diagnostics;
using System.Globalization;
using System.Text;
using DeployZap.Core.Models;

namespace DeployZap.Core.Services;

public sealed record SSHCredentials(string Host, int Port, string Username, string Password);
public sealed record SSHCommandResult(int ExitCode, string Stdout, string Stderr);
public enum SSHHostKeyPolicy { Strict, AcceptNew }

public interface ISSHTransport
{
    Task<SSHCommandResult> RunAsync(SSHCredentials credentials, string command, byte[]? stdinData = null,
        int connectTimeoutSeconds = 15, SSHHostKeyPolicy hostKeyPolicy = SSHHostKeyPolicy.Strict,
        Action<string>? onOutputLine = null, CancellationToken cancellationToken = default);
    Task<ServerInspection> InspectServerAsync(SSHCredentials credentials, bool allowTrustOnFirstUse = true,
        CancellationToken cancellationToken = default);
    Task MigrateHostKeyAsync(string host, int fromPort, int toPort, CancellationToken cancellationToken = default);
    Task ResetHostKeyAsync(string host, int port, CancellationToken cancellationToken = default);
    Task<bool> HasPinnedHostKeyAsync(string host, int port, CancellationToken cancellationToken = default);
}

public sealed class OpenSSHService : ISSHTransport
{
    public OpenSSHService(KnownHostsStore? knownHosts = null, string? sshExecutablePath = null, string? askpassExecutablePath = null)
    {
        KnownHosts = knownHosts ?? new KnownHostsStore();
        SSHExecutablePath = ResolveSSHExecutable(sshExecutablePath);
        AskpassExecutablePath = askpassExecutablePath ?? Path.Combine(AppContext.BaseDirectory, "DeployZap.Askpass.exe");
    }

    public static string ResolveSSHExecutable(string? explicitPath = null, string? baseDirectory = null, string? windowsDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath)) return explicitPath;
        var bundled = Path.Combine(baseDirectory ?? AppContext.BaseDirectory, "ssh.exe");
        if (File.Exists(bundled)) return bundled;
        var windows = string.IsNullOrWhiteSpace(windowsDirectory)
            ? Environment.GetFolderPath(Environment.SpecialFolder.Windows)
            : windowsDirectory;
        return Path.Combine(windows, "System32", "OpenSSH", "ssh.exe");
    }

    public KnownHostsStore KnownHosts { get; }
    public string SSHExecutablePath { get; }
    public string AskpassExecutablePath { get; }

    public Task<bool> HasPinnedHostKeyAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try { return Task.FromResult(KnownHosts.HasEntry(host, port)); }
        catch (Exception error)
        {
            throw new SSHException(new UserFacingError(UserFacingErrorCode.KnownHostsReadFailed, Path: KnownHosts.FilePath), error.Message, error);
        }
    }

    public Task MigrateHostKeyAsync(string host, int fromPort, int toPort, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try { KnownHosts.MigrateEntries(host, fromPort, toPort); return Task.CompletedTask; }
        catch (Exception error)
        {
            throw new SSHException(new UserFacingError(UserFacingErrorCode.KnownHostsReadFailed, Path: KnownHosts.FilePath), error.Message, error);
        }
    }

    public Task ResetHostKeyAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try { KnownHosts.RemoveEntries(host, port); return Task.CompletedTask; }
        catch (Exception error)
        {
            throw new SSHException(new UserFacingError(UserFacingErrorCode.KnownHostsReadFailed, Path: KnownHosts.FilePath), error.Message, error);
        }
    }

    public static string KnownHostsFileOption(string path) => $"UserKnownHostsFile=\"{path.Replace("\"", "\\\"", StringComparison.Ordinal)}\"";

    public static IReadOnlyList<string> BuildSSHArguments(SSHCredentials credentials, string knownHostsPath,
        int connectTimeoutSeconds, SSHHostKeyPolicy hostKeyPolicy, bool includeKeepAlive, string remoteCommand)
    {
        if (credentials.Port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(credentials.Port));
        if (string.IsNullOrWhiteSpace(credentials.Host) || credentials.Host.StartsWith('-')) throw new ArgumentException("Invalid SSH host", nameof(credentials));
        if (string.IsNullOrWhiteSpace(credentials.Username) || credentials.Username.StartsWith('-')) throw new ArgumentException("Invalid SSH user", nameof(credentials));
        if (connectTimeoutSeconds < 1) throw new ArgumentOutOfRangeException(nameof(connectTimeoutSeconds));
        var strict = hostKeyPolicy == SSHHostKeyPolicy.AcceptNew ? "accept-new" : "yes";
        var args = new List<string>
        {
            "-F", "NUL", "-p", credentials.Port.ToString(CultureInfo.InvariantCulture),
            "-o", "BatchMode=no", "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
            "-o", $"StrictHostKeyChecking={strict}", "-o", KnownHostsFileOption(knownHostsPath),
            "-o", "GlobalKnownHostsFile=NUL", "-o", "HashKnownHosts=no", "-o", "CheckHostIP=no",
            "-o", $"ConnectTimeout={connectTimeoutSeconds}"
        };
        if (includeKeepAlive)
        {
            args.Add("-o"); args.Add("ServerAliveInterval=15");
            args.Add("-o"); args.Add("ServerAliveCountMax=3");
        }
        args.Add("-o"); args.Add("LogLevel=ERROR");
        args.Add("--");
        args.Add($"{credentials.Username}@{credentials.Host}");
        args.Add(remoteCommand);
        return args;
    }

    public static (string RemoteCommand, byte[]? StdinData) PrepareRemoteInvocation(string command, byte[]? stdinData)
    {
        var isScript = command.IndexOfAny(['\r', '\n']) >= 0 || command.Length > 8_000;
        if (stdinData is not null || !isScript) return (command, stdinData);

        const string uploadCommand = "f=$(mktemp /tmp/deployzap-ssh.XXXXXXXXXX) || exit 1; " +
            "trap 'rc=$?; rm -f -- \"$f\"; exit $rc' EXIT; " +
            "trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM; " +
            "cat > \"$f\" || exit 1; bash \"$f\"";
        var normalized = command.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        return (uploadCommand, Encoding.UTF8.GetBytes(normalized));
    }

    public async Task<SSHCommandResult> RunAsync(SSHCredentials credentials, string command, byte[]? stdinData = null,
        int connectTimeoutSeconds = 15, SSHHostKeyPolicy hostKeyPolicy = SSHHostKeyPolicy.Strict,
        Action<string>? onOutputLine = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var invocation = PrepareRemoteInvocation(command, stdinData);
        try { KnownHosts.EnsureFileExists(); }
        catch (Exception error)
        {
            throw new SSHException(new UserFacingError(UserFacingErrorCode.KnownHostsReadFailed, Path: KnownHosts.FilePath), error.Message, error);
        }
        if (!File.Exists(SSHExecutablePath))
            throw new SSHException(new UserFacingError(UserFacingErrorCode.OpenSSHClientMissing));
        if (!File.Exists(AskpassExecutablePath))
            throw new SSHException(new UserFacingError(UserFacingErrorCode.AskpassMissing));

        var startInfo = new ProcessStartInfo
        {
            FileName = SSHExecutablePath,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = AppContext.BaseDirectory
        };
        foreach (var argument in BuildSSHArguments(credentials, KnownHosts.FilePath, connectTimeoutSeconds, hostKeyPolicy, true, invocation.RemoteCommand))
            startInfo.ArgumentList.Add(argument);
        startInfo.Environment["SSH_ASKPASS"] = AskpassExecutablePath;
        startInfo.Environment["SSH_ASKPASS_REQUIRE"] = "force";
        startInfo.Environment["DISPLAY"] = "deployzap:0";
        startInfo.Environment["DZ_SSH_PASS"] = credentials.Password;
        startInfo.Environment["LC_ALL"] = "C.UTF-8";

        using var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
        var started = false;
        var startGate = new object();
        using var cancellation = cancellationToken.Register(() =>
        {
            bool kill;
            lock (startGate) kill = started;
            if (kill) KillProcessTree(process);
        });
        SSHLineStreamCollector? collector = null;
        Stream? stdin = null;
        Task? stdoutTask = null;
        Task? stderrTask = null;
        Task? stdinTask = null;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!process.Start()) throw new SSHException(new UserFacingError(UserFacingErrorCode.ConnectionOther, Detail: "Failed to start ssh.exe"));
            lock (startGate) started = true;
            if (cancellationToken.IsCancellationRequested) throw new OperationCanceledException(cancellationToken);
            collector = new SSHLineStreamCollector(onLine: onOutputLine, onLimitExceeded: () => KillProcessTree(process));
            stdin = process.StandardInput.BaseStream;
            stdoutTask = PumpAsync(process.StandardOutput.BaseStream, collector.AppendStdout, cancellationToken);
            stderrTask = PumpAsync(process.StandardError.BaseStream, collector.AppendStderr, cancellationToken);
            stdinTask = WriteStdinAsync(stdin, invocation.StdinData, process, cancellationToken);
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            await Task.WhenAll(stdoutTask, stderrTask, stdinTask).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            collector.FlushPendingLines();
            if (collector.DidExceedLimit) throw new SSHException(new UserFacingError(UserFacingErrorCode.SSHOutputLimitExceeded));
            var snapshot = collector.Finish();
            return new SSHCommandResult(process.ExitCode, snapshot.Stdout, snapshot.Stderr);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (started) await FinishCancelledAsync(process, stdin, stdoutTask, stderrTask, stdinTask).ConfigureAwait(false);
            throw;
        }
        catch (SSHException) { throw; }
        catch (Exception error) when (error is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            if (started) KillProcessTree(process);
            throw new SSHException(UserFacingError.ClassifySSHStderr(error.Message), error.Message, error);
        }
        finally
        {
            startInfo.Environment["DZ_SSH_PASS"] = string.Empty;
        }
    }

    public async Task<ServerInspection> InspectServerAsync(SSHCredentials credentials, bool allowTrustOnFirstUse = true,
        CancellationToken cancellationToken = default)
    {
        if (UserFacingError.IsMalformedIPv4(credentials.Host)) throw new SSHException(new UserFacingError(UserFacingErrorCode.InvalidIPAddress));
        var hasPinned = await HasPinnedHostKeyAsync(credentials.Host, credentials.Port, cancellationToken).ConfigureAwait(false);
        var policy = allowTrustOnFirstUse && !hasPinned ? SSHHostKeyPolicy.AcceptNew : SSHHostKeyPolicy.Strict;
        var result = await RunAsync(credentials, HardeningScripts.BuildInspectionScript(), null, 12, policy,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
        {
            var error = UserFacingError.ClassifySSHStderr(result.Stderr, result.ExitCode, credentials.Host, credentials.Port, result.Stdout);
            throw new SSHException(error, result.Stderr);
        }
        return HardeningScripts.ParseInspectionOutput(result.Stdout);
    }

    private static async Task PumpAsync(Stream stream, Action<byte[]> append, CancellationToken cancellationToken)
    {
        var buffer = new byte[81920];
        try
        {
            while (true)
            {
                var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                if (read == buffer.Length) append(buffer);
                else append(buffer.AsSpan(0, read).ToArray());
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (IOException) when (cancellationToken.IsCancellationRequested) { }
    }

    private static async Task WriteStdinAsync(Stream stream, byte[]? data, Process process, CancellationToken cancellationToken)
    {
        try
        {
            if (data is not null) await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (IOException) when (StdinFailureIsBenign(process, cancellationToken)) { }
        catch (ObjectDisposedException) when (StdinFailureIsBenign(process, cancellationToken)) { }
        finally
        {
            try { stream.Close(); }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }
    }

    private static bool StdinFailureIsBenign(Process process, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested) return true;
        try { return process.HasExited; }
        catch (InvalidOperationException) { return false; }
    }

    private static async Task FinishCancelledAsync(Process process, Stream? stdin, Task? stdoutTask, Task? stderrTask, Task? stdinTask)
    {
        KillProcessTree(process);
        if (stdin is null)
        {
            try { stdin = process.StandardInput.BaseStream; }
            catch (InvalidOperationException) { }
        }
        if (stdin is not null)
        {
            try { stdin.Close(); }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try { await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (InvalidOperationException) { }

        var pending = new List<Task>(3);
        if (stdoutTask is not null) pending.Add(stdoutTask);
        if (stderrTask is not null) pending.Add(stderrTask);
        if (stdinTask is not null) pending.Add(stdinTask);
        if (pending.Count == 0) return;
        try { await Task.WhenAll(pending).WaitAsync(timeout.Token).ConfigureAwait(false); }
        catch
        {
            // The caller returns OperationCanceledException; a drain fault must not replace it.
        }
    }

    private static void KillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception) { }
        catch (NotSupportedException) { }
    }
}

public sealed class SSHLineStreamCollector
{
    public const int DefaultMaxOutputBytes = 16 * 1024 * 1024;
    public const int DefaultMaxLineBufferBytes = 1024 * 1024;
    private readonly Lock _lock = new();
    private readonly MemoryStream _stdout = new();
    private readonly MemoryStream _stderr = new();
    private readonly List<byte> _stdoutLine = [];
    private readonly List<byte> _stderrLine = [];
    private readonly int _maxOutputBytes;
    private readonly int _maxLineBufferBytes;
    private readonly Action<string>? _onLine;
    private readonly Action? _onLimitExceeded;
    private bool _limitExceeded;

    public SSHLineStreamCollector(int maxOutputBytes = DefaultMaxOutputBytes, int maxLineBufferBytes = DefaultMaxLineBufferBytes,
        Action<string>? onLine = null, Action? onLimitExceeded = null)
    {
        _maxOutputBytes = Math.Max(1, maxOutputBytes);
        _maxLineBufferBytes = Math.Max(1, maxLineBufferBytes);
        _onLine = onLine;
        _onLimitExceeded = onLimitExceeded;
    }

    public bool DidExceedLimit { get { lock (_lock) return _limitExceeded; } }
    public void AppendStdout(byte[] data) => Append(data, stdout: true);
    public void AppendStderr(byte[] data) => Append(data, stdout: false);

    public void FlushPendingLines()
    {
        string? outLine;
        string? errLine;
        lock (_lock)
        {
            outLine = DecodeCleanLine(_stdoutLine.ToArray());
            errLine = DecodeCleanLine(_stderrLine.ToArray());
            _stdoutLine.Clear();
            _stderrLine.Clear();
        }
        if (outLine is not null) _onLine?.Invoke(outLine);
        if (errLine is not null) _onLine?.Invoke(errLine);
    }

    public (string Stdout, string Stderr) Finish()
    {
        lock (_lock)
            return (Encoding.UTF8.GetString(_stdout.ToArray()), Encoding.UTF8.GetString(_stderr.ToArray()));
    }

    private void Append(byte[] data, bool stdout)
    {
        var trigger = false;
        var lines = new List<string>();
        lock (_lock)
        {
            if (_limitExceeded) return;
            var output = stdout ? _stdout : _stderr;
            if (output.Length + data.LongLength > _maxOutputBytes)
            {
                var remaining = Math.Max(0, _maxOutputBytes - (int)output.Length);
                if (remaining > 0) output.Write(data, 0, remaining);
                _limitExceeded = true;
                trigger = true;
            }
            else
            {
                output.Write(data, 0, data.Length);
                if (_onLine is not null)
                {
                    lines.AddRange(ExtractLines(data, stdout ? _stdoutLine : _stderrLine));
                    trigger = _limitExceeded;
                }
            }
        }
        if (trigger) { _onLimitExceeded?.Invoke(); return; }
        foreach (var line in lines) _onLine?.Invoke(line);
    }

    private List<string> ExtractLines(byte[] data, List<byte> buffer)
    {
        var result = new List<string>();
        buffer.AddRange(data);
        var newline = buffer.IndexOf(0x0a);
        while (newline >= 0)
        {
            var line = DecodeCleanLine(buffer.GetRange(0, newline).ToArray());
            buffer.RemoveRange(0, newline + 1);
            if (line is not null) result.Add(line);
            newline = buffer.IndexOf(0x0a);
        }
        if (buffer.Count > _maxLineBufferBytes)
        {
            buffer.Clear();
            _limitExceeded = true;
        }
        return result;
    }

    private static string? DecodeCleanLine(byte[] raw)
    {
        if (raw.Length == 0) return null;
        if (raw[^1] == 0x0d) raw = raw[..^1];
        var decoded = HardeningScripts.StripANSICodes(Encoding.UTF8.GetString(raw));
        if (decoded.Contains('\r'))
        {
            decoded = decoded.Split('\r').LastOrDefault(part => !string.IsNullOrWhiteSpace(part)) ?? string.Empty;
        }
        return string.IsNullOrWhiteSpace(decoded) ? null : decoded;
    }
}
