using System.Globalization;

namespace DeployZap.Core.Models;

public enum UserFacingErrorCode
{
    InvalidIPAddress, HostNotFound, HostKeyMismatch, KnownHostsReadFailed, AuthenticationFailed,
    ConnectionRefused, ConnectionTimeout, NetworkUnreachable, ConnectionReset, NotRootUser,
    ThirdPartyAWGBlocked, ExistingInstallationRequiresCleanup, IncompleteManualInstallationRequiresCleanup,
    SSHPortInUse, SSHPortReconnectFailed, SSHPortBlockedRolledBack, SSHRollbackFailed, RebootRequiredBeforeResume,
    RebootVerificationRequired, RebootStateMismatch, IncompleteInstallStateDetected, RemoteStateReadFailed,
    InstallerSignatureInvalid, InstallerUnsupportedVersion, AptRepositoryUnavailable, DnsUpdateFailed, BundledProfilesRemovalFailed,
    Fail2banVerificationFailed, LiveAWGConfigReadFailed, UfwRuleConflict, UfwVerificationFailed,
    RebootTimeout, ConfigDownloadFailed, ClientStateMismatch, ExportFilesMissing, LocalExportFailed,
    LocalExportDestinationConflict, LocalExportRollbackFailed, UnsupportedOS, InvalidConfiguration,
    Cancelled, SSHOutputLimitExceeded, RemoteCommandFailed, OpenSSHClientMissing, AskpassMissing,
    CleanupResidualArtifactsDetected, ConnectionOther
}

public sealed record UserFacingError(
    UserFacingErrorCode Code,
    string? Host = null,
    int Port = 0,
    int OldPort = 0,
    string? Path = null,
    string? Detail = null,
    int ExitCode = 0,
    int Number = 0,
    int Expected = 0,
    int Actual = 0,
    IReadOnlyList<DetectedAWGArtifact>? Artifacts = null,
    IReadOnlyList<string>? Leftovers = null)
{
    public static bool IsMalformedIPv4(string? rawHost)
    {
        var host = rawHost?.Trim() ?? string.Empty;
        if (host.Length == 0 || host.Contains(':')) return false;
        if (!host.All(character => char.IsAsciiDigit(character) || character == '.')) return false;
        var parts = host.Split('.');
        if (parts.Length != 4) return true;
        return parts.Any(part => part.Length is 0 or > 3 ||
            !byte.TryParse(part, System.Globalization.NumberStyles.None, CultureInfo.InvariantCulture, out _));
    }

    public static UserFacingError ClassifySSHStderr(string? stderr, int? exitCode = null, string host = "", int port = 22, string stdout = "")
    {
        var lower = (stderr ?? string.Empty).ToLowerInvariant();
        if (lower.Contains("remote host identification has changed") || lower.Contains("host key verification failed") ||
            lower.Contains("offending") && lower.Contains("key in"))
            return new(UserFacingErrorCode.HostKeyMismatch, Host: host, Port: port);
        if (lower.Contains("permission denied") || lower.Contains("authentication failed") ||
            lower.Contains("too many authentication failures") || lower.Contains("keyboard-interactive"))
            return new(UserFacingErrorCode.AuthenticationFailed);
        if (lower.Contains("could not resolve hostname") || lower.Contains("nodename nor servname") ||
            lower.Contains("name or service not known") || lower.Contains("temporary failure in name resolution"))
            return new(UserFacingErrorCode.HostNotFound);
        if (lower.Contains("connection refused")) return new(UserFacingErrorCode.ConnectionRefused);
        if (lower.Contains("timed out") || lower.Contains("operation timed out")) return new(UserFacingErrorCode.ConnectionTimeout);
        if (lower.Contains("no route to host") || lower.Contains("network is unreachable") ||
            lower.Contains("host is down") || lower.Contains("host is unreachable")) return new(UserFacingErrorCode.NetworkUnreachable);
        if (lower.Contains("connection reset") || lower.Contains("connection closed") || lower.Contains("closed by remote host") ||
            lower.Contains("broken pipe") || lower.Contains("kex_exchange_identification")) return new(UserFacingErrorCode.ConnectionReset);
        var combined = string.IsNullOrEmpty(stdout) ? stderr ?? string.Empty : stdout + "\n" + stderr;
        if (Services.HardeningScripts.IsTransientAptRepositoryError(combined)) return new(UserFacingErrorCode.AptRepositoryUnavailable);
        if (exitCode is not (null or 0 or 255)) return new(UserFacingErrorCode.RemoteCommandFailed, ExitCode: exitCode.Value);
        return new(UserFacingErrorCode.ConnectionOther, Detail: (stderr ?? string.Empty).Trim());
    }
}

public sealed class SSHException(UserFacingError error, string rawDetail = "", Exception? inner = null)
    : Exception(error.Code.ToString(), inner)
{
    public UserFacingError Error { get; } = error;
    public string RawDetail { get; } = rawDetail;
}

public sealed class DeploymentException(UserFacingError error, PipelineStageId? stage = null, Exception? inner = null)
    : Exception(error.Code.ToString(), inner)
{
    public UserFacingError Error { get; } = error;
    public PipelineStageId? Stage { get; } = stage;
}
