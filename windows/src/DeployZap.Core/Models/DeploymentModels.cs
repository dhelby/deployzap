using System.Text.Json.Serialization;

namespace DeployZap.Core.Models;

public enum ExistingInstallationKind { Clean, BivlkedInstaller, BivlkedIncomplete, ThirdPartyAWG }
public enum DetectedAWGArtifact { InterfaceAwg0, ServerConf, SystemdService, BivlkedConfig, BivlkedManageScript, BivlkedSetupState, BivlkedHelpers, KernelModule, AmneziaPackages, DockerContainer }

public sealed record ExistingInstallationReport(
    ExistingInstallationKind Kind,
    IReadOnlyList<DetectedAWGArtifact> Artifacts,
    string? DetectedVersion = null,
    string? DetectedProtocol = null,
    int? SetupState = null,
    IReadOnlyList<string>? DetectedTunnels = null,
    bool HasDeployZapInstaller = true)
{
    private static readonly IReadOnlyList<DetectedAWGArtifact> NoArtifacts = [];
    private static readonly IReadOnlyList<string> NoTunnels = [];
    public static ExistingInstallationReport Clean { get; } = new(ExistingInstallationKind.Clean, NoArtifacts);
    [JsonIgnore] public IReadOnlyList<DetectedAWGArtifact> ArtifactList => Artifacts ?? NoArtifacts;
    [JsonIgnore] public IReadOnlyList<string> TunnelList => DetectedTunnels ?? NoTunnels;
    [JsonIgnore] public bool IsClean => Kind == ExistingInstallationKind.Clean;
    [JsonIgnore] public bool SupportsBaseUninstall => Kind is ExistingInstallationKind.BivlkedInstaller or ExistingInstallationKind.BivlkedIncomplete;
    [JsonIgnore] public bool HasAdditionalTunnels => TunnelList.Any(tunnel => tunnel != "awg0");
}

public sealed record ServerInspection(
    string OsId,
    string OsVersion,
    string OsPrettyName,
    string Kernel,
    string Arch,
    string ClientPublicIPv4,
    bool IsRootUser = true,
    ExistingInstallationReport? ExistingInstallation = null)
{
    [JsonIgnore] public ExistingInstallationReport Installation => ExistingInstallation ?? ExistingInstallationReport.Clean;
    [JsonIgnore] public bool IsSupportedOS => OsId.Equals("ubuntu", StringComparison.OrdinalIgnoreCase) && OsVersion is "24.04" or "26.04";
}

public enum PipelineStageId { Preflight = 0, Hardening = 1, BaseStep1Reboot1 = 2, BaseStep2Reboot2 = 3, BaseFinalize = 4, PostHardening = 5, ClientsAndExport = 6 }
public enum StageStatusKind { Pending, Running, Completed, Failed }
public sealed record StageDetail(int Port, int Attempt);
public sealed record StageStatus(StageStatusKind Kind, StageDetail? Detail = null, int ElapsedSeconds = 0, UserFacingError? Error = null)
{
    public static StageStatus Pending { get; } = new(StageStatusKind.Pending);
    public static StageStatus Running(StageDetail? detail = null) => new(StageStatusKind.Running, detail);
    public static StageStatus Completed(int seconds) => new(StageStatusKind.Completed, ElapsedSeconds: seconds);
    public static StageStatus Failed(UserFacingError error) => new(StageStatusKind.Failed, Error: error);
}

public sealed class PipelineStageState : Infrastructure.ObservableObject
{
    private StageStatus _status = StageStatus.Pending;
    public PipelineStageState() { }
    public PipelineStageState(PipelineStageId id) => Id = id;
    public PipelineStageId Id { get; set; }
    public StageStatus Status { get => _status; set => SetField(ref _status, value); }
}

public enum LogLevel { Info, Command, Success, Warning, Error }
public enum LogMessageKind
{
    Raw, StageError, Connecting, Connected, DetectedLocalIPv4, VpsCleanConfirmed,
    PreviousBivlkedDetected, ThirdPartyAWGDetected, UpdatingRootPassword, RootPasswordUpdated,
    ConfiguringSSHPort, VerifyingSSHReconnect, RollingBackSSHPort, FinalizingSSHPort,
    ReconnectedSSHPort, SSHPortUnchanged, DownloadingInstaller, InstallerSignatureVerified,
    PreparingAptSources, AptSourcesUpdated, RetryingTransientAptError, RetryingSSHRateLimit,
    RunningInstallerStep1, ResumingInstallerStep2, FinalizingBaseInstaller, BaseInstallerCompleted,
    RemovingBundledProfiles, LiveAWGConfig, AuditingUFWRules, UFWRulesVerified,
    ConfiguringFail2ban, Fail2banActive, CreatingClients, SavingFilesLocally,
    AllFilesSavedLocally, RebootVerified, HistoryPersistenceWarning, SessionLogWriteWarning,
    UnsupportedOSWarning, TargetSSHAlreadyActive, PasswordAlreadyUpdatedResumingPort,
    SkippingReboot1, Step1FinishedWaitingReboot1, SkippingReboot2, Step2FinishedWaitingReboot2,
    BundledProfilesCleaned, DownloadingClientConfigs
}
public sealed record LogMessage(LogMessageKind Kind, string? Text = null, IReadOnlyList<string>? Arguments = null, UserFacingError? Error = null)
{
    public static LogMessage Raw(string text) => new(LogMessageKind.Raw, text);
    public static LogMessage Create(LogMessageKind kind, params string[] arguments) => new(kind, Arguments: arguments);
    public static LogMessage StageFailure(int stageNumber, UserFacingError error) =>
        new(LogMessageKind.StageError, Arguments: [stageNumber.ToString()], Error: error);
}
public sealed record LogEntry(Guid Id, DateTimeOffset Timestamp, LogLevel Level, LogMessage Message)
{
    public LogEntry(LogLevel level, LogMessage message) : this(Guid.NewGuid(), DateTimeOffset.Now, level, message) { }
}

public sealed record DeploymentHostSession(string? Host, PipelineStageId? FailedStage)
{
    public string? NormalizedHost { get; } = NormalizeNullable(Host);
    public bool Matches(string candidate) => NormalizedHost is not null && Normalize(candidate) == NormalizedHost;
    public PipelineStageId ResolvedRetryStage(string candidate) => Matches(candidate) && FailedStage.HasValue ? FailedStage.Value : PipelineStageId.Preflight;
    public static string Normalize(string raw) => raw.Trim().ToLowerInvariant();
    private static string? NormalizeNullable(string? raw) => string.IsNullOrWhiteSpace(raw) ? null : Normalize(raw);
}

public sealed record PendingResumeTarget(Guid EntryId, string Host, PipelineStageId Stage, int? ActiveSSHPortOverride = null)
{
    public string NormalizedHost { get; } = DeploymentHostSession.Normalize(Host);
    public bool Matches(string host) => NormalizedHost.Length > 0 && DeploymentHostSession.Normalize(host) == NormalizedHost;
    public int? EffectiveStep1SSHPort(DeployConfig config) => Matches(config.Host) ? ActiveSSHPortOverride ?? config.InitialSSHPortNumber : config.InitialSSHPortNumber;
    public static int? ResolvePortOverride(ServerHistoryEntry entry, PipelineStageId resumeStage)
    {
        if (entry.SshPortChanged) return entry.Config.TargetSSHPortNumber;
        if (entry.HardeningCompleted && (int)resumeStage > (int)PipelineStageId.Hardening) return entry.Config.TargetSSHPortNumber;
        return null;
    }
}

public static class TerminationGuardPolicy
{
    public static bool ShouldPromptBeforeExit(bool isDeploying, bool isCleaningServer) => isDeploying || isCleaningServer;
}

public sealed record ExportedClientArtifact(
    Guid Id,
    string Name,
    ClientDeviceType DeviceType,
    string? ConfPath,
    string? ConfQRPath,
    string? VpnURIPath,
    string? VpnURIQRPath,
    string? VpnURIContent)
{
    public ExportedClientArtifact(string name, ClientDeviceType type, string? confPath, string? confQrPath,
        string? vpnUriPath, string? vpnUriQrPath, string? vpnUriContent)
        : this(Guid.NewGuid(), name, type, confPath, confQrPath, vpnUriPath, vpnUriQrPath, vpnUriContent) { }
}

public sealed record DeploymentResult(
    string Host,
    int FinalSSHPort,
    string RootUser,
    string FinalRootPassword,
    string AWGProtocol,
    int AWGPort,
    string AWGSubnetCIDR,
    string ClientIPv4Whitelisted,
    bool UfwCleanedPort22,
    bool Fail2banActive,
    string ExportDirectory,
    IReadOnlyList<ExportedClientArtifact> ExportedClients,
    string ServerName = "AmneziaWG",
    string Fail2banBanTime = "1y",
    string Fail2banFindTime = "2h",
    int Fail2banMaxRetry = 2,
    string Fail2banExtraIgnoreIPs = "",
    bool SavedConfFiles = true,
    bool SavedQRAndVpnURI = true,
    string? ServerAccessFilePath = null);
