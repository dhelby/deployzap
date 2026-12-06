using System.Text.Json.Serialization;

namespace DeployZap.Core.Models;

public enum ServerHistoryStatusKind { InProgress, Failed, Completed }

public sealed record ServerHistoryStatus(ServerHistoryStatusKind Kind, int? StageRaw = null)
{
    public static ServerHistoryStatus InProgress(PipelineStageId stage) => new(ServerHistoryStatusKind.InProgress, (int)stage);
    public static ServerHistoryStatus Failed(PipelineStageId stage) => new(ServerHistoryStatusKind.Failed, (int)stage);
    public static ServerHistoryStatus Completed { get; } = new(ServerHistoryStatusKind.Completed);

    [JsonIgnore]
    public PipelineStageId? ResumeStage => Kind == ServerHistoryStatusKind.Completed
        ? null
        : Enum.IsDefined(typeof(PipelineStageId), StageRaw ?? -1) ? (PipelineStageId)(StageRaw ?? 0) : PipelineStageId.Preflight;
}

public sealed class ServerHistoryEntry
{
    public ServerHistoryEntry() { }

    public ServerHistoryEntry(ServerHistoryStatus status, bool hardeningCompleted, DeployConfig config,
        Guid? id = null, DateTimeOffset? updatedAt = null, bool? passwordChanged = null,
        bool? sshPortChanged = null, string? logFilePath = null)
    {
        Id = id ?? Guid.NewGuid();
        UpdatedAt = updatedAt ?? DateTimeOffset.Now;
        Status = status;
        HardeningCompleted = hardeningCompleted;
        PasswordChanged = passwordChanged ?? hardeningCompleted;
        SshPortChanged = sshPortChanged ?? hardeningCompleted;
        Config = config.WithoutPasswords();
        LogFilePath = logFilePath;
    }

    public Guid Id { get; set; } = Guid.NewGuid();
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.Now;
    public ServerHistoryStatus Status { get; set; } = ServerHistoryStatus.Completed;
    public bool HardeningCompleted { get; set; }
    public bool PasswordChanged { get; set; }
    public bool SshPortChanged { get; set; }
    public DeployConfig Config { get; set; } = new();
    public string? LogFilePath { get; set; }

    [JsonIgnore] public string DisplayHost => Config.TrimmedHost;
    [JsonIgnore]
    public string ActiveSSHPortDisplay => ((SshPortChanged || HardeningCompleted) && Config.TargetSSHPortNumber is { } target)
        ? target.ToString()
        : Config.InitialSSHPortNumber?.ToString() ?? Config.CurrentSSHPort;
}

public sealed record ServerHistoryLoadResult(
    IReadOnlyList<ServerHistoryEntry> Entries,
    string? LoadError = null,
    string? LegacyScrubError = null);
