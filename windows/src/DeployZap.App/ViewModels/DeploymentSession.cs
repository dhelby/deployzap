using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace DeployZap.App.ViewModels;

public sealed class DeploymentSink(
    Action<PipelineStageId, StageStatus> onStage,
    Action<LogEntry> onLog,
    Action<ServerInspection> onInspection,
    Action<bool, bool> onHardening,
    Action<string> onLiveProtocol,
    Func<LogMessage, string> format,
    Action onLogWarning)
{
    public Action<PipelineStageId, StageStatus> OnStage { get; } = onStage;
    public Action<LogEntry> OnLog { get; } = onLog;
    public Action<ServerInspection> OnInspection { get; } = onInspection;
    public Action<bool, bool> OnHardening { get; } = onHardening;
    public Action<string> OnLiveProtocol { get; } = onLiveProtocol;
    public Func<LogMessage, string> Format { get; } = format;
    public Action OnLogWarning { get; } = onLogWarning;
}

public sealed class DeploymentSession(DispatcherQueue dispatcher)
{
    private readonly SessionLogWriter _writer = new();
    private readonly List<LogEntry> _entries = [];
    private CancellationTokenSource? _cancellation;
    private DispatcherTimer? _timer;
    private Guid _activeRunId;
    private bool _logWarningReported;

    public string? LogPath { get; set; }

    public bool IsCurrent(Guid runId) => runId == _activeRunId;

    public (Guid RunId, CancellationToken Token) Begin()
    {
        _cancellation?.Cancel();
        _cancellation = new CancellationTokenSource();
        _activeRunId = Guid.NewGuid();
        return (_activeRunId, _cancellation.Token);
    }

    public void Cancel() => _cancellation?.Cancel();

    public void ClearEntries() => _entries.Clear();

    public void StartLog(string host, string header, IReadOnlyList<string> prelude)
    {
        LogPath = null;
        LogPath = _writer.StartSession(host, header, prelude);
    }

    public void ResumeLog(string host, int stageNumber, string header) =>
        LogPath = _writer.ResumeSession(LogPath, host, stageNumber, header);

    public void AppendFooterAndClose(string footer)
    {
        _writer.AppendFooter(footer);
        _writer.Close();
    }

    public void Close() => _writer.Close();

    public void Dispatch(Guid runId, Action action)
    {
        if (_activeRunId != runId) return;
        dispatcher.TryEnqueue(() => { if (_activeRunId == runId) action(); });
    }

    public DeploymentCallbacks CreateCallbacks(Guid runId, DeploymentSink sink) => new(
        (stage, status) => Dispatch(runId, () => sink.OnStage(stage, status)),
        (level, message) => Dispatch(runId, () =>
        {
            if (message.Kind == LogMessageKind.LiveAWGConfig && message.Arguments?.Count > 0)
                sink.OnLiveProtocol(message.Arguments[0]);
            var entry = new LogEntry(level, message);
            _entries.Add(entry);
            sink.OnLog(entry);
            var warning = _writer.Append(level, sink.Format(message));
            if (warning is not null && !_logWarningReported)
            {
                _logWarningReported = true;
                sink.OnLogWarning();
            }
        }),
        inspection => Dispatch(runId, () => sink.OnInspection(inspection)),
        (passwordChanged, portChanged) => Dispatch(runId, () => sink.OnHardening(passwordChanged, portChanged)));

    public void StartTimer(Func<bool> stillRunning, Action onTick)
    {
        StopTimer();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => { if (stillRunning()) onTick(); };
        _timer.Start();
    }

    public void StopTimer()
    {
        if (_timer is not null) _timer.Stop();
        _timer = null;
    }

    public string BuildReport(string header, IReadOnlyList<string> prelude, Func<LogEntry, string> formatLine)
    {
        var report = new System.Text.StringBuilder(header);
        foreach (var line in prelude) report.AppendLine(line);
        foreach (var entry in _entries) report.AppendLine(formatLine(entry));
        return report.ToString();
    }
}
