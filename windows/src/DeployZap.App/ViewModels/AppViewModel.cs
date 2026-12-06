using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using DeployZap.Core.Infrastructure;
using DeployZap.Core.Localization;
using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Microsoft.UI.Dispatching;

namespace DeployZap.App.ViewModels;

public sealed class StepItemViewModel(AppViewModel owner, WizardStep id) : ObservableObject
{
    public WizardStep Id { get; } = id;
    public string Number => ((int)Id + 1).ToString();
    public string Title => owner.Text.StepShortTitle(Id);
    public bool IsActive => owner.CurrentStep == Id;
    public bool IsDone => (int)Id < (int)owner.CurrentStep;
    public bool CanJump => owner.CanJumpToStep(Id);
    public bool ShowNumber => !IsDone;
    public bool ShowPendingRing => !IsDone && !IsActive;
    public void Refresh()
    {
        OnPropertyChanged(nameof(Title)); OnPropertyChanged(nameof(IsActive));
        OnPropertyChanged(nameof(IsDone)); OnPropertyChanged(nameof(CanJump));
        OnPropertyChanged(nameof(ShowNumber));
        OnPropertyChanged(nameof(ShowPendingRing));
    }
}

public sealed class StageItemViewModel(AppViewModel owner, PipelineStageId id) : ObservableObject
{
    private StageStatus _status = StageStatus.Pending;
    public PipelineStageId Id { get; } = id;
    public string Number => ((int)Id + 1).ToString();
    public string Title => owner.Text.StageTitle(Id);
    public bool HasTopConnector => Id != PipelineStageId.Preflight;
    public bool HasBottomConnector => Id != PipelineStageId.ClientsAndExport;
    public bool TopConnectorCompleted => HasTopConnector && owner.Stages[(int)Id - 1].Status.Kind == StageStatusKind.Completed;
    public bool BottomConnectorCompleted => HasBottomConnector && Status.Kind == StageStatusKind.Completed;
    public void Refresh() { OnPropertyChanged(nameof(Title)); OnPropertyChanged(nameof(DurationText)); OnPropertyChanged(nameof(DetailText)); }
    public void RefreshConnectors()
    {
        OnPropertyChanged(nameof(TopConnectorCompleted));
        OnPropertyChanged(nameof(BottomConnectorCompleted));
    }
    public StageStatus Status
    {
        get => _status;
        set
        {
            if (!SetField(ref _status, value)) return;
            OnPropertyChanged(nameof(DurationText)); OnPropertyChanged(nameof(DetailText));
            RefreshConnectors();
        }
    }
    public string DurationText => Status.Kind == StageStatusKind.Completed
        ? $"{Status.ElapsedSeconds / 60:00}:{Status.ElapsedSeconds % 60:00}"
        : string.Empty;
    public string DetailText => Status.Kind == StageStatusKind.Running && Status.Detail is not null
        ? $"{owner.Text["WaitingReboot"]} #{Status.Detail.Attempt}"
        : string.Empty;
}

public sealed class InstallationChip(string text, bool monospace)
{
    public string Text { get; } = text;
    public string FontName { get; } = monospace ? "Consolas" : "Segoe UI Variable";
}

public sealed class LogItemViewModel(AppViewModel owner, LogEntry entry) : ObservableObject
{
    public LogEntry Entry { get; } = entry;
    public string Timestamp => Entry.Timestamp.ToString("HH:mm:ss");
    public string Level => Entry.Level.ToString().ToUpperInvariant();
    public string Text => owner.Text.Log(Entry.Message);
    public void Refresh() => OnPropertyChanged(nameof(Text));
}

public sealed class AppViewModel : ObservableObject
{
    private readonly DispatcherQueue _dispatcher;
    private readonly ISSHTransport _ssh;
    private readonly DeploymentOrchestrator _orchestrator;
    private readonly ServerMaintenanceService _maintenance;
    private readonly ServerHistoryStore _historyStore;
    private readonly DeploymentSession _session;
    private readonly List<string> _fullCleanupLog = [];
    private readonly Dictionary<string, (string Current, string New)> _sessionPasswords = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _stepCancellation;
    private bool _hasUserEditedExportFolder;
    private bool _hardeningCompleted;
    private bool _passwordChanged;
    private bool _sshPortChanged;

    private WizardStep _currentStep = WizardStep.Welcome;
    private DeployConfig _config = new();
    private AppLanguage _language = AppLanguageDetection.DetectSystemLanguage();
    private AppAppearance _appearance = AppAppearance.System;
    private L10n _text;
    private ServerInspection? _serverInspection;
    private UserFacingError? _sshTestError;
    private UserFacingError? _cleanupError;
    private UserFacingError? _deploymentError;
    private bool _isTestingSSH;
    private bool _isCleaningServer;
    private bool _isDeploying;
    private bool _isCancellingDeployment;
    private int _elapsedSeconds;
    private PipelineStageId? _failedStage;
    private DeploymentResult? _deploymentResult;
    private string? _lastDeploymentHost;
    private string? _liveDetectedAWGProtocol;
    private bool _showTerminalLog;
    private bool _showAdvancedSettings;
    private string? _historyPersistenceWarning;

    public AppViewModel(DispatcherQueue dispatcher, ISSHTransport? ssh = null, ServerHistoryStore? historyStore = null)
    {
        _dispatcher = dispatcher;
        _session = new DeploymentSession(dispatcher);
        _ssh = ssh ?? new OpenSSHService();
        _orchestrator = new DeploymentOrchestrator(_ssh);
        _maintenance = new ServerMaintenanceService(_ssh);
        _historyStore = historyStore ?? new ServerHistoryStore();
        _text = new L10n(_language);
        LoadSettings();
        AttachConfig();
        Steps = new ObservableCollection<StepItemViewModel>(Enum.GetValues<WizardStep>().Select(step => new StepItemViewModel(this, step)));
        Stages = new ObservableCollection<StageItemViewModel>(Enum.GetValues<PipelineStageId>().Select(stage => new StageItemViewModel(this, stage)));
        Logs = [];
        HistoryEntries = [];
        CleanupLogs = [];
        var loaded = _historyStore.LoadDetailed();
        ReplaceHistory(loaded.Entries);
        if (loaded.LoadError is not null || loaded.LegacyScrubError is not null) HistoryPersistenceWarning = Text["HistoryWarning"];
    }

    public event Action? AppearanceChanged;
    public event Action? StepChanged;
    public event Action<bool>? BusyChanged;

    public ObservableCollection<StepItemViewModel> Steps { get; }
    public ObservableCollection<StageItemViewModel> Stages { get; }
    public ObservableCollection<LogItemViewModel> Logs { get; }
    public ObservableCollection<ServerHistoryEntry> HistoryEntries { get; }
    public bool HasHistory => HistoryEntries.Count > 0;
    public ObservableCollection<string> CleanupLogs { get; }
    public HashSet<WizardStep> ConfirmedSteps { get; } = [];
    private PendingResumeTarget? _pendingResumeTarget;
    public PendingResumeTarget? PendingResumeTarget
    {
        get => _pendingResumeTarget;
        private set
        {
            if (!SetField(ref _pendingResumeTarget, value)) return;
            OnPropertyChanged(nameof(PendingResumeStage)); OnPropertyChanged(nameof(EffectiveStep1SSHPort));
            NotifyState();
        }
    }

    public DeployConfig Config
    {
        get => _config;
        private set { DetachConfig(); SetField(ref _config, value); AttachConfig(); NotifyState(); }
    }
    public WizardStep CurrentStep
    {
        get => _currentStep;
        private set
        {
            if (!SetField(ref _currentStep, value)) return;
            OnPropertyChanged(nameof(CurrentStepTitle)); OnPropertyChanged(nameof(CurrentStepSubtitle));
            OnPropertyChanged(nameof(CurrentStepProgress)); NotifyState(); StepChanged?.Invoke();
        }
    }
    public AppLanguage Language
    {
        get => _language;
        set
        {
            if (!SetField(ref _language, value)) return;
            Text = new L10n(value);
            SaveSettings();
        }
    }
    public AppAppearance Appearance
    {
        get => _appearance;
        set { if (SetField(ref _appearance, value)) { SaveSettings(); AppearanceChanged?.Invoke(); RefreshItems(); } }
    }
    public L10n Text
    {
        get => _text;
        private set
        {
            SetField(ref _text, value);
            foreach (var log in Logs) log.Refresh();
            ReplaceHistory(HistoryEntries.ToArray());
            OnPropertyChanged(nameof(CurrentStepTitle)); OnPropertyChanged(nameof(CurrentStepSubtitle));
            OnPropertyChanged(nameof(CurrentStepProgress)); OnPropertyChanged(nameof(PrimaryActionLabel));
            OnPropertyChanged(nameof(SSHTestErrorText)); OnPropertyChanged(nameof(CleanupErrorText));
            OnPropertyChanged(nameof(DeploymentErrorText)); OnPropertyChanged(nameof(DeploymentHeader));
            OnPropertyChanged(nameof(LogToggleText)); OnPropertyChanged(nameof(InspectionSummary));
            NotifyExistingInstallation(); OnPropertyChanged(nameof(HardeningAccessNote));
            OnPropertyChanged(nameof(Fail2BanChip1)); OnPropertyChanged(nameof(Fail2BanChip2));
            OnPropertyChanged(nameof(Fail2BanChip3)); OnPropertyChanged(nameof(Fail2BanChip4));
            OnPropertyChanged(nameof(ExportFolderErrorText));
            RefreshItems();
        }
    }

    public string CurrentStepTitle => Text.StepTitle(CurrentStep);
    public string CurrentStepSubtitle => Text.StepSubtitle(CurrentStep);
    public string CurrentStepProgress => Text.StepProgress(CurrentStep);
    public Step1PrimaryAction Step1Action => Step1VerificationGate.PrimaryAction(
        Config.IsStep1Valid, IsTestingSSH, IsCleaningServer, SSHTestError, ServerInspection, PendingResumeTarget is not null);
    public string PrimaryActionLabel => CurrentStep switch
    {
        WizardStep.Welcome => Text["StartSetup"],
        WizardStep.ServerAccess => Step1Action switch
        {
            Step1PrimaryAction.Testing => Text["Testing"],
            Step1PrimaryAction.TrustChangedHostKey => Text["TrustHostKey"],
            Step1PrimaryAction.ResumeDeployment => Text["ResumeDeployment"],
            Step1PrimaryAction.ProceedNext => Text["Next"],
            _ => Text["TestConnection"]
        },
        WizardStep.ClientsExport => Text["StartDeployment"],
        WizardStep.Summary => Text["OpenFolder"],
        _ => Text["Next"]
    };
    public bool IsPrimaryEnabled => CurrentStep == WizardStep.ServerAccess
        ? Step1VerificationGate.IsEnabled(Config.IsStep1Valid, IsStep1Busy, Step1Action)
        : CanProceedCurrentStep;
    public bool IsBackVisible => CurrentStep > WizardStep.Welcome && CurrentStep != WizardStep.Summary;
    public bool IsAnotherVisible => CurrentStep == WizardStep.Summary;
    public bool IsPrimaryVisible => CurrentStep != WizardStep.Deployment || DeploymentResult is not null;
    public string DisplayedAWGProtocolVersion => DeploymentResult is not null && DeploymentResult.AWGProtocol.Length > 0
        ? DeploymentResult.AWGProtocol
        : IsDeploying && !string.IsNullOrEmpty(LiveDetectedAWGProtocol)
            ? LiveDetectedAWGProtocol
            : DeployConfig.ProtocolRawValue(Config.ProtocolVersion);
    public string HardeningAccessNote => Text.AccessNote(Config.SaveServerAccessFile, Config.ChangeRootPassword, Config.ChangeSSHPort);
    private IReadOnlyList<string> CurrentFail2BanChips => Text.Fail2BanChips(Config.Fail2banBanTime, Config.Fail2banMaxRetry, Config.Fail2banFindTime);
    public string Fail2BanChip1 => CurrentFail2BanChips[0];
    public string Fail2BanChip2 => CurrentFail2BanChips[1];
    public string Fail2BanChip3 => CurrentFail2BanChips[2];
    public string Fail2BanChip4 => CurrentFail2BanChips[3];
    public bool IsExportFolderWritable => LocalExporter.IsExportFolderWritable(Config.ExportFolderPath);
    public string ExportFolderErrorText => string.IsNullOrWhiteSpace(Config.ExportFolderPath) ? Text["ExportEmptyFolder"]
        : !IsExportFolderWritable ? Text["ExportNotWritable"] : string.Empty;
    public bool ShowPasswordSaveDisabledWarning => !Config.SaveServerAccessFile && Config.ChangeRootPassword;
    public bool HasNoExportSelected => !Config.SaveServerAccessFile && !Config.SaveConfFiles && !Config.SaveQRAndVpnURI;

    public ServerInspection? ServerInspection
    {
        get => _serverInspection;
        private set
        {
            SetField(ref _serverInspection, value);
            OnPropertyChanged(nameof(InspectionSummary)); NotifyExistingInstallation();
            OnPropertyChanged(nameof(ShowNotRootWarning)); OnPropertyChanged(nameof(ShowUnsupportedOSWarning));
            OnPropertyChanged(nameof(CanCleanup)); NotifyState();
        }
    }
    public UserFacingError? SSHTestError { get => _sshTestError; private set { SetField(ref _sshTestError, value); OnPropertyChanged(nameof(SSHTestErrorText)); NotifyState(); } }
    public UserFacingError? CleanupError { get => _cleanupError; private set { SetField(ref _cleanupError, value); OnPropertyChanged(nameof(CleanupErrorText)); } }
    public UserFacingError? DeploymentError { get => _deploymentError; private set { SetField(ref _deploymentError, value); OnPropertyChanged(nameof(DeploymentErrorText)); NotifyState(); } }
    public string SSHTestErrorText => Text.Error(SSHTestError);
    public string CleanupErrorText => Text.Error(CleanupError);
    public string DeploymentErrorText => Text.Error(DeploymentError);
    public bool IsTestingSSH { get => _isTestingSSH; private set { SetField(ref _isTestingSSH, value); NotifyState(); } }
    public bool IsCleaningServer { get => _isCleaningServer; private set { SetField(ref _isCleaningServer, value); NotifyState(); } }
    public bool IsDeploying { get => _isDeploying; private set { SetField(ref _isDeploying, value); NotifyState(); BusyChanged?.Invoke(IsBusy); } }
    public bool IsCancellingDeployment { get => _isCancellingDeployment; private set => SetField(ref _isCancellingDeployment, value); }
    public bool IsBusy => IsDeploying || IsCleaningServer;
    public bool IsStep1Busy => IsTestingSSH || IsCleaningServer || IsDeploying;
    public int ElapsedSeconds
    {
        get => _elapsedSeconds;
        private set { if (SetField(ref _elapsedSeconds, value)) OnPropertyChanged(nameof(ElapsedTime)); }
    }
    public string ElapsedTime => $"{ElapsedSeconds / 60:00}:{ElapsedSeconds % 60:00}";
    public double DeploymentProgress => Stages.Count == 0 ? 0 :
        100.0 * Stages.Count(item => item.Status.Kind == StageStatusKind.Completed) / Stages.Count;
    public string DeploymentProgressText => $"{DeploymentProgress:0}";
    private int ActiveStageIndex
    {
        get
        {
            var running = Stages.FirstOrDefault(item => item.Status.Kind == StageStatusKind.Running);
            if (running is not null) return (int)running.Id + 1;
            if (FailedStage is { } failed) return (int)failed + 1;
            var completed = Stages.Count(item => item.Status.Kind == StageStatusKind.Completed);
            return completed >= Stages.Count ? Stages.Count : Math.Max(1, completed + 1);
        }
    }
    public string DeploymentHeader =>
        FailedStage is not null && DeploymentError?.Code == UserFacingErrorCode.Cancelled ? Text["OperationCancelled"]
        : Language == AppLanguage.Ru
            ? FailedStage is not null ? $"Ошибка: этап {ActiveStageIndex} из {Stages.Count}" : $"Выполнение: этап {ActiveStageIndex} из {Stages.Count}"
            : FailedStage is not null ? $"Failed: stage {ActiveStageIndex} of {Stages.Count}" : $"Progress: stage {ActiveStageIndex} of {Stages.Count}";
    public bool HasLogs => Logs.Count > 0;
    public PipelineStageId? FailedStage { get => _failedStage; private set { SetField(ref _failedStage, value); OnPropertyChanged(nameof(CanRetry)); OnPropertyChanged(nameof(DeploymentHeader)); OnPropertyChanged(nameof(DeploymentErrorTitle)); } }
    public string DeploymentErrorTitle => FailedStage is { } stage ? $"{Text["ErrorPrefix"]} {Text.StageTitle(stage)}" : string.Empty;
    public DeploymentResult? DeploymentResult
    {
        get => _deploymentResult;
        private set
        {
            SetField(ref _deploymentResult, value);
            OnPropertyChanged(nameof(DeploymentHeader)); OnPropertyChanged(nameof(DeploymentProgress));
            OnPropertyChanged(nameof(DeploymentProgressText)); OnPropertyChanged(nameof(DisplayedAWGProtocolVersion));
            NotifySummary(); NotifyState();
        }
    }
    public string SummaryFail2banSummary => DeploymentResult is { } result
        ? Text.Fail2banSummary(result.Fail2banBanTime, result.Fail2banMaxRetry, result.Fail2banFindTime) : string.Empty;
    public string SummaryExclusions => DeploymentResult is { } result
        ? HardeningScripts.FormatFail2banExclusions(result.AWGSubnetCIDR, result.ClientIPv4Whitelisted, result.Fail2banExtraIgnoreIPs) : string.Empty;
    public string SummaryClientsTitle => DeploymentResult is { } result
        ? $"{Text["ResultClients"]} ({result.ExportedClients.Count})" : Text["ResultClients"];
    public string SummaryUfwStatus => DeploymentResult is not { } result ? string.Empty
        : result.UfwCleanedPort22 ? Text["UFWPort22Removed"]
        : SummaryUfwUnconfirmed ? Text["UFWPort22Unconfirmed"] : Text["UFWPort22Kept"];
    public bool SummaryUfwUnconfirmed => DeploymentResult is { FinalSSHPort: not 22, UfwCleanedPort22: false };
    public bool SummaryUfwKept => DeploymentResult is not null && !SummaryUfwUnconfirmed && !DeploymentResult.UfwCleanedPort22;
    private void NotifySummary()
    {
        OnPropertyChanged(nameof(SummaryFail2banSummary)); OnPropertyChanged(nameof(SummaryExclusions));
        OnPropertyChanged(nameof(SummaryClientsTitle)); OnPropertyChanged(nameof(SummaryUfwStatus));
        OnPropertyChanged(nameof(SummaryUfwUnconfirmed)); OnPropertyChanged(nameof(SummaryUfwKept));
    }
    public string? LiveDetectedAWGProtocol { get => _liveDetectedAWGProtocol; private set { if (SetField(ref _liveDetectedAWGProtocol, value)) OnPropertyChanged(nameof(DisplayedAWGProtocolVersion)); } }
    public string LogToggleText => Text[ShowTerminalLog ? "HideLog" : "ShowLog"];
    public bool ShowTerminalLog { get => _showTerminalLog; set { if (SetField(ref _showTerminalLog, value)) OnPropertyChanged(nameof(LogToggleText)); } }
    public bool ShowAdvancedSettings
    {
        get => _showAdvancedSettings;
        set { if (SetField(ref _showAdvancedSettings, value)) OnPropertyChanged(nameof(ShowAdvancedErrorBadge)); }
    }
    public bool HasAdvancedStep3Error =>
        !Config.IsTunnelSubnetValid || !Config.IsClientDNSValid || !Config.AreFail2banDurationsValid || !Config.IsFail2banIgnoreListValid;
    public bool ShowAdvancedErrorBadge => HasAdvancedStep3Error && !ShowAdvancedSettings;
    public string? HistoryPersistenceWarning { get => _historyPersistenceWarning; private set => SetField(ref _historyPersistenceWarning, value); }
    public bool CanRetry => FailedStage.HasValue && !IsDeploying;
    public bool CanTestSSH => Config.IsStep1Valid && !IsStep1Busy;
    public bool CanResumeDeployment => !IsStep1Busy;
    public bool CanResumePendingNow => Step1VerificationGate.CanResumePending(
        Config.IsStep1Valid, IsTestingSSH, IsCleaningServer, SSHTestError, ServerInspection, PendingResumeTarget is not null);
    public bool CanCleanup => ServerInspection is { IsRootUser: true, IsSupportedOS: true, Installation: { IsClean: false } } && !IsStep1Busy;
    public string InspectionSummary => ServerInspection is null ? string.Empty : string.IsNullOrEmpty(ServerInspection.ClientPublicIPv4)
        ? ServerInspection.OsPrettyName
        : Language == AppLanguage.Ru
            ? $"{ServerInspection.OsPrettyName} · Ваш IP: {ServerInspection.ClientPublicIPv4}"
            : $"{ServerInspection.OsPrettyName} · Your IP: {ServerInspection.ClientPublicIPv4}";
    public bool ShowNotRootWarning => ServerInspection is { IsRootUser: false };
    public bool ShowUnsupportedOSWarning => ServerInspection is { IsRootUser: true, IsSupportedOS: false };
    public string ExistingInstallationText => ServerInspection?.Installation.Kind switch
    {
        ExistingInstallationKind.BivlkedInstaller => Text["CleanupRequired"],
        ExistingInstallationKind.BivlkedIncomplete => Language == AppLanguage.Ru ? "Найдена незавершённая установка" : "Incomplete installation detected",
        ExistingInstallationKind.ThirdPartyAWG => Language == AppLanguage.Ru ? "Найдена сторонняя установка AmneziaWG" : "Third-party AmneziaWG installation detected",
        _ => string.Empty
    };
    public string ExistingInstallationSubtitle => ServerInspection?.Installation.Kind switch
    {
        ExistingInstallationKind.BivlkedInstaller => Language == AppLanguage.Ru
            ? "Рекомендуется удалить прежнюю установку перед началом настройки." : "We recommend removing the previous setup before deploying.",
        ExistingInstallationKind.BivlkedIncomplete when ServerInspection?.Installation.HasDeployZapInstaller == false => Language == AppLanguage.Ru
            ? "Обнаружена незавершённая ручная установка без скрипта DeployZap. Очистите сервер перед новой настройкой."
            : "An incomplete manual setup was found without DeployZap's installer. Clean up the server before deploying.",
        ExistingInstallationKind.BivlkedIncomplete => Language == AppLanguage.Ru
            ? "Рекомендуется удалить прежнюю установку перед началом настройки." : "We recommend removing the previous setup before deploying.",
        ExistingInstallationKind.ThirdPartyAWG => Language == AppLanguage.Ru
            ? "Рекомендуется очистить сервер перед началом настройки, чтобы избежать конфликтов."
            : "We recommend cleaning up the server before deploying to avoid conflicts.",
        _ => string.Empty
    };
    public string ExistingCleanupText => ServerInspection?.Installation.SupportsBaseUninstall == false
        ? Language == AppLanguage.Ru ? "Очистить сервер" : "Clean Up Server"
        : Text["Cleanup"];
    public bool ExistingInstallationIsThirdParty => ServerInspection?.Installation.Kind == ExistingInstallationKind.ThirdPartyAWG;
    public string ExistingVersionBadge
    {
        get
        {
            var report = ServerInspection?.Installation;
            return report is null || report.IsClean || string.IsNullOrWhiteSpace(report.DetectedVersion)
                ? string.Empty : $"v{report.DetectedVersion}";
        }
    }
    public string ExistingProtocolBadge
    {
        get
        {
            var report = ServerInspection?.Installation;
            return report is null || report.IsClean || string.IsNullOrWhiteSpace(report.DetectedProtocol)
                ? string.Empty : $"AWG {report.DetectedProtocol}";
        }
    }
    public IReadOnlyList<InstallationChip> ExistingChips
    {
        get
        {
            var report = ServerInspection?.Installation;
            if (report is null || report.IsClean) return [];
            var chips = new List<InstallationChip>();
            if (report.HasAdditionalTunnels || report.TunnelList.Count > 1)
                chips.Add(new InstallationChip(Text.DetectedTunnelsChip(report.TunnelList), true));
            foreach (var label in Text.ArtifactLabels(report.ArtifactList)) chips.Add(new InstallationChip(label, false));
            return chips;
        }
    }
    public bool HasExistingChips => ExistingChips.Count > 0;
    public string? ActiveDeploymentStageTitle
    {
        get
        {
            var running = Stages.FirstOrDefault(item => item.Status.Kind == StageStatusKind.Running);
            if (running is not null) return running.Title;
            if (!IsDeploying) return null;
            return Stages.FirstOrDefault(item => item.Status.Kind != StageStatusKind.Completed)?.Title
                ?? Text.StageTitle(PipelineStageId.Preflight);
        }
    }
    private void NotifyExistingInstallation()
    {
        OnPropertyChanged(nameof(ExistingInstallationText)); OnPropertyChanged(nameof(ExistingInstallationSubtitle));
        OnPropertyChanged(nameof(ExistingCleanupText)); OnPropertyChanged(nameof(ExistingInstallationIsThirdParty));
        OnPropertyChanged(nameof(ExistingVersionBadge)); OnPropertyChanged(nameof(ExistingProtocolBadge));
        OnPropertyChanged(nameof(ExistingChips)); OnPropertyChanged(nameof(HasExistingChips));
    }
    public int? EffectiveStep1SSHPort => PendingResumeTarget?.EffectiveStep1SSHPort(Config) ?? Config.InitialSSHPortNumber;
    public PipelineStageId? PendingResumeStage => PendingResumeTarget?.Matches(Config.Host) == true ? PendingResumeTarget.Stage : null;

    public bool CanProceedCurrentStep => CurrentStep switch
    {
        WizardStep.Welcome => true,
        WizardStep.ServerAccess => Step1VerificationGate.CanProceed(
            Config.IsStep1Valid, IsTestingSSH, IsCleaningServer, SSHTestError, ServerInspection),
        WizardStep.Hardening => Config.IsStep2Valid,
        WizardStep.VpnConfig => Config.IsStep3Valid,
        WizardStep.ClientsExport => Config.IsStep4Valid && LocalExporter.IsExportFolderWritable(Config.ExportFolderPath),
        WizardStep.Deployment => DeploymentResult is not null,
        _ => true
    };

    public bool CanJumpToStep(WizardStep target)
    {
        if (IsCleaningServer) return false;
        if (IsDeploying) return target == WizardStep.Deployment;
        var session = new DeploymentHostSession(_lastDeploymentHost, FailedStage);
        if (target == WizardStep.Summary) return DeploymentResult is not null && session.Matches(Config.Host);
        if (target == WizardStep.Deployment) return (FailedStage.HasValue || DeploymentResult is not null) && session.Matches(Config.Host);
        if (target <= CurrentStep) return true;
        if (target == CurrentStep + 1) return CanProceedCurrentStep;
        return Enum.GetValues<WizardStep>().Where(step => step < target).All(ConfirmedSteps.Contains);
    }

    public void JumpToStep(WizardStep target)
    {
        if (!CanJumpToStep(target)) return;
        if ((int)target == (int)CurrentStep + 1) GoNext(); else CurrentStep = target;
    }

    public void GoNext()
    {
        if (!CanProceedCurrentStep) return;
        ConfirmedSteps.Add(CurrentStep);
        switch (CurrentStep)
        {
            case WizardStep.Welcome: CurrentStep = WizardStep.ServerAccess; break;
            case WizardStep.ServerAccess: SyncDefaultExportFolder(); CurrentStep = WizardStep.Hardening; break;
            case WizardStep.Hardening: CurrentStep = WizardStep.VpnConfig; break;
            case WizardStep.VpnConfig: SyncDefaultExportFolder(); CurrentStep = WizardStep.ClientsExport; break;
            case WizardStep.ClientsExport:
                CurrentStep = WizardStep.Deployment;
                if (PendingResumeTarget is not null) ResumePendingDeployment(); else StartDeployment(PipelineStageId.Preflight); break;
            case WizardStep.Deployment when DeploymentResult is not null: CurrentStep = WizardStep.Summary; break;
            case WizardStep.Summary: OpenExportFolder(); break;
        }
    }

    public void GoBack()
    {
        if (IsStep1Busy || CurrentStep <= WizardStep.Welcome || CurrentStep == WizardStep.Summary) return;
        CurrentStep = (WizardStep)((int)CurrentStep - 1);
    }

    public void SyncDefaultExportFolder()
    {
        if (!_hasUserEditedExportFolder) Config.ExportFolderPath = DeployConfig.DefaultExportFolder(Config.TrimmedHost);
    }
    public void MarkExportFolderEdited() => _hasUserEditedExportFolder = true;
    public void SetExportFolder(string path) { Config.ExportFolderPath = path; _hasUserEditedExportFolder = true; }
    public void RegeneratePassword() => Config.NewRootPassword = DeployConfig.GenerateStrongPassword();
    public void RegenerateSSHPort() => Config.NewSSHPort = DeployConfig.GenerateRandomSSHPort().ToString();

    public void AddClient(ClientDeviceType type = ClientDeviceType.Android)
    {
        var prefix = ClientDevice.DefaultNamePrefix(type);
        var number = 1;
        while (Config.Clients.Any(client => client.Name.Equals($"{prefix}_{number}", StringComparison.OrdinalIgnoreCase))) number++;
        Config.Clients.Add(new ClientDevice($"{prefix}_{number}", type));
    }
    public void RemoveClient(Guid id)
    {
        if (Config.Clients.Count <= 1) return;
        var item = Config.Clients.FirstOrDefault(client => client.Id == id);
        if (item is not null) Config.Clients.Remove(item);
    }

    public async Task TestSSHConnectionAsync()
    {
        if (!CanTestSSH) return;
        IsTestingSSH = true; SSHTestError = null; ServerInspection = null;
        _stepCancellation?.Cancel(); _stepCancellation = new CancellationTokenSource();
        try { ServerInspection = await _maintenance.InspectAsync(Config, EffectiveStep1SSHPort, cancellationToken: _stepCancellation.Token); SyncDefaultExportFolder(); }
        catch (OperationCanceledException) { }
        catch (SSHException error) { SSHTestError = error.Error; }
        catch (Exception error) { SSHTestError = UserFacingError.ClassifySSHStderr(error.Message, host: Config.TrimmedHost, port: EffectiveStep1SSHPort ?? 22); }
        finally { IsTestingSSH = false; }
    }

    public async Task TrustChangedHostKeyAsync()
    {
        if (!CanTestSSH) return;
        IsTestingSSH = true; SSHTestError = null; ServerInspection = null;
        _stepCancellation?.Cancel(); _stepCancellation = new CancellationTokenSource();
        try
        {
            ServerInspection = await _maintenance.TrustChangedHostKeyAndInspectAsync(Config, EffectiveStep1SSHPort, _stepCancellation.Token);
            SyncDefaultExportFolder();
            _dispatcher.TryEnqueue(() => App.MainWindow?.ShowToast(Text["HostKeyReset"]));
        }
        catch (OperationCanceledException) { }
        catch (SSHException error) { SSHTestError = error.Error; }
        finally { IsTestingSSH = false; }
    }

    public async Task RunServerCleanupAsync()
    {
        var inspection = ServerInspection;
        if (inspection is not { IsRootUser: true, IsSupportedOS: true } || !CanCleanup) return;
        IsCleaningServer = true; CleanupError = null; CleanupLogs.Clear(); _fullCleanupLog.Clear();
        _stepCancellation?.Cancel(); _stepCancellation = new CancellationTokenSource();
        try
        {
            ServerInspection = await _maintenance.CleanupAsync(Config, inspection.Installation, EffectiveStep1SSHPort,
                onOutputLine: AppendCleanupLog,
                onLog: message => AppendCleanupLog($"[DeployZap] {Text.Log(message)}"),
                cancellationToken: _stepCancellation.Token);
            SSHTestError = null;
            if (ServerInspection.Installation.IsClean)
            {
                CleanupError = null;
                _dispatcher.TryEnqueue(() => App.MainWindow?.ShowToast(Text["ServerCleaned"]));
            }
            else
            {
                CleanupError = new UserFacingError(UserFacingErrorCode.CleanupResidualArtifactsDetected,
                    Artifacts: ServerInspection.Installation.ArtifactList);
                AppendCleanupLog($"[DeployZap] {Text.Error(CleanupError)}");
            }
        }
        catch (OperationCanceledException) { }
        catch (SSHException error) { CleanupError = error.Error; }
        catch (Exception error) { CleanupError = UserFacingError.ClassifySSHStderr(error.Message, host: Config.TrimmedHost, port: EffectiveStep1SSHPort ?? 22); }
        finally { IsCleaningServer = false; }
    }

    public void StartDeployment(PipelineStageId stage)
    {
        if (IsDeploying || IsCleaningServer) return;
        var (runId, token) = _session.Begin();
        if (stage == PipelineStageId.Preflight)
        {
            foreach (var item in Stages) item.Status = StageStatus.Pending;
            Logs.Clear(); _session.ClearEntries(); ElapsedSeconds = 0;
            _session.StartLog(Config.TrimmedHost, BuildLogHeader(), BuildStep1PreludeLines());
        }
        else
        {
            _session.ResumeLog(Config.TrimmedHost, (int)stage + 1, BuildLogHeader());
            foreach (var item in Stages.Where(item => item.Id >= stage)) item.Status = StageStatus.Pending;
        }
        FailedStage = null; DeploymentError = null; DeploymentResult = null; LiveDetectedAWGProtocol = null;
        IsCancellingDeployment = false; IsDeploying = true; _lastDeploymentHost = Config.TrimmedHost;
        if (Config.TrimmedHost.Length > 0) _sessionPasswords[Config.TrimmedHost] = (Config.CurrentPassword, Config.NewRootPassword);
        PendingResumeTarget = null;
        if (stage > PipelineStageId.Hardening)
        {
            _hardeningCompleted = true; _passwordChanged = Config.ChangeRootPassword; _sshPortChanged = Config.ChangeSSHPort;
        }
        else if (stage == PipelineStageId.Preflight) _hardeningCompleted = _passwordChanged = _sshPortChanged = false;
        PersistHistory(ServerHistoryStatus.InProgress(stage));
        _session.StartTimer(() => IsDeploying, () => ElapsedSeconds++);
        var callbacks = _session.CreateCallbacks(runId, new DeploymentSink(
            (id, status) =>
            {
                var item = Stages.FirstOrDefault(stageItem => stageItem.Id == id);
                if (item is not null) item.Status = status;
                OnPropertyChanged(nameof(DeploymentProgress)); OnPropertyChanged(nameof(DeploymentProgressText)); OnPropertyChanged(nameof(DeploymentHeader));
                if (status.Kind == StageStatusKind.Completed)
                {
                    if (id >= PipelineStageId.Hardening) _hardeningCompleted = true;
                    var next = (PipelineStageId)Math.Min((int)PipelineStageId.ClientsAndExport, (int)id + 1);
                    PersistHistory(ServerHistoryStatus.InProgress(next));
                }
            },
            entry =>
            {
                Logs.Add(new LogItemViewModel(this, entry));
                while (Logs.Count > 5000) Logs.RemoveAt(0);
                OnPropertyChanged(nameof(HasLogs));
            },
            inspection => ServerInspection = inspection,
            (passwordChanged, portChanged) =>
            {
                _passwordChanged = passwordChanged; _sshPortChanged = portChanged;
                _hardeningCompleted = passwordChanged || portChanged;
                PersistHistory(ServerHistoryStatus.InProgress(PipelineStageId.Hardening));
            },
            protocol => LiveDetectedAWGProtocol = protocol,
            message => Text.Log(message),
            () => HistoryPersistenceWarning = Text["LogWarning"]));
        var config = Config;
        var inspection = ServerInspection;
        _ = RunDeploymentAsync(runId, config, stage, inspection, callbacks, token);
    }

    private async Task RunDeploymentAsync(Guid runId, DeployConfig config, PipelineStageId stage,
        ServerInspection? inspection, DeploymentCallbacks callbacks, CancellationToken ct)
    {
        try
        {
            var result = await _orchestrator.RunAsync(config, () => Language, stage, inspection, callbacks, ct);
            if (!_session.IsCurrent(runId)) return;
            DeploymentResult = result; IsDeploying = false; _session.StopTimer();
            _session.AppendFooterAndClose("=== Deployment Completed ===");
            PersistHistory(ServerHistoryStatus.Completed); CurrentStep = WizardStep.Summary;
        }
        catch (OperationCanceledException)
        {
            if (!_session.IsCurrent(runId)) return;
            IsDeploying = false; _session.StopTimer(); _session.AppendFooterAndClose("=== Deployment Cancelled ===");
            var paused = Stages.FirstOrDefault(item => item.Status.Kind is StageStatusKind.Failed or StageStatusKind.Running)?.Id ?? stage;
            DeploymentError = new UserFacingError(UserFacingErrorCode.Cancelled);
            FailedStage = paused;
            PersistHistory(ServerHistoryStatus.InProgress(paused));
        }
        catch (DeploymentException error)
        {
            if (!_session.IsCurrent(runId)) return;
            var failed = error.Stage ?? stage;
            FailedStage = failed; DeploymentError = error.Error; IsDeploying = false; _session.StopTimer();
            _session.AppendFooterAndClose($"=== Failed at Stage {(int)failed + 1}: {Text.Error(error.Error)} ===");
            PersistHistory(ServerHistoryStatus.Failed(failed));
        }
        catch (Exception error)
        {
            if (!_session.IsCurrent(runId)) return;
            var facing = UserFacingError.ClassifySSHStderr(error.Message, host: config.TrimmedHost, port: config.TargetSSHPortNumber ?? 22);
            FailedStage = stage; DeploymentError = facing; IsDeploying = false; _session.StopTimer();
            _session.AppendFooterAndClose($"=== Failed at Stage {(int)stage + 1}: {Text.Error(facing)} ===");
            PersistHistory(ServerHistoryStatus.Failed(stage));
        }
        finally { if (_session.IsCurrent(runId)) IsCancellingDeployment = false; }
    }

    public void CancelDeployment()
    {
        if (!IsDeploying) return;
        IsCancellingDeployment = true;
        _session.Cancel();
    }

    public void RetryFromFailedStage()
    {
        if (FailedStage is { } stage) StartDeployment(stage);
    }

    public void ResumeFromHistoryEntry(ServerHistoryEntry entry)
    {
        if (entry.Status.ResumeStage is not { } stage) return;
        var hasCachedPasswords = _sessionPasswords.TryGetValue(entry.Config.TrimmedHost, out var passwords);
        var loaded = ResumeConfiguration.Restore(entry, hasCachedPasswords ? passwords : null);
        Config = loaded; _hasUserEditedExportFolder = true; ServerInspection = null; SSHTestError = null; CleanupError = null;
        CleanupLogs.Clear(); _fullCleanupLog.Clear();
        _session.LogPath = SessionLogWriter.ResolveLogFilePath(entry.LogFilePath, entry.DisplayHost);
        _hardeningCompleted = entry.HardeningCompleted; _passwordChanged = entry.PasswordChanged; _sshPortChanged = entry.SshPortChanged;
        var hasPassword = Config.CurrentPassword.Length > 0 || (stage > PipelineStageId.Hardening || entry.PasswordChanged) && Config.ActivePasswordAfterHardening.Length > 0;
        if (hasPassword)
        {
            PendingResumeTarget = null;
            LaunchResumedDeployment(stage);
            return;
        }
        PendingResumeTarget = new PendingResumeTarget(entry.Id, loaded.TrimmedHost, stage, DeployZap.Core.Models.PendingResumeTarget.ResolvePortOverride(entry, stage));
        ConfirmedSteps.Clear(); ConfirmedSteps.Add(WizardStep.Welcome); CurrentStep = WizardStep.ServerAccess;
    }

    public void ResumePendingDeployment()
    {
        if (PendingResumeTarget?.Matches(Config.Host) != true || !Config.IsStep1Valid) return;
        var stage = PendingResumeTarget.Stage;
        ResumeConfiguration.ApplyManualPassword(Config, stage, _passwordChanged);
        PendingResumeTarget = null;
        LaunchResumedDeployment(stage);
    }

    private void LaunchResumedDeployment(PipelineStageId stage)
    {
        foreach (WizardStep step in Enum.GetValues<WizardStep>().Where(step => step <= WizardStep.ClientsExport)) ConfirmedSteps.Add(step);
        foreach (var item in Stages.Where(item => item.Id < stage)) item.Status = StageStatus.Completed(0);
        OnPropertyChanged(nameof(DeploymentProgress)); OnPropertyChanged(nameof(DeploymentProgressText));
        CurrentStep = WizardStep.Deployment;
        StartDeployment(stage);
    }

    public void DeleteHistoryEntry(Guid id)
    {
        try { ReplaceHistory(_historyStore.RemovePersisting(id)); HistoryPersistenceWarning = null; }
        catch { HistoryPersistenceWarning = Text["HistoryWarning"]; }
    }
    public void ClearHistory()
    {
        try { _historyStore.ClearAllPersisting(); ReplaceHistory([]); HistoryPersistenceWarning = null; }
        catch { HistoryPersistenceWarning = Text["HistoryWarning"]; }
    }

    public string BuildFullLogReport() => _session.BuildReport(BuildLogHeader(), BuildStep1PreludeLines(), entry =>
        $"[{entry.Timestamp:HH:mm:ss}] [{entry.Level.ToString().ToUpperInvariant()}] {Text.Log(entry.Message)}");

    public void OpenExportFolder()
    {
        var path = DeploymentResult?.ExportDirectory ?? Config.ExportFolderPath;
        if (!Directory.Exists(path)) return;
        try { Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = false }); } catch { }
    }

    public void ResetForNewServer()
    {
        if (IsBusy) return;
        _session.Cancel(); _stepCancellation?.Cancel();
        Config = new DeployConfig(); ConfirmedSteps.Clear(); PendingResumeTarget = null; ServerInspection = null;
        SSHTestError = null; CleanupError = null; DeploymentError = null; DeploymentResult = null; FailedStage = null;
        _lastDeploymentHost = null; LiveDetectedAWGProtocol = null; Logs.Clear(); _session.ClearEntries();
        CleanupLogs.Clear(); _fullCleanupLog.Clear();
        foreach (var stage in Stages) stage.Status = StageStatus.Pending;
        _hardeningCompleted = _passwordChanged = _sshPortChanged = false; _hasUserEditedExportFolder = false;
        ShowAdvancedSettings = false;
        _session.LogPath = null; ElapsedSeconds = 0; CurrentStep = WizardStep.Welcome;
    }

    public void PrepareForForcedTermination()
    {
        _session.Cancel(); _stepCancellation?.Cancel(); _session.Close();
    }

    private void AttachConfig() => Config.PropertyChanged += ConfigChanged;
    private void DetachConfig() => Config.PropertyChanged -= ConfigChanged;
    private void ConfigChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName is nameof(DeployConfig.Host) or nameof(DeployConfig.SshUser) or
            nameof(DeployConfig.CurrentPassword) or nameof(DeployConfig.CurrentSSHPort))
        {
            ServerInspection = null; SSHTestError = null; CleanupError = null;
            CleanupLogs.Clear(); _fullCleanupLog.Clear();
            if (PendingResumeTarget?.Matches(Config.Host) == false) PendingResumeTarget = null;
            if (_lastDeploymentHost is not null && !new DeploymentHostSession(_lastDeploymentHost, FailedStage).Matches(Config.Host))
            {
                FailedStage = null; DeploymentError = null; DeploymentResult = null; LiveDetectedAWGProtocol = null;
                _lastDeploymentHost = null; ConfirmedSteps.Clear(); ConfirmedSteps.Add(WizardStep.Welcome);
            }
            SyncDefaultExportFolder();
        }
        NotifyState();
    }

    private void NotifyState()
    {
        OnPropertyChanged(nameof(CanProceedCurrentStep)); OnPropertyChanged(nameof(CanTestSSH));
        OnPropertyChanged(nameof(CanResumeDeployment)); OnPropertyChanged(nameof(CanResumePendingNow));
        OnPropertyChanged(nameof(Step1Action)); OnPropertyChanged(nameof(IsPrimaryEnabled));
        OnPropertyChanged(nameof(CanCleanup)); OnPropertyChanged(nameof(IsStep1Busy)); OnPropertyChanged(nameof(IsBusy));
        OnPropertyChanged(nameof(IsBackVisible)); OnPropertyChanged(nameof(IsAnotherVisible)); OnPropertyChanged(nameof(IsPrimaryVisible));
        OnPropertyChanged(nameof(PrimaryActionLabel)); OnPropertyChanged(nameof(DisplayedAWGProtocolVersion));
        OnPropertyChanged(nameof(HardeningAccessNote)); OnPropertyChanged(nameof(Fail2BanChip1)); OnPropertyChanged(nameof(Fail2BanChip2));
        OnPropertyChanged(nameof(Fail2BanChip3)); OnPropertyChanged(nameof(Fail2BanChip4)); OnPropertyChanged(nameof(IsExportFolderWritable));
        OnPropertyChanged(nameof(ExportFolderErrorText)); OnPropertyChanged(nameof(ShowPasswordSaveDisabledWarning)); OnPropertyChanged(nameof(HasNoExportSelected));
        OnPropertyChanged(nameof(HasAdvancedStep3Error)); OnPropertyChanged(nameof(ShowAdvancedErrorBadge));
        RefreshItems();
    }

    public void RefreshThemeBrushes() => RefreshItems();

    private void RefreshItems()
    {
        foreach (var step in Steps) { step.Refresh(); }
        foreach (var stage in Stages) { stage.Refresh(); }
    }

    private void PersistHistory(ServerHistoryStatus status)
    {
        if (Config.TrimmedHost.Length == 0) return;
        try
        {
            var existingPath = HistoryEntries.FirstOrDefault(entry => entry.DisplayHost.Equals(Config.TrimmedHost, StringComparison.OrdinalIgnoreCase))?.LogFilePath;
            ReplaceHistory(_historyStore.UpsertPersisting(new ServerHistoryEntry(status, _hardeningCompleted, Config,
                passwordChanged: _passwordChanged, sshPortChanged: _sshPortChanged, logFilePath: _session.LogPath ?? existingPath)));
            HistoryPersistenceWarning = null;
        }
        catch { HistoryPersistenceWarning = Text["HistoryWarning"]; }
    }

    private void ReplaceHistory(IEnumerable<ServerHistoryEntry> entries)
    {
        HistoryEntries.Clear(); foreach (var entry in entries) HistoryEntries.Add(entry);
        OnPropertyChanged(nameof(HasHistory));
    }

    private void AppendCleanupLog(string line)
    {
        _dispatcher.TryEnqueue(() =>
        {
            _fullCleanupLog.Add(line);
            CleanupLogs.Add(line);
            while (CleanupLogs.Count > 200) CleanupLogs.RemoveAt(0);
        });
    }

    private IReadOnlyList<string> BuildStep1PreludeLines()
    {
        if (_fullCleanupLog.Count == 0) return [];
        return new[] { "[STEP 1: SERVER CLEANUP]" }.Concat(_fullCleanupLog).Append(string.Empty).ToArray();
    }

    private string BuildLogHeader() =>
        $"============================================================\nDeployZap — Deployment Log\nDate:      {DateTimeOffset.Now:O}\nHost:      {Config.TrimmedHost}\nLanguage:  {Language}\n============================================================\n";

    private void LoadSettings()
    {
        try
        {
            var path = Path.Combine(SecureFileWriter.DefaultDataDirectory, "ui_settings.json");
            if (!File.Exists(path)) return;
            var settings = JsonSerializer.Deserialize<UiSettings>(SecureFileWriter.ReadPrivateUtf8(path));
            if (settings is null) return;
            if (Enum.IsDefined(typeof(AppAppearance), settings.Appearance)) _appearance = (AppAppearance)settings.Appearance;
            if (Enum.IsDefined(typeof(AppLanguage), settings.Language)) _language = (AppLanguage)settings.Language;
            _text = new L10n(_language);
        }
        catch { }
    }

    private void SaveSettings()
    {
        try
        {
            SecureFileWriter.EnsurePrivateDirectory(SecureFileWriter.DefaultDataDirectory);
            var json = JsonSerializer.Serialize(new UiSettings((int)Appearance, (int)Language));
            SecureFileWriter.WritePrivateText(json, Path.Combine(SecureFileWriter.DefaultDataDirectory, "ui_settings.json"));
        }
        catch { }
    }

    private sealed record UiSettings(int Appearance, int Language);
}
