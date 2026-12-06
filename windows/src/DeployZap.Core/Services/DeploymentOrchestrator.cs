using System.Globalization;
using DeployZap.Core.Models;

namespace DeployZap.Core.Services;

public sealed record DeploymentCallbacks(
    Action<PipelineStageId, StageStatus> OnStageChanged,
    Action<LogLevel, LogMessage> OnLog,
    Action<ServerInspection> OnInspection,
    Action<bool, bool>? OnHardeningProgress = null);

public sealed record OrchestratorTiming(
    double SSHPortVerifyDelaySeconds = 2,
    double RebootInitialWaitSeconds = 10,
    double RebootPollIntervalSeconds = 5,
    double RebootStabilizeSeconds = 3,
    double RebootTimeoutSeconds = 300,
    double RateLimitRetryBaseSeconds = 10,
    double AptRetryBaseSeconds = 15,
    int MaxAptRetries = 3,
    double ProbeCommandTimeoutSeconds = 25,
    int SshFinalizeWatchdogSeconds = 45,
    double SshWatchdogRecoveryPollSeconds = 5)
{
    public static OrchestratorTiming Production { get; } = new();
}

public sealed class DeploymentOrchestrator
{
    private readonly ISSHTransport _ssh;
    private readonly string _installerURL;
    private readonly string _installerMinisigURL;
    private readonly OrchestratorTiming _timing;
    private readonly SemaphoreSlim _runLock = new(1, 1);

    public DeploymentOrchestrator(ISSHTransport ssh, string installerURL = HardeningScripts.DefaultInstallerURL,
        string installerMinisigURL = HardeningScripts.DefaultInstallerMinisigURL, OrchestratorTiming? timing = null)
    {
        _ssh = ssh;
        _installerURL = installerURL;
        _installerMinisigURL = installerMinisigURL;
        _timing = timing ?? OrchestratorTiming.Production;
    }

    private sealed record StageHandoff(
        SSHCredentials? ActiveCredentials,
        string CapturedClientIPv4,
        int DetectedAWGPort,
        string DetectedAWGProtocol,
        string DetectedAWGSubnetCIDR,
        bool UfwCleanedPort22,
        bool Fail2banActive,
        bool HasProbedLiveState);

    private sealed class BundleLogFilter
    {
        private bool _suppressed;
        public bool ShouldEmit(string line)
        {
            var trimmed = line.Trim();
            if (_suppressed) return false;
            if (trimmed == "===DZ_BUNDLE_START===" || trimmed.StartsWith("===DZ_BEGIN:", StringComparison.Ordinal))
            {
                _suppressed = true;
                return false;
            }
            return !trimmed.StartsWith("DZ_CLIENT_STATUS:", StringComparison.Ordinal);
        }
    }

    private readonly record struct SetupStateReadResult(bool Present, int State = 0);
    private readonly record struct RemoteMarkerReadResult(bool Present, string BootId = "");

    public async Task<DeploymentResult> RunAsync(DeployConfig config, Func<AppLanguage> currentLanguage,
        PipelineStageId startFromStage = PipelineStageId.Preflight, ServerInspection? existingInspection = null,
        DeploymentCallbacks? callbacks = null, CancellationToken cancellationToken = default)
    {
        callbacks ??= new DeploymentCallbacks((_, _) => { }, (_, _) => { }, _ => { });
        await _runLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (config.InitialSSHPortNumber is not { } initialPort || config.TargetSSHPortNumber is not { } targetPort)
                throw Error(UserFacingErrorCode.InvalidConfiguration, startFromStage);
            var capturedIPv4 = existingInspection?.ClientPublicIPv4;
            var handoff = new StageHandoff(
                ActiveCredentials: null,
                CapturedClientIPv4: capturedIPv4 is { Length: > 0 } ? capturedIPv4 : string.Empty,
                DetectedAWGPort: 39743,
                DetectedAWGProtocol: DeployConfig.ProtocolRawValue(config.ProtocolVersion),
                DetectedAWGSubnetCIDR: HardeningScripts.NormalizeToNetworkCIDR(config.TunnelSubnet),
                UfwCleanedPort22: false,
                Fail2banActive: false,
                HasProbedLiveState: false);
            var host = config.TrimmedHost;
            var user = config.SshUser.Trim();
            if (startFromStage > PipelineStageId.Hardening)
            {
                var resumed = new SSHCredentials(host, targetPort, user, config.ActivePasswordAfterHardening);
                handoff = handoff with { ActiveCredentials = resumed };
                if (!await _ssh.HasPinnedHostKeyAsync(host, targetPort, cancellationToken).ConfigureAwait(false))
                {
                    if (await _ssh.HasPinnedHostKeyAsync(host, initialPort, cancellationToken).ConfigureAwait(false))
                        await _ssh.MigrateHostKeyAsync(host, initialPort, targetPort, cancellationToken).ConfigureAwait(false);
                    else
                        await _ssh.InspectServerAsync(resumed, true, cancellationToken).ConfigureAwait(false);
                }
            }
            else handoff = handoff with { ActiveCredentials = new SSHCredentials(host, initialPort, user, config.CurrentPassword) };

            foreach (PipelineStageId stage in Enum.GetValues<PipelineStageId>())
            {
                if (stage < startFromStage) continue;
                cancellationToken.ThrowIfCancellationRequested();
                var started = DateTimeOffset.UtcNow;
                callbacks.OnStageChanged(stage, StageStatus.Running());
                try
                {
                    switch (stage)
                    {
                        case PipelineStageId.Preflight:
                            handoff = await RunPreflight(handoff, callbacks, cancellationToken).ConfigureAwait(false); break;
                        case PipelineStageId.Hardening:
                            handoff = await RunHardening(config, initialPort, targetPort, handoff, callbacks, cancellationToken).ConfigureAwait(false); break;
                        case PipelineStageId.BaseStep1Reboot1:
                            await RunBaseStep1AndReboot(config, targetPort, handoff, callbacks, cancellationToken).ConfigureAwait(false); break;
                        case PipelineStageId.BaseStep2Reboot2:
                            await RunBaseStep2AndReboot(config, targetPort, handoff, callbacks, cancellationToken).ConfigureAwait(false); break;
                        case PipelineStageId.BaseFinalize:
                            await RunBaseFinalize(config, targetPort, handoff, callbacks, cancellationToken).ConfigureAwait(false); break;
                        case PipelineStageId.PostHardening:
                            int? previousPort = config.ChangeSSHPort && initialPort != targetPort ? initialPort : null;
                            handoff = await RunPostHardening(config, targetPort, previousPort, handoff, callbacks, cancellationToken).ConfigureAwait(false); break;
                        case PipelineStageId.ClientsAndExport:
                            var result = await RunClientsAndExport(config, currentLanguage(), targetPort, handoff, callbacks, cancellationToken).ConfigureAwait(false);
                            callbacks.OnStageChanged(stage, StageStatus.Completed(Elapsed(started)));
                            return result;
                    }
                    callbacks.OnStageChanged(stage, StageStatus.Completed(Elapsed(started)));
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    callbacks.OnStageChanged(stage, StageStatus.Failed(new UserFacingError(UserFacingErrorCode.Cancelled)));
                    throw;
                }
                catch (DeploymentException error)
                {
                    var wrapped = error.Stage.HasValue ? error : new DeploymentException(error.Error, stage, error);
                    callbacks.OnLog(LogLevel.Error, LogMessage.StageFailure((int)stage + 1, wrapped.Error));
                    callbacks.OnStageChanged(stage, StageStatus.Failed(wrapped.Error));
                    throw wrapped;
                }
                catch (SSHException error)
                {
                    callbacks.OnLog(LogLevel.Error, LogMessage.StageFailure((int)stage + 1, error.Error));
                    callbacks.OnStageChanged(stage, StageStatus.Failed(error.Error));
                    throw new DeploymentException(error.Error, stage, error);
                }
                catch (Exception error)
                {
                    var facing = new UserFacingError(UserFacingErrorCode.ConnectionOther, Detail: error.Message);
                    callbacks.OnLog(LogLevel.Error, LogMessage.StageFailure((int)stage + 1, facing));
                    callbacks.OnStageChanged(stage, StageStatus.Failed(facing));
                    throw new DeploymentException(facing, stage, error);
                }
            }
            throw Error(UserFacingErrorCode.InvalidConfiguration, PipelineStageId.ClientsAndExport);
        }
        finally { _runLock.Release(); }
    }

    private static int Elapsed(DateTimeOffset started) => Math.Max(1, (int)(DateTimeOffset.UtcNow - started).TotalSeconds);
    private static DeploymentException Error(UserFacingErrorCode code, PipelineStageId? stage = null, string? path = null,
        string? detail = null, int number = 0, int expected = 0, int actual = 0, int exitCode = 0) =>
        new(new UserFacingError(code, Path: path, Detail: detail, Number: number, Expected: expected, Actual: actual, ExitCode: exitCode), stage);

    private static SSHException SSHFailure(SSHCommandResult result, SSHCredentials credentials, bool includeStdout = false) =>
        new(UserFacingError.ClassifySSHStderr(result.Stderr, result.ExitCode, credentials.Host, credentials.Port,
            includeStdout ? result.Stdout : string.Empty), result.Stderr);

    private Task<SSHCommandResult> Run(SSHCredentials credentials, string command, CancellationToken cancellationToken,
        byte[]? stdin = null, int timeout = 15, SSHHostKeyPolicy policy = SSHHostKeyPolicy.Strict, Action<string>? onLine = null) =>
        _ssh.RunAsync(credentials, command, stdin, timeout, policy, onLine, cancellationToken);

    private static Task Delay(double seconds, CancellationToken cancellationToken) =>
        seconds > 0 ? Task.Delay(TimeSpan.FromSeconds(seconds), cancellationToken) : Task.CompletedTask;

    private async Task<StageHandoff> RunPreflight(StageHandoff handoff, DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var credentials = handoff.ActiveCredentials ?? throw Error(UserFacingErrorCode.InvalidConfiguration);
        callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.Connecting, credentials.Username, credentials.Host, credentials.Port.ToString()));
        var info = await _ssh.InspectServerAsync(credentials, true, ct).ConfigureAwait(false);
        callbacks.OnInspection(info);
        if (info.ClientPublicIPv4.Length > 0) handoff = handoff with { CapturedClientIPv4 = info.ClientPublicIPv4 };
        callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.Connected, info.OsPrettyName, info.Arch));
        if (handoff.CapturedClientIPv4.Length > 0) callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.DetectedLocalIPv4, handoff.CapturedClientIPv4));
        if (!info.IsRootUser) throw Error(UserFacingErrorCode.NotRootUser);
        if (!info.IsSupportedOS)
        {
            callbacks.OnLog(LogLevel.Warning, LogMessage.Create(LogMessageKind.UnsupportedOSWarning, info.OsId, info.OsVersion));
            throw Error(UserFacingErrorCode.UnsupportedOS, detail: info.OsPrettyName);
        }
        var existing = info.Installation;
        switch (existing.Kind)
        {
            case ExistingInstallationKind.Clean: callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.VpsCleanConfirmed)); break;
            case ExistingInstallationKind.BivlkedIncomplete when !existing.HasDeployZapInstaller:
                throw Error(UserFacingErrorCode.IncompleteManualInstallationRequiresCleanup);
            case ExistingInstallationKind.BivlkedIncomplete:
                callbacks.OnLog(LogLevel.Warning, LogMessage.Create(LogMessageKind.PreviousBivlkedDetected,
                    existing.DetectedVersion ?? string.Empty, existing.DetectedProtocol ?? string.Empty, existing.SetupState?.ToString() ?? string.Empty)); break;
            case ExistingInstallationKind.BivlkedInstaller: throw Error(UserFacingErrorCode.ExistingInstallationRequiresCleanup);
            case ExistingInstallationKind.ThirdPartyAWG:
                callbacks.OnLog(LogLevel.Warning, LogMessage.Create(LogMessageKind.ThirdPartyAWGDetected,
                    existing.ArtifactList.Select(artifact => artifact.ToString()).ToArray()));
                throw Error(UserFacingErrorCode.ThirdPartyAWGBlocked);
        }
        return handoff;
    }

    private readonly record struct ProbeDecision(bool Unreachable, bool Completed, bool SkipFinalize);

    private static SSHException SSHRollback(string reason, string snapshotPath, string raw) =>
        new(new UserFacingError(UserFacingErrorCode.SSHRollbackFailed, Path: snapshotPath, Detail: reason), raw);

    private static (string Reason, string SnapshotPath)? ParseSSHRollbackFailed(string stderr)
    {
        string? snapshot = null;
        string? reason = null;
        foreach (var line in stderr.Split('\n'))
        {
            var marker = line.IndexOf("DZ_SSH_ROLLBACK_FAILED=", StringComparison.Ordinal);
            if (marker >= 0 && snapshot is null)
                snapshot = line[(marker + "DZ_SSH_ROLLBACK_FAILED=".Length)..].Trim();
            var start = line.IndexOf("rollback failed (", StringComparison.Ordinal);
            if (start >= 0 && reason is null)
            {
                var from = start + "rollback failed (".Length;
                var end = line.IndexOf("); snapshot preserved", from, StringComparison.Ordinal);
                if (end < 0) end = line.LastIndexOf(')');
                if (end > from) reason = line[from..end].Trim();
            }
        }
        if (snapshot is null) return null;
        return (reason ?? "", snapshot.Length == 0 ? "/root/deployzap/ssh-migration" : snapshot);
    }

    private static ProbeDecision EvaluateSSHMigrationProbeResult(SSHCommandResult probe, bool allowEmptyFallback)
    {
        var stdout = probe.Stdout;
        var raw = stdout + (probe.Stderr.Length == 0 ? "" : "\n" + probe.Stderr);
        if (stdout.Contains("DZ_SSH_MIG_STATE=error", StringComparison.Ordinal) ||
            stdout.Contains("DZ_SSH_READ_ERROR=1", StringComparison.Ordinal) ||
            stdout.Contains("DZ_SSH_LEGACY_MIGRATION=1", StringComparison.Ordinal))
        {
            var parsed = HardeningScripts.ParseSSHMigrationProbeOutput(stdout);
            var reason = parsed.Kind == HardeningScripts.SSHMigrationProbeKind.Error && parsed.Reason.Length > 0
                ? parsed.Reason
                : "Failed to verify SSH migration state; resolve before retrying";
            throw SSHRollback(reason, "/root/deployzap/ssh-migration", raw);
        }
        if (probe.ExitCode == 255) return new ProbeDecision(true, false, false);
        if (probe.ExitCode != 0)
            throw SSHRollback($"SSH migration state probe exited with status {probe.ExitCode}; resolve before retrying",
                "/root/deployzap/ssh-migration", raw);
        if (allowEmptyFallback && !stdout.Contains("DZ_OK", StringComparison.Ordinal) &&
            !stdout.Contains("DZ_SSH_", StringComparison.Ordinal) &&
            !stdout.Contains("DZ_OLD_SSH_PORT_OPEN=", StringComparison.Ordinal))
            return new ProbeDecision(true, false, false);
        var state = HardeningScripts.ParseSSHMigrationProbeOutput(stdout);
        return state.Kind switch
        {
            HardeningScripts.SSHMigrationProbeKind.Completed => new ProbeDecision(false, true, false),
            HardeningScripts.SSHMigrationProbeKind.Active => new ProbeDecision(false, false, !state.OldPortOpen && state.Phase == "awaiting_confirm"),
            _ => throw SSHRollback(state.Reason.Length > 0 ? state.Reason : "Incomplete SSH migration probe output; resolve before retrying",
                "/root/deployzap/ssh-migration", stdout)
        };
    }

    private async Task FinalizeAndConfirmSSHPort(SSHCredentials oldCredentials, SSHCredentials newCredentials,
        int oldPort, int targetPort, bool skipFinalize, DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var finalizeTransportFailure = false;
        if (!skipFinalize)
        {
            callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.FinalizingSSHPort, targetPort.ToString()));
            var finalizeScript = HardeningScripts.BuildSSHPortFinalizeScript(targetPort, oldPort, _timing.SshFinalizeWatchdogSeconds, false);
            try
            {
                var finalized = await Run(newCredentials, finalizeScript, ct, timeout: 15,
                    onLine: line => callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line))).ConfigureAwait(false);
                if (finalized.ExitCode != 0)
                {
                    if (ParseSSHRollbackFailed(finalized.Stderr) is { } failure)
                        throw SSHRollback(failure.Reason, failure.SnapshotPath, finalized.Stderr);
                    if (finalized.Stderr.Contains("DZ_SSH_FINALIZE_ROLLED_BACK=", StringComparison.Ordinal))
                        throw new DeploymentException(new UserFacingError(UserFacingErrorCode.SSHPortBlockedRolledBack, Port: targetPort, OldPort: oldPort));
                    if (finalized.ExitCode != 255) throw SSHFailure(finalized, newCredentials);
                    finalizeTransportFailure = true;
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (DeploymentException) { throw; }
            catch (SSHException error) when (error.Error.Code is UserFacingErrorCode.SSHRollbackFailed or
                UserFacingErrorCode.SSHPortBlockedRolledBack or UserFacingErrorCode.AuthenticationFailed or
                UserFacingErrorCode.HostKeyMismatch or UserFacingErrorCode.HostNotFound or UserFacingErrorCode.RemoteCommandFailed)
            { throw; }
            catch (SSHException) { finalizeTransportFailure = true; }
        }

        callbacks.OnLog(LogLevel.Info, LogMessage.Raw($"confirming SSH port {targetPort}"));
        if (!skipFinalize && _timing.SSHPortVerifyDelaySeconds > 0)
            await Delay(Math.Min(1, _timing.SSHPortVerifyDelaySeconds), ct).ConfigureAwait(false);

        var confirmScript = HardeningScripts.BuildSSHPortConfirmScript(targetPort, oldPort);
        SSHCommandResult? confirmResult = null;
        SSHException? confirmError = null;
        var confirmAttempts = _timing.SSHPortVerifyDelaySeconds > 0 ? 2 : 1;
        for (var attempt = 0; attempt < confirmAttempts; attempt++)
        {
            try
            {
                var result = await Run(newCredentials, confirmScript, ct, timeout: 12,
                    onLine: line => callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line))).ConfigureAwait(false);
                confirmResult = result;
                confirmError = null;
                if (result.ExitCode != 255) break;
                var classified = UserFacingError.ClassifySSHStderr(result.Stderr, 255, newCredentials.Host, targetPort);
                if (classified.Code is UserFacingErrorCode.AuthenticationFailed or UserFacingErrorCode.HostKeyMismatch or UserFacingErrorCode.HostNotFound)
                    break;
            }
            catch (OperationCanceledException) { throw; }
            catch (SSHException error) { confirmError = error; }
            if (attempt + 1 < confirmAttempts)
                await Delay(Math.Min(2, _timing.SSHPortVerifyDelaySeconds), ct).ConfigureAwait(false);
        }

        if (confirmResult is { ExitCode: 0 } confirmed &&
            confirmed.Stdout.Contains($"DZ_SSH_PORT_CONFIRMED={targetPort}", StringComparison.Ordinal))
            return;

        if (confirmResult is { } failed && failed.ExitCode != 0 && failed.ExitCode != 255)
        {
            var conflict = ExtractUFWConflictRule(failed.Stderr, failed.Stdout);
            if (conflict.HasValue) throw Error(UserFacingErrorCode.UfwRuleConflict, number: conflict.Value.RuleNumber, detail: conflict.Value.PortSpec);
            if (failed.Stderr.Contains("DZ_UFW_PROFILE_READ_FAILED=", StringComparison.Ordinal) ||
                failed.Stderr.Contains("DZ_UFW_STATUS_READ_FAILED=", StringComparison.Ordinal))
                throw Error(UserFacingErrorCode.UfwVerificationFailed);
            if ((!failed.Stderr.Contains($"is not listening on port {targetPort}", StringComparison.Ordinal) && !finalizeTransportFailure) ||
                failed.Stdout.Contains($"DZ_SSH_PORT_CONFIRMED={targetPort}", StringComparison.Ordinal))
                throw SSHFailure(failed, newCredentials);
        }

        var confirmFailureDetail = confirmError is not null
            ? (confirmError.RawDetail.Trim().Length > 0 ? confirmError.RawDetail.Trim() : confirmError.Error.Code.ToString())
            : confirmResult?.Stderr.Trim() ?? "";
        if (confirmFailureDetail.Length > 0)
            callbacks.OnLog(LogLevel.Warning, LogMessage.Raw($"[SSH port {targetPort} confirm failed] {confirmFailureDetail}"));

        callbacks.OnLog(LogLevel.Warning, LogMessage.Create(LogMessageKind.RollingBackSSHPort, oldPort.ToString(), targetPort.ToString()));
        var maxRecoveryWait = _timing.SshWatchdogRecoveryPollSeconds > 0 ? _timing.SshFinalizeWatchdogSeconds + 25.0 : 0;
        var deadline = DateTimeOffset.UtcNow.AddSeconds(maxRecoveryWait);
        var oldPortRecovered = false;
        while (true)
        {
            SSHCommandResult? recovered = null;
            try { recovered = await Run(oldCredentials, "echo DZ_OK", ct, timeout: 6).ConfigureAwait(false); }
            catch (SSHException) { }
            if (recovered?.ExitCode == 0 && recovered.Stdout.Contains("DZ_OK", StringComparison.Ordinal))
            {
                oldPortRecovered = true;
                break;
            }
            if (DateTimeOffset.UtcNow >= deadline) break;
            await Delay(_timing.SshWatchdogRecoveryPollSeconds, ct).ConfigureAwait(false);
        }

        if (!oldPortRecovered)
            throw new DeploymentException(new UserFacingError(UserFacingErrorCode.SSHPortReconnectFailed, Port: targetPort));

        SSHCommandResult? rollback = null;
        try
        {
            rollback = await Run(oldCredentials, HardeningScripts.BuildSSHPortRollbackScript(oldPort, targetPort), ct,
                onLine: line => callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line))).ConfigureAwait(false);
        }
        catch (SSHException) { }
        if (rollback is not null && ParseSSHRollbackFailed(rollback.Stderr) is { } rollbackFailure)
            throw SSHRollback(rollbackFailure.Reason, rollbackFailure.SnapshotPath, rollback.Stderr);
        if (rollback is { ExitCode: 0 } &&
            (rollback.Stdout.Contains("DZ_SSH_PORT_ROLLED_BACK=", StringComparison.Ordinal) ||
             rollback.Stdout.Contains("DZ_SSH_ALREADY_ROLLED_BACK=", StringComparison.Ordinal)))
            throw new DeploymentException(new UserFacingError(UserFacingErrorCode.SSHPortBlockedRolledBack, Port: targetPort, OldPort: oldPort));
        var rollbackDetail = rollback?.Stderr.Trim();
        throw SSHRollback(string.IsNullOrWhiteSpace(rollbackDetail) ? "rollback command did not confirm recovery" : rollbackDetail,
            "/root/deployzap/ssh-migration", rollback?.Stderr ?? confirmFailureDetail);
    }

    private async Task<StageHandoff> RunHardening(DeployConfig config, int initialPort, int targetPort, StageHandoff handoff,
        DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var credentials = handoff.ActiveCredentials ?? throw Error(UserFacingErrorCode.InvalidConfiguration);
        var initialPinned = await _ssh.HasPinnedHostKeyAsync(credentials.Host, credentials.Port, ct).ConfigureAwait(false);
        var targetPinned = targetPort != credentials.Port
            ? await _ssh.HasPinnedHostKeyAsync(credentials.Host, targetPort, ct).ConfigureAwait(false) : initialPinned;
        if (!initialPinned && !targetPinned)
        {
            try { await _ssh.InspectServerAsync(credentials, true, ct).ConfigureAwait(false); }
            catch (SSHException error)
            {
                var transport = error.Error.Code is UserFacingErrorCode.ConnectionRefused or UserFacingErrorCode.ConnectionTimeout or
                    UserFacingErrorCode.NetworkUnreachable or UserFacingErrorCode.ConnectionReset;
                if (!(transport && config.ChangeSSHPort && targetPort != credentials.Port)) throw;
            }
        }

        var passwordAlreadyDone = !config.ChangeRootPassword;
        var portAlreadyMoved = config.ChangeSSHPort && credentials.Port == targetPort && targetPort != initialPort;
        var desiredPassword = config.ActivePasswordAfterHardening;
        if (config.ChangeRootPassword || config.ChangeSSHPort)
        {
            var finalCandidate = new SSHCredentials(credentials.Host, targetPort, credentials.Username, desiredPassword);
            var isPortMigration = config.ChangeSSHPort && targetPort != initialPort;
            if (finalCandidate != credentials || isPortMigration)
            {
                var nowTargetPinned = await _ssh.HasPinnedHostKeyAsync(credentials.Host, targetPort, ct).ConfigureAwait(false);
                if (targetPort != credentials.Port && !nowTargetPinned)
                {
                    if (await _ssh.HasPinnedHostKeyAsync(credentials.Host, credentials.Port, ct).ConfigureAwait(false))
                        await _ssh.MigrateHostKeyAsync(credentials.Host, credentials.Port, targetPort, ct).ConfigureAwait(false);
                    else
                    {
                        try { await _ssh.InspectServerAsync(finalCandidate, true, ct).ConfigureAwait(false); }
                        catch (SSHException error) when (error.Error.Code == UserFacingErrorCode.AuthenticationFailed) { }
                    }
                }
                var probeCommand = isPortMigration ? HardeningScripts.BuildSSHPortDualListenProbeScript(initialPort, targetPort) : "echo DZ_OK";
                SSHCommandResult? probe = null;
                try { probe = await Run(finalCandidate, probeCommand, ct, timeout: 5).ConfigureAwait(false); }
                catch (SSHException) { }
                if (probe is not null)
                {
                    if (isPortMigration)
                    {
                        var decision = EvaluateSSHMigrationProbeResult(probe, credentials.Port != targetPort);
                        if (!decision.Unreachable)
                        {
                            if (!decision.Completed)
                            {
                                var oldPortCredentials = new SSHCredentials(finalCandidate.Host, initialPort, finalCandidate.Username, finalCandidate.Password);
                                await FinalizeAndConfirmSSHPort(oldPortCredentials, finalCandidate, initialPort, targetPort, decision.SkipFinalize, callbacks, ct).ConfigureAwait(false);
                            }
                            handoff = handoff with { ActiveCredentials = finalCandidate };
                            callbacks.OnHardeningProgress?.Invoke(config.ChangeRootPassword, true);
                            callbacks.OnLog(LogLevel.Success, LogMessage.Create(decision.Completed
                                ? LogMessageKind.TargetSSHAlreadyActive : LogMessageKind.ReconnectedSSHPort, targetPort.ToString()));
                            return handoff;
                        }
                    }
                    else if (probe.ExitCode == 0 && probe.Stdout.Contains("DZ_OK", StringComparison.Ordinal))
                    {
                        handoff = handoff with { ActiveCredentials = finalCandidate };
                        callbacks.OnHardeningProgress?.Invoke(config.ChangeRootPassword, config.ChangeSSHPort);
                        callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.TargetSSHAlreadyActive, targetPort.ToString()));
                        return handoff;
                    }
                }

                if (isPortMigration && config.ChangeRootPassword && credentials.Password != desiredPassword && credentials.Password.Length > 0)
                {
                    var alternate = new SSHCredentials(credentials.Host, targetPort, credentials.Username, credentials.Password);
                    SSHCommandResult? alternateProbe = null;
                    try { alternateProbe = await Run(alternate, probeCommand, ct, timeout: 5).ConfigureAwait(false); }
                    catch (SSHException) { }
                    if (alternateProbe is not null)
                    {
                        var decision = EvaluateSSHMigrationProbeResult(alternateProbe, credentials.Port != targetPort);
                        if (!decision.Unreachable)
                        {
                            if (!decision.Completed)
                            {
                                var oldPortCredentials = new SSHCredentials(alternate.Host, initialPort, alternate.Username, alternate.Password);
                                await FinalizeAndConfirmSSHPort(oldPortCredentials, alternate, initialPort, targetPort, decision.SkipFinalize, callbacks, ct).ConfigureAwait(false);
                            }
                            credentials = alternate;
                            handoff = handoff with { ActiveCredentials = alternate };
                            portAlreadyMoved = true;
                            callbacks.OnHardeningProgress?.Invoke(false, true);
                            callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.TargetSSHAlreadyActive, targetPort.ToString()));
                        }
                    }
                }
            }
        }

        if (config.ChangeRootPassword && config.NewRootPassword != config.CurrentPassword)
        {
            var middle = new SSHCredentials(credentials.Host, initialPort, credentials.Username, config.NewRootPassword);
            SSHCommandResult? probe = null;
            try { probe = await Run(middle, "echo DZ_OK", ct, timeout: 5).ConfigureAwait(false); }
            catch (SSHException) { }
            if (probe?.ExitCode == 0 && probe.Stdout.Contains("DZ_OK", StringComparison.Ordinal))
            {
                credentials = middle;
                handoff = handoff with { ActiveCredentials = middle };
                passwordAlreadyDone = true;
                callbacks.OnHardeningProgress?.Invoke(true, false);
                callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.PasswordAlreadyUpdatedResumingPort, initialPort.ToString()));
            }
        }

        if (config.ChangeRootPassword && !passwordAlreadyDone)
        {
            callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.UpdatingRootPassword, credentials.Username));
            var payload = System.Text.Encoding.UTF8.GetBytes($"{credentials.Username}:{config.NewRootPassword}\n");
            var result = await Run(credentials, "chpasswd", ct, payload).ConfigureAwait(false);
            if (result.ExitCode != 0) throw SSHFailure(result, credentials);
            credentials = new SSHCredentials(credentials.Host, credentials.Port, credentials.Username, config.NewRootPassword);
            handoff = handoff with { ActiveCredentials = credentials };
            passwordAlreadyDone = true;
            callbacks.OnHardeningProgress?.Invoke(true, portAlreadyMoved);
            callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.RootPasswordUpdated));
        }

        if (config.ChangeSSHPort && targetPort != credentials.Port)
        {
            var oldCredentials = credentials;
            var oldPort = credentials.Port;
            callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.ConfiguringSSHPort, targetPort.ToString()));
            var dual = await Run(oldCredentials, HardeningScripts.BuildSSHPortDualListenScript(oldPort, targetPort), ct,
                onLine: line => callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line))).ConfigureAwait(false);
            if (dual.ExitCode != 0)
            {
                if (dual.Stderr.Contains("DZ_SSH_PORT_IN_USE=", StringComparison.Ordinal))
                    throw Error(UserFacingErrorCode.SSHPortInUse, number: targetPort);
                var conflict = ExtractUFWConflictRule(dual.Stderr, dual.Stdout);
                if (conflict.HasValue) throw Error(UserFacingErrorCode.UfwRuleConflict, number: conflict.Value.RuleNumber, detail: conflict.Value.PortSpec);
                if (dual.Stderr.Contains("DZ_UFW_PROFILE_READ_FAILED=", StringComparison.Ordinal) ||
                    dual.Stderr.Contains("DZ_UFW_STATUS_READ_FAILED=", StringComparison.Ordinal)) throw Error(UserFacingErrorCode.UfwVerificationFailed);
                var dualRollback = ParseSSHRollbackFailed(dual.Stderr);
                if (dualRollback is { } dualFailure) throw SSHRollback(dualFailure.Reason, dualFailure.SnapshotPath, dual.Stderr);
                if (!dual.Stderr.Contains("DZ_SSH_DUAL_ROLLED_BACK=", StringComparison.Ordinal) &&
                    !dual.Stderr.Contains("DZ_SSH_PRECHECK_ABORTED=", StringComparison.Ordinal) &&
                    !dual.Stderr.Contains("DZ_SSH_ROLLBACK_FAILED=", StringComparison.Ordinal))
                {
                    callbacks.OnLog(LogLevel.Warning, LogMessage.Create(LogMessageKind.RollingBackSSHPort, oldPort.ToString(), targetPort.ToString()));
                    SSHCommandResult? rollback = null;
                    try
                    {
                        rollback = await Run(oldCredentials, HardeningScripts.BuildSSHPortRollbackScript(oldPort, targetPort), ct,
                            onLine: line => callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line))).ConfigureAwait(false);
                    }
                    catch (SSHException) { }
                    if (rollback is not null && ParseSSHRollbackFailed(rollback.Stderr) is { } rollbackFailure)
                        throw SSHRollback(rollbackFailure.Reason, rollbackFailure.SnapshotPath, rollback.Stderr);
                }
                throw SSHFailure(dual, oldCredentials, true);
            }

            await _ssh.MigrateHostKeyAsync(oldCredentials.Host, oldPort, targetPort, ct).ConfigureAwait(false);
            var newCredentials = new SSHCredentials(oldCredentials.Host, targetPort, oldCredentials.Username, oldCredentials.Password);
            callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.VerifyingSSHReconnect, targetPort.ToString()));
            await Delay(_timing.SSHPortVerifyDelaySeconds, ct).ConfigureAwait(false);
            SSHCommandResult? verify = null;
            try { verify = await Run(newCredentials, "echo DZ_RECONNECTED", ct, timeout: 12).ConfigureAwait(false); }
            catch (SSHException) { }
            if (verify?.ExitCode != 0 || !verify.Stdout.Contains("DZ_RECONNECTED", StringComparison.Ordinal))
            {
                callbacks.OnLog(LogLevel.Warning, LogMessage.Create(LogMessageKind.RollingBackSSHPort, oldPort.ToString(), targetPort.ToString()));
                SSHCommandResult? rollback = null;
                try
                {
                    rollback = await Run(oldCredentials, HardeningScripts.BuildSSHPortRollbackScript(oldPort, targetPort), ct,
                        onLine: line => callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line))).ConfigureAwait(false);
                }
                catch (SSHException) { }
                if (rollback is not null && ParseSSHRollbackFailed(rollback.Stderr) is { } reconnectRollback)
                    throw SSHRollback(reconnectRollback.Reason, reconnectRollback.SnapshotPath, rollback.Stderr);
                if (rollback?.ExitCode == 0)
                    throw new DeploymentException(new UserFacingError(UserFacingErrorCode.SSHPortBlockedRolledBack, Port: targetPort, OldPort: oldPort));
                throw new DeploymentException(new UserFacingError(UserFacingErrorCode.SSHPortReconnectFailed, Port: targetPort));
            }

            await FinalizeAndConfirmSSHPort(oldCredentials, newCredentials, oldPort, targetPort, false, callbacks, ct).ConfigureAwait(false);
            handoff = handoff with { ActiveCredentials = newCredentials };
            callbacks.OnHardeningProgress?.Invoke(passwordAlreadyDone, true);
            callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.ReconnectedSSHPort, targetPort.ToString()));
        }
        else
        {
            callbacks.OnHardeningProgress?.Invoke(passwordAlreadyDone, portAlreadyMoved);
            callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.SSHPortUnchanged, credentials.Port.ToString()));
        }
        return handoff;
    }

    private async Task RunBaseStep1AndReboot(DeployConfig config, int activePort, StageHandoff handoff,
        DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var credentials = handoff.ActiveCredentials ?? throw Error(UserFacingErrorCode.InvalidConfiguration);
        var setup = await ReadSetupState(credentials, ct).ConfigureAwait(false);
        if (!setup.Present)
        {
            var completed = await ProbeCompletedInstallation(credentials, ct).ConfigureAwait(false);
            if (completed == HardeningScripts.CompletedInstallProbeResult.Complete)
            {
                callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.SkippingReboot1, "99"));
                return;
            }
            if (completed == HardeningScripts.CompletedInstallProbeResult.Inconsistent) throw Error(UserFacingErrorCode.IncompleteInstallStateDetected);
        }
        else if (setup.State >= 2)
        {
            var marker = await ReadPendingRebootBootID(credentials, 1, ct, "/root/awg/.boot_id_before_step2").ConfigureAwait(false);
            if (marker.Present)
            {
                var savedCurrent = await ReadBootID(credentials, ct).ConfigureAwait(false);
                if (savedCurrent == marker.BootId) throw Error(UserFacingErrorCode.RebootRequiredBeforeResume, number: 1);
                callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.SkippingReboot1, setup.State.ToString()));
                return;
            }
            if (setup.State >= 3)
            {
                callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.SkippingReboot1, setup.State.ToString()));
                return;
            }
            var current = await ReadBootID(credentials, ct).ConfigureAwait(false);
            await SavePendingRebootBootID(credentials, 1, current, ct).ConfigureAwait(false);
            throw Error(UserFacingErrorCode.RebootVerificationRequired, number: 1);
        }

        callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.DownloadingInstaller));
        var download = await Run(credentials, HardeningScripts.BuildInstallerDownloadAndHashScript(_installerURL, _installerMinisigURL), ct,
            onLine: line => { if (line.StartsWith("SCRIPT_VERSION=", StringComparison.Ordinal)) callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line)); }).ConfigureAwait(false);
        if (download.ExitCode != 0) throw SSHFailure(download, credentials);
        var parsed = HardeningScripts.ParseInstallerHashAndMinisig(download.Stdout);
        if (parsed is null)
        {
            await TryRun(credentials, "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig", ct).ConfigureAwait(false);
            throw Error(UserFacingErrorCode.InstallerSignatureInvalid);
        }
        var verification = MinisignVerifier.VerifyPrehashed(parsed.Value.Blake2b512Hex, parsed.Value.MinisigText,
            requiredTrustedCommentSubstrings: ["amneziawg-installer ", " install_amneziawg.sh"]);
        if (!verification.IsValid)
        {
            await TryRun(credentials, "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig", ct).ConfigureAwait(false);
            throw Error(UserFacingErrorCode.InstallerSignatureInvalid, detail: verification.Reason);
        }
        var scriptVersion = HardeningScripts.ParseInstallerScriptVersion(download.Stdout);
        callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.InstallerSignatureVerified,
            verification.TrustedComment ?? string.Empty, scriptVersion ?? string.Empty, parsed.Value.Blake2b512Hex));
        var installerVersion = HardeningScripts.ParseInstallerTrustedCommentVersion(verification.TrustedComment);
        if (!HardeningScripts.IsInstallerVersionAtLeast(installerVersion, (6, 3, 11)))
        {
            await TryRun(credentials, "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig", ct).ConfigureAwait(false);
            var reported = installerVersion is { } found ? $"{found.Major}.{found.Minor}.{found.Patch}" : scriptVersion;
            throw Error(UserFacingErrorCode.InstallerUnsupportedVersion, detail: reported);
        }
        var promote = await Run(credentials, "set -euo pipefail; mv /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh; chmod +x /root/deployzap/install_amneziawg.sh", ct).ConfigureAwait(false);
        if (promote.ExitCode != 0) throw SSHFailure(promote, credentials);

        callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.PreparingAptSources));
        await RunAptPrepare(credentials, false, callbacks, ct, upgradeAptSafely: true, requireReadyMarker: false).ConfigureAwait(false);
        callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.AptSourcesUpdated));
        var bootBefore = await ReadBootID(credentials, ct).ConfigureAwait(false);
        await SavePendingRebootBootID(credentials, 1, bootBefore, ct).ConfigureAwait(false);
        var arguments = string.Join(' ', config.BuildInstallerArguments(activePort).Select(HardeningScripts.ShellQuote));
        callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.RunningInstallerStep1, arguments));
        await RunInstallerPassWithRebootAndAptRetry($"bash /root/deployzap/install_amneziawg.sh {arguments}",
            credentials, PipelineStageId.BaseStep1Reboot1, 1, 2, bootBefore, callbacks, ct).ConfigureAwait(false);
    }

    private async Task RunBaseStep2AndReboot(DeployConfig config, int activePort, StageHandoff handoff,
        DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var credentials = handoff.ActiveCredentials ?? throw Error(UserFacingErrorCode.InvalidConfiguration);
        var setup = await ReadSetupState(credentials, ct).ConfigureAwait(false);
        if (!setup.Present)
        {
            var completed = await ProbeCompletedInstallation(credentials, ct).ConfigureAwait(false);
            if (completed == HardeningScripts.CompletedInstallProbeResult.Complete)
            {
                callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.SkippingReboot2, "99"));
                return;
            }
            if (completed == HardeningScripts.CompletedInstallProbeResult.Inconsistent) throw Error(UserFacingErrorCode.IncompleteInstallStateDetected);
        }
        else if (setup.State >= 3)
        {
            var marker = await ReadPendingRebootBootID(credentials, 2, ct).ConfigureAwait(false);
            if (marker.Present)
            {
                var savedCurrent = await ReadBootID(credentials, ct).ConfigureAwait(false);
                if (savedCurrent == marker.BootId) throw Error(UserFacingErrorCode.RebootRequiredBeforeResume, number: 2);
                callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.SkippingReboot2, setup.State.ToString()));
                return;
            }
            var current = await ReadBootID(credentials, ct).ConfigureAwait(false);
            await SavePendingRebootBootID(credentials, 2, current, ct).ConfigureAwait(false);
            throw Error(UserFacingErrorCode.RebootVerificationRequired, number: 2);
        }

        await RunAptPrepare(credentials, false, callbacks, ct, repairDpkgState: true).ConfigureAwait(false);
        var bootBefore = await ReadBootID(credentials, ct).ConfigureAwait(false);
        await SavePendingRebootBootID(credentials, 2, bootBefore, ct).ConfigureAwait(false);
        var command = InstallerCommand(activePort);
        callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.ResumingInstallerStep2));
        await RunInstallerPassWithRebootAndAptRetry(command, credentials, PipelineStageId.BaseStep2Reboot2,
            2, 3, bootBefore, callbacks, ct).ConfigureAwait(false);
    }

    private static string InstallerCommand(int activePort) =>
        "[ -x /root/deployzap/install_amneziawg.sh ] || { echo 'DZ_INSTALLER_MISSING=1' >&2; exit 127; }; grep -q -- '--no-reboot' /root/deployzap/install_amneziawg.sh || { echo 'DZ_INSTALLER_LEGACY_NO_REBOOT=1' >&2; exit 64; }; bash /root/deployzap/install_amneziawg.sh --yes --no-reboot --no-color --ssh-port=" + activePort;

    private async Task RunInstallerPassWithRebootAndAptRetry(string command, SSHCredentials credentials,
        PipelineStageId stage, int rebootNumber, int expectedSetupState, string bootBefore,
        DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var result = await RunInstallerCommandWithAptRetry(command, credentials, true, rebootNumber == 2, callbacks, ct).ConfigureAwait(false);
        if (result.ExitCode == 75)
        {
            callbacks.OnLog(LogLevel.Info, LogMessage.Create(rebootNumber == 1
                ? LogMessageKind.Step1FinishedWaitingReboot1 : LogMessageKind.Step2FinishedWaitingReboot2, result.ExitCode.ToString()));
            await TriggerControlledReboot(credentials, callbacks, ct).ConfigureAwait(false);
            await WaitForReboot(credentials, stage, rebootNumber, bootBefore, expectedSetupState, callbacks, ct).ConfigureAwait(false);
            return;
        }
        if (result.ExitCode != 0) throw Error(UserFacingErrorCode.RemoteCommandFailed, exitCode: result.ExitCode);
        var setup = await ReadSetupState(credentials, ct).ConfigureAwait(false);
        if (!setup.Present)
        {
            var completed = await ProbeCompletedInstallation(credentials, ct).ConfigureAwait(false);
            if (completed == HardeningScripts.CompletedInstallProbeResult.Complete)
            {
                callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.BaseInstallerCompleted));
                return;
            }
            throw Error(UserFacingErrorCode.IncompleteInstallStateDetected);
        }
        throw Error(UserFacingErrorCode.RebootStateMismatch, number: rebootNumber, expected: expectedSetupState, actual: setup.State);
    }

    private async Task<SSHCommandResult> RunInstallerCommandWithAptRetry(string command, SSHCredentials credentials,
        bool acceptExit75, bool prewarmAmneziaPackages, DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var maxRetries = Math.Max(0, _timing.MaxAptRetries);
        for (var attempt = 0; attempt <= maxRetries; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            var result = await Run(credentials, command, ct,
                onLine: line => callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line))).ConfigureAwait(false);
            if (result.ExitCode == 0 || (acceptExit75 && result.ExitCode == 75)) return result;
            var combined = result.Stdout + "\n" + result.Stderr;
            if (combined.Contains("DZ_INSTALLER_MISSING=1", StringComparison.Ordinal))
                throw Error(UserFacingErrorCode.IncompleteManualInstallationRequiresCleanup);
            if (combined.Contains("DZ_INSTALLER_LEGACY_NO_REBOOT=1", StringComparison.Ordinal))
                throw Error(UserFacingErrorCode.InstallerUnsupportedVersion);
            if (result.ExitCode == 2) throw Error(UserFacingErrorCode.RemoteCommandFailed, exitCode: 2);
            if (!acceptExit75 && result.ExitCode == 75) throw Error(UserFacingErrorCode.IncompleteInstallStateDetected);
            if (result.ExitCode == 255) throw SSHFailure(result, credentials, true);
            if (attempt < maxRetries && HardeningScripts.IsTransientAptRepositoryError(combined))
            {
                var retry = attempt + 1;
                var wait = Math.Max(0, (int)Math.Round(retry * _timing.AptRetryBaseSeconds));
                callbacks.OnLog(LogLevel.Warning, LogMessage.Create(LogMessageKind.RetryingTransientAptError,
                    retry.ToString(), maxRetries.ToString(), wait.ToString()));
                await Delay(wait, ct).ConfigureAwait(false);
                await RunAptPrepare(credentials, true, callbacks, ct, prewarmAmneziaPackages: prewarmAmneziaPackages).ConfigureAwait(false);
                continue;
            }
            throw SSHFailure(result, credentials, true);
        }
        throw Error(UserFacingErrorCode.RemoteCommandFailed, exitCode: 1);
    }

    private async Task TriggerControlledReboot(SSHCredentials credentials, DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var result = await Run(credentials, HardeningScripts.BuildControlledRebootScript(), ct,
            onLine: line => { if (line != "DZ_REBOOT_TRIGGERED=1") callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line)); }).ConfigureAwait(false);
        if (result.ExitCode == 0 && result.Stdout.Contains("DZ_REBOOT_TRIGGERED=1", StringComparison.Ordinal)) return;
        var classified = UserFacingError.ClassifySSHStderr(result.Stderr, result.ExitCode, credentials.Host, credentials.Port);
        if (classified.Code is UserFacingErrorCode.AuthenticationFailed or UserFacingErrorCode.HostKeyMismatch or UserFacingErrorCode.HostNotFound)
            throw new SSHException(classified, result.Stderr);
        if (result.ExitCode is 255 or 129 or 137 or 143) return;
        var stderr = result.Stderr.ToLowerInvariant();
        if (stderr.Contains("closed by remote host") || stderr.Contains("connection closed") || stderr.Contains("connection reset"))
            return;
        var reported = result.ExitCode == 0 ? 1 : result.ExitCode;
        throw new SSHException(UserFacingError.ClassifySSHStderr(result.Stderr, reported, credentials.Host, credentials.Port, result.Stdout), result.Stderr);
    }

    private async Task RunBaseFinalize(DeployConfig config, int activePort, StageHandoff handoff,
        DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var credentials = handoff.ActiveCredentials ?? throw Error(UserFacingErrorCode.InvalidConfiguration);
        var setup = await ReadSetupState(credentials, ct).ConfigureAwait(false);
        if (!setup.Present)
        {
            var completed = await ProbeCompletedInstallation(credentials, ct).ConfigureAwait(false);
            if (completed == HardeningScripts.CompletedInstallProbeResult.Complete)
            {
                await FinalizeBaseArtifacts(config, credentials, callbacks, ct).ConfigureAwait(false);
                callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.BaseInstallerCompleted));
                return;
            }
            if (completed == HardeningScripts.CompletedInstallProbeResult.Inconsistent) throw Error(UserFacingErrorCode.IncompleteInstallStateDetected);
        }
        else if (setup.State >= 3)
        {
            var marker = await ReadPendingRebootBootID(credentials, 2, ct).ConfigureAwait(false);
            var current = await ReadBootID(credentials, ct).ConfigureAwait(false);
            if (marker.Present)
            {
                if (current == marker.BootId) throw Error(UserFacingErrorCode.RebootRequiredBeforeResume, number: 2);
            }
            else
            {
                await SavePendingRebootBootID(credentials, 2, current, ct).ConfigureAwait(false);
                throw Error(UserFacingErrorCode.RebootVerificationRequired, number: 2);
            }
        }

        await RunAptPrepare(credentials, false, callbacks, ct).ConfigureAwait(false);
        callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.FinalizingBaseInstaller));
        await RunInstallerCommandWithAptRetry(InstallerCommand(activePort), credentials, false, false, callbacks, ct).ConfigureAwait(false);
        await FinalizeBaseArtifacts(config, credentials, callbacks, ct).ConfigureAwait(false);
        callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.BaseInstallerCompleted));
    }

    private async Task FinalizeBaseArtifacts(DeployConfig config, SSHCredentials credentials,
        DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var dns = config.ClientDNS.Trim();
        string? dnsCommand = null;
        if (dns.Length > 0)
        {
            dnsCommand = HardeningScripts.BuildUpdateClientDNSScript(dns);
            if (string.IsNullOrEmpty(dnsCommand)) throw Error(UserFacingErrorCode.InvalidConfiguration);
        }
        var result = await RunWithRateLimitRetry(credentials, HardeningScripts.BuildFinalizeBaseArtifactsScript(dnsCommand), callbacks, ct).ConfigureAwait(false);
        if (result.Stdout.Contains("DZ_FINALIZE_STATE_PRESENT=", StringComparison.Ordinal) ||
            result.Stdout.Contains("DZ_FINALIZE_INCOMPLETE=1", StringComparison.Ordinal))
            throw Error(UserFacingErrorCode.IncompleteInstallStateDetected);
        if (result.ExitCode != 0)
        {
            if (result.ExitCode == 255) throw SSHFailure(result, credentials);
            if (dns.Length > 0) throw Error(UserFacingErrorCode.DnsUpdateFailed);
            throw SSHFailure(result, credentials, true);
        }
        if (dns.Length > 0 && !result.Stdout.Contains("DZ_DNS_UPDATED=1", StringComparison.Ordinal)) throw Error(UserFacingErrorCode.DnsUpdateFailed);
    }

    private async Task RunAptPrepare(SSHCredentials credentials, bool refreshLists, DeploymentCallbacks callbacks,
        CancellationToken ct, bool repairDpkgState = false, bool prewarmAmneziaPackages = false,
        bool upgradeAptSafely = false, bool requireReadyMarker = true)
    {
        var result = await Run(credentials, HardeningScripts.BuildAptPrepareScript(
            refreshLists, repairDpkgState, prewarmAmneziaPackages, upgradeAptSafely), ct,
            onLine: line => { if (line != "DZ_APT_READY=1") callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line)); }).ConfigureAwait(false);
        if (result.ExitCode != 0 || (requireReadyMarker && !result.Stdout.Contains("DZ_APT_READY=1", StringComparison.Ordinal)))
            throw SSHFailure(result, credentials, true);
    }

    private async Task TryRun(SSHCredentials credentials, string command, CancellationToken ct)
    {
        try { await Run(credentials, command, ct).ConfigureAwait(false); }
        catch (SSHException) { }
    }

    private async Task<StageHandoff> RunPostHardening(DeployConfig config, int activePort, int? previousSSHPort, StageHandoff handoff,
        DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var credentials = handoff.ActiveCredentials ?? throw Error(UserFacingErrorCode.InvalidConfiguration);
        string[] probePrefixes = ["DZ_AWG_ADDR=", "DZ_AWG_PORT=", "DZ_AWG_PROTO=", "DZ_CUR_SSH_CLIENT=",
            "DZ_UFW_ACTIVE=", "DZ_UFW_PORT22_PRESENT=", "DZ_F2B_ACTIVE="];
        callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.RemovingBundledProfiles));
        var command = HardeningScripts.BuildRemoveBundledProfilesScript() + "\n" + HardeningScripts.BuildLiveServerProbeScript(activePort);
        var probe = await RunWithRateLimitRetry(credentials, command, callbacks, ct,
            line => { if (!probePrefixes.Any(line.StartsWith)) callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line)); }).ConfigureAwait(false);
        if (probe.ExitCode == 255) throw SSHFailure(probe, credentials);
        if (probe.ExitCode != 0 || !probe.Stdout.Contains("DZ_BUNDLED_REMOVED=1", StringComparison.Ordinal))
            throw Error(UserFacingErrorCode.BundledProfilesRemovalFailed);
        callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.BundledProfilesCleaned, probe.ExitCode.ToString()));
        handoff = ParseLiveServerProbeOutput(probe.Stdout, activePort, handoff);
        callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.LiveAWGConfig,
            handoff.DetectedAWGProtocol, handoff.DetectedAWGPort.ToString(), handoff.DetectedAWGSubnetCIDR));

        callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.AuditingUFWRules));
        var ufw = HardeningScripts.BuildUFWCleanupScript(activePort, handoff.DetectedAWGPort, previousSSHPort);
        var jail = HardeningScripts.BuildFail2banJailLocal(activePort, handoff.DetectedAWGSubnetCIDR, handoff.CapturedClientIPv4,
            config.Fail2banBanTime, config.Fail2banFindTime, config.Fail2banMaxRetry, config.Fail2banExtraIgnoreIPs);
        var combined = ufw + "\n" + HardeningScripts.BuildFail2banApplyScript(jail);
        var ufwDone = 0;
        void OnLine(string line)
        {
            callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line));
            if (line.Trim() == "DZ_UFW_CLEANED=1" && Interlocked.Exchange(ref ufwDone, 1) == 0)
            {
                callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.UFWRulesVerified));
                callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.ConfiguringFail2ban,
                    config.Fail2banBanTime, config.Fail2banMaxRetry.ToString(), config.Fail2banFindTime));
            }
        }
        var hardened = await RunWithRateLimitRetry(credentials, combined, callbacks, ct, OnLine).ConfigureAwait(false);
        if (!hardened.Stdout.Contains("DZ_UFW_CLEANED=1", StringComparison.Ordinal))
        {
            var conflict = ExtractUFWConflictRule(hardened.Stderr, hardened.Stdout);
            if (conflict.HasValue) throw Error(UserFacingErrorCode.UfwRuleConflict, number: conflict.Value.RuleNumber, detail: conflict.Value.PortSpec);
            throw Error(UserFacingErrorCode.UfwVerificationFailed);
        }
        if (Interlocked.Exchange(ref ufwDone, 1) == 0)
        {
            callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.UFWRulesVerified));
            callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.ConfiguringFail2ban,
                config.Fail2banBanTime, config.Fail2banMaxRetry.ToString(), config.Fail2banFindTime));
        }
        var port22Removed = activePort != 22 && hardened.Stdout.Contains("DZ_UFW_PORT22_REMOVED=1", StringComparison.Ordinal);
        if (hardened.ExitCode != 0) throw SSHFailure(hardened, credentials);
        if (!hardened.Stdout.Contains("DZ_F2B_ACTIVE=1", StringComparison.Ordinal)) throw Error(UserFacingErrorCode.Fail2banVerificationFailed);
        handoff = handoff with { UfwCleanedPort22 = port22Removed, Fail2banActive = true, HasProbedLiveState = true };
        callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.Fail2banActive,
            HardeningScripts.FormatFail2banExclusions(handoff.DetectedAWGSubnetCIDR, handoff.CapturedClientIPv4, config.Fail2banExtraIgnoreIPs)));
        return handoff;
    }

    private async Task<DeploymentResult> RunClientsAndExport(DeployConfig config, AppLanguage language, int activePort,
        StageHandoff handoff, DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var credentials = handoff.ActiveCredentials ?? throw Error(UserFacingErrorCode.InvalidConfiguration);
        if (!handoff.HasProbedLiveState) handoff = await ProbeLiveServerState(credentials, activePort, handoff, callbacks, ct).ConfigureAwait(false);
        var names = config.Clients.Select(client => ClientDevice.SanitizeName(client.Name)).ToArray();
        callbacks.OnLog(LogLevel.Command, LogMessage.Create(LogMessageKind.CreatingClients, string.Join(", ", names)));
        var filter = new BundleLogFilter();
        var initial = await Run(credentials, HardeningScripts.BuildAddAndFetchClientsScript(names, config.DisablePSK), ct,
            onLine: line => { if (filter.ShouldEmit(line)) callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line)); }).ConfigureAwait(false);
        var combined = initial.Stdout + "\n" + initial.Stderr;
        var unapplied = initial.Stdout.Contains("\"applied\":false", StringComparison.Ordinal) ||
            initial.Stdout.Contains("\"applied\": false", StringComparison.Ordinal);
        var reportsExists = combined.Contains("\"status\":\"exists\"", StringComparison.Ordinal) ||
            combined.Contains("\"status\": \"exists\"", StringComparison.Ordinal);
        List<DownloadedClientFiles> downloaded;
        if (initial.ExitCode == 0 && !unapplied)
        {
            var parsed = HardeningScripts.ParseClientBundleOutput(initial.Stdout);
            downloaded = [];
            foreach (var device in config.Clients)
            {
                callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.DownloadingClientConfigs, device.Name));
                var item = MakeDownloaded(device, parsed.GetValueOrDefault(ClientDevice.SanitizeName(device.Name)));
                item.Validate(config.SaveConfFiles, config.SaveQRAndVpnURI, true);
                downloaded.Add(item);
            }
        }
        else if (unapplied || (initial.ExitCode != 0 && initial.ExitCode != 255 && reportsExists))
            downloaded = await VerifyAndAddMissingClients(config, credentials, names, callbacks, ct).ConfigureAwait(false);
        else
        {
            var initialClassified = UserFacingError.ClassifySSHStderr(initial.Stderr, initial.ExitCode, credentials.Host, credentials.Port);
            if (initial.ExitCode != 255 || initialClassified.Code is UserFacingErrorCode.AuthenticationFailed or
                UserFacingErrorCode.HostKeyMismatch or UserFacingErrorCode.HostNotFound)
                throw new SSHException(initialClassified, initial.Stderr);
            SSHException lastRecovery = new(initialClassified, initial.Stderr);
            List<DownloadedClientFiles>? recovered = null;
            for (var attempt = 1; attempt <= 2; attempt++)
            {
                ct.ThrowIfCancellationRequested();
                var wait = attempt * _timing.RateLimitRetryBaseSeconds;
                callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.RetryingSSHRateLimit,
                    attempt.ToString(), "2", Math.Max(0, (int)Math.Round(wait)).ToString()));
                await Delay(wait, ct).ConfigureAwait(false);
                try
                {
                    recovered = await VerifyAndAddMissingClients(config, credentials, names, callbacks, ct).ConfigureAwait(false);
                    break;
                }
                catch (SSHException error) when (error.Error.Code is not UserFacingErrorCode.AuthenticationFailed and not
                    UserFacingErrorCode.HostKeyMismatch and not UserFacingErrorCode.HostNotFound and not
                    UserFacingErrorCode.RemoteCommandFailed)
                {
                    lastRecovery = error;
                    if (attempt == 2) throw;
                }
            }
            downloaded = recovered ?? throw lastRecovery;
        }

        callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.SavingFilesLocally, LocalExporter.ResolveExportDirectory(config)));
        var result = LocalExporter.ExportAll(config, language, activePort, handoff.DetectedAWGProtocol, handoff.DetectedAWGPort,
            handoff.DetectedAWGSubnetCIDR, handoff.CapturedClientIPv4, handoff.UfwCleanedPort22, handoff.Fail2banActive, downloaded);
        callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.AllFilesSavedLocally));
        return result;
    }

    private async Task<List<DownloadedClientFiles>> VerifyAndAddMissingClients(DeployConfig config, SSHCredentials credentials,
        string[] names, DeploymentCallbacks callbacks, CancellationToken ct)
    {
        var verifyFilter = new BundleLogFilter();
        var verify = await RunWithRateLimitRetry(credentials, HardeningScripts.BuildVerifyAndFetchClientsScript(names), callbacks, ct,
            line => { if (verifyFilter.ShouldEmit(line)) callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line)); }).ConfigureAwait(false);
        if (verify.ExitCode != 0)
            throw new SSHException(UserFacingError.ClassifySSHStderr(verify.Stderr, verify.ExitCode, credentials.Host, credentials.Port), verify.Stderr);
        var statuses = HardeningScripts.ParseClientStatusOutput(verify.Stdout);
        var files = HardeningScripts.ParseClientBundleOutput(verify.Stdout);
        var expectPsk = !config.DisablePSK;
        var verified = new Dictionary<string, DownloadedClientFiles>(StringComparer.Ordinal);
        var missing = new List<ClientDevice>();
        foreach (var device in config.Clients)
        {
            var safeName = ClientDevice.SanitizeName(device.Name);
            if (!statuses.TryGetValue(safeName, out var status)) throw Error(UserFacingErrorCode.ClientStateMismatch, detail: safeName);
            if (!status.HasConf && !status.IsServerPeer) { missing.Add(device); continue; }
            if (!status.HasConf || !status.IsServerPeer || status.HasPSK != expectPsk || status.IsManaged != true)
                throw Error(UserFacingErrorCode.ClientStateMismatch, detail: safeName);
            var item = MakeDownloaded(device, files.GetValueOrDefault(safeName));
            try { item.Validate(config.SaveConfFiles, config.SaveQRAndVpnURI, true); }
            catch (DeploymentException) { throw Error(UserFacingErrorCode.ClientStateMismatch, detail: safeName); }
            verified[safeName] = item;
        }
        if (missing.Count > 0)
        {
            var missingNames = missing.Select(device => ClientDevice.SanitizeName(device.Name)).ToArray();
            var missingFilter = new BundleLogFilter();
            var added = await Run(credentials, HardeningScripts.BuildAddAndFetchClientsScript(missingNames, config.DisablePSK), ct,
                onLine: line => { if (missingFilter.ShouldEmit(line)) callbacks.OnLog(LogLevel.Info, LogMessage.Raw(line)); }).ConfigureAwait(false);
            if (added.ExitCode != 0)
                throw new SSHException(UserFacingError.ClassifySSHStderr(added.Stderr, added.ExitCode, credentials.Host, credentials.Port), added.Stderr);
            var addedUnapplied = added.Stdout.Contains("\"applied\":false", StringComparison.Ordinal) ||
                added.Stdout.Contains("\"applied\": false", StringComparison.Ordinal);
            Dictionary<string, Dictionary<string, byte[]>> addedFiles;
            if (addedUnapplied)
            {
                var reverify = await RunWithRateLimitRetry(credentials, HardeningScripts.BuildVerifyAndFetchClientsScript(missingNames), callbacks, ct).ConfigureAwait(false);
                if (reverify.ExitCode != 0)
                    throw new SSHException(UserFacingError.ClassifySSHStderr(reverify.Stderr, reverify.ExitCode, credentials.Host, credentials.Port), reverify.Stderr);
                var reverifyStatuses = HardeningScripts.ParseClientStatusOutput(reverify.Stdout);
                foreach (var device in missing)
                {
                    var safeName = ClientDevice.SanitizeName(device.Name);
                    if (!reverifyStatuses.TryGetValue(safeName, out var status) || !status.HasConf || !status.IsServerPeer ||
                        status.HasPSK != expectPsk || status.IsManaged != true)
                        throw Error(UserFacingErrorCode.ClientStateMismatch, detail: safeName);
                }
                addedFiles = HardeningScripts.ParseClientBundleOutput(reverify.Stdout);
            }
            else addedFiles = HardeningScripts.ParseClientBundleOutput(added.Stdout);
            foreach (var device in missing)
            {
                var safeName = ClientDevice.SanitizeName(device.Name);
                var item = MakeDownloaded(device, addedFiles.GetValueOrDefault(safeName));
                item.Validate(config.SaveConfFiles, config.SaveQRAndVpnURI, true);
                verified[safeName] = item;
            }
        }
        var ordered = new List<DownloadedClientFiles>();
        foreach (var device in config.Clients)
        {
            var safeName = ClientDevice.SanitizeName(device.Name);
            callbacks.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.DownloadingClientConfigs, device.Name));
            if (!verified.TryGetValue(safeName, out var item)) throw Error(UserFacingErrorCode.ClientStateMismatch, detail: safeName);
            ordered.Add(item);
        }
        return ordered;
    }

    private static DownloadedClientFiles MakeDownloaded(ClientDevice device, Dictionary<string, byte[]>? files) => new(
        device, files?.GetValueOrDefault("conf"), files?.GetValueOrDefault("png"),
        files?.GetValueOrDefault("vpnuri"), files?.GetValueOrDefault("vpnuri.png"));

    private static (int RuleNumber, string PortSpec)? ExtractUFWConflictRule(string stderr, string stdout)
    {
        foreach (var line in (stderr + "\n" + stdout).Split('\n'))
        {
            if (!line.StartsWith("DZ_UFW_CONFLICT_RULE=", StringComparison.Ordinal)) continue;
            var payload = line["DZ_UFW_CONFLICT_RULE=".Length..].Trim();
            var colon = payload.IndexOf(':');
            if (colon > 0 && int.TryParse(payload[..colon], NumberStyles.None, CultureInfo.InvariantCulture, out var number))
                return (number, payload[(colon + 1)..]);
        }
        return null;
    }

    private async Task<StageHandoff> ProbeLiveServerState(SSHCredentials credentials, int activePort, StageHandoff handoff,
        DeploymentCallbacks? callbacks, CancellationToken ct)
    {
        var result = await RunWithRateLimitRetry(credentials, HardeningScripts.BuildLiveServerProbeScript(activePort), callbacks, ct).ConfigureAwait(false);
        if (result.ExitCode != 0) throw SSHFailure(result, credentials);
        return ParseLiveServerProbeOutput(result.Stdout, activePort, handoff);
    }

    private static StageHandoff ParseLiveServerProbeOutput(string stdout, int activePort, StageHandoff handoff)
    {
        var ufwActive = false;
        var ufwStatusOk = true;
        var port22Present = true;
        string? subnet = null;
        int? awgPort = null;
        var protocol = handoff.DetectedAWGProtocol;
        var clientIPv4 = handoff.CapturedClientIPv4;
        var fail2banActive = handoff.Fail2banActive;
        foreach (var line in stdout.Split('\n'))
        {
            if (line.StartsWith("DZ_AWG_ADDR=", StringComparison.Ordinal))
            {
                var raw = line["DZ_AWG_ADDR=".Length..].Trim();
                var cidr = HardeningScripts.NormalizeToNetworkCIDR(raw);
                if (raw.Length > 0 && DeployConfig.IsValidTunnelCIDR(cidr)) subnet = cidr;
            }
            else if (line.StartsWith("DZ_AWG_PORT=", StringComparison.Ordinal) &&
                int.TryParse(line["DZ_AWG_PORT=".Length..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= 65535)
                awgPort = port;
            else if (line.StartsWith("DZ_AWG_PROTO=", StringComparison.Ordinal))
            {
                var parsed = line["DZ_AWG_PROTO=".Length..].Trim();
                if (parsed.Length > 0) protocol = parsed;
            }
            else if (line.StartsWith("DZ_CUR_SSH_CLIENT=", StringComparison.Ordinal) && clientIPv4.Length == 0)
                clientIPv4 = HardeningScripts.ExtractIPv4FromSSHClient(line["DZ_CUR_SSH_CLIENT=".Length..]);
            else if (line.StartsWith("DZ_UFW_ACTIVE=", StringComparison.Ordinal)) ufwActive = line["DZ_UFW_ACTIVE=".Length..].Trim() == "1";
            else if (line.StartsWith("DZ_UFW_STATUS_OK=", StringComparison.Ordinal)) ufwStatusOk = line["DZ_UFW_STATUS_OK=".Length..].Trim() == "1";
            else if (line.StartsWith("DZ_UFW_PORT22_PRESENT=", StringComparison.Ordinal)) port22Present = line["DZ_UFW_PORT22_PRESENT=".Length..].Trim() == "1";
            else if (line.StartsWith("DZ_F2B_ACTIVE=", StringComparison.Ordinal)) fail2banActive = line["DZ_F2B_ACTIVE=".Length..].Trim() == "1";
        }
        if (awgPort is not { } validPort) throw Error(UserFacingErrorCode.LiveAWGConfigReadFailed, path: "/etc/amnezia/amneziawg/awg0.conf", detail: "ListenPort");
        if (subnet is null) throw Error(UserFacingErrorCode.LiveAWGConfigReadFailed, path: "/etc/amnezia/amneziawg/awg0.conf", detail: "Address");
        if (!ufwStatusOk) port22Present = true;
        return handoff with
        {
            DetectedAWGProtocol = protocol,
            CapturedClientIPv4 = clientIPv4,
            Fail2banActive = fail2banActive,
            DetectedAWGPort = validPort,
            DetectedAWGSubnetCIDR = subnet,
            UfwCleanedPort22 = activePort != 22 && ufwActive && ufwStatusOk && !port22Present,
            HasProbedLiveState = true
        };
    }

    private async Task<SSHCommandResult> RunWithRateLimitRetry(SSHCredentials credentials, string command,
        DeploymentCallbacks? callbacks, CancellationToken ct, Action<string>? onLine = null, int timeout = 10)
    {
        var result = await Run(credentials, command, ct, timeout: timeout, onLine: onLine).ConfigureAwait(false);
        for (var attempt = 1; attempt <= 2; attempt++)
        {
            if (result.ExitCode != 255) return result;
            var classified = UserFacingError.ClassifySSHStderr(result.Stderr, 255, credentials.Host, credentials.Port);
            if (classified.Code is UserFacingErrorCode.AuthenticationFailed or UserFacingErrorCode.HostKeyMismatch or UserFacingErrorCode.HostNotFound)
                return result;
            ct.ThrowIfCancellationRequested();
            var wait = attempt * _timing.RateLimitRetryBaseSeconds;
            callbacks?.OnLog(LogLevel.Info, LogMessage.Create(LogMessageKind.RetryingSSHRateLimit,
                attempt.ToString(), "2", Math.Max(0, (int)Math.Round(wait)).ToString()));
            await Delay(wait, ct).ConfigureAwait(false);
            result = await Run(credentials, command, ct, timeout: timeout, onLine: onLine).ConfigureAwait(false);
        }
        return result;
    }

    public static bool IsValidBootID(string raw)
    {
        var trimmed = raw.Trim();
        return trimmed.Length > 0 && !trimmed.Any(char.IsWhiteSpace);
    }

    private async Task<string> ReadBootID(SSHCredentials credentials, CancellationToken ct)
    {
        var result = await Run(credentials, "cat /proc/sys/kernel/random/boot_id", ct, timeout: 10).ConfigureAwait(false);
        if (result.ExitCode != 0) throw SSHFailure(result, credentials);
        var boot = result.Stdout.Trim();
        if (!IsValidBootID(boot)) throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: "/proc/sys/kernel/random/boot_id");
        return boot;
    }

    private async Task<HardeningScripts.CompletedInstallProbeResult> ProbeCompletedInstallation(SSHCredentials credentials, CancellationToken ct)
    {
        const string path = "/root/awg/manage_amneziawg.sh";
        SSHCommandResult result;
        try { result = await Run(credentials, HardeningScripts.BuildCompletedInstallProbeScript(), ct, timeout: 8).ConfigureAwait(false); }
        catch (Exception error) when (error is not OperationCanceledException)
        { throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path, detail: error.Message); }
        var parsed = HardeningScripts.ParseCompletedInstallProbeOutput(result.Stdout);
        if (result.ExitCode != 0 || parsed is null) throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
        return parsed.Value;
    }

    private async Task VerifyPostRebootState(SSHCredentials credentials, int rebootNumber, int expectedState, CancellationToken ct)
    {
        var setup = await ReadSetupState(credentials, ct).ConfigureAwait(false);
        if (setup.Present)
        {
            if (setup.State < expectedState) throw Error(UserFacingErrorCode.RebootStateMismatch,
                number: rebootNumber, expected: expectedState, actual: setup.State);
            return;
        }
        var installed = await ProbeCompletedInstallation(credentials, ct).ConfigureAwait(false);
        if (installed != HardeningScripts.CompletedInstallProbeResult.Complete)
            throw Error(UserFacingErrorCode.RebootStateMismatch, number: rebootNumber, expected: expectedState, actual: 0);
    }

    private static string PendingRebootMarkerPath(int rebootNumber) => $"/root/deployzap/pending_reboot_{rebootNumber}_boot_id";

    private async Task SavePendingRebootBootID(SSHCredentials credentials, int rebootNumber, string bootID, CancellationToken ct)
    {
        var path = PendingRebootMarkerPath(rebootNumber);
        var trimmed = bootID.Trim();
        if (trimmed.Length == 0) throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
        var temporary = $"/root/deployzap/pending_reboot_{rebootNumber}_boot_id.XXXXXX";
        var command = "mkdir -p /root/deployzap && umask 077 && TMP=$(mktemp " + HardeningScripts.ShellQuote(temporary) +
            ") && printf '%s\\n' " + HardeningScripts.ShellQuote(trimmed) + " > \"$TMP\" && mv -f \"$TMP\" " +
            HardeningScripts.ShellQuote(path) + " && test -s " + HardeningScripts.ShellQuote(path) + " && echo 'DZ_PENDING_REBOOT_SAVED=1'";
        SSHCommandResult result;
        try { result = await Run(credentials, command, ct, timeout: 8).ConfigureAwait(false); }
        catch (Exception error) when (error is not OperationCanceledException)
        { throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path, detail: error.Message); }
        if (result.ExitCode != 0 || !result.Stdout.Contains("DZ_PENDING_REBOOT_SAVED=1", StringComparison.Ordinal))
            throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
    }

    private async Task<RemoteMarkerReadResult> ReadPendingRebootBootID(SSHCredentials credentials, int rebootNumber,
        CancellationToken ct, string? fallbackBivlkedStep2Path = null)
    {
        var path = PendingRebootMarkerPath(rebootNumber);
        var command = "if [ -e " + HardeningScripts.ShellQuote(path) + " ]; then V=$(cat " + HardeningScripts.ShellQuote(path) +
            ") && printf 'DZ_PENDING_REBOOT_BOOT=%s\\n' \"$V\";";
        if (fallbackBivlkedStep2Path is not null)
            command += " elif [ -e " + HardeningScripts.ShellQuote(fallbackBivlkedStep2Path) + " ]; then V=$(cat " +
                HardeningScripts.ShellQuote(fallbackBivlkedStep2Path) + ") && printf 'DZ_PENDING_REBOOT_BOOT=%s\\n' \"$V\";";
        command += " else printf 'DZ_PENDING_REBOOT_ABSENT=1\\n'; fi";
        SSHCommandResult result;
        try { result = await Run(credentials, command, ct, timeout: 8).ConfigureAwait(false); }
        catch (Exception error) when (error is not OperationCanceledException)
        { throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path, detail: error.Message); }
        if (result.ExitCode != 0) throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
        var lines = result.Stdout.Split('\n');
        if (lines.Any(line => line.Trim() == "DZ_PENDING_REBOOT_ABSENT=1")) return new RemoteMarkerReadResult(false);
        foreach (var line in lines.Where(line => line.StartsWith("DZ_PENDING_REBOOT_BOOT=", StringComparison.Ordinal)))
        {
            var value = line["DZ_PENDING_REBOOT_BOOT=".Length..].Trim();
            if (value.Length == 0) throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
            return new RemoteMarkerReadResult(true, value);
        }
        throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
    }

    private async Task<SetupStateReadResult> ReadSetupState(SSHCredentials credentials, CancellationToken ct)
    {
        const string path = "/root/awg/setup_state";
        const string command = "if [ -e /root/awg/setup_state ]; then V=$(cat /root/awg/setup_state) && printf 'DZ_SETUP_STATE=%s\\n' \"$V\"; else printf 'DZ_SETUP_STATE_ABSENT=1\\n'; fi";
        SSHCommandResult result;
        try { result = await Run(credentials, command, ct, timeout: 8).ConfigureAwait(false); }
        catch (Exception error) when (error is not OperationCanceledException)
        { throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path, detail: error.Message); }
        if (result.ExitCode != 0) throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
        var lines = result.Stdout.Split('\n');
        if (lines.Any(line => line.Trim() == "DZ_SETUP_STATE_ABSENT=1")) return new SetupStateReadResult(false);
        foreach (var line in lines.Where(line => line.StartsWith("DZ_SETUP_STATE=", StringComparison.Ordinal)))
        {
            if (!int.TryParse(line["DZ_SETUP_STATE=".Length..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var state))
                throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
            return new SetupStateReadResult(true, state);
        }
        throw Error(UserFacingErrorCode.RemoteStateReadFailed, path: path);
    }

    private async Task WaitForReboot(SSHCredentials credentials, PipelineStageId stage, int rebootNumber,
        string previousBootID, int expectedSetupState, DeploymentCallbacks callbacks, CancellationToken ct)
    {
        await Delay(_timing.RebootInitialWaitSeconds, ct).ConfigureAwait(false);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(_timing.RebootTimeoutSeconds);
        var attempt = 0;
        var sameBootStableCount = 0;
        while (DateTimeOffset.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            attempt++;
            callbacks.OnStageChanged(stage, StageStatus.Running(new StageDetail(credentials.Port, attempt)));
            SSHCommandResult? result = null;
            try { result = await Run(credentials, "cat /proc/sys/kernel/random/boot_id", ct, timeout: 6).ConfigureAwait(false); }
            catch (SSHException) { }
            if (result?.ExitCode == 0)
            {
                var current = result.Stdout.Trim();
                if (IsValidBootID(current) && current != previousBootID)
                {
                    await Delay(_timing.RebootStabilizeSeconds, ct).ConfigureAwait(false);
                    await VerifyPostRebootState(credentials, rebootNumber, expectedSetupState, ct).ConfigureAwait(false);
                    callbacks.OnLog(LogLevel.Success, LogMessage.Create(LogMessageKind.RebootVerified, rebootNumber.ToString()));
                    return;
                }
                if (current == previousBootID)
                {
                    sameBootStableCount++;
                    if (sameBootStableCount >= 3)
                    {
                        SetupStateReadResult? setup = null;
                        try { setup = await ReadSetupState(credentials, ct).ConfigureAwait(false); } catch (DeploymentException) { }
                        if (setup is { } state)
                        {
                            if (state.Present && state.State < expectedSetupState) throw Error(UserFacingErrorCode.RemoteCommandFailed, exitCode: 1);
                            if (!state.Present)
                            {
                                HardeningScripts.CompletedInstallProbeResult? installed = null;
                                try { installed = await ProbeCompletedInstallation(credentials, ct).ConfigureAwait(false); } catch (DeploymentException) { }
                                if (installed != HardeningScripts.CompletedInstallProbeResult.Complete)
                                    throw Error(UserFacingErrorCode.RemoteCommandFailed, exitCode: 1);
                            }
                        }
                        SSHCommandResult? system = null;
                        try { system = await Run(credentials, "systemctl is-system-running 2>/dev/null || true", ct, timeout: 6).ConfigureAwait(false); }
                        catch (SSHException) { }
                        if (system?.ExitCode == 0)
                        {
                            var systemState = system.Stdout.Trim().ToLowerInvariant();
                            if (systemState is "running" or "degraded") throw Error(UserFacingErrorCode.RemoteCommandFailed, exitCode: 1);
                        }
                    }
                }
            }
            await Delay(_timing.RebootPollIntervalSeconds, ct).ConfigureAwait(false);
        }
        throw Error(UserFacingErrorCode.RebootTimeout, number: rebootNumber);
    }
}
