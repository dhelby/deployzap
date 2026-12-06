using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class DeploymentOrchestratorTests
{
    private static readonly OrchestratorTiming ImmediateTiming = new(
        SSHPortVerifyDelaySeconds: 0,
        RebootInitialWaitSeconds: 0,
        RebootPollIntervalSeconds: 0,
        RebootStabilizeSeconds: 0,
        RebootTimeoutSeconds: 5,
        RateLimitRetryBaseSeconds: 0,
        AptRetryBaseSeconds: 0,
        MaxAptRetries: 0,
        SshWatchdogRecoveryPollSeconds: 0);

    [Fact]
    public async Task RunAsync_CompletesAllSevenStagesWithTwoRebootsAndExport()
    {
        using var temp = new TestTempDirectory();
        var server = new FakeDeploymentServer();
        var config = Config(Path.Combine(temp.Root, "export"));
        var completed = new List<PipelineStageId>();
        var logs = new List<LogMessage>();
        var inspections = new List<ServerInspection>();
        var callbacks = new DeploymentCallbacks(
            (stage, status) =>
            {
                if (status.Kind == StageStatusKind.Completed) completed.Add(stage);
            },
            (_, message) => logs.Add(message),
            inspections.Add);
        var orchestrator = new DeploymentOrchestrator(server.Transport, timing: ImmediateTiming);

        var result = await orchestrator.RunAsync(config, () => AppLanguage.En, callbacks: callbacks)
            .WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(Enum.GetValues<PipelineStageId>(), completed);
        Assert.Equal([1, 2], server.Reboots);
        Assert.Equal(2, logs.Count(message => message.Kind == LogMessageKind.RebootVerified));
        var signature = Assert.Single(logs, message => message.Kind == LogMessageKind.InstallerSignatureVerified);
        Assert.Equal("6.3.13", signature.Arguments![1]);
        Assert.Equal(ReleaseSignatureFixture.Digest, signature.Arguments[2]);
        var inspection = Assert.Single(inspections);
        Assert.Equal("ubuntu", inspection.OsId);
        Assert.Equal(2222, result.FinalSSHPort);
        Assert.Equal("NewPassword!234", result.FinalRootPassword);
        Assert.Equal(51820, result.AWGPort);
        Assert.Equal("10.9.9.0/24", result.AWGSubnetCIDR);
        Assert.True(result.UfwCleanedPort22);
        Assert.True(result.Fail2banActive);
        Assert.True(File.Exists(result.ServerAccessFilePath));
        Assert.Equal(Path.GetFullPath(Path.Combine(temp.Root, "export")), result.ExportDirectory);
        Assert.True(File.Exists(Path.Combine(result.ExportDirectory, "phone", "phone.conf")));
        Assert.True(File.Exists(Path.Combine(result.ExportDirectory, "phone", "phone_amnezia_qr.png")));
        Assert.Equal(Path.Combine(result.ExportDirectory, "server-access.txt"), result.ServerAccessFilePath);
        Assert.Contains(server.Transport.Calls, call => call.Command == HardeningScripts.BuildInstallerDownloadAndHashScript());
        Assert.Contains(server.Transport.Calls, call => call.Command == HardeningScripts.BuildAddAndFetchClientsScript(["phone"], false));
    }

    [Fact]
    public async Task RunAsync_SavesExistingClientProfilesWhenAddReportsTheyExist()
    {
        using var temp = new TestTempDirectory();
        var server = new FakeDeploymentServer { ClientsAlreadyExist = true };
        var orchestrator = new DeploymentOrchestrator(server.Transport, timing: ImmediateTiming);

        var result = await orchestrator.RunAsync(Config(Path.Combine(temp.Root, "export")), () => AppLanguage.En)
            .WaitAsync(TimeSpan.FromSeconds(10));

        Assert.True(File.Exists(Path.Combine(result.ExportDirectory, "phone", "phone.conf")));
        Assert.True(File.Exists(Path.Combine(result.ExportDirectory, "phone", "phone_amnezia_qr.png")));
        Assert.Equal(Path.Combine(result.ExportDirectory, "server-access.txt"), result.ServerAccessFilePath);
        Assert.Contains(server.Transport.Calls, call => call.Command == HardeningScripts.BuildVerifyAndFetchClientsScript(["phone"]));
        Assert.Single(server.Transport.Calls, call => call.Command == HardeningScripts.BuildAddAndFetchClientsScript(["phone"], false));
    }

    [Fact]
    public async Task RunAsync_CancellationDuringFirstRebootMarksCurrentStageCancelled()
    {
        using var temp = new TestTempDirectory();
        var server = new FakeDeploymentServer();
        using var cancellation = new CancellationTokenSource();
        server.CancelOnInstaller = cancellation;
        var failures = new List<(PipelineStageId Stage, UserFacingError Error)>();
        var callbacks = new DeploymentCallbacks(
            (stage, status) =>
            {
                if (status.Kind == StageStatusKind.Failed && status.Error is not null) failures.Add((stage, status.Error));
            },
            (_, _) => { },
            _ => { });
        var orchestrator = new DeploymentOrchestrator(server.Transport, timing: ImmediateTiming);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => orchestrator.RunAsync(
            Config(Path.Combine(temp.Root, "export")), () => AppLanguage.En, callbacks: callbacks,
            cancellationToken: cancellation.Token).WaitAsync(TimeSpan.FromSeconds(10)));

        var failure = Assert.Single(failures);
        Assert.Equal(PipelineStageId.BaseStep1Reboot1, failure.Stage);
        Assert.Equal(UserFacingErrorCode.Cancelled, failure.Error.Code);
    }

    [Fact]
    public async Task RunAsync_InstallerFailureReportsOriginatingStage()
    {
        using var temp = new TestTempDirectory();
        var server = new FakeDeploymentServer { FailInstaller = true };
        var orchestrator = new DeploymentOrchestrator(server.Transport, timing: ImmediateTiming);

        var error = await Assert.ThrowsAsync<DeploymentException>(() => orchestrator.RunAsync(
            Config(Path.Combine(temp.Root, "export")), () => AppLanguage.En).WaitAsync(TimeSpan.FromSeconds(10)));

        Assert.Equal(PipelineStageId.BaseStep1Reboot1, error.Stage);
        Assert.Equal(UserFacingErrorCode.AptRepositoryUnavailable, error.Error.Code);
        Assert.Empty(server.Reboots);
    }

    [Fact]
    public async Task RunAsync_ResumeFromBaseFinalizeSkipsCompletedStages()
    {
        using var temp = new TestTempDirectory();
        var server = new FakeDeploymentServer
        {
            SetupState = 3,
            BootId = "boot-after-reboot-2"
        };
        server.PendingRebootMarkers[2] = "boot-after-reboot-1";
        var completed = new List<PipelineStageId>();
        var callbacks = new DeploymentCallbacks(
            (stage, status) =>
            {
                if (status.Kind == StageStatusKind.Completed) completed.Add(stage);
            },
            (_, _) => { },
            _ => { });
        var orchestrator = new DeploymentOrchestrator(server.Transport, timing: ImmediateTiming);
        var inspection = new ServerInspection("ubuntu", "24.04", "Ubuntu 24.04", "6.8", "x86_64", "198.51.100.2");

        var result = await orchestrator.RunAsync(Config(Path.Combine(temp.Root, "export")), () => AppLanguage.En,
            PipelineStageId.BaseFinalize, inspection, callbacks).WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal([PipelineStageId.BaseFinalize, PipelineStageId.PostHardening, PipelineStageId.ClientsAndExport], completed);
        Assert.Empty(server.Reboots);
        Assert.DoesNotContain(server.Transport.Calls, call => call.Command == HardeningScripts.BuildInstallerDownloadAndHashScript());
        Assert.Equal(2222, result.FinalSSHPort);
        Assert.True(File.Exists(result.ServerAccessFilePath));
    }

    [Fact]
    public async Task RunAsync_NewPortFailureKeepsStrictRollbackThroughOldPin()
    {
        using var temp = new TestTempDirectory();
        var knownHostsPath = temp.FilePath("known_hosts");
        File.WriteAllText(knownHostsPath,
            "203.0.113.10 ssh-ed25519 SOURCE\n[203.0.113.10]:2222 ssh-ed25519 STALE\n");
        var knownHosts = new KnownHostsStore(knownHostsPath);
        var transport = new FakeSshTransport
        {
            PinnedHandler = (host, port) => knownHosts.HasEntry(host, port),
            MigrationHandler = (host, fromPort, toPort) => knownHosts.MigrateEntries(host, fromPort, toPort),
            RunHandler = call =>
            {
                if (!knownHosts.HasEntry(call.Credentials.Host, call.Credentials.Port))
                    return new SSHCommandResult(255, string.Empty, "Host key verification failed");
                if (call.Command == HardeningScripts.BuildSSHPortDualListenScript(22, 2222))
                    return new SSHCommandResult(0, "DZ_SSH_DUAL_LISTENING=22,2222\n", string.Empty);
                if (call.Command == HardeningScripts.BuildSSHPortRollbackScript(22, 2222))
                    return new SSHCommandResult(0, "DZ_SSH_ROLLBACK_OK=1\n", string.Empty);
                return new SSHCommandResult(255, string.Empty, "Connection refused");
            }
        };
        var config = Config(Path.Combine(temp.Root, "export"));
        config.ChangeRootPassword = false;
        var orchestrator = new DeploymentOrchestrator(transport, timing: ImmediateTiming);

        var error = await Assert.ThrowsAsync<DeploymentException>(() => orchestrator.RunAsync(
            config, () => AppLanguage.En, PipelineStageId.Hardening).WaitAsync(TimeSpan.FromSeconds(10)));

        Assert.Equal(UserFacingErrorCode.SSHPortBlockedRolledBack, error.Error.Code);
        Assert.True(knownHosts.HasEntry(config.TrimmedHost, 22));
        Assert.Contains("[203.0.113.10]:2222 ssh-ed25519 SOURCE", File.ReadAllText(knownHostsPath), StringComparison.Ordinal);
        Assert.Contains(transport.Calls, call => call.Credentials.Port == 22 &&
            call.Command == HardeningScripts.BuildSSHPortRollbackScript(22, 2222));
    }

    [Fact]
    public async Task RunAsync_PrecheckAbortDoesNotCallRollback()
    {
        var transport = HardeningTransport(call =>
            call.Command == HardeningScripts.BuildSSHPortDualListenScript(22, 2222)
                ? new SSHCommandResult(1, string.Empty, "DZ_SSH_PRECHECK_ABORTED=1\n")
                : call.Command == HardeningScripts.BuildSSHPortDualListenProbeScript(22, 2222)
                    ? new SSHCommandResult(255, string.Empty, "Connection refused")
                    : throw new InvalidOperationException(call.Command));
        var config = Config(Path.GetTempPath());
        config.ChangeRootPassword = false;
        var orchestrator = new DeploymentOrchestrator(transport, timing: ImmediateTiming);

        await Assert.ThrowsAsync<DeploymentException>(() => orchestrator.RunAsync(
            config, () => AppLanguage.En, PipelineStageId.Hardening).WaitAsync(TimeSpan.FromSeconds(10)));

        Assert.DoesNotContain(transport.Calls, call => call.Command == HardeningScripts.BuildSSHPortRollbackScript(22, 2222));
    }

    [Fact]
    public async Task RunAsync_CorruptMigrationProbeStopsBeforeDualListen()
    {
        var transport = HardeningTransport(_ => new SSHCommandResult(0, """
            DZ_OK
            DZ_OLD_SSH_PORT_OPEN=1
            DZ_SSH_MIG_STATE=error
            DZ_SSH_MIG_PHASE=state_error
            DZ_SSH_WATCHDOG_ARMED=0
            DZ_SSH_LEGACY_MIGRATION=0
            DZ_SSH_READ_ERROR=1
            DZ_SSH_READ_ERROR_REASON=corrupt_active_snapshot

            """, string.Empty));
        var config = Config(Path.GetTempPath());
        config.ChangeRootPassword = false;
        var orchestrator = new DeploymentOrchestrator(transport, timing: ImmediateTiming);

        var error = await Assert.ThrowsAsync<DeploymentException>(() => orchestrator.RunAsync(
            config, () => AppLanguage.En, PipelineStageId.Hardening).WaitAsync(TimeSpan.FromSeconds(10)));

        Assert.Equal(UserFacingErrorCode.SSHRollbackFailed, error.Error.Code);
        Assert.DoesNotContain(transport.Calls, call => call.Command == HardeningScripts.BuildSSHPortDualListenScript(22, 2222));
        Assert.DoesNotContain(transport.Calls, call => call.Command == HardeningScripts.BuildSSHPortRollbackScript(22, 2222));
    }

    [Fact]
    public async Task RunAsync_FinalizingProbeRunsFinalizeThenConfirm()
    {
        var finalize = HardeningScripts.BuildSSHPortFinalizeScript(2222, 22, watchdogSeconds: 45, pruneOldPortUfw: false);
        var confirm = HardeningScripts.BuildSSHPortConfirmScript(2222, 22);
        var transport = HardeningTransport(call =>
        {
            if (call.Command == HardeningScripts.BuildSSHPortDualListenProbeScript(22, 2222))
                return new SSHCommandResult(0, """
                    DZ_OK
                    DZ_OLD_SSH_PORT_OPEN=0
                    DZ_SSH_MIG_STATE=active
                    DZ_SSH_MIG_PHASE=finalizing
                    DZ_SSH_WATCHDOG_ARMED=1
                    DZ_SSH_LEGACY_MIGRATION=0
                    DZ_SSH_READ_ERROR=0

                    """, string.Empty);
            if (call.Command == finalize) return new SSHCommandResult(0, "DZ_SSH_PORT_CHANGED=2222\n", string.Empty);
            if (call.Command == confirm) return new SSHCommandResult(0, "DZ_SSH_PORT_CONFIRMED=2222\n", string.Empty);
            throw new InvalidOperationException(call.Command);
        });
        var config = Config(Path.GetTempPath());
        config.ChangeRootPassword = false;
        var orchestrator = new DeploymentOrchestrator(transport, timing: ImmediateTiming);

        await Assert.ThrowsAnyAsync<Exception>(() => orchestrator.RunAsync(
            config, () => AppLanguage.En, PipelineStageId.Hardening).WaitAsync(TimeSpan.FromSeconds(10)));

        var finalizeIndex = transport.Calls.FindIndex(call => call.Command == finalize);
        var confirmIndex = transport.Calls.FindIndex(call => call.Command == confirm);
        Assert.True(finalizeIndex >= 0 && confirmIndex > finalizeIndex);
        Assert.DoesNotContain(transport.Calls, call => call.Command == HardeningScripts.BuildSSHPortRollbackScript(22, 2222));
    }

    [Fact]
    public async Task RunAsync_UnmanagedExistingClientDoesNotExport()
    {
        using var temp = new TestTempDirectory();
        var server = new FakeDeploymentServer { RejectUnmanagedClient = true };
        var orchestrator = new DeploymentOrchestrator(server.Transport, timing: ImmediateTiming);
        var export = Path.Combine(temp.Root, "export");

        var error = await Assert.ThrowsAsync<DeploymentException>(() => orchestrator.RunAsync(
            Config(export), () => AppLanguage.En, PipelineStageId.ClientsAndExport).WaitAsync(TimeSpan.FromSeconds(10)));

        Assert.Equal(UserFacingErrorCode.ClientStateMismatch, error.Error.Code);
        Assert.False(File.Exists(Path.Combine(export, "phone", "phone.conf")));
    }

    private static FakeSshTransport HardeningTransport(Func<FakeSSHCall, SSHCommandResult> handle) => new()
    {
        PinnedHandler = (_, _) => true,
        RunHandler = handle
    };

    private static DeployConfig Config(string exportPath)
    {
        var config = TestConfigurations.Valid(exportPath);
        config.Clients.Clear();
        config.Clients.Add(new ClientDevice("phone", ClientDeviceType.Ios));
        config.SaveConfFiles = true;
        config.SaveQRAndVpnURI = true;
        config.SaveServerAccessFile = true;
        return config;
    }
}
