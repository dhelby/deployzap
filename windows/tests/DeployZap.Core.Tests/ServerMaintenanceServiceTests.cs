using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class ServerMaintenanceServiceTests
{
    [Fact]
    public async Task InspectAsync_UsesPortOverrideAndRealInspectionScript()
    {
        var fake = InspectionOnlyTransport();
        var service = new ServerMaintenanceService(fake);

        var inspection = await service.InspectAsync(Config(), 2200, allowTrustOnFirstUse: false);

        Assert.Equal("ubuntu", inspection.OsId);
        var call = Assert.Single(fake.Calls);
        Assert.Equal(HardeningScripts.BuildInspectionScript(), call.Command);
        Assert.Equal(2200, call.Credentials.Port);
        Assert.Equal("203.0.113.10", call.Credentials.Host);
        Assert.False(Assert.Single(fake.Inspections).AllowTrustOnFirstUse);
    }

    [Fact]
    public async Task TrustChangedHostKeyAndInspectAsync_ResetsSelectedHostAndPort()
    {
        var fake = InspectionOnlyTransport();
        var service = new ServerMaintenanceService(fake);

        var inspection = await service.TrustChangedHostKeyAndInspectAsync(Config(), 2200);

        Assert.Equal("Ubuntu 24.04 LTS", inspection.OsPrettyName);
        Assert.Equal(("203.0.113.10", 2200), Assert.Single(fake.Resets));
        Assert.True(Assert.Single(fake.Inspections).AllowTrustOnFirstUse);
    }

    [Fact]
    public async Task CleanupAsync_BaseInstallerVerifiesRealReleaseSignatureAndRunsUninstallScript()
    {
        var fake = new FakeSshTransport { RunHandler = call =>
        {
            if (call.Command == HardeningScripts.BuildInstallerDownloadAndHashScript())
                return Success(ReleaseSignatureFixture.DownloadOutput());
            if (call.Command == ReleaseSignatureFixture.PromoteCommand) return Success();
            if (call.Command == HardeningScripts.BuildBivlkedUninstallScript()) return Success("DZ_CLEANUP_SCRIPT_DONE=1\n");
            if (call.Command == HardeningScripts.BuildInspectionScript()) return Success(ReleaseSignatureFixture.CleanInspectionOutput());
            throw new InvalidOperationException("Unexpected maintenance command: " + call.Command);
        }};
        var service = new ServerMaintenanceService(fake);
        var report = new ExistingInstallationReport(ExistingInstallationKind.BivlkedInstaller,
            [DetectedAWGArtifact.BivlkedConfig]);
        var output = new List<string>();
        var logs = new List<LogMessage>();

        var inspection = await service.CleanupAsync(Config(), report, onOutputLine: output.Add, onLog: logs.Add);

        Assert.Equal("ubuntu", inspection.OsId);
        Assert.Contains("DZ_CLEANUP_SCRIPT_DONE=1", output);
        var signature = Assert.Single(logs);
        Assert.Equal(LogMessageKind.InstallerSignatureVerified, signature.Kind);
        Assert.Equal("6.3.13", signature.Arguments![1]);
        Assert.Equal(ReleaseSignatureFixture.Digest, signature.Arguments[2]);
        Assert.Equal(4, fake.Calls.Count);
        Assert.Equal(20, fake.Calls[0].ConnectTimeoutSeconds);
        Assert.Equal(HardeningScripts.BuildBivlkedUninstallScript(), fake.Calls[2].Command);
    }

    [Fact]
    public async Task CleanupAsync_ThirdPartyUsesRenderedCleanupWithoutInstallerDownload()
    {
        var report = new ExistingInstallationReport(ExistingInstallationKind.ThirdPartyAWG,
            [DetectedAWGArtifact.DockerContainer, DetectedAWGArtifact.ServerConf]);
        var expectedScript = HardeningScripts.BuildThirdPartyAWGCleanupScript(report);
        var fake = new FakeSshTransport { RunHandler = call =>
        {
            if (call.Command == expectedScript) return Success("DZ_CLEANUP_SCRIPT_DONE=1\n");
            if (call.Command == HardeningScripts.BuildInspectionScript()) return Success(ReleaseSignatureFixture.CleanInspectionOutput());
            throw new InvalidOperationException("Unexpected third-party cleanup command");
        }};
        var service = new ServerMaintenanceService(fake);

        await service.CleanupAsync(Config(), report);

        Assert.Equal(2, fake.Calls.Count);
        Assert.Equal(expectedScript, fake.Calls[0].Command);
        Assert.DoesNotContain(fake.Calls, call => call.Command == HardeningScripts.BuildInstallerDownloadAndHashScript());
    }

    [Fact]
    public async Task CleanupAsync_InvalidSignatureRemovesDownloadsAndSkipsUninstall()
    {
        var fake = new FakeSshTransport { RunHandler = call =>
        {
            if (call.Command == HardeningScripts.BuildInstallerDownloadAndHashScript())
                return Success(ReleaseSignatureFixture.DownloadOutput("broken"));
            if (call.Command.StartsWith("rm -f /root/deployzap/", StringComparison.Ordinal)) return Success();
            if (call.Command == ReleaseSignatureFixture.PromoteCommand) return Success();
            throw new InvalidOperationException("Uninstall must not run after invalid signature");
        }};
        var service = new ServerMaintenanceService(fake);
        var report = new ExistingInstallationReport(ExistingInstallationKind.BivlkedIncomplete,
            [DetectedAWGArtifact.BivlkedConfig]);

        var error = await Assert.ThrowsAsync<SSHException>(() => service.CleanupAsync(Config(), report));

        Assert.Equal(UserFacingErrorCode.InstallerSignatureInvalid, error.Error.Code);
        Assert.Equal(2, fake.Calls.Count);
        Assert.StartsWith("rm -f /root/deployzap/", fake.Calls[1].Command, StringComparison.Ordinal);
    }

    private static FakeSshTransport InspectionOnlyTransport() => new()
    {
        RunHandler = call => call.Command == HardeningScripts.BuildInspectionScript()
            ? Success(ReleaseSignatureFixture.CleanInspectionOutput())
            : throw new InvalidOperationException("Only inspection was expected")
    };

    private static DeployConfig Config() => TestConfigurations.Valid("unused-export");

    private static SSHCommandResult Success(string stdout = "") => new(0, stdout, string.Empty);
}
