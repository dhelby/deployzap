using DeployZap.Core.Models;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class Step1VerificationGateTests
{
    private static ServerInspection Ubuntu() =>
        new("ubuntu", "24.04", "Ubuntu 24.04", "6.8", "x86_64", "198.51.100.2");

    [Fact]
    public void EmptyFields_ShowDisabledTestConnection()
    {
        var action = Step1VerificationGate.PrimaryAction(false, false, false, null, null, false);
        Assert.Equal(Step1PrimaryAction.TestConnection, action);
        Assert.False(Step1VerificationGate.IsEnabled(false, false, action));
    }

    [Fact]
    public void FilledFields_ShowEnabledTestConnection_UntilInspectionSucceeds()
    {
        var action = Step1VerificationGate.PrimaryAction(true, false, false, null, null, false);
        Assert.Equal(Step1PrimaryAction.TestConnection, action);
        Assert.True(Step1VerificationGate.IsEnabled(true, false, action));

        var ready = Step1VerificationGate.PrimaryAction(true, false, false, null, Ubuntu(), false);
        Assert.Equal(Step1PrimaryAction.ProceedNext, ready);
        Assert.True(Step1VerificationGate.IsEnabled(true, false, ready));
    }

    [Fact]
    public void HostKeyMismatch_ReplacesTestWithTrust_AndTestingDisablesTheButton()
    {
        var mismatch = new UserFacingError(UserFacingErrorCode.HostKeyMismatch, Host: "203.0.113.10", Port: 22);
        var trust = Step1VerificationGate.PrimaryAction(true, false, false, mismatch, null, false);
        Assert.Equal(Step1PrimaryAction.TrustChangedHostKey, trust);
        Assert.True(Step1VerificationGate.IsEnabled(true, false, trust));

        var testing = Step1VerificationGate.PrimaryAction(true, true, false, null, null, false);
        Assert.Equal(Step1PrimaryAction.Testing, testing);
        Assert.False(Step1VerificationGate.IsEnabled(true, true, testing));
    }

    [Fact]
    public void OtherSshError_StaysOnTestConnection_AndBlocksNext()
    {
        var auth = new UserFacingError(UserFacingErrorCode.AuthenticationFailed);
        var action = Step1VerificationGate.PrimaryAction(true, false, false, auth, Ubuntu(), false);
        Assert.Equal(Step1PrimaryAction.TestConnection, action);
        Assert.False(Step1VerificationGate.CanProceed(true, false, false, auth, Ubuntu()));
    }

    [Fact]
    public void PendingResume_BecomesResumeOnlyAfterACleanSupportedInspection()
    {
        var before = Step1VerificationGate.PrimaryAction(true, false, false, null, null, true);
        Assert.Equal(Step1PrimaryAction.TestConnection, before);

        var resume = Step1VerificationGate.PrimaryAction(true, false, false, null, Ubuntu(), true);
        Assert.Equal(Step1PrimaryAction.ResumeDeployment, resume);
        Assert.True(Step1VerificationGate.IsEnabled(true, false, resume));

        var thirdParty = Ubuntu() with
        {
            ExistingInstallation = new ExistingInstallationReport(ExistingInstallationKind.ThirdPartyAWG, [])
        };
        Assert.Equal(Step1PrimaryAction.TestConnection, Step1VerificationGate.PrimaryAction(true, false, false, null, thirdParty, true));
        Assert.False(Step1VerificationGate.CanProceed(true, false, false, null, thirdParty));
    }
}
