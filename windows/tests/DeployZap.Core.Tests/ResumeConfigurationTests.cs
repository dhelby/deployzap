using DeployZap.Core.Models;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class ResumeConfigurationTests
{
    [Fact]
    public void Restore_CachedPasswordsKeepOriginalRolesAfterHardening()
    {
        var entry = Entry(PipelineStageId.BaseFinalize, passwordChanged: true);

        var restored = ResumeConfiguration.Restore(entry, ("OldPassword!1", "NewPassword!2"));

        Assert.Equal("OldPassword!1", restored.CurrentPassword);
        Assert.Equal("NewPassword!2", restored.NewRootPassword);
        Assert.Equal("NewPassword!2", restored.ActivePasswordAfterHardening);
    }

    [Fact]
    public void ApplyManualPassword_ColdResumeUsesOnlyEnteredActivePassword()
    {
        var entry = Entry(PipelineStageId.BaseFinalize, passwordChanged: true);
        var restored = ResumeConfiguration.Restore(entry, null);
        restored.CurrentPassword = "ActivePassword!3";

        ResumeConfiguration.ApplyManualPassword(restored, PipelineStageId.BaseFinalize, entry.PasswordChanged);

        Assert.Equal("ActivePassword!3", restored.CurrentPassword);
        Assert.Equal("ActivePassword!3", restored.NewRootPassword);
        Assert.Equal("ActivePassword!3", restored.ActivePasswordAfterHardening);
    }

    [Fact]
    public void Restore_InterruptedBeforePasswordChangeGeneratesNewPassword()
    {
        var entry = Entry(PipelineStageId.Hardening, passwordChanged: false);

        var restored = ResumeConfiguration.Restore(entry, null);
        var generated = restored.NewRootPassword;
        ResumeConfiguration.ApplyManualPassword(restored, PipelineStageId.Hardening, entry.PasswordChanged);

        Assert.NotEmpty(generated);
        Assert.True(generated.Length >= 8);
        Assert.Equal(generated, restored.NewRootPassword);
        Assert.Equal(generated, restored.ActivePasswordAfterHardening);
    }

    [Fact]
    public void ApplyManualPassword_InterruptedAfterPasswordChangeAlignsActivePassword()
    {
        var entry = Entry(PipelineStageId.Hardening, passwordChanged: true);
        var restored = ResumeConfiguration.Restore(entry, ("OldPassword!1", "NewPassword!2"));
        restored.CurrentPassword = "EnteredActive!4";

        ResumeConfiguration.ApplyManualPassword(restored, PipelineStageId.Hardening, passwordChanged: true);

        Assert.Equal("EnteredActive!4", restored.NewRootPassword);
    }

    private static ServerHistoryEntry Entry(PipelineStageId stage, bool passwordChanged)
    {
        var config = TestConfigurations.Valid(@"C:\Temp\DeployZapTests");
        return new ServerHistoryEntry(ServerHistoryStatus.InProgress(stage), passwordChanged, config,
            passwordChanged: passwordChanged, sshPortChanged: true);
    }
}
