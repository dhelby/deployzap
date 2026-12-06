namespace DeployZap.Core.Models;

public static class ResumeConfiguration
{
    public static DeployConfig Restore(ServerHistoryEntry entry, (string Current, string New)? cachedPasswords)
    {
        var loaded = entry.Config.WithoutPasswords();
        if (cachedPasswords is { } passwords)
        {
            loaded.CurrentPassword = passwords.Current;
            loaded.NewRootPassword = passwords.New;
        }
        else if (loaded.ChangeRootPassword && !entry.PasswordChanged)
        {
            loaded.NewRootPassword = DeployConfig.GenerateStrongPassword();
        }
        return loaded;
    }

    public static void ApplyManualPassword(DeployConfig config, PipelineStageId stage, bool passwordChanged)
    {
        if ((stage > PipelineStageId.Hardening || passwordChanged) && config.ChangeRootPassword)
            config.NewRootPassword = config.CurrentPassword;
        else if (config.ChangeRootPassword && config.NewRootPassword.Length < 8)
            config.NewRootPassword = DeployConfig.GenerateStrongPassword();
    }
}
