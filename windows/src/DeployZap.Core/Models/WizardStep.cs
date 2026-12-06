using System.Globalization;

namespace DeployZap.Core.Models;

public enum WizardStep
{
    Welcome = 0,
    ServerAccess = 1,
    Hardening = 2,
    VpnConfig = 3,
    ClientsExport = 4,
    Deployment = 5,
    Summary = 6
}

public static class WizardStepExtensions
{
    public static int DisplayNumber(this WizardStep step) => (int)step + 1;
}

public enum AppLanguage
{
    Ru,
    En
}

public enum AppAppearance
{
    System,
    Dark,
    Light
}

public static class AppLanguageDetection
{
    public static AppLanguage DetectSystemLanguage() =>
        CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("ru", StringComparison.OrdinalIgnoreCase)
            ? AppLanguage.Ru
            : AppLanguage.En;
}

public enum Step1PrimaryAction
{
    Testing,
    TrustChangedHostKey,
    TestConnection,
    ResumeDeployment,
    ProceedNext
}

public static class Step1VerificationGate
{
    public static bool CanProceed(
        bool isStep1Valid,
        bool isTestingSSH,
        bool isCleaningServer,
        UserFacingError? sshTestError,
        ServerInspection? serverInspection)
    {
        if (!isStep1Valid || isTestingSSH || isCleaningServer || sshTestError is not null
            || serverInspection is not { IsRootUser: true, IsSupportedOS: true } info)
            return false;
        var existing = info.Installation;
        if (existing.Kind is ExistingInstallationKind.ThirdPartyAWG or ExistingInstallationKind.BivlkedInstaller)
            return false;
        if (existing.Kind == ExistingInstallationKind.BivlkedIncomplete && !existing.HasDeployZapInstaller)
            return false;
        return true;
    }

    public static bool CanResumePending(
        bool isStep1Valid,
        bool isTestingSSH,
        bool isCleaningServer,
        UserFacingError? sshTestError,
        ServerInspection? serverInspection,
        bool hasPendingResume)
    {
        if (!hasPendingResume || !isStep1Valid || isTestingSSH || isCleaningServer || sshTestError is not null
            || serverInspection is not { IsRootUser: true, IsSupportedOS: true } info)
            return false;
        return info.Installation.Kind != ExistingInstallationKind.ThirdPartyAWG;
    }

    public static Step1PrimaryAction PrimaryAction(
        bool isStep1Valid,
        bool isTestingSSH,
        bool isCleaningServer,
        UserFacingError? sshTestError,
        ServerInspection? serverInspection,
        bool hasPendingResume)
    {
        if (isTestingSSH) return Step1PrimaryAction.Testing;
        if (CanResumePending(isStep1Valid, isTestingSSH, isCleaningServer, sshTestError, serverInspection, hasPendingResume))
            return Step1PrimaryAction.ResumeDeployment;
        if (!hasPendingResume && CanProceed(isStep1Valid, isTestingSSH, isCleaningServer, sshTestError, serverInspection))
            return Step1PrimaryAction.ProceedNext;
        if (sshTestError?.Code == UserFacingErrorCode.HostKeyMismatch) return Step1PrimaryAction.TrustChangedHostKey;
        return Step1PrimaryAction.TestConnection;
    }

    public static bool IsEnabled(bool isStep1Valid, bool isStep1Busy, Step1PrimaryAction action) => action switch
    {
        Step1PrimaryAction.Testing => false,
        Step1PrimaryAction.ResumeDeployment or Step1PrimaryAction.ProceedNext => !isStep1Busy,
        _ => isStep1Valid && !isStep1Busy
    };
}
