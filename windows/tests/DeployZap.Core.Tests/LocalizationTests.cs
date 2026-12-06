using DeployZap.Core.Localization;
using DeployZap.Core.Models;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class LocalizationTests
{
    [Fact]
    public void InstallerSignatureVerified_IncludesCommentVersionAndFullHashInBothLanguages()
    {
        var message = LogMessage.Create(LogMessageKind.InstallerSignatureVerified,
            "amneziawg-installer v6.3.13 install_amneziawg.sh", "6.3.13", ReleaseSignatureFixture.Digest);

        var english = new L10n(AppLanguage.En).Log(message);
        var russian = new L10n(AppLanguage.Ru).Log(message);

        Assert.Contains("amneziawg-installer v6.3.13 install_amneziawg.sh", english, StringComparison.Ordinal);
        Assert.Contains("v6.3.13", english, StringComparison.Ordinal);
        Assert.Contains($"BLAKE2b-512: {ReleaseSignatureFixture.Digest}", english, StringComparison.Ordinal);
        Assert.Contains("версия 6.3.13", russian, StringComparison.Ordinal);
        Assert.Contains($"BLAKE2b-512: {ReleaseSignatureFixture.Digest}", russian, StringComparison.Ordinal);
    }

    [Fact]
    public void CleanupResidualArtifacts_FormatsLocalizedLabelsAndHandlesEmptyList()
    {
        var error = new UserFacingError(UserFacingErrorCode.CleanupResidualArtifactsDetected,
            Artifacts: [DetectedAWGArtifact.InterfaceAwg0, DetectedAWGArtifact.KernelModule]);
        var english = new L10n(AppLanguage.En);
        var russian = new L10n(AppLanguage.Ru);

        var englishText = english.Error(error);
        var russianText = russian.Error(error);
        Assert.Contains(english.ArtifactLabel(DetectedAWGArtifact.InterfaceAwg0), englishText, StringComparison.Ordinal);
        Assert.Contains(english.ArtifactLabel(DetectedAWGArtifact.KernelModule), englishText, StringComparison.Ordinal);
        Assert.Contains("re-inspection still detected", englishText, StringComparison.Ordinal);
        Assert.Contains(russian.ArtifactLabel(DetectedAWGArtifact.InterfaceAwg0), russianText, StringComparison.Ordinal);
        Assert.Contains(russian.ArtifactLabel(DetectedAWGArtifact.KernelModule), russianText, StringComparison.Ordinal);
        Assert.Contains("повторная проверка", russianText, StringComparison.Ordinal);

        var empty = new UserFacingError(UserFacingErrorCode.CleanupResidualArtifactsDetected, Artifacts: []);
        Assert.DoesNotContain("()", english.Error(empty), StringComparison.Ordinal);
        Assert.DoesNotContain("()", russian.Error(empty), StringComparison.Ordinal);
    }

    [Fact]
    public void WizardCopy_MatchesMacPhrasesForErrorsLogsAndDevices()
    {
        var russian = new L10n(AppLanguage.Ru);
        var english = new L10n(AppLanguage.En);
        var auth = new UserFacingError(UserFacingErrorCode.AuthenticationFailed);

        Assert.Equal("Неверный логин или пароль", russian.Error(auth));
        Assert.Equal("Invalid username or password", english.Error(auth));

        var connecting = LogMessage.Create(LogMessageKind.Connecting, "root", "203.0.113.10", "22");
        Assert.Equal("Подключение к root@203.0.113.10:22...", russian.Log(connecting));
        Assert.Equal("Connecting to root@203.0.113.10:22...", english.Log(connecting));

        var stage = LogMessage.StageFailure(2, auth);
        Assert.Equal("Ошибка на этапе 2: Неверный логин или пароль", russian.Log(stage));
        Assert.Equal("Stage 2 error: Invalid username or password", english.Log(stage));

        Assert.Equal("Роутер (Keenetic / OpenWrt / MikroTik)", ClientDeviceType.Router.Label(AppLanguage.Ru));
        Assert.Equal("Router (Keenetic / OpenWrt / MikroTik)", ClientDeviceType.Router.Label(AppLanguage.En));
        Assert.Equal("Роутер (AWG)", ClientDeviceType.Router.ShortLabel(AppLanguage.Ru));
        Assert.Equal("Router (AWG)", ClientDeviceType.Router.ShortLabel(AppLanguage.En));

        var tunnels = new ExistingInstallationReport(
            ExistingInstallationKind.ThirdPartyAWG, [], DetectedTunnels: ["awg0", "awg1"]);
        Assert.Contains("awg0, awg1", russian.CleanupConfirmMessage(tunnels), StringComparison.Ordinal);
        Assert.Contains("All detected AmneziaWG tunnels (awg0, awg1)", english.CleanupConfirmMessage(tunnels), StringComparison.Ordinal);
        Assert.Equal("Туннели: awg0, awg1", russian.DetectedTunnelsChip(["awg0", "awg1"]));
        Assert.Equal("Tunnels: awg0, awg1", english.DetectedTunnelsChip(["awg0", "awg1"]));
    }

    [Fact]
    public void HostComputerCopy_SaysPc_AndKeepsMacosClientLabel()
    {
        var english = new L10n(AppLanguage.En);
        var russian = new L10n(AppLanguage.Ru);

        Assert.Equal("Open Folder", english["OpenFolder"]);
        Assert.Equal("Открыть папку", russian["OpenFolder"]);
        Assert.Equal("Credentials stay locally on your PC and are used only to configure your server.", english["P1Hint"]);
        Assert.Equal("Данные хранятся локально на вашем ПК и используются только для настройки сервера.", russian["P1Hint"]);
        Assert.Equal("Local Export on PC", english["ExportCardTitle"]);
        Assert.Equal("Локальный экспорт на ПК", russian["ExportCardTitle"]);
        Assert.Equal("Selected destination folder is not writable — choose another folder on your PC.", english["ExportNotWritable"]);
        Assert.DoesNotContain("Mac", english["Step0Subtitle"], StringComparison.Ordinal);
        Assert.DoesNotContain("Finder", english["OpenFolder"], StringComparison.Ordinal);

        var rollback = LogMessage.Create(LogMessageKind.RollingBackSSHPort, "22", "48221");
        Assert.Equal("Port 48221 unreachable from this PC — rolling SSH back to port 22...", english.Log(rollback));
        Assert.Equal("Порт 48221 недоступен с этого ПК — откат SSH обратно на порт 22...", russian.Log(rollback));
        Assert.Equal("All files saved locally on this PC", english.Log(LogMessage.Create(LogMessageKind.AllFilesSavedLocally)));
        Assert.Equal("Все файлы сохранены на ПК", russian.Log(LogMessage.Create(LogMessageKind.AllFilesSavedLocally)));
        Assert.Equal("macOS", ClientDeviceType.Macos.Label(AppLanguage.En));
        Assert.Equal("macOS", ClientDeviceType.Macos.Label(AppLanguage.Ru));
    }
}
