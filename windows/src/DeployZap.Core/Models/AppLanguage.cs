namespace DeployZap.Core.Models;

public static class ClientDeviceTypeExtensions
{
    public static string Label(this ClientDeviceType type, AppLanguage language) => (type, language) switch
    {
        (ClientDeviceType.Ios, _) => "iPhone / iPad",
        (ClientDeviceType.Android, _) => "Android",
        (ClientDeviceType.Macos, _) => "macOS",
        (ClientDeviceType.Windows, _) => "Windows",
        (ClientDeviceType.Linux, _) => "Linux",
        (ClientDeviceType.Router, AppLanguage.Ru) => "Роутер (Keenetic / OpenWrt / MikroTik)",
        (ClientDeviceType.Router, _) => "Router (Keenetic / OpenWrt / MikroTik)",
        _ => type.ToString()
    };

    public static string ShortLabel(this ClientDeviceType type, AppLanguage language) => type == ClientDeviceType.Router
        ? language == AppLanguage.Ru ? "Роутер (AWG)" : "Router (AWG)"
        : type.Label(language);
}
