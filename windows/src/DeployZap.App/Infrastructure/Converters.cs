using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Data;
using Microsoft.UI.Xaml.Media;

namespace DeployZap.App.Infrastructure;

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var visible = value is true;
        if (parameter as string == "Invert") visible = !visible;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) =>
        value is Visibility.Visible ? parameter as string != "Invert" : parameter as string == "Invert";
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) => value is not true;
    public object ConvertBack(object value, Type targetType, object parameter, string language) => value is not true;
}

public sealed class StringToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var visible = !string.IsNullOrWhiteSpace(value as string);
        if (parameter as string == "Invert") visible = !visible;
        if (targetType == typeof(bool)) return visible;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var visible = value is not null;
        if (parameter as string == "Invert") visible = !visible;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class EnumToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var expected = parameter as string;
        var visible = value is not null && expected is not null &&
            (value.ToString()?.Equals(expected, StringComparison.OrdinalIgnoreCase) == true);
        if (expected?.StartsWith("!", StringComparison.Ordinal) == true)
            visible = value?.ToString()?.Equals(expected[1..], StringComparison.OrdinalIgnoreCase) != true;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class BoolToBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var parts = (parameter as string ?? "DzAccentBadgeBrush|Transparent").Split('|');
        var key = value is true ? parts[0] : parts.Length > 1 ? parts[1] : "Transparent";
        return ResourceBrush(key);
    }

    internal static Brush ResourceBrush(string key)
    {
        if (key == "Transparent") return new SolidColorBrush(Microsoft.UI.Colors.Transparent);
        if (key == "White") return new SolidColorBrush(Microsoft.UI.Colors.White);
        var theme = App.MainWindow?.Content is FrameworkElement { ActualTheme: ElementTheme.Light } ? "Light" : "Dark";
        return FindBrush(Application.Current.Resources, key, theme) ?? new SolidColorBrush(Microsoft.UI.Colors.Transparent);
    }

    private static Brush? FindBrush(ResourceDictionary resources, string key, string theme)
    {
        if (resources.ThemeDictionaries.TryGetValue(theme, out var themed) && themed is ResourceDictionary themeResources &&
            themeResources.TryGetValue(key, out var themeValue) && themeValue is Brush themeBrush) return themeBrush;
        foreach (var merged in resources.MergedDictionaries)
        {
            if (FindBrush(merged, key, theme) is { } brush) return brush;
        }
        if (resources.TryGetValue(key, out var direct) && direct is Brush directBrush) return directBrush;
        return null;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class BoolFontWeightConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) =>
        value is true ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Medium;

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class StageStatusFontWeightConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) =>
        value is StageStatus { Kind: StageStatusKind.Running } ? Microsoft.UI.Text.FontWeights.SemiBold : Microsoft.UI.Text.FontWeights.Medium;

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class LogLevelBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var color = value?.ToString()?.ToUpperInvariant() switch
        {
            "COMMAND" => Windows.UI.Color.FromArgb(255, 0x96, 0xCA, 0xFF),
            "SUCCESS" => Windows.UI.Color.FromArgb(255, 0x74, 0xEB, 0x92),
            "WARNING" => Windows.UI.Color.FromArgb(255, 0xFA, 0xD3, 0x55),
            "ERROR" => Windows.UI.Color.FromArgb(255, 0xFF, 0xB5, 0xB0),
            _ => Windows.UI.Color.FromArgb(255, 0xD8, 0xE2, 0xF0)
        };
        return new SolidColorBrush(color);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class ExportedClientFormatsConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not ExportedClientArtifact artifact) return string.Empty;
        var result = (App.ActiveViewModel ?? App.MainWindow?.ViewModel)?.DeploymentResult;
        return ClientDevice.EffectiveFormatSummary(artifact.DeviceType, result?.SavedConfFiles ?? true, result?.SavedQRAndVpnURI ?? true);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class StageStatusGlyphConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) => value switch
    {
        StageStatus status => status.Kind switch
        {
            StageStatusKind.Completed => "\uE73E",
            StageStatusKind.Running => "\uE895",
            StageStatusKind.Failed => "\uEA39",
            _ => string.Empty
        },
        _ => string.Empty
    };

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class StageStatusBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = value is StageStatus status ? status.Kind switch
        {
            StageStatusKind.Completed => "TextFillColorPrimaryBrush",
            StageStatusKind.Running => "TextFillColorPrimaryBrush",
            StageStatusKind.Failed => "DzErrorBrush",
            _ => "TextFillColorSecondaryBrush"
        } : "TextFillColorSecondaryBrush";
        return BoolToBrushConverter.ResourceBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class StageStatusBackgroundConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var key = value is StageStatus status ? status.Kind switch
        {
            StageStatusKind.Running => "DzActiveStepBrush",
            StageStatusKind.Failed => "DzErrorBadgeBrush",
            _ => "Transparent"
        } : "Transparent";
        return BoolToBrushConverter.ResourceBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class StageStatusVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var expected = parameter as string ?? "Pending";
        var visible = value is StageStatus status && status.Kind.ToString().Equals(expected, StringComparison.OrdinalIgnoreCase);
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class HistoryStatusConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not ServerHistoryEntry entry) return string.Empty;
        var vm = App.ActiveViewModel ?? App.MainWindow?.ViewModel;
        return vm?.Text.HistoryStatus(entry.Status) ?? entry.Status.Kind.ToString();
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class HistoryStatusBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var kind = value is ServerHistoryEntry entry ? entry.Status.Kind : ServerHistoryStatusKind.InProgress;
        var part = parameter as string ?? "foreground";
        var key = (kind, part) switch
        {
            (ServerHistoryStatusKind.Completed, "fill") => "DzOkBadgeBrush",
            (ServerHistoryStatusKind.Completed, "stroke") => "DzOkStrokeBrush",
            (ServerHistoryStatusKind.Completed, _) => "DzOkBrush",
            (ServerHistoryStatusKind.Failed, "fill") => "DzErrorBadgeBrush",
            (ServerHistoryStatusKind.Failed, "stroke") => "DzErrorStrokeBrush",
            (ServerHistoryStatusKind.Failed, _) => "DzErrorBrush",
            (_, "fill") => "DzWarningBadgeBrush",
            (_, "stroke") => "DzWarningStrokeBrush",
            _ => "DzWarningBrush"
        };
        return BoolToBrushConverter.ResourceBrush(key);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class HistoryDetailConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not ServerHistoryEntry entry) return string.Empty;
        var vm = App.ActiveViewModel ?? App.MainWindow?.ViewModel;
        var devices = vm?.Text.DevicesCount(entry.Config.Clients.Count) ?? string.Empty;
        return $"SSH :{entry.ActiveSSHPortDisplay} · {entry.Config.ServerName} · {devices}";
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class HistoryLogAvailableConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not ServerHistoryEntry entry) return false;
        var vm = App.ActiveViewModel ?? App.MainWindow?.ViewModel;
        if (vm?.IsStep1Busy == true) return false;
        var path = SessionLogWriter.ResolveLogFilePath(entry.LogFilePath, entry.DisplayHost);
        return path is not null && File.Exists(path);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class ClientDeviceTypeConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not ClientDeviceType type) return string.Empty;
        var vm = App.ActiveViewModel ?? App.MainWindow?.ViewModel;
        return type.ShortLabel(vm?.Language ?? AppLanguage.En);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class ClientDeviceGlyphConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) => value is ClientDeviceType type
        ? type switch
        {
            ClientDeviceType.Ios or ClientDeviceType.Android => "\uE8EA",
            ClientDeviceType.Macos => "\uE7F8",
            ClientDeviceType.Windows => "\uE977",
            ClientDeviceType.Linux => "\uE756",
            _ => "\uE701"
        }
        : "\uE8FD";

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class ClientFormatsConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not ClientDevice client) return string.Empty;
        var config = (App.ActiveViewModel ?? App.MainWindow?.ViewModel)?.Config;
        return ClientDevice.EffectiveFormatSummary(client.Type, config?.SaveConfFiles ?? true, config?.SaveQRAndVpnURI ?? true);
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class ClientCompatibilityTipConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not ClientDevice client) return targetType == typeof(Visibility) ? Visibility.Collapsed : string.Empty;
        var vm = App.ActiveViewModel ?? App.MainWindow?.ViewModel;
        var ru = vm?.Language == AppLanguage.Ru;
        var text = client.Type switch
        {
            ClientDeviceType.Macos => ru
                ? "Совет: если AmneziaVPN на macOS не подключается, включите «Для macOS (без CPS)» в расширенных параметрах на Шаге 3."
                : "Tip: If AmneziaVPN on macOS won't connect, enable \"For macOS (no CPS)\" in Advanced settings on Step 3.",
            ClientDeviceType.Router when vm?.Config.ProtocolVersion == AWGProtocolVersion.V31 => ru
                ? "Для AWG 3.1 нужна актуальная прошивка роутера (KeeneticOS 5.2+, OpenWrt с AWG 3.1 или MikroTik). Для старых прошивок выберите AWG 2.0."
                : "AWG 3.1 requires recent router firmware (KeeneticOS 5.2+, OpenWrt with AWG 3.1, or MikroTik). For older firmware, choose AWG 2.0.",
            ClientDeviceType.Router => ru
                ? "AWG 2.0 поддерживается большинством прошивок роутеров (Keenetic, OpenWrt, GL.iNet)."
                : "AWG 2.0 is widely supported on Keenetic, OpenWrt, and GL.iNet routers.",
            _ => string.Empty
        };
        var quiet = client.Type == ClientDeviceType.Macos && vm?.Config.DisableCPS == true;
        if (targetType == typeof(Visibility))
        {
            if (string.IsNullOrEmpty(text)) return Visibility.Collapsed;
            var mode = parameter as string;
            var show = mode == "Quiet" ? quiet : mode != "Accent" || !quiet;
            return show ? Visibility.Visible : Visibility.Collapsed;
        }
        return text;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class ClientNameErrorVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        if (value is not ClientDevice client) return Visibility.Collapsed;
        var vm = App.ActiveViewModel ?? App.MainWindow?.ViewModel;
        var duplicate = vm is not null && client.Name.Length > 0 && vm.Config.Clients.Count(item =>
            item.Name.Equals(client.Name, StringComparison.OrdinalIgnoreCase)) > 1;
        var visible = parameter as string == "Duplicate" ? duplicate : !client.IsValidName;
        return visible ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class BoolTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language)
    {
        var keys = (parameter as string ?? "Done|Pending").Split('|');
        var key = value is true ? keys[0] : keys.Length > 1 ? keys[1] : keys[0];
        return (App.ActiveViewModel ?? App.MainWindow?.ViewModel)?.Text[key] ?? key;
    }

    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}

public sealed class UppercaseTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, string language) => value?.ToString()?.ToUpperInvariant() ?? string.Empty;
    public object ConvertBack(object value, Type targetType, object parameter, string language) => throw new NotSupportedException();
}
