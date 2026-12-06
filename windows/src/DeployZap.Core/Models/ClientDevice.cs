using System.Text;
using System.Text.Json.Serialization;
using DeployZap.Core.Infrastructure;

namespace DeployZap.Core.Models;

public enum ClientDeviceType
{
    Ios,
    Android,
    Macos,
    Windows,
    Linux,
    Router
}

public sealed class ClientDevice : ObservableObject
{
    private string _name = string.Empty;
    private ClientDeviceType _type;

    public ClientDevice()
    {
    }

    public ClientDevice(string name, ClientDeviceType type, Guid? id = null)
    {
        Id = id ?? Guid.NewGuid();
        _name = name;
        _type = type;
    }

    public Guid Id { get; set; } = Guid.NewGuid();

    public string Name
    {
        get => _name;
        set
        {
            if (SetField(ref _name, value))
            {
                NotifyStateChanged();
            }
        }
    }

    public ClientDeviceType Type
    {
        get => _type;
        set
        {
            if (SetField(ref _type, value))
            {
                NotifyStateChanged();
            }
        }
    }

    [JsonIgnore]
    public bool IsValidName => Name.Length is > 0 and <= 63 && Name.All(IsAllowedNameCharacter) && !IsReservedDeviceName(Name);

    public static string SanitizeName(string? raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return string.Empty;
        }

        var result = new StringBuilder(raw.Length);
        var count = 0;
        foreach (var rune in raw.EnumerateRunes())
        {
            if (count == 63)
            {
                break;
            }

            result.Append(rune.Value is >= 0 and <= 127 && IsAllowedNameCharacter((char)rune.Value)
                ? (char)rune.Value
                : '_');
            count++;
        }

        var sanitized = result.ToString();
        return IsReservedDeviceName(sanitized) ? AppendReservedSuffix(sanitized) : sanitized;
    }

    public static string DefaultNamePrefix(ClientDeviceType type) => type switch
    {
        ClientDeviceType.Ios => "iphone",
        ClientDeviceType.Android => "android",
        ClientDeviceType.Macos => "macbook",
        ClientDeviceType.Windows => "win_pc",
        ClientDeviceType.Linux => "linux",
        ClientDeviceType.Router => "router",
        _ => throw new ArgumentOutOfRangeException(nameof(type))
    };

    public static ClientExportRequirements ExportRequirements(
        ClientDeviceType type,
        bool saveConf,
        bool saveQrAndVpnUri)
    {
        if (!saveQrAndVpnUri)
        {
            return new ClientExportRequirements(saveConf, false, false);
        }

        return type switch
        {
            ClientDeviceType.Ios or ClientDeviceType.Android => new(saveConf, true, true),
            ClientDeviceType.Macos or ClientDeviceType.Windows => new(saveConf, true, false),
            ClientDeviceType.Linux or ClientDeviceType.Router => new(saveConf, false, false),
            _ => throw new ArgumentOutOfRangeException(nameof(type))
        };
    }

    public static string EffectiveFormatSummary(ClientDeviceType type, bool saveConf, bool saveQrAndVpnUri)
    {
        var requirements = ExportRequirements(type, saveConf, saveQrAndVpnUri);
        var parts = new List<string>(3);
        if (requirements.RequiresConf) parts.Add(".conf");
        if (requirements.RequiresQr) parts.Add("QR");
        if (requirements.RequiresVpnUri) parts.Add("vpn://");
        return parts.Count == 0 ? "—" : string.Join(" + ", parts);
    }

    private static bool IsAllowedNameCharacter(char value) =>
        value is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '_' or '-';

    // Windows treats "CON.txt" as the device CON, so the stem before the first dot is what matters.
    private static bool IsReservedDeviceName(string name)
    {
        var dot = name.IndexOf('.');
        var stem = dot >= 0 ? name[..dot] : name;
        if (stem.Equals("CON", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
            stem.Equals("NUL", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return stem.Length == 4 && stem[3] is >= '1' and <= '9' &&
            (stem.StartsWith("COM", StringComparison.OrdinalIgnoreCase) ||
             stem.StartsWith("LPT", StringComparison.OrdinalIgnoreCase));
    }

    // Suffix the stem. Appending after ".txt" would still be the reserved device.
    private static string AppendReservedSuffix(string name)
    {
        var dot = name.IndexOf('.');
        var stem = dot >= 0 ? name[..dot] : name;
        var tail = dot >= 0 ? name[dot..] : string.Empty;
        var room = 63 - 2 - tail.Length;
        if (room < 0)
        {
            tail = tail[..(63 - 2)];
            room = 0;
        }

        if (stem.Length > room) stem = stem[..room];
        return stem + "_x" + tail;
    }
}

public readonly record struct ClientExportRequirements(bool RequiresConf, bool RequiresVpnUri, bool RequiresQr);
