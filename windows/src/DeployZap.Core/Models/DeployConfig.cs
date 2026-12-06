using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using DeployZap.Core.Infrastructure;

namespace DeployZap.Core.Models;

public enum AWGProtocolVersion { V31, V20 }
public enum AWGPortMode { Random, Port443, Custom }
public enum AWGPreset { Default, Mobile }
public enum AWGRoutingMode { All, Amnezia, Custom }
public enum IPv6Policy { Disable, AllowHost, EnableTunnel }

public sealed class DeployConfig : ObservableObject
{
    private const string PasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*_-+=?";
    private static readonly Regex Fail2banDurationRegex = new("^[0-9]+[smhdwySMHDWY]?$", RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private string _host = string.Empty;
    private string _sshUser = "root";
    private string _currentPassword = string.Empty;
    private string _currentSSHPort = "22";
    private bool _changeRootPassword = true;
    private string _newRootPassword = GenerateStrongPassword();
    private bool _changeSSHPort = true;
    private string _newSSHPort = GenerateRandomSSHPort().ToString(CultureInfo.InvariantCulture);
    private AWGProtocolVersion _protocolVersion = AWGProtocolVersion.V31;
    private AWGPortMode _awgPortMode = AWGPortMode.Random;
    private string _customAWGPort = "39743";
    private AWGPreset _obfuscationPreset = AWGPreset.Default;
    private AWGRoutingMode _routingMode = AWGRoutingMode.All;
    private string _customRouteCIDRs = string.Empty;
    private string _serverName = "DeployZap VPN";
    private bool _cleanUbuntuPackages = true;
    private string _tunnelSubnet = "10.9.9.1/24";
    private string _clientDNS = "1.1.1.1, 1.0.0.1";
    private IPv6Policy _ipv6Policy = IPv6Policy.Disable;
    private bool _isolateClients = true;
    private bool _disableCPS;
    private bool _disablePSK;
    private string _customEndpoint = string.Empty;
    private string _fail2banBanTime = "1y";
    private string _fail2banFindTime = "2h";
    private int _fail2banMaxRetry = 2;
    private string _fail2banExtraIgnoreIPs = string.Empty;
    private ObservableCollection<ClientDevice> _clients;
    private string _exportFolderPath;
    private bool _saveServerAccessFile = true;
    private bool _saveConfFiles = true;
    private bool _saveQRAndVpnURI = true;

    public DeployConfig()
    {
        _clients = new ObservableCollection<ClientDevice>
        {
            new("iphone_1", ClientDeviceType.Ios),
            new("macbook_1", ClientDeviceType.Macos)
        };
        _exportFolderPath = DefaultExportFolder(string.Empty);
        AttachClients();
    }

    public string Host { get => _host; set => Update(ref _host, value); }
    public string SshUser { get => _sshUser; set => Update(ref _sshUser, value); }

    [JsonIgnore]
    public string CurrentPassword { get => _currentPassword; set => Update(ref _currentPassword, value); }

    public string CurrentSSHPort { get => _currentSSHPort; set => Update(ref _currentSSHPort, value); }
    public bool ChangeRootPassword { get => _changeRootPassword; set => Update(ref _changeRootPassword, value); }

    [JsonIgnore]
    public string NewRootPassword { get => _newRootPassword; set => Update(ref _newRootPassword, value); }

    public bool ChangeSSHPort { get => _changeSSHPort; set => Update(ref _changeSSHPort, value); }
    public string NewSSHPort { get => _newSSHPort; set => Update(ref _newSSHPort, value); }
    public AWGProtocolVersion ProtocolVersion { get => _protocolVersion; set => Update(ref _protocolVersion, value); }
    public AWGPortMode AwgPortMode { get => _awgPortMode; set => Update(ref _awgPortMode, value); }
    public string CustomAWGPort { get => _customAWGPort; set => Update(ref _customAWGPort, value); }
    public AWGPreset ObfuscationPreset { get => _obfuscationPreset; set => Update(ref _obfuscationPreset, value); }
    public AWGRoutingMode RoutingMode { get => _routingMode; set => Update(ref _routingMode, value); }
    public string CustomRouteCIDRs { get => _customRouteCIDRs; set => Update(ref _customRouteCIDRs, value); }
    public string ServerName { get => _serverName; set => Update(ref _serverName, value); }
    public bool CleanUbuntuPackages { get => _cleanUbuntuPackages; set => Update(ref _cleanUbuntuPackages, value); }
    public string TunnelSubnet { get => _tunnelSubnet; set => Update(ref _tunnelSubnet, value); }
    public string ClientDNS { get => _clientDNS; set => Update(ref _clientDNS, value); }
    public IPv6Policy Ipv6Policy { get => _ipv6Policy; set => Update(ref _ipv6Policy, value); }
    public bool IsolateClients { get => _isolateClients; set => Update(ref _isolateClients, value); }
    public bool DisableCPS { get => _disableCPS; set => Update(ref _disableCPS, value); }
    public bool DisablePSK { get => _disablePSK; set => Update(ref _disablePSK, value); }
    public string CustomEndpoint { get => _customEndpoint; set => Update(ref _customEndpoint, value); }
    public string Fail2banBanTime { get => _fail2banBanTime; set => Update(ref _fail2banBanTime, value); }
    public string Fail2banFindTime { get => _fail2banFindTime; set => Update(ref _fail2banFindTime, value); }
    public int Fail2banMaxRetry { get => _fail2banMaxRetry; set => Update(ref _fail2banMaxRetry, value); }
    public string Fail2banExtraIgnoreIPs { get => _fail2banExtraIgnoreIPs; set => Update(ref _fail2banExtraIgnoreIPs, value); }

    public ObservableCollection<ClientDevice> Clients
    {
        get => _clients;
        set
        {
            if (ReferenceEquals(_clients, value)) return;
            DetachClients();
            _clients = value ?? new ObservableCollection<ClientDevice>();
            AttachClients();
            NotifyStateChanged();
        }
    }

    public string ExportFolderPath { get => _exportFolderPath; set => Update(ref _exportFolderPath, value); }
    public bool SaveServerAccessFile { get => _saveServerAccessFile; set => Update(ref _saveServerAccessFile, value); }
    public bool SaveConfFiles { get => _saveConfFiles; set => Update(ref _saveConfFiles, value); }
    public bool SaveQRAndVpnURI { get => _saveQRAndVpnURI; set => Update(ref _saveQRAndVpnURI, value); }

    [JsonIgnore] public string TrimmedHost => Host.Trim();
    [JsonIgnore] public int? InitialSSHPortNumber => ParseValidPort(CurrentSSHPort);
    [JsonIgnore] public int? TargetSSHPortNumber => ChangeSSHPort ? ParseValidPort(NewSSHPort) : InitialSSHPortNumber;
    [JsonIgnore] public string ActivePasswordAfterHardening => ChangeRootPassword ? NewRootPassword : CurrentPassword;
    [JsonIgnore] public int? CustomAWGPortNumber => ParseValidPort(CustomAWGPort);

    [JsonIgnore]
    public bool HasPortConflictWithAWG
    {
        get
        {
            if (TargetSSHPortNumber is not { } sshPort) return false;
            return AwgPortMode switch
            {
                AWGPortMode.Random => false,
                AWGPortMode.Port443 => sshPort == 443,
                AWGPortMode.Custom => CustomAWGPortNumber == sshPort,
                _ => false
            };
        }
    }

    [JsonIgnore]
    public bool IsStep1Valid
    {
        get
        {
            var user = SshUser.Trim();
            return !string.IsNullOrWhiteSpace(TrimmedHost) && !TrimmedHost.StartsWith('-') &&
                   !string.IsNullOrWhiteSpace(user) && !user.StartsWith('-') &&
                   !string.IsNullOrEmpty(CurrentPassword) && IsASCIIPassword(CurrentPassword) &&
                   InitialSSHPortNumber is not null;
        }
    }

    [JsonIgnore]
    public bool IsNewSSHPortValid => ParseValidPort(NewSSHPort) is { } port && port != 22;

    [JsonIgnore]
    public bool IsStep2Valid =>
        (!ChangeRootPassword || (NewRootPassword.Length >= 8 && IsASCIIPassword(NewRootPassword))) &&
        (!ChangeSSHPort || IsNewSSHPortValid);

    [JsonIgnore]
    public bool IsStep3Valid =>
        (AwgPortMode != AWGPortMode.Custom || CustomAWGPortNumber is not null) &&
        !HasPortConflictWithAWG &&
        (RoutingMode != AWGRoutingMode.Custom || IsValidCustomRouteCIDRs(CustomRouteCIDRs)) &&
        IsValidTunnelCIDR(TunnelSubnet) && IsValidDNSList(ClientDNS) &&
        IsValidFail2banDuration(Fail2banBanTime) && IsValidFail2banDuration(Fail2banFindTime) &&
        IsValidFail2banIgnoreList(Fail2banExtraIgnoreIPs) && !string.IsNullOrWhiteSpace(ServerName);

    [JsonIgnore]
    public bool IsStep4Valid
    {
        get
        {
            if (Clients.Count == 0 || string.IsNullOrWhiteSpace(ExportFolderPath)) return false;
            var names = Clients.Select(client => client.Name.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
            return names.Count == Clients.Count && Clients.All(client => client.IsValidName) &&
                   (SaveServerAccessFile || SaveConfFiles || SaveQRAndVpnURI);
        }
    }

    [JsonIgnore] public bool IsTunnelSubnetValid => IsValidTunnelCIDR(TunnelSubnet);
    [JsonIgnore] public bool IsClientDNSValid => IsValidDNSList(ClientDNS);
    [JsonIgnore] public bool IsCustomRoutesValid => IsValidCustomRouteCIDRs(CustomRouteCIDRs);
    [JsonIgnore] public bool AreFail2banDurationsValid => IsValidFail2banDuration(Fail2banBanTime) && IsValidFail2banDuration(Fail2banFindTime);
    [JsonIgnore] public bool IsFail2banIgnoreListValid => IsValidFail2banIgnoreList(Fail2banExtraIgnoreIPs);

    public DeployConfig WithoutPasswords()
    {
        var copy = (DeployConfig)MemberwiseClone();
        copy._currentPassword = string.Empty;
        copy._newRootPassword = string.Empty;
        copy._clients = new ObservableCollection<ClientDevice>(
            Clients.Select(client => new ClientDevice(client.Name, client.Type, client.Id)));
        copy.ClearPropertyChangedHandlers();
        copy.AttachClients();
        return copy;
    }

    public IReadOnlyList<string> BuildInstallerArguments(int activeSSHPort)
    {
        if (activeSSHPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(activeSSHPort));
        var args = new List<string>
        {
            "--yes",
            "--no-reboot",
            "--no-color",
            $"--protocol={ProtocolRawValue(ProtocolVersion)}",
            $"--ssh-port={activeSSHPort}",
            $"--preset={(ObfuscationPreset == AWGPreset.Mobile ? "mobile" : "default")}"
        };

        switch (AwgPortMode)
        {
            case AWGPortMode.Port443:
                args.Add("--port=443");
                break;
            case AWGPortMode.Custom when CustomAWGPortNumber is { } port:
                args.Add($"--port={port}");
                break;
        }

        var cleanSubnet = TunnelSubnet.Trim();
        if (cleanSubnet.Length > 0) args.Add($"--subnet={cleanSubnet}");

        switch (Ipv6Policy)
        {
            case IPv6Policy.Disable:
                args.Add("--disallow-ipv6");
                break;
            case IPv6Policy.AllowHost:
                args.Add("--allow-ipv6");
                break;
            case IPv6Policy.EnableTunnel:
                args.Add("--allow-ipv6");
                args.Add("--allow-ipv6-tunnel");
                break;
        }

        switch (RoutingMode)
        {
            case AWGRoutingMode.All:
                args.Add("--route-all");
                break;
            case AWGRoutingMode.Amnezia:
                args.Add("--route-amnezia");
                break;
            case AWGRoutingMode.Custom:
                var cidrs = string.Join(',', CustomRouteCIDRs.Split(',').Select(item => item.Trim()).Where(item => item.Length > 0));
                args.Add($"--route-custom={cidrs}");
                break;
        }

        if (!CleanUbuntuPackages) args.Add("--keep-packages");
        args.Add($"--isolation={(IsolateClients ? "on" : "off")}");
        var safeName = SanitizeServerName(ServerName);
        if (safeName.Length > 0) args.Add($"--server-name={safeName}");
        if (DisableCPS) args.Add("--no-cps");
        if (DisablePSK) args.Add("--no-psk");
        var endpoint = CustomEndpoint.Trim();
        if (endpoint.Length > 0) args.Add($"--endpoint={endpoint}");
        return args;
    }

    public static string ProtocolRawValue(AWGProtocolVersion version) => version switch
    {
        AWGProtocolVersion.V31 => "3.1",
        AWGProtocolVersion.V20 => "2.0",
        _ => throw new ArgumentOutOfRangeException(nameof(version))
    };

    public static string DefaultExportFolder(string host)
    {
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (string.IsNullOrWhiteSpace(desktop))
        {
            desktop = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Desktop");
        }

        var invalid = Path.GetInvalidFileNameChars();
        var clean = new string(host.Trim().Select(character => character is ':' or '/' || invalid.Contains(character) ? '_' : character).ToArray());
        return Path.Combine(desktop, clean.Length == 0 ? "DeployZap_Export" : $"DeployZap_{clean}");
    }

    public static int? ParseValidPort(string? raw)
    {
        if (!int.TryParse(raw?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
        {
            return null;
        }
        return port;
    }

    public static bool IsValidTunnelCIDR(string cidr) => IsValidCIDR(cidr, 16, 30, null, null);

    public static bool IsValidCIDR(string? raw, int ipv4Min = 0, int ipv4Max = 32, int? ipv6Min = 0, int? ipv6Max = 128)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Any(character => character > 127 || char.IsWhiteSpace(character))) return false;
        var parts = trimmed.Split('/');
        if (parts.Length != 2 || parts.Any(string.IsNullOrEmpty)) return false;
        if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix)) return false;
        if (IsValidIPv4(parts[0])) return prefix >= ipv4Min && prefix <= ipv4Max;
        return IsValidIPv6(parts[0]) && ipv6Min.HasValue && ipv6Max.HasValue && prefix >= ipv6Min.Value && prefix <= ipv6Max.Value;
    }

    public static bool IsValidCustomRouteCIDRs(string? raw)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Contains('\n') || trimmed.Contains('\r')) return false;
        return trimmed.Split(',').All(item => IsValidCIDR(item.Trim()));
    }

    public static bool IsValidFail2banDuration(string? raw)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed)) return false;
        if (trimmed == "-1") return true;
        if (!Fail2banDurationRegex.IsMatch(trimmed)) return false;
        var digits = char.IsLetter(trimmed[^1]) ? trimmed[..^1] : trimmed;
        return ulong.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out var value) && value > 0;
    }

    public static bool IsValidFail2banIgnoreList(string? raw)
    {
        var trimmed = raw?.Trim() ?? string.Empty;
        if (trimmed.Length == 0) return true;
        if (trimmed.Contains('\n') || trimmed.Contains('\r')) return false;
        var tokens = trimmed.Split([',', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return tokens.Length > 0 && tokens.All(token => IsValidIPAddress(token) || IsValidCIDR(token));
    }

    public static bool IsValidIPAddress(string? raw)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Any(character => character > 127 || char.IsWhiteSpace(character))) return false;
        return IsValidIPv4(trimmed) || IsValidIPv6(trimmed);
    }

    public static bool IsValidDNSList(string? raw)
    {
        var trimmed = raw?.Trim() ?? string.Empty;
        if (trimmed.Length == 0) return true;
        if (trimmed.Contains('\n') || trimmed.Contains('\r')) return false;
        return trimmed.Split(',').All(item => IsValidIPAddress(item.Trim()));
    }

    public static string? NormalizedDNSList(string? raw)
    {
        var trimmed = raw?.Trim() ?? string.Empty;
        if (trimmed.Length == 0) return string.Empty;
        return IsValidDNSList(trimmed)
            ? string.Join(", ", trimmed.Split(',').Select(item => item.Trim()))
            : null;
    }

    public static string SanitizeServerName(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return string.Empty;
        var filtered = new StringBuilder(raw.Length);
        foreach (var rune in raw.EnumerateRunes())
        {
            if (rune.Value is not (39 or 34 or 92 or 10 or 13 or 9)) filtered.Append(rune.ToString());
        }

        var result = new StringBuilder(filtered.Length);
        var count = 0;
        foreach (var rune in filtered.ToString().Trim().EnumerateRunes())
        {
            if (count++ == 128) break;
            result.Append(rune.ToString());
        }
        return result.ToString();
    }

    public static string GenerateStrongPassword(int length = 20)
    {
        if (length < 0) throw new ArgumentOutOfRangeException(nameof(length));
        var result = new StringBuilder(length);
        for (var index = 0; index < length; index++)
        {
            result.Append(PasswordAlphabet[RandomNumberGenerator.GetInt32(PasswordAlphabet.Length)]);
        }
        return result.ToString();
    }

    public static int GenerateRandomSSHPort()
    {
        ReadOnlySpan<int> excluded = [22, 443, 39743, 51820, 51821];
        for (var attempt = 0; attempt < 20; attempt++)
        {
            var candidate = RandomNumberGenerator.GetInt32(20000, 59000);
            if (!excluded.Contains(candidate)) return candidate;
        }
        return 48291;
    }

    public static bool IsASCIIPassword(string? password) =>
        password is not null && password.All(character => character is >= (char)0x21 and <= (char)0x7e);

    public static string FilterASCIIPassword(string? raw) =>
        string.Concat((raw ?? string.Empty).Where(character => character is >= (char)0x21 and <= (char)0x7e));

    public static int PasswordStrengthBits(string? password)
    {
        if (string.IsNullOrEmpty(password)) return 0;
        var pool = 0;
        if (password.Any(char.IsLower)) pool += 26;
        if (password.Any(char.IsUpper)) pool += 26;
        if (password.Any(char.IsDigit)) pool += 10;
        if (password.Any(character => !char.IsLetterOrDigit(character))) pool += 24;
        return pool == 0 ? 0 : (int)(password.Length * Math.Log2(pool));
    }

    private void Update<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (SetField(ref field, value, propertyName)) NotifyStateChanged();
    }

    private void AttachClients()
    {
        _clients.CollectionChanged += ClientsChanged;
        foreach (var client in _clients) client.PropertyChanged += ClientChanged;
    }

    private void DetachClients()
    {
        _clients.CollectionChanged -= ClientsChanged;
        foreach (var client in _clients) client.PropertyChanged -= ClientChanged;
    }

    private void ClientsChanged(object? sender, NotifyCollectionChangedEventArgs args)
    {
        if (args.OldItems is not null)
            foreach (ClientDevice client in args.OldItems) client.PropertyChanged -= ClientChanged;
        if (args.NewItems is not null)
            foreach (ClientDevice client in args.NewItems) client.PropertyChanged += ClientChanged;
        NotifyStateChanged();
    }

    private void ClientChanged(object? sender, PropertyChangedEventArgs args) => NotifyStateChanged();

    private static bool IsValidIPv4(string value)
    {
        var parts = value.Split('.');
        if (parts.Length != 4) return false;
        foreach (var part in parts)
        {
            if (part.Length is 0 or > 3 || !part.All(character => character is >= '0' and <= '9')) return false;
            if (!byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _)) return false;
        }
        return IPAddress.TryParse(value, out var address) && address.AddressFamily == AddressFamily.InterNetwork;
    }

    private static bool IsValidIPv6(string value) =>
        value.Contains(':') && !value.Contains('%') && !value.Contains(":::", StringComparison.Ordinal) &&
        IPAddress.TryParse(value, out var address) && address.AddressFamily == AddressFamily.InterNetworkV6;
}
