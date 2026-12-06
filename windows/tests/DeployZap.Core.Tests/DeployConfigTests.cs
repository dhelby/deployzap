using System.Collections.ObjectModel;
using DeployZap.Core.Models;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class DeployConfigTests
{
    [Theory]
    [InlineData("1", 1)]
    [InlineData(" 22 ", 22)]
    [InlineData("00022", 22)]
    [InlineData("65535", 65535)]
    public void ParseValidPort_AcceptsInvariantDecimalPorts(string raw, int expected) =>
        Assert.Equal(expected, DeployConfig.ParseValidPort(raw));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("65536")]
    [InlineData("-1")]
    [InlineData("+22")]
    [InlineData("22.0")]
    [InlineData("2 2")]
    public void ParseValidPort_RejectsInvalidValues(string? raw) =>
        Assert.Null(DeployConfig.ParseValidPort(raw));

    [Theory]
    [InlineData("example.com", "root", "Password!1", "22", true)]
    [InlineData("  example.com  ", " admin ", "!", "65535", true)]
    [InlineData("", "root", "Password!1", "22", false)]
    [InlineData("-example.com", "root", "Password!1", "22", false)]
    [InlineData("example.com", "", "Password!1", "22", false)]
    [InlineData("example.com", "-root", "Password!1", "22", false)]
    [InlineData("example.com", "root", "", "22", false)]
    [InlineData("example.com", "root", "пароль", "22", false)]
    [InlineData("example.com", "root", "has space", "22", false)]
    [InlineData("example.com", "root", "Password!1", "0", false)]
    public void Step1Validation_ChecksCredentialsAndPort(string host, string user, string password, string port, bool expected)
    {
        var config = new DeployConfig { Host = host, SshUser = user, CurrentPassword = password, CurrentSSHPort = port };
        Assert.Equal(expected, config.IsStep1Valid);
    }

    [Theory]
    [InlineData(true, "12345678", true, "2222", true)]
    [InlineData(false, "", false, "22", true)]
    [InlineData(true, "1234567", false, "22", false)]
    [InlineData(true, "пароль123", false, "22", false)]
    [InlineData(false, "", true, "22", false)]
    [InlineData(false, "", true, "0", false)]
    public void Step2Validation_ChecksPasswordAndNewPort(
        bool changePassword, string password, bool changePort, string newPort, bool expected)
    {
        var config = new DeployConfig
        {
            ChangeRootPassword = changePassword,
            NewRootPassword = password,
            ChangeSSHPort = changePort,
            NewSSHPort = newPort
        };
        Assert.Equal(expected, config.IsStep2Valid);
    }

    [Fact]
    public void Step3Validation_AcceptsCompleteCustomConfiguration()
    {
        var config = new DeployConfig
        {
            AwgPortMode = AWGPortMode.Custom,
            CustomAWGPort = "51820",
            RoutingMode = AWGRoutingMode.Custom,
            CustomRouteCIDRs = "10.0.0.0/8, 2001:db8::/32",
            TunnelSubnet = "10.9.9.1/24",
            ClientDNS = "1.1.1.1, 2606:4700:4700::1111",
            Fail2banBanTime = "-1",
            Fail2banFindTime = "2h",
            Fail2banExtraIgnoreIPs = "192.0.2.1, 198.51.100.0/24 ::1",
            ServerName = "VPN"
        };
        Assert.True(config.IsStep3Valid);
    }

    [Theory]
    [InlineData(AWGPortMode.Port443, "", "443", true)]
    [InlineData(AWGPortMode.Custom, "2222", "2222", true)]
    [InlineData(AWGPortMode.Custom, "2222", "2223", false)]
    [InlineData(AWGPortMode.Random, "", "443", false)]
    public void PortConflict_DetectsOnlyConfiguredConflicts(AWGPortMode mode, string customPort, string sshPort, bool expected)
    {
        var config = new DeployConfig
        {
            AwgPortMode = mode,
            CustomAWGPort = customPort,
            ChangeSSHPort = true,
            NewSSHPort = sshPort
        };
        Assert.Equal(expected, config.HasPortConflictWithAWG);
        Assert.Equal(!expected, config.IsStep3Valid);
    }

    [Theory]
    [InlineData("10.0.0.1/16", true)]
    [InlineData("10.0.0.1/30", true)]
    [InlineData("10.0.0.1/15", false)]
    [InlineData("10.0.0.1/31", false)]
    [InlineData("2001:db8::1/64", false)]
    [InlineData("10.0.0.1 /24", false)]
    [InlineData("999.0.0.1/24", false)]
    public void TunnelCidrValidation_EnforcesIpv4Range(string raw, bool expected) =>
        Assert.Equal(expected, DeployConfig.IsValidTunnelCIDR(raw));

    [Theory]
    [InlineData("0.0.0.0/0, 192.168.0.0/16", true)]
    [InlineData("2001:db8::/32", true)]
    [InlineData("", false)]
    [InlineData("10.0.0.0/8,,192.168.0.0/16", false)]
    [InlineData("10.0.0.0/8\n192.168.0.0/16", false)]
    [InlineData("example.com/24", false)]
    public void CustomRouteValidation_ChecksEveryEntry(string raw, bool expected) =>
        Assert.Equal(expected, DeployConfig.IsValidCustomRouteCIDRs(raw));

    [Theory]
    [InlineData("1", true)]
    [InlineData("2h", true)]
    [InlineData("1Y", true)]
    [InlineData("-1", true)]
    [InlineData("0", false)]
    [InlineData("0h", false)]
    [InlineData("1.5h", false)]
    [InlineData("1 h", false)]
    [InlineData("", false)]
    public void Fail2banDurationValidation_RejectsZeroAndMalformedValues(string raw, bool expected) =>
        Assert.Equal(expected, DeployConfig.IsValidFail2banDuration(raw));

    [Theory]
    [InlineData("", true)]
    [InlineData("127.0.0.1, ::1 10.0.0.0/8", true)]
    [InlineData("example.com", false)]
    [InlineData("127.0.0.1\n::1", false)]
    [InlineData("fe80::1%lo0", false)]
    public void Fail2banIgnoreValidation_AcceptsOnlyAddressesAndCidrs(string raw, bool expected) =>
        Assert.Equal(expected, DeployConfig.IsValidFail2banIgnoreList(raw));

    [Theory]
    [InlineData("", true)]
    [InlineData("1.1.1.1, 1.0.0.1", true)]
    [InlineData("2606:4700:4700::1111", true)]
    [InlineData("1.1.1.1,,8.8.8.8", false)]
    [InlineData("dns.example", false)]
    [InlineData("1.1.1.1\n8.8.8.8", false)]
    public void DnsValidation_ChecksCommaSeparatedAddresses(string raw, bool expected) =>
        Assert.Equal(expected, DeployConfig.IsValidDNSList(raw));

    public static IEnumerable<object[]> Step4Cases()
    {
        yield return new object[] { new[] { "phone", "laptop" }, true, true, true };
        yield return new object[] { new[] { "phone", "PHONE" }, true, true, false };
        yield return new object[] { new[] { "bad/name" }, true, true, false };
        yield return new object[] { Array.Empty<string>(), true, true, false };
        yield return new object[] { new[] { "phone" }, false, false, false };
    }

    [Theory]
    [MemberData(nameof(Step4Cases))]
    public void Step4Validation_ChecksNamesAndOutputs(string[] names, bool saveAccess, bool saveConf, bool expected)
    {
        var config = new DeployConfig
        {
            Clients = new ObservableCollection<ClientDevice>(names.Select(name => new ClientDevice(name, ClientDeviceType.Ios))),
            ExportFolderPath = "export",
            SaveServerAccessFile = saveAccess,
            SaveConfFiles = saveConf,
            SaveQRAndVpnURI = false
        };
        Assert.Equal(expected, config.IsStep4Valid);
    }

    [Fact]
    public void WithoutPasswords_ClearsSecretsAndClonesClients()
    {
        var config = TestConfigurations.Valid("export");
        var originalClient = config.Clients[0];
        var copy = config.WithoutPasswords();

        Assert.Equal(string.Empty, copy.CurrentPassword);
        Assert.Equal(string.Empty, copy.NewRootPassword);
        Assert.Equal(originalClient.Id, Assert.Single(copy.Clients).Id);
        Assert.NotSame(originalClient, copy.Clients[0]);
        Assert.NotEmpty(config.CurrentPassword);
        Assert.NotEmpty(config.NewRootPassword);
    }

    [Fact]
    public void BuildInstallerArguments_BuildsCompleteNormalizedArgumentList()
    {
        var config = TestConfigurations.Valid("export");
        config.ProtocolVersion = AWGProtocolVersion.V20;
        config.AwgPortMode = AWGPortMode.Custom;
        config.CustomAWGPort = "51820";
        config.TunnelSubnet = " 10.8.0.1/24 ";
        config.ObfuscationPreset = AWGPreset.Mobile;
        config.Ipv6Policy = IPv6Policy.EnableTunnel;
        config.RoutingMode = AWGRoutingMode.Custom;
        config.CustomRouteCIDRs = " 10.0.0.0/8, , 2001:db8::/32 ";
        config.CleanUbuntuPackages = false;
        config.IsolateClients = false;
        config.ServerName = "  My \"Server\"'\n";
        config.DisableCPS = true;
        config.DisablePSK = true;
        config.CustomEndpoint = " vpn.example.com:51820 ";

        var arguments = config.BuildInstallerArguments(2222);

        Assert.Equal([
            "--yes", "--no-reboot", "--no-color", "--protocol=2.0", "--ssh-port=2222", "--preset=mobile",
            "--port=51820", "--subnet=10.8.0.1/24", "--allow-ipv6", "--allow-ipv6-tunnel",
            "--route-custom=10.0.0.0/8,2001:db8::/32", "--keep-packages", "--isolation=off",
            "--server-name=My Server", "--no-cps", "--no-psk", "--endpoint=vpn.example.com:51820"
        ], arguments);
    }

    [Theory]
    [InlineData(AWGPortMode.Random, "", null)]
    [InlineData(AWGPortMode.Port443, "", "443")]
    [InlineData(AWGPortMode.Custom, "12345", "12345")]
    [InlineData(AWGPortMode.Custom, "invalid", null)]
    public void BuildInstallerArguments_EmitsOnlyValidSelectedAwgPort(AWGPortMode mode, string customPort, string? expected)
    {
        var config = new DeployConfig { AwgPortMode = mode, CustomAWGPort = customPort };
        var arguments = config.BuildInstallerArguments(22);
        var port = arguments.SingleOrDefault(argument => argument.StartsWith("--port=", StringComparison.Ordinal));
        Assert.Equal(expected is null ? null : $"--port={expected}", port);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(65536)]
    public void BuildInstallerArguments_RejectsInvalidActivePort(int port) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new DeployConfig().BuildInstallerArguments(port));

    [Fact]
    public void ClientNames_RejectWindowsReservedDeviceNames()
    {
        Assert.False(new ClientDevice("CON", ClientDeviceType.Windows).IsValidName);
        Assert.False(new ClientDevice("nul.txt", ClientDeviceType.Windows).IsValidName);
        Assert.True(new ClientDevice(ClientDevice.SanitizeName("CON"), ClientDeviceType.Windows).IsValidName);
        Assert.True(new ClientDevice("iphone_1", ClientDeviceType.Ios).IsValidName);
        Assert.Equal("iphone_1", ClientDevice.SanitizeName("iphone_1"));
    }
}
