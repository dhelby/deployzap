using System.Text;
using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class LocalExporterTests
{
    [Fact]
    public void ExportAll_ClientFolderConflictLeavesExistingFilesUntouched()
    {
        using var temp = new TestTempDirectory();
        var export = Path.Combine(temp.Root, "export");
        var config = TestConfigurations.Valid(export);
        config.SaveConfFiles = true;
        config.SaveQRAndVpnURI = false;
        config.SaveServerAccessFile = false;
        var serverDirectory = ServerDirectory(export);
        var alphaDirectory = Path.Combine(serverDirectory, "alpha");
        Directory.CreateDirectory(alphaDirectory);
        var existingConfig = Path.Combine(alphaDirectory, "alpha.conf");
        File.WriteAllText(existingConfig, "original-alpha");
        File.WriteAllText(Path.Combine(serverDirectory, "beta"), "directory conflict");
        var clients = new[]
        {
            ConfOnly("alpha", "new-alpha"),
            ConfOnly("beta", "new-beta")
        };

        var error = Assert.Throws<DeploymentException>(() => Export(config, clients));

        Assert.Equal(UserFacingErrorCode.LocalExportDestinationConflict, error.Error.Code);
        Assert.Equal("original-alpha", File.ReadAllText(existingConfig));
        Assert.Equal("directory conflict", File.ReadAllText(Path.Combine(serverDirectory, "beta")));
        Assert.Empty(Directory.EnumerateDirectories(serverDirectory, ".deployzap-staging-*"));
    }

    [Fact]
    public void ExportAll_PreflightDirectoryConflictDoesNotTouchExistingFile()
    {
        using var temp = new TestTempDirectory();
        var export = Path.Combine(temp.Root, "export");
        var config = TestConfigurations.Valid(export);
        var serverDirectory = ServerDirectory(export);
        Directory.CreateDirectory(serverDirectory);
        var accessPath = Path.Combine(serverDirectory, "server-access.txt");
        File.WriteAllText(accessPath, "original-access");
        File.WriteAllText(Path.Combine(serverDirectory, "alpha"), "clients conflict");
        config.SaveConfFiles = true;
        config.SaveQRAndVpnURI = false;
        config.SaveServerAccessFile = true;

        var error = Assert.Throws<DeploymentException>(() => Export(config, [ConfOnly("alpha", "new-alpha")]));

        Assert.Equal(UserFacingErrorCode.LocalExportDestinationConflict, error.Error.Code);
        Assert.Equal("original-access", File.ReadAllText(accessPath));
        Assert.False(File.Exists(Path.Combine(serverDirectory, "alpha", "alpha.conf")));
        Assert.Empty(Directory.EnumerateDirectories(serverDirectory, ".deployzap-staging-*"));
    }

    [Fact]
    public void ExportAll_CommitsValidClientArtifactsAndAccessFile()
    {
        using var temp = new TestTempDirectory();
        var export = Path.Combine(temp.Root, "export");
        var config = TestConfigurations.Valid(export);
        config.SaveConfFiles = true;
        config.SaveQRAndVpnURI = true;
        config.SaveServerAccessFile = true;
        var device = new ClientDevice("phone", ClientDeviceType.Ios);
        var client = new DownloadedClientFiles(device,
            Encoding.UTF8.GetBytes("[Interface]\nPrivateKey = secret\n"),
            PngTestData.ValidRgba(),
            Encoding.UTF8.GetBytes("vpn://configuration"),
            PngTestData.ValidRgba());

        var result = Export(config, [client]);

        var serverDirectory = ServerDirectory(export);
        Assert.Equal(serverDirectory, result.ExportDirectory);
        Assert.Equal("vpn://configuration", Assert.Single(result.ExportedClients).VpnURIContent);
        Assert.True(File.Exists(Path.Combine(serverDirectory, "phone", "phone.conf")));
        Assert.True(File.Exists(Path.Combine(serverDirectory, "phone", "phone_conf_qr.png")));
        Assert.True(File.Exists(Path.Combine(serverDirectory, "phone", "phone.vpnuri.txt")));
        Assert.True(File.Exists(Path.Combine(serverDirectory, "phone", "phone_amnezia_qr.png")));
        Assert.True(File.Exists(Path.Combine(serverDirectory, "server-access.txt")));
        Assert.False(Directory.Exists(Path.Combine(serverDirectory, "clients")));
        Assert.Empty(Directory.EnumerateDirectories(serverDirectory, ".deployzap-staging-*"));
    }

    [Fact]
    public void ExportAll_WritesIntoTheSelectedFolder()
    {
        using var temp = new TestTempDirectory();
        var export = Path.Combine(temp.Root, "export");
        var config = TestConfigurations.Valid(export);
        config.ServerName = "DeployZap/VPN";
        config.Host = "2001:db8::1";
        config.SaveConfFiles = true;
        config.SaveQRAndVpnURI = false;
        config.SaveServerAccessFile = true;

        var result = Export(config, [ConfOnly("iphone_1", "wire")]);

        Assert.Equal(Path.GetFullPath(export), result.ExportDirectory);
        Assert.True(File.Exists(Path.Combine(export, "iphone_1", "iphone_1.conf")));
        Assert.True(File.Exists(Path.Combine(export, "server-access.txt")));
        Assert.False(Directory.Exists(Path.Combine(export, "DeployZap_VPN - 2001_db8__1")));
    }

    [Fact]
    public void ExportAll_InvalidClientDoesNotCreateExportDirectory()
    {
        using var temp = new TestTempDirectory();
        var export = Path.Combine(temp.Root, "export");
        var config = TestConfigurations.Valid(export);
        config.SaveConfFiles = true;
        config.SaveQRAndVpnURI = false;
        config.SaveServerAccessFile = true;
        var invalid = new DownloadedClientFiles(new ClientDevice("alpha", ClientDeviceType.Linux), null, null, null, null);

        var error = Assert.Throws<DeploymentException>(() => Export(config, [invalid]));

        Assert.Equal(UserFacingErrorCode.ExportFilesMissing, error.Error.Code);
        Assert.False(Directory.Exists(export));
    }

    [Fact]
    public void EnsurePrivateDirectory_LeavesVolumeRootAclAlone()
    {
        var root = Path.GetPathRoot(Environment.SystemDirectory);
        Assert.False(string.IsNullOrEmpty(root));
        Assert.True(SecureFileWriter.IsVolumeRoot(root!));
        Assert.False(SecureFileWriter.IsVolumeRoot(Path.Combine(root!, "Users")));
        SecureFileWriter.EnsurePrivateDirectory(root!);
    }

    [Fact]
    public void IsExportFolderWritable_TreatsReadOnlyDirectoryAttributeAsWritable()
    {
        using var temp = new TestTempDirectory();
        var desktop = new DirectoryInfo(Path.Combine(temp.Root, "Desktop"));
        desktop.Create();
        desktop.Attributes |= FileAttributes.ReadOnly;
        var export = Path.Combine(desktop.FullName, "DeployZap_203.0.113.10");
        try
        {
            Assert.False(Directory.Exists(export));
            Assert.True(LocalExporter.IsExportFolderWritable(export));
            Assert.False(Directory.Exists(export));
            Assert.Empty(Directory.EnumerateFiles(desktop.FullName, ".deployzap-write-*"));
            Assert.False(LocalExporter.IsExportFolderWritable("   "));
        }
        finally
        {
            desktop.Attributes &= ~FileAttributes.ReadOnly;
        }
    }

    [Fact]
    public void ExportAll_FailedNewFileMoveRestoresOriginalBytes()
    {
        using var temp = new TestTempDirectory();
        var export = Path.Combine(temp.Root, "export");
        var config = TestConfigurations.Valid(export);
        config.SaveConfFiles = true;
        config.SaveQRAndVpnURI = false;
        config.SaveServerAccessFile = false;
        var serverDirectory = ServerDirectory(export);
        var existingConfig = Path.Combine(serverDirectory, "alpha", "alpha.conf");
        Directory.CreateDirectory(Path.GetDirectoryName(existingConfig)!);
        DeploymentException? error = null;
        FileStream? locked = null;
        for (var attempt = 0; error is null && attempt < 8; attempt++)
        {
            File.WriteAllText(existingConfig, "original-alpha");
            locked?.Dispose();
            locked = null;
            using var stop = new CancellationTokenSource();
            var worker = new Thread(() =>
            {
                while (!stop.IsCancellationRequested && locked is null)
                {
                    try
                    {
                        if (!Directory.Exists(serverDirectory)) continue;
                        foreach (var staging in Directory.EnumerateDirectories(serverDirectory, ".deployzap-staging-*"))
                        {
                            var staged = Path.Combine(staging, "alpha", "alpha.conf");
                            if (!File.Exists(staged)) continue;
                            locked = new FileStream(staged, FileMode.Open, FileAccess.Read, FileShare.None);
                            return;
                        }
                    }
                    catch (Exception failure) when (failure is IOException or UnauthorizedAccessException) { }
                }
            })
            { IsBackground = true, Priority = ThreadPriority.Highest };
            worker.Start();
            try
            {
                Export(config, [ConfOnly("alpha", "new-alpha")]);
            }
            catch (DeploymentException exportError)
            {
                error = exportError;
            }
            finally
            {
                stop.Cancel();
                worker.Join(TimeSpan.FromSeconds(2));
            }
            if (locked is null)
            {
                foreach (var staging in Directory.EnumerateDirectories(serverDirectory, ".deployzap-staging-*"))
                {
                    try { Directory.Delete(staging, true); } catch (IOException) { }
                }
            }
        }

        try
        {
            if (error is not DeploymentException failure || locked is null)
                throw new InvalidOperationException("staged conf was not locked before the commit move");
            Assert.Equal(UserFacingErrorCode.LocalExportFailed, failure.Error.Code);
            Assert.Equal("original-alpha", File.ReadAllText(existingConfig));
        }
        finally
        {
            locked?.Dispose();
        }
    }

    private static string ServerDirectory(string export) => Path.GetFullPath(export);

    private static DownloadedClientFiles ConfOnly(string name, string content) =>
        new(new ClientDevice(name, ClientDeviceType.Linux), Encoding.UTF8.GetBytes($"[Interface]\n# {content}\n"), null, null, null);

    private static DeploymentResult Export(DeployConfig config, IReadOnlyList<DownloadedClientFiles> clients) =>
        LocalExporter.ExportAll(config, AppLanguage.En, 2222, "3.1", 51820, "10.9.9.1/24", "198.51.100.2",
            true, true, clients);
}
