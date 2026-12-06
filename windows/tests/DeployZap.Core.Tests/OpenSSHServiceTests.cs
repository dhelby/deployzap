using System.Text;
using DeployZap.Core.Services;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class OpenSSHServiceTests
{
    [Fact]
    public void ResolveSSHExecutable_PrefersBundledClientOverSystemInstall()
    {
        var root = Path.Combine(Path.GetTempPath(), "dz-ssh-resolve-" + Guid.NewGuid().ToString("N"));
        var bundledDir = Path.Combine(root, "app");
        var windowsDir = Path.Combine(root, "Windows");
        Directory.CreateDirectory(bundledDir);
        Directory.CreateDirectory(Path.Combine(windowsDir, "System32", "OpenSSH"));
        var bundled = Path.Combine(bundledDir, "ssh.exe");
        var system = Path.Combine(windowsDir, "System32", "OpenSSH", "ssh.exe");
        File.WriteAllText(bundled, "bundled");
        File.WriteAllText(system, "system");
        try
        {
            Assert.Equal(bundled, OpenSSHService.ResolveSSHExecutable(null, bundledDir, windowsDir));
            File.Delete(bundled);
            Assert.Equal(system, OpenSSHService.ResolveSSHExecutable(null, bundledDir, windowsDir));
            Assert.Equal(@"D:\custom\ssh.exe", OpenSSHService.ResolveSSHExecutable(@"D:\custom\ssh.exe", bundledDir, windowsDir));
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void PrepareRemoteInvocation_KeepsShortCommandDirect()
    {
        var invocation = OpenSSHService.PrepareRemoteInvocation("echo DZ_OK", null);

        Assert.Equal("echo DZ_OK", invocation.RemoteCommand);
        Assert.Null(invocation.StdinData);
    }

    [Fact]
    public void PrepareRemoteInvocation_PreservesCommandWithOwnStdin()
    {
        var input = Encoding.UTF8.GetBytes("root:NewPassword!234\n");

        var invocation = OpenSSHService.PrepareRemoteInvocation("chpasswd", input);

        Assert.Equal("chpasswd", invocation.RemoteCommand);
        Assert.Same(input, invocation.StdinData);
    }

    [Fact]
    public void PrepareRemoteInvocation_UploadsWholeMultilineScriptAsUtf8Lf()
    {
        const string script = "printf 'before\\n'\r\nprintf 'DZ_END_MARKER\\n'\r\n";

        var invocation = OpenSSHService.PrepareRemoteInvocation(script, null);

        Assert.DoesNotContain("DZ_END_MARKER", invocation.RemoteCommand, StringComparison.Ordinal);
        Assert.Contains("mktemp", invocation.RemoteCommand, StringComparison.Ordinal);
        Assert.Contains("cat >", invocation.RemoteCommand, StringComparison.Ordinal);
        Assert.Equal("printf 'before\\n'\nprintf 'DZ_END_MARKER\\n'\n",
            Encoding.UTF8.GetString(invocation.StdinData!));
    }

    [Fact]
    public void PrepareRemoteInvocation_RemovesWindowsCommandLineLimitFromRealHardeningScript()
    {
        var script = HardeningScripts.BuildSSHPortDualListenScript(22, 222);
        Assert.True(script.Length > 32_767);

        var invocation = OpenSSHService.PrepareRemoteInvocation(script, null);
        var arguments = OpenSSHService.BuildSSHArguments(
            new SSHCredentials("example.com", 22, "root", "secret"),
            @"C:\Temp\known hosts", 15, SSHHostKeyPolicy.Strict, true, invocation.RemoteCommand);

        Assert.True(invocation.RemoteCommand.Length < 1_000);
        Assert.True(arguments.Sum(argument => argument.Length) < 32_767);
        Assert.Equal(script, Encoding.UTF8.GetString(invocation.StdinData!));
        Assert.Contains("DZ_SSH", Encoding.UTF8.GetString(invocation.StdinData!), StringComparison.Ordinal);
    }

    [Fact]
    public void PrepareRemoteInvocation_UploadsLongSingleLineCommand()
    {
        var command = new string('x', 40_000);

        var invocation = OpenSSHService.PrepareRemoteInvocation(command, null);

        Assert.NotEqual(command, invocation.RemoteCommand);
        Assert.Equal(command, Encoding.UTF8.GetString(invocation.StdinData!));
    }
}
