using System.Security.Cryptography;
using System.Text;
using DeployZap.Core.Services;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class KnownHostsStoreTests
{
    [Fact]
    public void HostPatterns_NormalizeHostAndHandleDefaultPort()
    {
        Assert.Equal("example.com", KnownHostsStore.HostPattern(" EXAMPLE.COM ", 22));
        Assert.Equal(["example.com", "[example.com]:22"], KnownHostsStore.HostPatterns("EXAMPLE.COM", 22));
        Assert.Equal("[example.com]:2222", KnownHostsStore.HostPattern("EXAMPLE.COM", 2222));
        Assert.Equal(["[example.com]:2222"], KnownHostsStore.HostPatterns("EXAMPLE.COM", 2222));
    }

    [Fact]
    public void HasEntry_RecognizesPlainAndNonDefaultPortPins()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("known_hosts");
        File.WriteAllText(path, "# comment\nexample.com,other.example ssh-ed25519 AAAA\n[example.com]:2222 ssh-ed25519 BBBB\n");
        var store = new KnownHostsStore(path);

        Assert.True(store.HasEntry("EXAMPLE.COM", 22));
        Assert.True(store.HasEntry("example.com", 2222));
        Assert.False(store.HasEntry("example.com", 2200));
        Assert.False(store.HasEntry("missing.example", 22));
    }

    [Fact]
    public void HasEntry_RecognizesOpenSshHashedPin()
    {
        using var temp = new TestTempDirectory();
        var candidate = "[example.com]:2222";
        var salt = Enumerable.Range(1, 20).Select(value => (byte)value).ToArray();
        using var hmac = new HMACSHA1(salt);
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(candidate));
        var token = $"|1|{Convert.ToBase64String(salt)}|{Convert.ToBase64String(hash)}";
        var path = temp.FilePath("known_hosts");
        File.WriteAllText(path, $"{token} ssh-ed25519 AAAA\n");
        var store = new KnownHostsStore(path);

        Assert.True(store.HasEntry("EXAMPLE.COM", 2222));
        Assert.False(store.HasEntry("example.com", 22));
    }

    [Theory]
    [InlineData("|1|not-base64|not-base64")]
    [InlineData("|1|AAAA")]
    [InlineData("|2|AAAA|BBBB")]
    public void TokenMatches_RejectsMalformedOrUnsupportedHashes(string token) =>
        Assert.False(KnownHostsStore.TokenMatches(token, ["example.com"]));

    [Fact]
    public void MigrateEntries_CopiesPinAndPreservesSourceAndUnrelatedLines()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("known_hosts");
        File.WriteAllText(path, "# keep this\nexample.com ssh-ed25519 AAAA\nother.example ssh-ed25519 BBBB\n");
        var store = new KnownHostsStore(path);

        store.MigrateEntries("EXAMPLE.COM", 22, 2222);

        Assert.True(store.HasEntry("example.com", 2222));
        Assert.True(store.HasEntry("example.com", 22));
        var content = File.ReadAllText(path);
        Assert.Contains("# keep this", content, StringComparison.Ordinal);
        Assert.Contains("other.example ssh-ed25519 BBBB", content, StringComparison.Ordinal);
        Assert.Contains("example.com ssh-ed25519 AAAA", content, StringComparison.Ordinal);
        Assert.Contains("[example.com]:2222 ssh-ed25519 AAAA", content, StringComparison.Ordinal);
    }

    [Fact]
    public void MigrateEntries_SamePortDoesNotCreateFile()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("known_hosts");
        var store = new KnownHostsStore(path);
        store.MigrateEntries("example.com", 22, 22);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void MigrateEntries_ReplacesStaleTargetAndPreservesOtherHostTokens()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("known_hosts");
        File.WriteAllText(path, "example.com ssh-ed25519 SOURCE\n[example.com]:2222,other.example ssh-ed25519 STALE\n[example.com]:2222 ssh-ed25519 OLD\n");
        var store = new KnownHostsStore(path);

        store.MigrateEntries("example.com", 22, 2222);

        Assert.True(store.HasEntry("example.com", 22));
        Assert.True(store.HasEntry("example.com", 2222));
        Assert.True(store.HasEntry("other.example", 22));
        var content = File.ReadAllText(path);
        Assert.Equal(1, content.Split("[example.com]:2222", StringSplitOptions.None).Length - 1);
        Assert.Contains("[example.com]:2222 ssh-ed25519 SOURCE", content, StringComparison.Ordinal);
        Assert.Contains("other.example ssh-ed25519 STALE", content, StringComparison.Ordinal);
        Assert.DoesNotContain("[example.com]:2222 ssh-ed25519 OLD", content, StringComparison.Ordinal);
    }

    [Fact]
    public void MigrateEntries_WithoutSourcePinLeavesExistingContentUntouched()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("known_hosts");
        const string original = "[example.com]:2222 ssh-ed25519 TARGET\nother.example ssh-ed25519 OTHER\n";
        File.WriteAllText(path, original);
        var store = new KnownHostsStore(path);

        Assert.Throws<InvalidOperationException>(() => store.MigrateEntries("example.com", 22, 2222));

        Assert.Equal(original, File.ReadAllText(path));
    }

    [Fact]
    public void RemoveEntries_RemovesOnlyMatchingTokens()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("known_hosts");
        File.WriteAllText(path, "# keep\n[example.com]:2222,other.example ssh-ed25519 AAAA\n[example.com]:2222 ssh-rsa BBBB\n");
        var store = new KnownHostsStore(path);

        store.RemoveEntries("EXAMPLE.COM", 2222);

        Assert.False(store.HasEntry("example.com", 2222));
        var content = File.ReadAllText(path);
        Assert.Contains("# keep", content, StringComparison.Ordinal);
        Assert.Contains("other.example ssh-ed25519 AAAA", content, StringComparison.Ordinal);
        Assert.DoesNotContain("BBBB", content, StringComparison.Ordinal);
    }

    [Fact]
    public void RemoveEntries_MissingStoreCreatesEmptyFile()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("known_hosts");
        var store = new KnownHostsStore(path);
        store.RemoveEntries("example.com", 22);
        Assert.True(File.Exists(path));
        Assert.Equal(string.Empty, File.ReadAllText(path));
    }

    [Fact]
    public void HasEntry_InvalidUtf8ThrowsContextualIOException()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("known_hosts");
        File.WriteAllBytes(path, [0xff, 0xfe, 0xff]);
        var store = new KnownHostsStore(path);

        var error = Assert.Throws<IOException>(() => store.HasEntry("example.com", 22));
        Assert.Contains("Failed to read known_hosts", error.Message, StringComparison.Ordinal);
        Assert.Contains(path, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void EnsureFileExists_RejectsParentDirectoryConflict()
    {
        using var temp = new TestTempDirectory();
        var parent = temp.FilePath("parent");
        File.WriteAllText(parent, "not a directory");
        var store = new KnownHostsStore(Path.Combine(parent, "known_hosts"));

        Assert.Throws<SecureFileException>(store.EnsureFileExists);
    }
}
