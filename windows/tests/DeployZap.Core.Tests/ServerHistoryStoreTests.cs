using System.Text;
using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class ServerHistoryStoreTests
{
    [Fact]
    public void UpsertPersisting_StripsPasswordsFromEntryAndJson()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("server_history.json");
        var config = TestConfigurations.Valid("export");
        var entry = new ServerHistoryEntry(ServerHistoryStatus.Completed, true, config);
        entry.Config.CurrentPassword = "current-secret";
        entry.Config.NewRootPassword = "new-secret";
        var store = new ServerHistoryStore(path);

        store.UpsertPersisting(entry);

        Assert.Equal(string.Empty, entry.Config.CurrentPassword);
        Assert.Equal(string.Empty, entry.Config.NewRootPassword);
        var json = File.ReadAllText(path);
        Assert.DoesNotContain("current-secret", json, StringComparison.Ordinal);
        Assert.DoesNotContain("new-secret", json, StringComparison.Ordinal);
        Assert.DoesNotContain("currentPassword", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("newRootPassword", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LoadDetailed_ScrubsLegacyPasswordsFromDisk()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("server_history.json");
        const string legacyJson = """
            [
              {
                "id": "11111111-1111-1111-1111-111111111111",
                "updatedAt": "2026-01-02T03:04:05+00:00",
                "status": { "kind": "completed", "stageRaw": null },
                "hardeningCompleted": true,
                "passwordChanged": true,
                "sshPortChanged": true,
                "config": {
                  "host": "legacy.example.com",
                  "currentPassword": "legacy-current-secret",
                  "newRootPassword": "legacy-new-secret"
                }
              }
            ]
            """;
        File.WriteAllText(path, legacyJson, new UTF8Encoding(false));
        var store = new ServerHistoryStore(path);

        var loaded = store.LoadDetailed();

        Assert.Null(loaded.LoadError);
        Assert.Null(loaded.LegacyScrubError);
        var entry = Assert.Single(loaded.Entries);
        Assert.Equal(string.Empty, entry.Config.CurrentPassword);
        Assert.Equal(string.Empty, entry.Config.NewRootPassword);
        var scrubbedJson = File.ReadAllText(path);
        Assert.DoesNotContain("legacy-current-secret", scrubbedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("legacy-new-secret", scrubbedJson, StringComparison.Ordinal);
    }

    [Fact]
    public void LoadDetailed_SortsAndLimitsEntries()
    {
        using var temp = new TestTempDirectory();
        var store = new ServerHistoryStore(temp.FilePath("server_history.json"));
        for (var index = 0; index < 7; index++)
        {
            var config = TestConfigurations.Valid("export");
            config.Host = $"host-{index}.example";
            var entry = new ServerHistoryEntry(ServerHistoryStatus.Completed, true, config,
                updatedAt: new DateTimeOffset(2026, 1, index + 1, 0, 0, 0, TimeSpan.Zero));
            store.UpsertPersisting(entry);
        }

        var loaded = store.LoadDetailed();
        Assert.Equal(ServerHistoryStore.MaxEntries, loaded.Entries.Count);
        Assert.Equal(["host-6.example", "host-5.example", "host-4.example", "host-3.example", "host-2.example"],
            loaded.Entries.Select(entry => entry.DisplayHost).ToArray());
    }

    [Fact]
    public void UpsertPersisting_ReplacesSameHostCaseInsensitively()
    {
        using var temp = new TestTempDirectory();
        var store = new ServerHistoryStore(temp.FilePath("server_history.json"));
        var first = TestConfigurations.Valid("first");
        first.Host = "VPN.EXAMPLE";
        var second = TestConfigurations.Valid("second");
        second.Host = "vpn.example";

        store.UpsertPersisting(new ServerHistoryEntry(ServerHistoryStatus.Completed, true, first));
        var result = store.UpsertPersisting(new ServerHistoryEntry(ServerHistoryStatus.Completed, true, second));

        var entry = Assert.Single(result);
        Assert.Equal("second", entry.Config.ExportFolderPath);
    }

    [Fact]
    public void RemovePersisting_DeletesOnlyRequestedId()
    {
        using var temp = new TestTempDirectory();
        var store = new ServerHistoryStore(temp.FilePath("server_history.json"));
        var firstConfig = TestConfigurations.Valid("first");
        firstConfig.Host = "first.example";
        var secondConfig = TestConfigurations.Valid("second");
        secondConfig.Host = "second.example";
        var first = new ServerHistoryEntry(ServerHistoryStatus.Completed, true, firstConfig);
        var second = new ServerHistoryEntry(ServerHistoryStatus.Completed, true, secondConfig);
        store.UpsertPersisting(first);
        store.UpsertPersisting(second);

        var remaining = store.RemovePersisting(second.Id);

        Assert.Equal(first.Id, Assert.Single(remaining).Id);
    }

    [Fact]
    public void LoadDetailed_ReturnsErrorForCorruptedJson()
    {
        using var temp = new TestTempDirectory();
        var path = temp.FilePath("server_history.json");
        File.WriteAllText(path, "not json");
        var store = new ServerHistoryStore(path);

        var loaded = store.LoadDetailed();
        Assert.Empty(loaded.Entries);
        Assert.Contains("Corrupted JSON", loaded.LoadError, StringComparison.Ordinal);
    }
}
