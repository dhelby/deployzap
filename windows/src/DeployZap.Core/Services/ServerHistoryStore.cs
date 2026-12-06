using System.Text.Json;
using System.Text.Json.Serialization;
using DeployZap.Core.Models;

namespace DeployZap.Core.Services;

public sealed class ServerHistoryStore(string? filePath = null)
{
    public const int MaxEntries = 5;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    public string FilePath { get; } = filePath ?? Path.Combine(SecureFileWriter.DefaultDataDirectory, "server_history.json");
    private bool OwnsParentDirectory { get; } = filePath is null;

    public ServerHistoryLoadResult LoadDetailed()
    {
        byte[] data;
        try
        {
            if (!File.Exists(FilePath)) return new ServerHistoryLoadResult([]);
            data = SecureFileWriter.ReadPrivateBytes(FilePath);
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return new ServerHistoryLoadResult([], $"Failed to read server history at {FilePath}: {error.Message}");
        }

        List<ServerHistoryEntry>? entries;
        try { entries = JsonSerializer.Deserialize<List<ServerHistoryEntry>>(data, JsonOptions); }
        catch (JsonException) { return new ServerHistoryLoadResult([], $"Corrupted JSON in server history at {FilePath}"); }
        if (entries is null) return new ServerHistoryLoadResult([], $"Corrupted JSON in server history at {FilePath}");

        var hadLegacyPasswords = entries.Any(entry => !string.IsNullOrEmpty(entry.Config.CurrentPassword) ||
            !string.IsNullOrEmpty(entry.Config.NewRootPassword));
        foreach (var entry in entries) entry.Config = entry.Config.WithoutPasswords();
        var sorted = entries.OrderByDescending(entry => entry.UpdatedAt).Take(MaxEntries).ToArray();
        string? scrubError = null;
        if (hadLegacyPasswords)
        {
            try { Save(sorted); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
            { scrubError = $"Failed to scrub legacy passwords from {FilePath}: {error.Message}"; }
        }
        return new ServerHistoryLoadResult(sorted, LegacyScrubError: scrubError);
    }

    public IReadOnlyList<ServerHistoryEntry> Load() => LoadDetailed().Entries;

    public IReadOnlyList<ServerHistoryEntry> UpsertPersisting(ServerHistoryEntry entry)
    {
        entry.Config = entry.Config.WithoutPasswords();
        var loaded = LoadDetailed();
        if (loaded.LoadError is not null) throw new IOException(loaded.LoadError);
        var hostKey = entry.DisplayHost.ToLowerInvariant();
        var list = loaded.Entries.Where(item => item.Id != entry.Id &&
            (hostKey.Length == 0 || !string.Equals(item.DisplayHost, hostKey, StringComparison.OrdinalIgnoreCase))).ToList();
        list.Insert(0, entry);
        var result = list.Take(MaxEntries).ToArray();
        Save(result);
        return result;
    }

    public IReadOnlyList<ServerHistoryEntry> RemovePersisting(Guid id)
    {
        var loaded = LoadDetailed();
        if (loaded.LoadError is not null) throw new IOException(loaded.LoadError);
        var result = loaded.Entries.Where(entry => entry.Id != id).ToArray();
        Save(result);
        return result;
    }

    public void ClearAllPersisting() => Save([]);

    private void Save(IEnumerable<ServerHistoryEntry> entries)
    {
        var parent = Path.GetDirectoryName(FilePath) ?? throw new IOException("History path has no parent");
        SecureFileWriter.EnsurePrivateDirectory(parent, OwnsParentDirectory);
        var stripped = entries.Select(entry => new ServerHistoryEntry(entry.Status, entry.HardeningCompleted, entry.Config,
            entry.Id, entry.UpdatedAt, entry.PasswordChanged, entry.SshPortChanged, entry.LogFilePath)).ToArray();
        SecureFileWriter.WritePrivate(JsonSerializer.SerializeToUtf8Bytes(stripped, JsonOptions), FilePath);
    }
}
