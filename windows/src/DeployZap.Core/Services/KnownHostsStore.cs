using System.Security.Cryptography;
using System.Text;

namespace DeployZap.Core.Services;

public sealed class KnownHostsStore(string? filePath = null)
{
    private readonly bool _ownsParentDirectory = filePath is null;
    public string FilePath { get; } = filePath ?? Path.Combine(SecureFileWriter.DefaultDataDirectory, "known_hosts");

    public static string HostPattern(string host, int port)
    {
        var normalized = NormalizeHost(host);
        return port == 22 ? normalized : $"[{normalized}]:{port}";
    }

    public static IReadOnlyList<string> HostPatterns(string host, int port)
    {
        var normalized = NormalizeHost(host);
        return port == 22 ? [normalized, $"[{normalized}]:22"] : [$"[{normalized}]:{port}"];
    }

    public static bool TokenMatches(string token, IReadOnlyList<string> candidates)
    {
        var lowered = token.ToLowerInvariant();
        if (candidates.Contains(lowered, StringComparer.Ordinal)) return true;
        if (!token.StartsWith("|1|", StringComparison.Ordinal)) return false;
        var parts = token.Split('|');
        if (parts.Length != 4) return false;
        byte[] salt;
        byte[] expected;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            return false;
        }

        foreach (var candidate in candidates)
        {
            using var hmac = new HMACSHA1(salt);
            var actual = hmac.ComputeHash(Encoding.UTF8.GetBytes(candidate));
            if (CryptographicOperations.FixedTimeEquals(actual, expected)) return true;
        }
        return false;
    }

    public void EnsureFileExists()
    {
        SecureFileWriter.EnsurePrivateDirectory(Path.GetDirectoryName(FilePath)!, _ownsParentDirectory);
        if (!File.Exists(FilePath)) SecureFileWriter.WritePrivateText(string.Empty, FilePath);
    }

    public bool HasEntry(string host, int port)
    {
        var content = ReadExistingContent();
        if (content is null) return false;
        var targets = HostPatterns(host, port);
        return Lines(content).Any(rawLine =>
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#')) return false;
            var firstField = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            return firstField is not null && firstField.Split(',').Any(token => TokenMatches(token, targets));
        });
    }

    public void MigrateEntries(string host, int fromPort, int toPort)
    {
        if (fromPort == toPort) return;
        var existing = ReadExistingContent();
        var content = existing ?? string.Empty;
        var fromPatterns = HostPatterns(host, fromPort);
        var toPatterns = HostPatterns(host, toPort);
        var canonicalTarget = HostPattern(host, toPort);
        var preserved = new List<string>();
        var migrated = new List<string>();
        var migratedSet = new HashSet<string>(StringComparer.Ordinal);

        foreach (var rawLine in Lines(content))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                preserved.Add(rawLine);
                continue;
            }
            var split = SplitHostLine(trimmed);
            if (split is null)
            {
                preserved.Add(rawLine);
                continue;
            }

            var tokens = split.Value.Hosts.Split(',').ToArray();
            var matchesFrom = tokens.Any(token => TokenMatches(token, fromPatterns));
            var matchesTo = tokens.Any(token => TokenMatches(token, toPatterns));
            if (matchesFrom && migratedSet.Add(split.Value.KeyRest)) migrated.Add(split.Value.KeyRest);

            if (matchesTo)
            {
                var remaining = tokens.Where(token => !TokenMatches(token, toPatterns)).ToArray();
                if (remaining.Length > 0) preserved.Add($"{string.Join(',', remaining)} {split.Value.KeyRest}");
            }
            else preserved.Add(rawLine);
        }

        if (migrated.Count == 0)
            throw new InvalidOperationException($"No pinned host key entries found for {HostPattern(host, fromPort)}.");

        EnsureFileExists();
        foreach (var keyRest in migrated) preserved.Add($"{canonicalTarget} {keyRest}");
        SecureFileWriter.WritePrivateText(JoinLines(preserved), FilePath);
    }

    public void RemoveEntries(string host, int port)
    {
        var existing = ReadExistingContent();
        EnsureFileExists();
        var content = existing ?? string.Empty;
        var targets = HostPatterns(host, port);
        var kept = new List<string>();

        foreach (var rawLine in Lines(content))
        {
            var trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                kept.Add(rawLine);
                continue;
            }
            var split = SplitHostLine(trimmed);
            if (split is null)
            {
                kept.Add(rawLine);
                continue;
            }

            var tokens = split.Value.Hosts.Split(',').ToArray();
            if (tokens.Any(token => TokenMatches(token, targets)))
            {
                var remaining = tokens.Where(token => !TokenMatches(token, targets)).ToArray();
                if (remaining.Length > 0) kept.Add($"{string.Join(',', remaining)} {split.Value.KeyRest}");
            }
            else kept.Add(rawLine);
        }

        SecureFileWriter.WritePrivateText(JoinLines(kept), FilePath);
    }

    private string? ReadExistingContent()
    {
        try
        {
            return SecureFileWriter.ReadPrivateUtf8(FilePath);
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            throw new IOException($"Failed to read known_hosts at {FilePath}", error);
        }
    }

    private static (string Hosts, string KeyRest)? SplitHostLine(string line)
    {
        var separator = line.IndexOfAny([' ', '\t']);
        if (separator < 0) return null;
        var hosts = line[..separator];
        var keyRest = line[separator..].Trim();
        return keyRest.Length == 0 ? null : (hosts, keyRest);
    }

    private static IEnumerable<string> Lines(string content) =>
        content.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').Split('\n').Where(line => line.Length > 0);

    private static string JoinLines(IEnumerable<string> lines)
    {
        var list = lines.ToList();
        return list.Count == 0 ? string.Empty : string.Join('\n', list) + "\n";
    }

    private static string NormalizeHost(string host) => host.Trim().ToLowerInvariant();
}
