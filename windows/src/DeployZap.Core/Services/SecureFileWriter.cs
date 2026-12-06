using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace DeployZap.Core.Services;

public sealed class SecureFileException(string message, string path, Exception? inner = null)
    : IOException($"{message}: {path}", inner)
{
    public string Path { get; } = path;
}

public static class SecureFileWriter
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static string DefaultDataDirectory => System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DeployZap");

    public static void EnsurePrivateDirectory(string path, bool strictIfExisting = true)
    {
        var fullPath = System.IO.Path.GetFullPath(path);
        RejectReparsePoints(fullPath, allowMissingLeaf: true);
        var existed = Directory.Exists(fullPath);
        if (File.Exists(fullPath)) throw new SecureFileException("Directory conflicts with a file", fullPath);
        if (!existed) Directory.CreateDirectory(fullPath);
        // A volume root such as D:\ cannot have its ACL replaced. Files created inside still get a private ACL.
        if (!IsVolumeRoot(fullPath) && (!existed || strictIfExisting)) RestrictDirectory(fullPath);
    }

    internal static bool IsVolumeRoot(string path)
    {
        var fullPath = System.IO.Path.GetFullPath(path);
        var root = System.IO.Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root)) return false;
        return string.Equals(
            System.IO.Path.TrimEndingDirectorySeparator(fullPath),
            System.IO.Path.TrimEndingDirectorySeparator(root),
            StringComparison.OrdinalIgnoreCase);
    }

    public static void WritePrivateText(string text, string destination) =>
        WritePrivate(StrictUtf8.GetBytes(text), destination);

    public static void WritePrivate(ReadOnlySpan<byte> data, string destination)
    {
        var fullPath = System.IO.Path.GetFullPath(destination);
        var parent = System.IO.Path.GetDirectoryName(fullPath) ?? throw new SecureFileException("Missing parent directory", fullPath);
        RejectReparsePoints(parent, allowMissingLeaf: true);
        Directory.CreateDirectory(parent);
        RejectReparsePoints(parent, allowMissingLeaf: false);
        RejectReparsePoints(fullPath, allowMissingLeaf: true);

        var temporary = System.IO.Path.Combine(parent, $".{System.IO.Path.GetFileName(fullPath)}.tmp-{Guid.NewGuid():N}");
        try
        {
            using (var stream = CreatePrivateFile(temporary))
            {
                stream.Write(data);
                stream.Flush(flushToDisk: true);
            }

            RejectReparsePoints(fullPath, allowMissingLeaf: true);
            File.Move(temporary, fullPath, overwrite: true);
        }
        finally
        {
            TryDelete(temporary);
        }
    }

    public static byte[] ReadPrivateBytes(string path)
    {
        RejectReparsePoints(path, allowMissingLeaf: false);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, FileOptions.SequentialScan);
        if (stream.Length > int.MaxValue) throw new SecureFileException("File is too large", path);
        var result = new byte[stream.Length];
        stream.ReadExactly(result);
        return result;
    }

    public static string ReadPrivateUtf8(string path)
    {
        try
        {
            return StrictUtf8.GetString(ReadPrivateBytes(path));
        }
        catch (DecoderFallbackException error)
        {
            throw new SecureFileException("Invalid UTF-8", path, error);
        }
    }

    public static bool IsReparsePoint(string path)
    {
        var attributes = File.GetAttributes(path);
        return (attributes & FileAttributes.ReparsePoint) != 0;
    }

    public static void RejectReparsePoints(string path, bool allowMissingLeaf)
    {
        var fullPath = System.IO.Path.GetFullPath(path);
        var root = System.IO.Path.GetPathRoot(fullPath) ?? string.Empty;
        var current = root;
        var relative = fullPath[root.Length..];
        var components = relative.Split(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar,
            StringSplitOptions.RemoveEmptyEntries);

        for (var index = 0; index < components.Length; index++)
        {
            current = System.IO.Path.Combine(current, components[index]);
            if (!File.Exists(current) && !Directory.Exists(current))
            {
                if (allowMissingLeaf && index == components.Length - 1) return;
                continue;
            }

            if (IsReparsePoint(current)) throw new SecureFileException("Reparse point is not allowed", current);
        }
    }

    public static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Best-effort cleanup must not hide the original failure.
        }
    }

    private static FileStream CreatePrivateFile(string path)
    {
        if (OperatingSystem.IsWindows()) return CreateWindowsPrivateFile(path);
        var stream = new FileStream(path, new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.WriteThrough,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        });
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        return stream;
    }

    [SupportedOSPlatform("windows")]
    private static FileStream CreateWindowsPrivateFile(string path)
    {
        var identity = WindowsIdentity.GetCurrent();
        if (identity.User is null) throw new SecureFileException("Current Windows SID is unavailable", path);
        var security = new FileSecurity();
        security.SetOwner(identity.User);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(identity.User, FileSystemRights.FullControl,
            AccessControlType.Allow));
        return System.IO.FileSystemAclExtensions.Create(new FileInfo(path), FileMode.CreateNew,
            FileSystemRights.Write | FileSystemRights.Read, FileShare.None, 81920, FileOptions.WriteThrough, security);
    }

    private static void RestrictDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            RestrictWindowsDirectory(path);
            return;
        }
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    [SupportedOSPlatform("windows")]
    private static void RestrictWindowsDirectory(string path)
    {
        var identity = WindowsIdentity.GetCurrent();
        if (identity.User is null) throw new SecureFileException("Current Windows SID is unavailable", path);
        var security = new DirectorySecurity();
        security.SetOwner(identity.User);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(identity.User, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
            AccessControlType.Allow));
        System.IO.FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(path), security);
    }
}
