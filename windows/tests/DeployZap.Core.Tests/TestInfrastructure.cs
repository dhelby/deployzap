using System.IO.Compression;
using System.Buffers.Binary;
using System.Text;
using DeployZap.Core.Models;

namespace DeployZap.Core.Tests;

internal sealed class TestTempDirectory : IDisposable
{
    public TestTempDirectory()
    {
        var tempRoot = ResolveLinks(Path.GetTempPath());
        Root = Path.Combine(tempRoot, $"DeployZap.Core.Tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Root);
    }

    public string Root { get; }

    private static string ResolveLinks(string path)
    {
        var fullPath = Path.GetFullPath(path);
        var root = Path.GetPathRoot(fullPath) ?? string.Empty;
        var current = root;
        var components = fullPath[root.Length..].Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar,
            StringSplitOptions.RemoveEmptyEntries);
        foreach (var component in components)
        {
            current = Path.Combine(current, component);
            FileSystemInfo info = Directory.Exists(current) ? new DirectoryInfo(current) : new FileInfo(current);
            var target = info.Exists ? info.ResolveLinkTarget(returnFinalTarget: true) : null;
            if (target is not null) current = target.FullName;
        }
        return current;
    }

    public string FilePath(string fileName) => Path.Combine(Root, fileName);

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(Root)) Directory.Delete(Root, recursive: true);
        }
        catch
        {
            // Cleanup is best-effort after a failed assertion.
        }
    }
}

internal static class TestConfigurations
{
    public static DeployConfig Valid(string exportFolderPath)
    {
        var config = new DeployConfig
        {
            Host = "203.0.113.10",
            SshUser = "root",
            CurrentPassword = "CurrentPassword!1",
            CurrentSSHPort = "22",
            ChangeRootPassword = true,
            NewRootPassword = "NewPassword!234",
            ChangeSSHPort = true,
            NewSSHPort = "2222",
            ExportFolderPath = exportFolderPath
        };
        config.Clients.Clear();
        config.Clients.Add(new ClientDevice("iphone_1", ClientDeviceType.Ios));
        return config;
    }
}

internal static class PngTestData
{
    private static readonly byte[] Signature = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

    public static byte[] ValidRgba(int width = 1, int height = 1, byte filter = 0,
        byte[]? inflated = null, byte[]? compressed = null)
    {
        inflated ??= CreateScanlines(width, height, filter);
        compressed ??= Compress(inflated);
        return Combine(Chunk("IHDR", RgbaHeader(width, height)), Chunk("IDAT", compressed), Chunk("IEND", []));
    }

    public static byte[] RgbaWithoutIdat() =>
        Combine(Chunk("IHDR", RgbaHeader(1, 1)), Chunk("IEND", []));

    public static byte[] RgbaWithInterruptedIdatRun()
    {
        var compressed = Compress([0, 10, 20, 30, 40]);
        var split = Math.Max(1, compressed.Length / 2);
        return Combine(
            Chunk("IHDR", RgbaHeader(1, 1)),
            Chunk("IDAT", compressed[..split]),
            Chunk("tEXt", Encoding.ASCII.GetBytes("key\0value")),
            Chunk("IDAT", compressed[split..]),
            Chunk("IEND", []));
    }

    public static byte[] Combine(params byte[][] chunks)
    {
        var length = Signature.Length + chunks.Sum(chunk => chunk.Length);
        var result = new byte[length];
        Signature.CopyTo(result, 0);
        var offset = Signature.Length;
        foreach (var chunk in chunks)
        {
            chunk.CopyTo(result, offset);
            offset += chunk.Length;
        }
        return result;
    }

    public static byte[] Chunk(string type, byte[] payload)
    {
        var typeBytes = Encoding.ASCII.GetBytes(type);
        if (typeBytes.Length != 4) throw new ArgumentException("PNG chunk type must have four bytes", nameof(type));
        var result = new byte[12 + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(0, 4), (uint)payload.Length);
        typeBytes.CopyTo(result, 4);
        payload.CopyTo(result, 8);
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(8 + payload.Length, 4), Crc32(result.AsSpan(4, 4 + payload.Length)));
        return result;
    }

    public static byte[] Compress(byte[] raw)
    {
        using var output = new MemoryStream();
        using (var zlib = new ZLibStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(raw);
        }
        return output.ToArray();
    }

    private static byte[] RgbaHeader(int width, int height)
    {
        var header = new byte[13];
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(0, 4), (uint)width);
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(4, 4), (uint)height);
        header[8] = 8;
        header[9] = 6;
        return header;
    }

    private static byte[] CreateScanlines(int width, int height, byte filter)
    {
        var bytesPerRow = 1 + Math.Max(0, width) * 4;
        var raw = new byte[bytesPerRow * Math.Max(0, height)];
        for (var row = 0; row < height; row++)
        {
            raw[row * bytesPerRow] = filter;
            for (var column = 1; column < bytesPerRow; column++)
                raw[row * bytesPerRow + column] = (byte)(row + column);
        }
        return raw;
    }

    private static uint Crc32(ReadOnlySpan<byte> data)
    {
        var crc = uint.MaxValue;
        foreach (var value in data)
        {
            crc ^= value;
            for (var bit = 0; bit < 8; bit++)
                crc = (crc >> 1) ^ (0xedb88320U & (uint)-(int)(crc & 1));
        }
        return ~crc;
    }
}
