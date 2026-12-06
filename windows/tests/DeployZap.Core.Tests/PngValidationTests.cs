using DeployZap.Core.Services;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class PngValidationTests
{
    [Fact]
    public void IsValidPng_AcceptsRealZlibAndCrcEncodedImage()
    {
        var png = PngTestData.ValidRgba(width: 2, height: 2);
        Assert.True(png.Length >= 45);
        Assert.True(DownloadedClientFiles.IsValidPNG(png));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(8)]
    [InlineData(44)]
    public void IsValidPng_RejectsMissingOrShortInput(int length)
    {
        var data = length == 0 ? null : new byte[length];
        Assert.False(DownloadedClientFiles.IsValidPNG(data));
    }

    [Fact]
    public void IsValidPng_RejectsBadSignature()
    {
        var png = PngTestData.ValidRgba();
        png[0] = 0;
        Assert.False(DownloadedClientFiles.IsValidPNG(png));
    }

    [Fact]
    public void IsValidPng_RejectsChunkCrcCorruption()
    {
        var png = PngTestData.ValidRgba();
        png[16] ^= 1;
        Assert.False(DownloadedClientFiles.IsValidPNG(png));
    }

    [Fact]
    public void IsValidPng_RejectsCorruptZlibDespiteValidChunkCrc()
    {
        var png = PngTestData.ValidRgba(compressed: [1, 2, 3, 4]);
        Assert.False(DownloadedClientFiles.IsValidPNG(png));
    }

    [Fact]
    public void IsValidPng_RejectsInvalidScanlineFilter()
    {
        var png = PngTestData.ValidRgba(filter: 5);
        Assert.False(DownloadedClientFiles.IsValidPNG(png));
    }

    [Fact]
    public void IsValidPng_RejectsWrongInflatedLength()
    {
        var png = PngTestData.ValidRgba(inflated: [0, 1, 2, 3]);
        Assert.False(DownloadedClientFiles.IsValidPNG(png));
    }

    [Fact]
    public void IsValidPng_RejectsTruncationAndTrailingData()
    {
        var png = PngTestData.ValidRgba();
        Assert.False(DownloadedClientFiles.IsValidPNG(png[..^1]));
        Assert.False(DownloadedClientFiles.IsValidPNG(png.Concat(new byte[] { 0 }).ToArray()));
    }

    [Fact]
    public void IsValidPng_RequiresIdatAndIend()
    {
        Assert.False(DownloadedClientFiles.IsValidPNG(PngTestData.RgbaWithoutIdat()));
        var withoutIend = PngTestData.ValidRgba();
        Assert.False(DownloadedClientFiles.IsValidPNG(withoutIend[..^12]));
    }

    [Fact]
    public void IsValidPng_RejectsInterruptedIdatRun()
    {
        var png = PngTestData.RgbaWithInterruptedIdatRun();
        Assert.False(DownloadedClientFiles.IsValidPNG(png));
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(1, 0)]
    public void IsValidPng_RejectsZeroDimensions(int width, int height)
    {
        var png = PngTestData.ValidRgba(width, height);
        Assert.False(DownloadedClientFiles.IsValidPNG(png));
    }

    [Fact]
    public void IsValidPng_RejectsMissingZlibFooterAndTrailingBytes()
    {
        var idat = IdatPayload(PngTestData.ValidRgba());
        Assert.True(idat.Length > 6);
        Assert.False(DownloadedClientFiles.IsValidPNG(PngTestData.ValidRgba(compressed: idat[..^4])));
        Assert.False(DownloadedClientFiles.IsValidPNG(PngTestData.ValidRgba(compressed: idat.Concat(new byte[] { 0, 1, 2, 3 }).ToArray())));
        Assert.True(DownloadedClientFiles.IsValidPNG(PngTestData.ValidRgba(compressed: idat)));
    }

    private static byte[] IdatPayload(byte[] png)
    {
        var offset = 8;
        while (offset + 12 <= png.Length)
        {
            var length = (png[offset] << 24) | (png[offset + 1] << 16) | (png[offset + 2] << 8) | png[offset + 3];
            if (png[offset + 4] == (byte)'I' && png[offset + 5] == (byte)'D' && png[offset + 6] == (byte)'A' && png[offset + 7] == (byte)'T')
                return png.AsSpan(offset + 8, length).ToArray();
            offset += 12 + length;
        }
        throw new InvalidOperationException("IDAT missing");
    }
}
