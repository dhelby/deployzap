using System.Globalization;
using System.Text;
using NSec.Cryptography;

namespace DeployZap.Core.Services;

public sealed record MinisignVerificationResult(bool IsValid, string? TrustedComment = null, string? Reason = null)
{
    public static MinisignVerificationResult Valid(string trustedComment) => new(true, trustedComment);
    public static MinisignVerificationResult Invalid(string reason) => new(false, Reason: reason);
}

public static class MinisignVerifier
{
    public const string BivlkedPublicKey = "RWQXfpABHIpZPttqrwYrQNHRTk/iLIz4cVh9KkRwAElHP+CoW/NPEysN";
    private const string TrustedCommentPrefix = "trusted comment: ";

    public static string ComputeBlake2b512Hex(ReadOnlySpan<byte> payload) =>
        Convert.ToHexStringLower(HashAlgorithm.Blake2b_512.Hash(payload));

    public static MinisignVerificationResult VerifyPrehashed(
        string blake2b512Hex,
        string minisigText,
        string publicKeyBase64 = BivlkedPublicKey,
        IReadOnlyList<string>? requiredTrustedCommentSubstrings = null)
    {
        if (!TryDecodeHex(blake2b512Hex.Trim(), out var digest) || digest.Length != 64)
            return MinisignVerificationResult.Invalid("Invalid BLAKE2b-512 digest");

        byte[] publicBlob;
        try { publicBlob = Convert.FromBase64String(publicKeyBase64.Trim()); }
        catch (FormatException) { return MinisignVerificationResult.Invalid("Invalid minisign public key format"); }
        if (publicBlob.Length != 42 || publicBlob[0] != 0x45 || publicBlob[1] != 0x64)
            return MinisignVerificationResult.Invalid("Invalid minisign public key format");

        var publicKeyId = publicBlob.AsSpan(2, 8);
        var rawKey = publicBlob.AsSpan(10, 32);
        PublicKey publicKey;
        try { publicKey = PublicKey.Import(SignatureAlgorithm.Ed25519, rawKey, KeyBlobFormat.RawPublicKey); }
        catch (Exception error) when (error is FormatException or ArgumentException or NotSupportedException)
        {
            return MinisignVerificationResult.Invalid("Malformed Ed25519 public key");
        }

        var lines = minisigText.Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n').Where(line => line.Length > 0).ToArray();
        if (lines.Length < 4) return MinisignVerificationResult.Invalid("Incomplete minisig payload");
        if (!lines[0].StartsWith("untrusted comment:", StringComparison.Ordinal))
            return MinisignVerificationResult.Invalid("Missing untrusted comment header");
        if (!lines[2].StartsWith(TrustedCommentPrefix, StringComparison.Ordinal))
            return MinisignVerificationResult.Invalid("Missing trusted comment line");
        var trustedComment = lines[2][TrustedCommentPrefix.Length..];

        byte[] signatureBlob;
        try { signatureBlob = Convert.FromBase64String(lines[1].Trim()); }
        catch (FormatException) { return MinisignVerificationResult.Invalid("Invalid signature block"); }
        if (signatureBlob.Length != 74) return MinisignVerificationResult.Invalid("Invalid signature block");
        if (signatureBlob[0] != 0x45 || signatureBlob[1] != 0x44)
            return MinisignVerificationResult.Invalid("Unsupported minisign algorithm (expected prehashed ED)");
        if (!signatureBlob.AsSpan(2, 8).SequenceEqual(publicKeyId))
            return MinisignVerificationResult.Invalid("Signing key ID does not match trusted publisher key");

        var payloadSignature = signatureBlob.AsSpan(10, 64);
        if (!SignatureAlgorithm.Ed25519.Verify(publicKey, digest, payloadSignature))
            return MinisignVerificationResult.Invalid("Installer payload signature verification failed");

        byte[] globalSignature;
        try { globalSignature = Convert.FromBase64String(lines[3].Trim()); }
        catch (FormatException) { return MinisignVerificationResult.Invalid("Invalid global signature block"); }
        if (globalSignature.Length != 64) return MinisignVerificationResult.Invalid("Invalid global signature block");
        var globalMessage = new byte[64 + Encoding.UTF8.GetByteCount(trustedComment)];
        payloadSignature.CopyTo(globalMessage);
        Encoding.UTF8.GetBytes(trustedComment, globalMessage.AsSpan(64));
        if (!SignatureAlgorithm.Ed25519.Verify(publicKey, globalMessage, globalSignature))
            return MinisignVerificationResult.Invalid("Trusted comment signature verification failed");

        foreach (var required in requiredTrustedCommentSubstrings ?? [])
        {
            if (!trustedComment.Contains(required, StringComparison.Ordinal))
                return MinisignVerificationResult.Invalid("Trusted comment does not match expected installer artifact");
        }
        return MinisignVerificationResult.Valid(trustedComment);
    }

    private static bool TryDecodeHex(string hex, out byte[] bytes)
    {
        bytes = [];
        if (hex.Length == 0 || hex.Length % 2 != 0) return false;
        try
        {
            bytes = Convert.FromHexString(hex);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
