using System.Text;
using DeployZap.Core.Services;
using NSec.Cryptography;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class MinisignVerifierTests
{
    private const string TrustedComment = "timestamp:1700000000 file:install_amneziawg.sh";

    public enum SignatureDamage
    {
        Incomplete,
        MissingUntrustedHeader,
        MissingTrustedComment,
        InvalidSignatureBase64,
        ShortSignature,
        UnsupportedAlgorithm,
        WrongKeyId,
        PayloadSignature,
        InvalidGlobalBase64,
        ShortGlobalSignature,
        GlobalSignature
    }

    [Fact]
    public void ComputeBlake2b512Hex_MatchesKnownAbcVector()
    {
        const string expected = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
        Assert.Equal(expected, MinisignVerifier.ComputeBlake2b512Hex("abc"u8));
    }

    [Fact]
    public void VerifyPrehashed_AcceptsRealEd25519PayloadAndGlobalSignatures()
    {
        var signed = CreateSignedData();
        var result = MinisignVerifier.VerifyPrehashed(signed.DigestHex, signed.Minisig, signed.PublicKey,
            ["timestamp:", "install_amneziawg.sh"]);

        Assert.True(result.IsValid, result.Reason);
        Assert.Equal(TrustedComment, result.TrustedComment);
        Assert.Null(result.Reason);
    }

    [Theory]
    [InlineData("")]
    [InlineData("00")]
    [InlineData("not-hex")]
    public void VerifyPrehashed_RejectsInvalidDigest(string digest)
    {
        var signed = CreateSignedData();
        var result = MinisignVerifier.VerifyPrehashed(digest, signed.Minisig, signed.PublicKey);
        Assert.False(result.IsValid);
        Assert.Equal("Invalid BLAKE2b-512 digest", result.Reason);
    }

    [Fact]
    public void VerifyPrehashed_RejectsChangedDigest()
    {
        var signed = CreateSignedData();
        var digest = Convert.FromHexString(signed.DigestHex);
        digest[0] ^= 1;
        var result = MinisignVerifier.VerifyPrehashed(Convert.ToHexString(digest), signed.Minisig, signed.PublicKey);
        Assert.False(result.IsValid);
        Assert.Equal("Installer payload signature verification failed", result.Reason);
    }

    [Theory]
    [InlineData("not-base64")]
    [InlineData("AA==")]
    [InlineData("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB")]
    public void VerifyPrehashed_RejectsMalformedPublicKey(string publicKey)
    {
        var signed = CreateSignedData();
        var result = MinisignVerifier.VerifyPrehashed(signed.DigestHex, signed.Minisig, publicKey);
        Assert.False(result.IsValid);
        Assert.Equal("Invalid minisign public key format", result.Reason);
    }

    [Theory]
    [InlineData(SignatureDamage.Incomplete, "Incomplete minisig payload")]
    [InlineData(SignatureDamage.MissingUntrustedHeader, "Missing untrusted comment header")]
    [InlineData(SignatureDamage.MissingTrustedComment, "Missing trusted comment line")]
    [InlineData(SignatureDamage.InvalidSignatureBase64, "Invalid signature block")]
    [InlineData(SignatureDamage.ShortSignature, "Invalid signature block")]
    [InlineData(SignatureDamage.UnsupportedAlgorithm, "Unsupported minisign algorithm (expected prehashed ED)")]
    [InlineData(SignatureDamage.WrongKeyId, "Signing key ID does not match trusted publisher key")]
    [InlineData(SignatureDamage.PayloadSignature, "Installer payload signature verification failed")]
    [InlineData(SignatureDamage.InvalidGlobalBase64, "Invalid global signature block")]
    [InlineData(SignatureDamage.ShortGlobalSignature, "Invalid global signature block")]
    [InlineData(SignatureDamage.GlobalSignature, "Trusted comment signature verification failed")]
    public void VerifyPrehashed_RejectsEachSignatureCorruption(SignatureDamage damage, string expectedReason)
    {
        var signed = CreateSignedData();
        var damaged = DamageSignature(signed.Minisig, damage);
        var result = MinisignVerifier.VerifyPrehashed(signed.DigestHex, damaged, signed.PublicKey);

        Assert.False(result.IsValid);
        Assert.Equal(expectedReason, result.Reason);
    }

    [Fact]
    public void VerifyPrehashed_EnforcesRequiredTrustedCommentTokens()
    {
        var signed = CreateSignedData();
        var result = MinisignVerifier.VerifyPrehashed(signed.DigestHex, signed.Minisig, signed.PublicKey,
            ["different-installer"]);
        Assert.False(result.IsValid);
        Assert.Equal("Trusted comment does not match expected installer artifact", result.Reason);
    }

    private static SignedData CreateSignedData()
    {
        var algorithm = SignatureAlgorithm.Ed25519;
        using var key = Key.Create(algorithm);
        var keyId = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        var rawPublicKey = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        var publicBlob = Encoding.ASCII.GetBytes("Ed").Concat(keyId).Concat(rawPublicKey).ToArray();
        var publicKey = Convert.ToBase64String(publicBlob);

        var digestHex = MinisignVerifier.ComputeBlake2b512Hex("DeployZap test installer payload"u8);
        var digest = Convert.FromHexString(digestHex);
        var payloadSignature = algorithm.Sign(key, digest);
        var signatureBlob = Encoding.ASCII.GetBytes("ED").Concat(keyId).Concat(payloadSignature).ToArray();
        var globalMessage = payloadSignature.Concat(Encoding.UTF8.GetBytes(TrustedComment)).ToArray();
        var globalSignature = algorithm.Sign(key, globalMessage);

        var minisig = string.Join('\n',
            "untrusted comment: DeployZap test signature",
            Convert.ToBase64String(signatureBlob),
            "trusted comment: " + TrustedComment,
            Convert.ToBase64String(globalSignature));
        return new SignedData(digestHex, minisig, publicKey);
    }

    private static string DamageSignature(string minisig, SignatureDamage damage)
    {
        var lines = minisig.Split('\n');
        if (damage == SignatureDamage.Incomplete) return string.Join('\n', lines.Take(3));
        if (damage == SignatureDamage.MissingUntrustedHeader) lines[0] = "comment: invalid";
        if (damage == SignatureDamage.MissingTrustedComment) lines[2] = "comment: invalid";
        if (damage == SignatureDamage.InvalidSignatureBase64) lines[1] = "not-base64";
        if (damage == SignatureDamage.ShortSignature) lines[1] = Convert.ToBase64String(new byte[73]);
        if (damage == SignatureDamage.InvalidGlobalBase64) lines[3] = "not-base64";
        if (damage == SignatureDamage.ShortGlobalSignature) lines[3] = Convert.ToBase64String(new byte[63]);

        if (damage is SignatureDamage.UnsupportedAlgorithm or SignatureDamage.WrongKeyId or SignatureDamage.PayloadSignature)
        {
            var blob = Convert.FromBase64String(lines[1]);
            if (damage == SignatureDamage.UnsupportedAlgorithm) blob[1] = (byte)'E';
            if (damage == SignatureDamage.WrongKeyId) blob[2] ^= 1;
            if (damage == SignatureDamage.PayloadSignature) blob[^1] ^= 1;
            lines[1] = Convert.ToBase64String(blob);
        }
        if (damage == SignatureDamage.GlobalSignature)
        {
            var global = Convert.FromBase64String(lines[3]);
            global[^1] ^= 1;
            lines[3] = Convert.ToBase64String(global);
        }
        return string.Join('\n', lines);
    }

    private sealed record SignedData(string DigestHex, string Minisig, string PublicKey);
}
