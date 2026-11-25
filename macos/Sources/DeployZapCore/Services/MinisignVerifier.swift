import Foundation
import CryptoKit

public enum MinisignVerificationResult: Equatable, Sendable {
    case valid(trustedComment: String)
    case invalid(reason: String)

    public var isValid: Bool {
        if case .valid = self { return true }
        return false
    }
}

/// Pure-Swift native verifier for prehashed (`ED` / BLAKE2b-512) minisign signatures using Apple CryptoKit Ed25519.
public enum MinisignVerifier {
    /// Pinned offline release-signing public key of `bivlked/amneziawg-installer` (`KEYS.txt`).
    public static let bivlkedPublicKey = "RWQXfpABHIpZPttqrwYrQNHRTk/iLIz4cVh9KkRwAElHP+CoW/NPEysN"

    /// Verifies a minisign detached signature (`*.minisig`) against a 64-byte BLAKE2b-512 hex digest of the payload.
    public static func verifyPrehashed(
        blake2b512Hex: String,
        minisigText: String,
        publicKeyBase64: String = bivlkedPublicKey,
        requiredTrustedCommentSubstrings: [String] = []
    ) -> MinisignVerificationResult {
        guard let digest = decodeHex(blake2b512Hex), digest.count == 64 else {
            return .invalid(reason: "Invalid BLAKE2b-512 digest")
        }

        guard let pubBlob = Data(base64Encoded: publicKeyBase64.trimmingCharacters(in: .whitespacesAndNewlines)),
              pubBlob.count == 42,
              pubBlob[0] == 0x45, pubBlob[1] == 0x64 // "Ed" (base64 prefix "RW")
        else {
            return .invalid(reason: "Invalid minisign public key format")
        }

        let pubKeyID = pubBlob.subdata(in: 2..<10)
        let rawEd25519Key = pubBlob.subdata(in: 10..<42)
        guard let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: rawEd25519Key) else {
            return .invalid(reason: "Malformed Ed25519 public key")
        }

        let lines = minisigText
            .replacingOccurrences(of: "\r\n", with: "\n")
            .split(separator: "\n", omittingEmptySubsequences: false)
            .map(String.init)
            .filter { !$0.isEmpty }

        guard lines.count >= 4 else {
            return .invalid(reason: "Incomplete minisig payload")
        }
        guard lines[0].hasPrefix("untrusted comment:") else {
            return .invalid(reason: "Missing untrusted comment header")
        }
        guard lines[2].hasPrefix("trusted comment: ") else {
            return .invalid(reason: "Missing trusted comment line")
        }

        let trustedComment = String(lines[2].dropFirst("trusted comment: ".count))

        guard let sigBlob = Data(base64Encoded: lines[1].trimmingCharacters(in: .whitespacesAndNewlines)),
              sigBlob.count == 74 else {
            return .invalid(reason: "Invalid signature block")
        }

        // Prehashed minisign uses algorithm marker "ED" (0x45, 0x44).
        guard sigBlob[0] == 0x45, sigBlob[1] == 0x44 else {
            return .invalid(reason: "Unsupported minisign algorithm (expected prehashed ED)")
        }

        let sigKeyID = sigBlob.subdata(in: 2..<10)
        guard sigKeyID == pubKeyID else {
            return .invalid(reason: "Signing key ID does not match trusted publisher key")
        }

        let payloadSignature = sigBlob.subdata(in: 10..<74)
        guard publicKey.isValidSignature(payloadSignature, for: digest) else {
            return .invalid(reason: "Installer payload signature verification failed")
        }

        guard let globalSignature = Data(base64Encoded: lines[3].trimmingCharacters(in: .whitespacesAndNewlines)),
              globalSignature.count == 64 else {
            return .invalid(reason: "Invalid global signature block")
        }

        var globalMessage = Data()
        globalMessage.append(payloadSignature)
        globalMessage.append(Data(trustedComment.utf8))
        guard publicKey.isValidSignature(globalSignature, for: globalMessage) else {
            return .invalid(reason: "Trusted comment signature verification failed")
        }

        for required in requiredTrustedCommentSubstrings where !trustedComment.contains(required) {
            return .invalid(reason: "Trusted comment does not match expected installer artifact")
        }

        return .valid(trustedComment: trustedComment)
    }

    private static func decodeHex(_ hex: String) -> Data? {
        let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count % 2 == 0, !clean.isEmpty else { return nil }
        var bytes = Data(capacity: clean.count / 2)
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 2)
            guard let byte = UInt8(clean[idx..<next], radix: 16) else { return nil }
            bytes.append(byte)
            idx = next
        }
        return bytes
    }
}
