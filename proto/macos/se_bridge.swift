import CryptoKit
import Foundation
import Security

// C-ABI bridge for macOS Secure Enclave CryptoKit P-256 signing keys.
// Exports 4 functions with @_cdecl for FFI from Rust.
//
// Why this bridge exists: on macOS Sequoia, binaries WITHOUT a Developer ID
// provisioning profile / keychain-access-groups entitlement fail
// SecKeyCreateRandomKey(kSecAttrIsPermanent: true) with OSStatus -34018
// (errSecMissingEntitlement). CryptoKit.SecureEnclave creates a real Secure
// Enclave P-256 key and returns a 284-byte hardware-UID-encrypted
// dataRepresentation blob that reloads and signs in hardware across reboots
// with ZERO entitlements.

/// Error codes returned by the bridge functions (negative to avoid clashing
/// with positive OSStatus values from Security.framework).
private let kZtlpSeBadArgs: Int32 = -1
private let kZtlpSeBufferTooSmall: Int32 = -2
private let kZtlpSeCryptoKitFailed: Int32 = -3

/// Create a new Secure Enclave P-256 signing key.
///
/// `require_presence` = false uses SecAccessControlCreateWithFlags with
/// [.privateKeyUsage]; true adds [.userPresence] (Touch ID per signature).
///
/// Writes key.dataRepresentation (284 bytes, hardware-UID-encrypted blob)
/// into blob_out and key.publicKey.x963Representation (65 bytes) into
/// pub_out. Returns 0 on success, non-zero on failure.
@_cdecl("ztlp_se_create")
public func ztlp_se_create(
    _ require_presence: Bool,
    _ blob_out: UnsafeMutablePointer<UInt8>,
    _ blob_cap: Int32,
    _ blob_len_out: UnsafeMutablePointer<Int32>,
    _ pub_out: UnsafeMutablePointer<UInt8>,
    _ pub_cap: Int32,
    _ pub_len_out: UnsafeMutablePointer<Int32>
) -> Int32 {
    guard blob_cap > 0, pub_cap > 0 else { return kZtlpSeBadArgs }

    do {
        var sacErr: Unmanaged<CFError>?
        var flags = SecAccessControlCreateFlags.privateKeyUsage
        if require_presence {
            flags.insert(.userPresence)
        }
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            flags,
            &sacErr
        ) else {
            return kZtlpSeCryptoKitFailed
        }

        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)

        let blob = key.dataRepresentation
        guard blob.count <= Int(blob_cap) else { return kZtlpSeBufferTooSmall }
        blob.copyBytes(to: blob_out, count: blob.count)
        blob_len_out.pointee = Int32(blob.count)

        let pub = key.publicKey.x963Representation
        guard pub.count <= Int(pub_cap) else { return kZtlpSeBufferTooSmall }
        pub.copyBytes(to: pub_out, count: pub.count)
        pub_len_out.pointee = Int32(pub.count)

        return 0
    } catch {
        return kZtlpSeCryptoKitFailed
    }
}

/// Load a Secure Enclave P-256 key from its dataRepresentation blob and
/// write the 65-byte X9.63 public key into pub_out. Returns 0 on success.
@_cdecl("ztlp_se_load_pubkey")
public func ztlp_se_load_pubkey(
    _ blob_ptr: UnsafePointer<UInt8>,
    _ blob_len: Int32,
    _ pub_out: UnsafeMutablePointer<UInt8>,
    _ pub_cap: Int32,
    _ pub_len_out: UnsafeMutablePointer<Int32>
) -> Int32 {
    guard blob_len > 0, pub_cap > 0 else { return kZtlpSeBadArgs }

    do {
        let data = Data(bytes: blob_ptr, count: Int(blob_len))
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)

        let pub = key.publicKey.x963Representation
        guard pub.count <= Int(pub_cap) else { return kZtlpSeBufferTooSmall }
        pub.copyBytes(to: pub_out, count: pub.count)
        pub_len_out.pointee = Int32(pub.count)

        return 0
    } catch {
        return kZtlpSeCryptoKitFailed
    }
}

/// Load a Secure Enclave P-256 key from its dataRepresentation blob and
/// sign `msg` in hardware. Writes the ASN.1 DER ECDSA-P256 signature
/// (matching SecKeyCreateSignature .ecdsaSignatureMessageX962SHA256)
/// into sig_out. Returns 0 on success.
@_cdecl("ztlp_se_sign")
public func ztlp_se_sign(
    _ blob_ptr: UnsafePointer<UInt8>,
    _ blob_len: Int32,
    _ msg_ptr: UnsafePointer<UInt8>,
    _ msg_len: Int32,
    _ sig_out: UnsafeMutablePointer<UInt8>,
    _ sig_cap: Int32,
    _ sig_len_out: UnsafeMutablePointer<Int32>
) -> Int32 {
    guard blob_len > 0, sig_cap > 0 else { return kZtlpSeBadArgs }

    do {
        let data = Data(bytes: blob_ptr, count: Int(blob_len))
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
        let msg = Data(bytes: msg_ptr, count: Int(msg_len))
        let sig = try key.signature(for: msg).derRepresentation

        guard sig.count <= Int(sig_cap) else { return kZtlpSeBufferTooSmall }
        sig.copyBytes(to: sig_out, count: sig.count)
        sig_len_out.pointee = Int32(sig.count)

        return 0
    } catch {
        return kZtlpSeCryptoKitFailed
    }
}
