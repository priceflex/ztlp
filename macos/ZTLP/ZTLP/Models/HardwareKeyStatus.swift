// HardwareKeyStatus.swift
// ZTLP macOS
//
// HW-2: hardware-key assurance model for the macOS app.
//
// Mirrors the desktop (Tauri) build's `hardware_key.rs` 1:1 on the wire
// contract: the same assurance values (`software`, `tpm`, `secure_enclave`,
// `yubikey`, `fido2`, `unknown`), the same ZTLP spec levels (A0 software /
// A1 hardware-backed), and the same user-presence prompt state machine.
//
// This file is pure model + derivation logic (no daemon, no UI), so it is
// unit-tested in ZTLPTests without a running agent or a plugged-in key.

import Foundation

/// How strongly this Mac's ZTLP identity key is protected.
///
/// Maps onto the ZTLP spec's assurance vocabulary
/// (docs/reference/specification.md §16: A0 software identity, A1
/// hardware-backed identity). `rawValue` is the exact string the daemon /
/// desktop backend emits, so the two apps agree on the wire.
enum HardwareKeyAssurance: String, CaseIterable, Codable, Equatable {
    /// Private key stored in a software file. Spec level A0.
    case software = "software"
    /// TPM 2.0 module on this machine (Linux/Windows agents; macOS never).
    case tpm = "tpm"
    /// Apple Secure Enclave — the normal hardware answer on this Mac.
    case secureEnclave = "secure_enclave"
    /// YubiKey (PIV or FIDO2) currently attached.
    case yubikey = "yubikey"
    /// Generic FIDO2 authenticator detected by another tool.
    case fido2 = "fido2"
    /// A hardware module exists but its type could not be determined.
    case unknown = "unknown"

    /// The ZTLP spec assurance classification for this source. An unknown
    /// source is unverified, so it is not asserted to be A1.
    var specLevel: String {
        switch self {
        case .software:
            return "A0"
        case .unknown:
            return "—"
        case .tpm, .secureEnclave, .yubikey, .fido2:
            return "A1"
        }
    }

    /// Whether a *named* hardware source is represented by this value.
    /// Unverified `.unknown` is deliberately excluded.
    var isHardwareBacked: Bool {
        self != .software && self != .unknown
    }

    /// One-line human summary shown in the UI badge.
    var summary: String {
        switch self {
        case .software: return "Software key (file-based)"
        case .tpm: return "TPM 2.0 hardware key"
        case .secureEnclave: return "Apple Secure Enclave key"
        case .yubikey: return "YubiKey hardware key"
        case .fido2: return "FIDO2 hardware key"
        case .unknown: return "Hardware key (type unknown)"
        }
    }

    /// SF Symbol for the assurance badge.
    var systemImage: String {
        switch self {
        case .software: return "doc.text"
        case .tpm: return "cpu"
        case .secureEnclave: return "lock.shield"
        case .yubikey: return "key.vertical"
        case .fido2: return "key.vertical"
        case .unknown: return "questionmark.circle"
        }
    }
}

/// A detected hardware security device on this Mac.
struct HardwareKeyDevice: Equatable, Identifiable {
    /// Raw assurance string (`yubikey`, `secure_enclave`, ...).
    let source: String
    /// Human-readable description (e.g. "YubiKey 5 CIUS").
    let description: String
    /// Serial number, when the device reports one.
    let serial: String?
    /// Firmware version, when the device reports one.
    let firmwareVersion: String?

    var id: String {
        // Description + serial is stable enough for SwiftUI identity; a
        // duplicate would only occur if two identical tokens were plugged in.
        "\(source)|\(description)|\(serial ?? "")"
    }
}

/// Whether a user-presence prompt is needed for the next key operation.
/// Same state machine as the desktop build's `PresencePromptState`.
enum HardwareKeyPresenceState: String, CaseIterable, Codable, Equatable {
    /// No key operation is waiting on the user.
    case idle = "idle"
    /// The next enrollment needs the user to touch/insert their key.
    case enrollmentPending = "enrollment_pending"
    /// A presence challenge is outstanding right now.
    case awaitingUser = "awaiting_user"
    /// The last challenge was answered (or no key was required).
    case satisfied = "satisfied"
    /// The user dismissed it or the challenge timed out.
    case timedOut = "timed_out"

    /// Banner text for this state, or nil when nothing should be shown.
    var bannerText: String? {
        switch self {
        case .idle:
            return nil
        case .enrollmentPending:
            return "Enrollment is waiting on your hardware key — touch it or enter its PIN to continue."
        case .awaitingUser:
            return "User presence required: touch your hardware key (or enter its PIN) to confirm."
        case .satisfied:
            return "User presence confirmed for this session."
        case .timedOut:
            return "The user-presence prompt timed out. Trigger it again when you are ready."
        }
    }
}

/// Everything the macOS UI needs about hardware keys in one value.
struct HardwareKeyStatus: Equatable {
    /// Current key assurance.
    var assurance: HardwareKeyAssurance
    /// Hardware devices physically present right now.
    var devices: [HardwareKeyDevice]
    /// True once a hardware enrollment record exists on disk.
    var enrolled: Bool
    /// Prompt state machine value (drives the banner).
    var presenceState: HardwareKeyPresenceState

    /// Spec classification of `assurance` (A0 / A1).
    var assuranceLevel: String { assurance.specLevel }

    /// One-line summary for the badge.
    var summary: String { assurance.summary }

    /// True only when the daemon explicitly reports a verified hardware
    /// binding. `.unknown` is unverified and must never imply hardware.
    var hardwareBacked: Bool {
        switch assurance {
        case .tpm, .secureEnclave, .yubikey, .fido2:
            return true
        case .software, .unknown:
            return false
        }
    }

    /// Whether a user-presence prompt is currently required/pending.
    var userPresenceRequired: Bool {
        presenceState == .enrollmentPending || presenceState == .awaitingUser
    }

    /// A renderable "we don't know yet" status. Used before the first
    /// probe and whenever the probe fails — never an error state.
    static var unknown: HardwareKeyStatus {
        HardwareKeyStatus(
            assurance: .unknown,
            devices: [],
            enrolled: false,
            presenceState: .idle
        )
    }
}

// MARK: - Pure derivation (unit-tested)

enum HardwareKeyDerivation {

    /// Pick the best assurance from a device list. Pure: tests feed
    /// explicit arrays, so the result never depends on what is attached to
    /// the test machine.
    ///
    /// Preference order (ZTLP spec §16): YubiKey > Secure Enclave > TPM >
    /// StrongBox > unknown. No devices => software.
    static func deriveAssurance(from devices: [HardwareKeyDevice]) -> HardwareKeyAssurance {
        func preference(_ source: String) -> Int {
            switch source {
            case "yubikey": return 0
            case "secure_enclave", "secure-enclave": return 1
            case "tpm": return 2
            case "strongbox": return 3
            case "unknown": return 4
            default: return 5 // "file" and anything unrecognized
            }
        }
        guard let best = devices.min(by: { preference($0.source) < preference($1.source) }) else {
            return .software
        }
        return HardwareKeyAssurance(rawValue: best.source) ?? .unknown
    }

    /// The key source string we would enroll with: the best device present.
    static func bestKeySourceString(from devices: [HardwareKeyDevice]) -> String {
        devices
            .min(by: { preferenceOrder($0.source) < preferenceOrder($1.source) })?
            .source
            ?? "software"
    }

    private static func preferenceOrder(_ source: String) -> Int {
        switch source {
        case "yubikey": return 0
        case "secure_enclave", "secure-enclave": return 1
        case "tpm": return 2
        case "strongbox": return 3
        case "unknown": return 4
        default: return 5
        }
    }

    /// Map a persisted key source string back to its assurance.
    static func assurance(fromRaw raw: String) -> HardwareKeyAssurance {
        HardwareKeyAssurance(rawValue: raw) ?? .unknown
    }

    /// Decide what a presence request does, given the current prompt state
    /// and whether a hardware device is present. Pure — unit-tested both
    /// ways, mirroring the desktop's `decide_presence_prompt` exactly
    /// (including `enrollmentPending` -> `satisfied`).
    static func decidePresencePrompt(
        current: HardwareKeyPresenceState,
        devicePresent: Bool
    ) -> HardwareKeyPresenceState {
        // Already mid-challenge: report that state, don't stack a second prompt.
        if current == .awaitingUser { return .awaitingUser }
        guard devicePresent else { return .idle }
        switch current {
        case .idle, .timedOut:
            return .awaitingUser
        default:
            return .satisfied
        }
    }
}