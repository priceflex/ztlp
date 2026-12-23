// HardwareKeyViewModel.swift
// ZTLP macOS
//
// HW-2: drives the hardware-key assurance card in Settings. Talks to the
// per-user agent's control socket (same JSON-line protocol as
// TunnelViewModel) and degrades to `HardwareKeyStatus.unknown` on any
// failure — a missing daemon, an old agent without the command, or a probe
// error must never crash or block the UI.
//
// Pure state transitions live in `HardwareKeyDerivation` (Models), so they
// are unit-tested without a running agent.

import Foundation
import Combine

@MainActor
final class HardwareKeyViewModel: ObservableObject {

    // MARK: - Published state

    @Published private(set) var status: HardwareKeyStatus = .unknown
    @Published private(set) var isProbing: Bool = false
    /// Last user-facing message (enrollment result, presence outcome, error).
    @Published private(set) var message: String?
    /// True while an enrollment / presence action is in flight.
    @Published private(set) var actionInFlight: Bool = false

    // MARK: - Enrollment record path

    /// Where the hardware-key enrollment record lives (per-user, mirroring
    /// `~/.ztlp/identity.json`). Shown in the UI so users know where the
    /// binding is stored.
    static var recordPath: String {
        let dir = (NSHomeDirectory() as NSString).appendingPathComponent(".ztlp")
        return (dir as NSString).appendingPathComponent("hardware_key.json")
    }

    // MARK: - Status probe

    /// Ask the daemon for hardware-key status. When it does not answer,
    /// local hardware detection is still shown as available enrollment
    /// candidates, but active assurance remains `.unknown` because the
    /// daemon's bound identity could not be verified.
    func refresh() async {
        isProbing = true
        defer { isProbing = false }

        if let remote = await probeDaemon() {
            status = remote
            return
        }
        status = await probeLocalUnverified()
    }

    /// Daemon-mediated status. The control command is `hardware_key_status`
    /// (added alongside the desktop's Tauri command of the same name).
    /// Returns nil when the daemon is unreachable or too old to know the
    /// command — callers fall back to the local probe.
    private func probeDaemon() async -> HardwareKeyStatus? {
        guard let response = try? await AgentControlClient.send(
            cmd: "hardware_key_status",
            timeout: 5
        ), response.ok, case .object(let obj)? = response.data else {
            return nil
        }

        let assuranceRaw = obj["assurance"]?.stringValue ?? "unknown"
        let assurance = HardwareKeyDerivation.assurance(fromRaw: assuranceRaw)

        var devices: [HardwareKeyDevice] = []
        if case .array(let list)? = obj["devices"] {
            for case .object(let d) in list {
                devices.append(HardwareKeyDevice(
                    source: d["source"]?.stringValue ?? "unknown",
                    description: d["description"]?.stringValue ?? "Hardware device",
                    serial: d["serial"]?.stringValue,
                    firmwareVersion: d["firmware_version"]?.stringValue
                ))
            }
        }

        let enrolled = obj["enrolled"]?.boolValue ?? false
        let presenceRaw = obj["presence_state"]?.stringValue ?? "idle"
        let presence = HardwareKeyPresenceState(rawValue: presenceRaw) ?? .idle

        return HardwareKeyStatus(
            assurance: assurance,
            devices: devices,
            enrolled: enrolled,
            presenceState: presence
        )
    }

    /// Local fallback: detect enrollment candidates without claiming that
    /// the active identity uses one. The daemon is the only source trusted
    /// to report a bound identity, so this path stays `.unknown`.
    private func probeLocalUnverified() async -> HardwareKeyStatus {
        var devices: [HardwareKeyDevice] = []

        if await secureEnclavePresent() {
            devices.append(HardwareKeyDevice(
                source: "secure_enclave",
                description: "Apple Secure Enclave",
                serial: nil,
                firmwareVersion: nil
            ))
        }
        if await yubikeyPresent() {
            devices.append(HardwareKeyDevice(
                source: "yubikey",
                description: "YubiKey (USB)",
                serial: nil,
                firmwareVersion: nil
            ))
        }

        let record = loadRecord()
        let enrolled = !(record?.enrolledKeySource.isEmpty ?? true)
        return HardwareKeyStatus(
            assurance: .unknown,
            devices: devices,
            enrolled: enrolled,
            presenceState: .idle
        )
    }

    /// Apple Silicon check — same signal the Rust agent uses
    /// (`sysctl hw.optional.arm64 == 1`). T2 chips also carry a Secure
    /// Enclave but are not distinguishable without SPiBridge probes; we
    /// treat "not Apple Silicon" as "no local Secure Enclave", which is
    /// honest for the assurance badge (YubiKey remains the hardware path).
    private func secureEnclavePresent() async -> Bool {
        let result = await BackgroundProcess.run(
            "/usr/sbin/sysctl", ["-n", "hw.optional.arm64"], timeout: 5
        )
        return result.ok && result.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "1"
    }

    /// YubiKey presence via USB enumeration. `system_profiler` is slow
    /// (~1s) so this only runs when the daemon did not answer.
    private func yubikeyPresent() async -> Bool {
        let result = await BackgroundProcess.run(
            "/usr/sbin/system_profiler", ["SPUSBDataType"], timeout: 8
        )
        guard result.ok else { return false }
        let out = result.stdout
        return out.contains("YubiKey") || out.contains("Yubico")
    }

    // MARK: - Enrollment record (local, ~/.ztlp/hardware_key.json)

    struct HardwareKeyRecord: Codable, Equatable {
        var keySource: String
        var description: String
        var enrolledAtUtc: String
        var enrolledKeySource: String

        enum CodingKeys: String, CodingKey {
            case keySource = "key_source"
            case description
            case enrolledAtUtc = "enrolled_at_utc"
            case enrolledKeySource = "enrolled_key_source"
        }
    }

    private func loadRecord() -> HardwareKeyRecord? {
        guard let data = FileManager.default.contents(atPath: Self.recordPath),
              let record = try? JSONDecoder().decode(HardwareKeyRecord.self, from: data) else {
            return nil
        }
        return record
    }

    /// Record the intent to enroll with the best present hardware device.
    /// The actual key migration is finished by the daemon / CLI; this
    /// persists the intent and reports the exact command to run.
    func enrollHardwareKey() async {
        actionInFlight = true
        defer { actionInFlight = false }

        // Best-effort: tell the daemon first (it owns the real migration);
        // when it does not answer, still record the intent locally so the
        // UI state is honest about what the user asked for.
        if let response = try? await AgentControlClient.send(
            cmd: "enroll_hardware_key",
            timeout: 10
        ), response.ok {
            message = response.data?.stringValue ?? "Hardware enrollment prepared."
        } else {
            let source = HardwareKeyDerivation.bestKeySourceString(from: status.devices)
            guard source != "software" else {
                message = "No hardware security device is present. Plug in a YubiKey/FIDO2 token, then try again."
                return
            }
            let record = HardwareKeyRecord(
                keySource: source,
                description: status.devices.first(where: { $0.source == source })?.description ?? source,
                enrolledAtUtc: Self.isoFormatter.string(from: Date()),
                enrolledKeySource: ""
            )
            if let data = try? JSONEncoder().encode(record) {
                let dir = (Self.recordPath as NSString).deletingLastPathComponent
                do {
                    try FileManager.default.createDirectory(
                        atPath: dir, withIntermediateDirectories: true
                    )
                    try data.write(
                        to: URL(fileURLWithPath: Self.recordPath), options: .atomic
                    )
                    // The shipped CLI does not yet perform hardware-key binding;
                    // record the preference honestly without presenting standard
                    // network re-enrollment as hardware-binding completion.
                    message = "Hardware key preference for \(source) saved to \(Self.recordPath). Hardware-backed binding will activate once daemon hardware-key signing support is enabled."
                } catch {
                    message = "Could not write the hardware-key record to \(Self.recordPath): \(error.localizedDescription)"
                }
            } else {
                message = "Could not encode the hardware-key record."
            }
        }
        await refresh()
    }

    /// Request a real user-presence challenge from the daemon. Do not enter
    /// a pending state unless the daemon accepts and starts the operation.
    /// An unreachable or unsupported daemon leaves the UI unchanged and
    /// reports an honest unavailable/error message.
    func requestUserPresence() async {
        actionInFlight = true
        defer { actionInFlight = false }

        do {
            let response = try await AgentControlClient.send(
                cmd: "request_user_presence",
                timeout: 10
            )
            guard response.ok else {
                message = response.error ?? "The agent could not start a user-presence challenge."
                return
            }

            guard case .object(let data)? = response.data,
                  let stateRaw = data["state"]?.stringValue else {
                message = "The agent returned an invalid user-presence response."
                return
            }

            let next = HardwareKeyPresenceState(rawValue: stateRaw) ?? .idle
            status.presenceState = next
            message = data["message"]?.stringValue ?? "User-presence challenge updated."
        } catch {
            message = "User-presence challenge is unavailable: \(error.localizedDescription)"
        }
    }

    private static let isoFormatter: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()
}