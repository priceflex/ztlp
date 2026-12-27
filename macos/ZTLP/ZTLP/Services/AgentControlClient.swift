// AgentControlClient.swift
// ZTLP macOS
//
// Task 6a: talk to the root `ztlp agent` daemon over its TCP loopback
// control socket (127.100.255.1:4433), the same JSON-line protocol the
// CLI itself uses (proto/src/agent/control.rs). This is the "thin shell"
// half of Option A — the GUI never touches DNS/VIP/TLS/enrollment state
// directly; it asks the daemon to do it and reads back a JSON result.
//
// Auth: the daemon's control socket is Bearer-token gated by
// `~/.ztlp/agent.token` (F7a in the plan). Because the daemon runs as
// root with HOME pinned to `/Library/Application Support/ZTLP`
// (macos_daemon.rs MACOS_SYSTEM_CONFIG_DIR), its token file lives at
// `/Library/Application Support/ZTLP/.ztlp/agent.token` — chgrp staff,
// 0640, so the non-root GUI user can read it (see Task 5a design note in
// ZTLP-MAC-PLAN-2026-09-19.md §3).

import Foundation

/// Errors talking to the root agent daemon's control socket.
enum AgentControlError: LocalizedError {
    case daemonUnreachable(String)
    case tokenUnreadable(String)
    case malformedResponse(String)
    case daemonError(String)

    var errorDescription: String? {
        switch self {
        case .daemonUnreachable(let msg):
            return "Cannot reach the ZTLP agent service: \(msg)"
        case .tokenUnreadable(let msg):
            return "Cannot read the agent's control token: \(msg)"
        case .malformedResponse(let msg):
            return "Unexpected response from the agent service: \(msg)"
        case .daemonError(let msg):
            return msg
        }
    }
}

/// Minimal JSON-line TCP client for the daemon's control socket.
///
/// One request per connection, mirroring `control::send_command` on the
/// Rust side exactly (proto/src/agent/control.rs) — connect, write one
/// JSON line, read one JSON line back, close.
enum AgentControlClient {

    /// Default control socket address (must match
    /// `control::default_ipc_address()`).
    static let defaultAddress = (host: "127.100.255.1", port: UInt16(4433))

    /// Where the root daemon's own bearer token lives (F7a: macOS daemon
    /// HOME is pinned to `/Library/Application Support/ZTLP`, so its
    /// `~/.ztlp` resolves under there — NOT the invoking user's home).
    ///
    /// Per-user model (Task 6+): the agent the UI talks to is the PER-USER
    /// agent the app spawns (not a root daemon), so its control token lives in
    /// the invoking user's home (`~/.ztlp/agent.token`). We check the user
    /// location first and fall back to the legacy machine dir (in case a
    /// machine-scope agent is what's running) so both layouts work.
    static var daemonTokenPath: String {
        let userDir = (NSHomeDirectory() as NSString).appendingPathComponent(".ztlp")
        return (userDir as NSString).appendingPathComponent("agent.token")
    }

    /// Legacy machine-dir token (a machine-scope agent writes here). Checked
    /// only if the per-user location is absent.
    static let legacyDaemonTokenPath =
        "/Library/Application Support/ZTLP/.ztlp/agent.token"

    /// Read the daemon's control-socket bearer token from disk.
    ///
    /// Per-user model (Task 6+): prefer the invoking user's
    /// `~/.ztlp/agent.token` (where the per-user agent the app spawns writes
    /// it); fall back to the legacy machine dir in case a machine-scope agent
    /// is running. Returns `nil` (not an error) if neither exists — the agent
    /// may be in legacy/no-auth mode, or not started yet.
    static func readDaemonToken() -> String? {
        for path in [daemonTokenPath, legacyDaemonTokenPath] {
            guard let data = FileManager.default.contents(atPath: path),
                  let text = String(data: data, encoding: .utf8) else { continue }
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        return nil
    }

    /// B-5 FIX: the daemon's last NS check-in state (from control "status").
    /// "not_registered" / "revoked" = the NS does not know this device, so an
    /// explicit Re-enroll wants identity replacement (`--force`). Returns nil
    /// when the daemon is unreachable or has no record.
    static func lastCheckInState() async -> String? {
        guard let st = try? await send(cmd: "status", timeout: 3), st.ok,
              case .object(let o)? = st.data,
              case .object(let ck)? = o["ns_checkin"],
              let state = ck["state"]?.stringValue, !state.isEmpty
        else {
            return nil
        }
        return state
    }

    /// Send one control command and return the raw decoded response.
    ///
    /// - Parameters:
    ///   - cmd: command name, e.g. "status", "enroll".
    ///   - name: optional `name` field (device name for enroll, target for connect).
    ///   - enrollmentURI: optional `enrollment_uri` field (enroll only).
    ///   - relaySecret: optional `relay_secret` field (enroll only, plan §4a).
    ///   - replaceIdentity: B-5 FIX: optional `replace_identity` field (enroll
    ///     only). Set by an EXPLICIT user-initiated Re-enroll so the daemon's
    ///     `ztlp setup` child gets `--force` and replaces a stale/revoked
    ///     identity instead of refusing "already enrolled". The daemon side
    ///     (proto/src/agent/control.rs `enroll_replace_approved`) additionally
    ///     requires an advisory check-in report (not_registered/revoked) —
    ///     this flag alone never moves a healthy identity.
    ///   - timeout: socket read/write timeout in seconds.
    static func send(
        cmd: String,
        name: String? = nil,
        enrollmentURI: String? = nil,
        relaySecret: String? = nil,
        relay: String? = nil,
        replaceIdentity: Bool? = nil,
        timeout: TimeInterval = 30
    ) async throws -> AgentControlResponse {
        var payload: [String: Any] = ["cmd": cmd]
        if let name { payload["name"] = name }
        if let enrollmentURI { payload["enrollment_uri"] = enrollmentURI }
        if let relaySecret { payload["relay_secret"] = relaySecret }
        if let relay { payload["relay"] = relay }
        if let replaceIdentity { payload["replace_identity"] = replaceIdentity }
        if let token = readDaemonToken() { payload["token"] = token }

        let requestData = try JSONSerialization.data(withJSONObject: payload)

        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let response = try sendSync(requestData: requestData, timeout: timeout)
                    continuation.resume(returning: response)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Blocking POSIX-socket implementation, run off the main actor via
    /// the `DispatchQueue.global` hop in `send(...)` above. Kept
    /// synchronous + dependency-free (no Network.framework) to match the
    /// same one-shot connect/write/read/close shape as the Rust CLI's
    /// `send_command`.
    ///
    /// SEC-54: This function connects to a loopback TCP address and sends
    /// credentials. On TCP, we cannot use SO_PEERCRED/LOCAL_PEERCRED to verify
    /// the peer's OS identity (those are Unix-domain-socket-only mechanisms).
    /// The primary defense is the bearer-token authentication: the daemon
    /// rejects commands with invalid tokens, so an impersonating listener that
    /// doesn't know the token cannot trick the daemon into accepting our request.
    /// Additionally, we verify the connection is to a loopback address before
    /// sending credentials.
    private static func sendSync(
        requestData: Data,
        timeout: TimeInterval
    ) throws -> AgentControlResponse {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw AgentControlError.daemonUnreachable("socket() failed (errno \(errno))")
        }
        defer { close(fd) }

        var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = defaultAddress.port.bigEndian
        guard inet_pton(AF_INET, defaultAddress.host, &addr.sin_addr) == 1 else {
            throw AgentControlError.daemonUnreachable("invalid control address")
        }

        // SEC-54: Verify we're connecting to a loopback address before sending
        // credentials. This prevents accidentally sending tokens to a remote host
        // if the address is misconfigured.
        let addrBytes = withUnsafeBytes(of: addr.sin_addr) { Data($0) }
        guard isInetLoopback(addrBytes) else {
            throw AgentControlError.daemonUnreachable(
                "SEC-54: Refusing to send credentials to non-loopback address"
            )
        }

        let connectResult = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connectResult == 0 else {
            throw AgentControlError.daemonUnreachable(
                "connect() failed (errno \(errno)) — is the ZTLP agent service running?"
            )
        }

        var outgoing = requestData
        outgoing.append(0x0A) // newline-delimited, matching the Rust framing
        let writeResult = outgoing.withUnsafeBytes { buf -> Int in
            write(fd, buf.baseAddress, buf.count)
        }
        guard writeResult == outgoing.count else {
            throw AgentControlError.daemonUnreachable("write() failed (errno \(errno))")
        }

        var received = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while !received.contains(0x0A) {
            let n = buffer.withUnsafeMutableBytes { buf -> Int in
                read(fd, buf.baseAddress, buf.count)
            }
            if n < 0 {
                throw AgentControlError.daemonUnreachable("read() failed (errno \(errno))")
            }
            if n == 0 { break } // EOF
            received.append(contentsOf: buffer[0..<n])
        }

        guard let newlineIndex = received.firstIndex(of: 0x0A) else {
            throw AgentControlError.malformedResponse("no response line received")
        }
        let line = received[received.startIndex..<newlineIndex]

        guard let decoded = try? JSONDecoder().decode(AgentControlResponse.self, from: Data(line)) else {
            let raw = String(data: Data(line), encoding: .utf8) ?? "<binary>"
            throw AgentControlError.malformedResponse(raw)
        }
        return decoded
    }

    /// SEC-54: Check if an IPv4 address (as 4 bytes) is in the loopback range
    /// (127.0.0.0/8). Used to verify we're connecting to a local daemon before
    /// sending credentials.
    private static func isInetLoopback(_ bytes: Data) -> Bool {
        guard bytes.count == 4 else { return false }
        return bytes[0] == 127
    }
}

/// Mirrors `control::ControlResponse` on the Rust side.
struct AgentControlResponse: Decodable {
    let ok: Bool
    let error: String?
    let data: JSONValue?
}

/// Minimal untyped-JSON box so `AgentControlResponse.data` can hold
/// whatever shape a given command returns (status/tunnels/enroll all
/// differ) without a bespoke Decodable type per command.
enum JSONValue: Decodable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let v = try? container.decode(String.self) { self = .string(v); return }
        if let v = try? container.decode(Double.self) { self = .number(v); return }
        if let v = try? container.decode(Bool.self) { self = .bool(v); return }
        if let v = try? container.decode([String: JSONValue].self) { self = .object(v); return }
        if let v = try? container.decode([JSONValue].self) { self = .array(v); return }
        self = .null
    }

    var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }
}

// MARK: - BackgroundProcess (v0.35.18 freeze fix)

/// Runs a child process OFF the main thread (v0.35.18 parity with the
/// Windows ZT-10 fix: "commands off the window thread").
///
/// Why this exists: `Process.waitUntilExit()` and `readDataToEndOfFile()`
/// block the calling thread. The view models are `@MainActor`, so calling
/// them there froze the whole menu-bar UI (beachball) for as long as
/// `/usr/bin/security` took, every 2 s poll. Endpoint security agents make
/// that seconds, not milliseconds.
///
/// Every caller in the app goes through `run(...)`, which hops to a global
/// queue and resumes the awaiting task when the child exits. A watchdog
/// terminates a child that outlives `timeout` so a wedged tool can never
/// pin a poll forever.
enum BackgroundProcess {
    struct Result: Equatable {
        let status: Int32
        let stdout: String
        let stderr: String
        let timedOut: Bool
        var ok: Bool { status == 0 && !timedOut }
    }

    static func run(
        _ executable: String,
        _ arguments: [String],
        timeout: TimeInterval = 10
    ) async -> Result {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: runBlocking(executable, arguments, timeout: timeout))
            }
        }
    }

    /// Synchronous body. NEVER call from the main thread; `run` is the API.
    /// Internal (not private) only so XCTest can assert the watchdog.
    static func runBlocking(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> Result {
        precondition(!Thread.isMainThread, "BackgroundProcess.runBlocking on the main thread freezes the UI")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = arguments
        let outPipe = Pipe(), errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        do { try p.run() } catch {
            return Result(status: -1, stdout: "", stderr: error.localizedDescription, timedOut: false)
        }

        var timedOut = false
        let watchdog = DispatchWorkItem { if p.isRunning { timedOut = true; p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)

        // Drain pipes before waiting so a chatty child can't deadlock on a
        // full pipe buffer.
        let out = outPipe.fileHandleForReading.readDataToEndOfFile()
        let err = errPipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        watchdog.cancel()

        return Result(
            status: p.terminationStatus,
            stdout: String(data: out, encoding: .utf8) ?? "",
            stderr: (String(data: err, encoding: .utf8) ?? "").trimmingCharacters(in: .whitespacesAndNewlines),
            timedOut: timedOut
        )
    }
}
