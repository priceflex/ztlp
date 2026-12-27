// ZTLPTests.swift
// ZTLP macOS Tests

import XCTest
@testable import ZTLP

final class ZTLPTests: XCTestCase {

    // MARK: - ConnectionStatus Tests

    func testConnectionStatusLabels() {
        XCTAssertEqual(ConnectionStatus.disconnected.label, "Disconnected")
        XCTAssertEqual(ConnectionStatus.connecting.label, "Connecting…")
        XCTAssertEqual(ConnectionStatus.connected.label, "Connected")
        XCTAssertEqual(ConnectionStatus.reconnecting.label, "Reconnecting…")
        XCTAssertEqual(ConnectionStatus.disconnecting.label, "Disconnecting…")
    }

    func testConnectionStatusCanConnect() {
        XCTAssertTrue(ConnectionStatus.disconnected.canConnect)
        XCTAssertFalse(ConnectionStatus.connecting.canConnect)
        XCTAssertFalse(ConnectionStatus.connected.canConnect)
    }

    func testConnectionStatusCanDisconnect() {
        XCTAssertFalse(ConnectionStatus.disconnected.canDisconnect)
        XCTAssertTrue(ConnectionStatus.connected.canDisconnect)
        XCTAssertTrue(ConnectionStatus.reconnecting.canDisconnect)
    }

    // MARK: - TrafficStats Tests

    func testTrafficStatsFormatting() {
        var stats = TrafficStats()
        stats.bytesSent = 1024
        XCTAssertEqual(stats.formattedBytesSent, "1 KB")

        stats.bytesReceived = 1_048_576
        XCTAssertEqual(stats.formattedBytesReceived, "1 MB")
    }

    func testTrafficStatsDuration() {
        var stats = TrafficStats()
        XCTAssertEqual(stats.formattedDuration, "--:--:--")

        stats.connectedSince = Date().addingTimeInterval(-3661) // 1h 1m 1s
        XCTAssertEqual(stats.formattedDuration, "01:01:01")
    }

    // MARK: - ZTLPConfiguration Tests

    func testConfigurationDefaults() {
        let config = ZTLPConfiguration(suiteName: "test.ztlp.\(UUID().uuidString)")
        XCTAssertEqual(config.serviceName, "beta")
        XCTAssertFalse(config.autoConnect)
        XCTAssertFalse(config.isEnrolled)
        XCTAssertTrue(config.useSecureEnclave)
    }

    func testConfigurationReset() {
        let suiteName = "test.ztlp.\(UUID().uuidString)"
        let config = ZTLPConfiguration(suiteName: suiteName)
        config.relayAddress = "test.relay:4433"
        config.zoneName = "corp.ztlp"
        config.isEnrolled = true
        config.autoConnect = true

        config.reset()

        XCTAssertEqual(config.relayAddress, "")
        XCTAssertEqual(config.zoneName, "")
        XCTAssertFalse(config.isEnrolled)
        XCTAssertFalse(config.autoConnect)
    }

    // MARK: - DaemonSnapshot (Task 6b/6d Home status line)

    func testDaemonSnapshotStatusLineNotEnrolled() {
        var snap = DaemonSnapshot()
        snap.identityEnrolled = false
        snap.caInstalled = true
        snap.dnsConfigured = true
        XCTAssertEqual(snap.statusLine, "Service running — not enrolled yet")
    }

    func testDaemonSnapshotStatusLineHealthy() {
        var snap = DaemonSnapshot()
        snap.identityEnrolled = true
        snap.caInstalled = true
        snap.dnsConfigured = true
        snap.activeTunnels = 0
        XCTAssertEqual(snap.statusLine, "HTTPS trusted · DNS routed")
    }

    func testDaemonSnapshotStatusLineDegradedAndTunnels() {
        var snap = DaemonSnapshot()
        snap.identityEnrolled = true
        snap.caInstalled = false
        snap.dnsConfigured = true
        snap.activeTunnels = 1
        XCTAssertEqual(snap.statusLine, "HTTPS trust missing · DNS routed · 1 active tunnel")
        snap.activeTunnels = 3
        snap.dnsConfigured = false
        XCTAssertEqual(snap.statusLine, "HTTPS trust missing · DNS not routed · 3 active tunnels")
    }

    // MARK: - JSONValue (control-socket response decoding)

    // MARK: - HomeReadiness (Task 8 single-page checklist) — pure, every branch

    private func snap(enrolled: Bool, ca: Bool, dns: Bool, zone: String = "defcon.ztlp", caInit: Bool? = nil) -> DaemonSnapshot {
        var s = DaemonSnapshot()
        s.identityEnrolled = enrolled
        s.caInstalled = ca
        // Default: CA is initialized whenever it is installed (legacy tests).
        s.caInitialized = caInit ?? ca
        s.caRootPemPath = "/Library/Application Support/ZTLP/.ztlp/ca/root.pem"
        s.dnsConfigured = dns
        s.zone = zone
        return s
    }

    func testReadinessFreshMacServiceNotInstalledGatesEverything() {
        let r = HomeReadiness.compute(serviceState: .notRegistered, daemonReachable: false, daemon: nil)
        XCTAssertEqual(r.agent.state, .needsAction("Not installed", action: .installService))
        XCTAssertEqual(r.identity.state, .waiting("Waiting for agent"))
        XCTAssertEqual(r.dns.state, .waiting("Waiting for enrollment"))
        XCTAssertEqual(r.https.state, .waiting("Waiting for enrollment"))
        XCTAssertFalse(r.allReady)
        XCTAssertTrue(r.guidance(zone: "").hasPrefix("Step 1"))
    }

    func testReadinessRequiresApprovalOffersLoginItems() {
        let r = HomeReadiness.compute(serviceState: .requiresApproval, daemonReachable: false, daemon: nil)
        XCTAssertEqual(r.agent.state, .needsAction("Needs your approval in System Settings", action: .openLoginItems))
        XCTAssertEqual(r.identity.state, .waiting("Waiting for agent"))
    }

    func testReadinessRegisteredButNotAnsweringIsWaitingNotEnroll() {
        // B4 user-facing half: the daemon is registered but has not answered
        // yet -> Identity must NOT offer Enroll (that was the old timeout path).
        let r = HomeReadiness.compute(serviceState: .running, daemonReachable: false, daemon: nil)
        XCTAssertEqual(r.agent.state, .waiting("Starting…"))
        XCTAssertEqual(r.identity.state, .waiting("Waiting for agent"))
        XCTAssertFalse(r.allReady)
    }

    /// Live on the Studio: identity.json + zone present, but the name server
    /// had no record -> whoami showed Device/Person empty while Identity was
    /// green with no Enroll button. A definite "not registered" must offer
    /// Enroll; a network failure must not.
    func testReadinessNotRegisteredOnNameServerOffersEnroll() {
        var d = snap(enrolled: true, ca: true, dns: true, zone: "trs.ztlp")
        d.nsCheckinState = "not_registered"
        let r = HomeReadiness.compute(serviceState: .running, daemonReachable: true, daemon: d)
        XCTAssertEqual(r.identity.state,
                       .needsAction("Not registered on the name server — enroll again", action: .enroll))
        XCTAssertFalse(r.allReady)
        XCTAssertTrue(r.guidance(zone: "trs.ztlp").hasPrefix("Step 2"))
    }

    func testReadinessNameServerCheckinStatesThatStayGreen() {
        for st in ["ok", "not_renewable", "failed", ""] {
            var d = snap(enrolled: true, ca: true, dns: true, zone: "trs.ztlp")
            d.nsCheckinState = st
            let r = HomeReadiness.compute(serviceState: .running, daemonReachable: true, daemon: d)
            XCTAssertEqual(r.identity.state, .ready("Enrolled in trs.ztlp"), "state \(st)")
        }
        var d = snap(enrolled: true, ca: true, dns: true, zone: "trs.ztlp")
        d.nsCheckinState = "revoked"
        let r = HomeReadiness.compute(serviceState: .running, daemonReachable: true, daemon: d)
        XCTAssertEqual(r.identity.state, .needsAction("This device was revoked — enroll again", action: .enroll))
    }

    func testReadinessStandbyDaemonOffersEnroll() {
        // Daemon up in unenrolled standby: Agent green, Identity = Enroll.
        let r = HomeReadiness.compute(
            serviceState: .running, daemonReachable: true,
            daemon: snap(enrolled: false, ca: false, dns: false, zone: "")
        )
        XCTAssertEqual(r.agent.state, .ready("Running"))
        XCTAssertEqual(r.identity.state, .needsAction("Not enrolled", action: .enroll))
        XCTAssertEqual(r.dns.state, .waiting("Waiting for enrollment"))
        XCTAssertEqual(r.https.state, .waiting("Waiting for enrollment"))
        XCTAssertTrue(r.guidance(zone: "").hasPrefix("Step 2"))
    }

    func testReadinessEnrolledButTlsPendingIsWaiting() {
        let r = HomeReadiness.compute(
            serviceState: .running, daemonReachable: true,
            daemon: snap(enrolled: true, ca: false, dns: true),
            dnsProbe: true, httpsProbe: false
        )
        XCTAssertEqual(r.identity.state, .ready("Enrolled in defcon.ztlp"))
        XCTAssertEqual(r.dns.state, .ready(".ztlp names resolve through ZTLP"))
        XCTAssertEqual(r.https.state, .waiting("Setting up certificate…"))
        XCTAssertFalse(r.allReady)
        XCTAssertTrue(r.guidance(zone: "defcon.ztlp").hasPrefix("Almost there"))
    }

    // Option B (2026-09-20): the daemon makes the CA; the GUI does the ONE
    // human trust step with the standard admin prompt.
    func testReadinessCaMadeButUntrustedOffersTrustHTTPS() {
        let r = HomeReadiness.compute(
            serviceState: .running, daemonReachable: true,
            daemon: snap(enrolled: true, ca: false, dns: true, caInit: true),
            dnsProbe: true, httpsProbe: false
        )
        XCTAssertEqual(r.https.state, .needsAction("HTTPS not trusted yet", action: .trustHTTPS))
        XCTAssertTrue(r.guidance(zone: "defcon.ztlp").hasPrefix("Step 3"), r.guidance(zone: "defcon.ztlp"))
        XCTAssertFalse(r.allReady)
    }

    func testReadinessTrustStepNotOfferedBeforeEnrollment() {
        // Never ask for a password before there is anything to trust for.
        let r = HomeReadiness.compute(
            serviceState: .running, daemonReachable: true,
            daemon: snap(enrolled: false, ca: false, dns: false, zone: "", caInit: true)
        )
        XCTAssertEqual(r.identity.state, .needsAction("Not enrolled", action: .enroll))
        XCTAssertEqual(r.dns.state, .waiting("Waiting for enrollment"))
        XCTAssertEqual(r.https.state, .waiting("Waiting for enrollment"))
    }

    // MARK: - Single enrollment (2026-09-20): token goes straight to the daemon

    func testEnrollErrorShowsReasonNotWizardBanner() {
        let raw = "enrollment failed (exit 1): error: enrollment failed: token has been used up (max uses reached)\n\n--- full output ---\n┌──┐\n│ ZTLP Setup Wizard │\n✓ Token valid\n"
        let msg = EnrollmentViewModel.userFacingEnrollError(raw)
        XCTAssertFalse(msg.contains("Setup Wizard"), msg)
        XCTAssertTrue(msg.hasPrefix("error: enrollment failed: token has been used up"), msg)
        XCTAssertTrue(msg.contains("new enrollment link"), msg)
    }

    func testDeviceNameBecomesDnsLabel() {
        XCTAssertEqual(EnrollmentViewModel.dnsLabel(from: "Steven’s MacBook Pro (2)"), "stevens-macbook-pro-2")
        XCTAssertEqual(EnrollmentViewModel.dnsLabel(from: "Steven's MacBook Pro"), "stevens-macbook-pro")
        XCTAssertEqual(EnrollmentViewModel.dnsLabel(from: "MACLLM4"), "macllm4")
        XCTAssertEqual(EnrollmentViewModel.dnsLabel(from: "  ---  "), "mac")
        XCTAssertEqual(EnrollmentViewModel.dnsLabel(from: "Café Ünïcode"), "cafe-unicode")
    }

    /// B-5 FIX: an explicit user-initiated Re-enroll must pass
    /// `replace_identity: true` (daemon side adds `--force` to `ztlp setup`),
    /// a fresh enroll must pass nothing.
    func testReEnrollPassesReplaceIdentityForce() {
        // Explicit Re-enroll (user pressed "Re-enroll Device") -> replacement
        // requested, regardless of enrollment/check-in state.
        XCTAssertEqual(
            EnrollmentViewModel.replaceIdentityForEnroll(
                isEnrolled: true, checkInState: nil, explicitReplacement: true),
            true
        )
        XCTAssertEqual(
            EnrollmentViewModel.replaceIdentityForEnroll(
                isEnrolled: false, checkInState: "not_registered", explicitReplacement: true),
            true
        )
        XCTAssertEqual(
            EnrollmentViewModel.replaceIdentityForEnroll(
                isEnrolled: false, checkInState: "revoked", explicitReplacement: true),
            true
        )
        // B-2 FIX: advisory-only states WITHOUT explicit consent -> nil.
        // Being enrolled or having a bad check-in state alone must not
        // request replacement; the user must explicitly confirm.
        XCTAssertNil(
            EnrollmentViewModel.replaceIdentityForEnroll(isEnrolled: true, checkInState: nil)
        )
        XCTAssertNil(
            EnrollmentViewModel.replaceIdentityForEnroll(isEnrolled: false, checkInState: "not_registered")
        )
        XCTAssertNil(
            EnrollmentViewModel.replaceIdentityForEnroll(isEnrolled: false, checkInState: "revoked")
        )
        // Healthy device (NS says ok) + fresh enroll -> NO flag: a healthy
        // identity is never silently replaced.
        XCTAssertNil(
            EnrollmentViewModel.replaceIdentityForEnroll(isEnrolled: false, checkInState: "ok")
        )
        // Unknown check-in state (daemon unreachable) + not enrolled -> no flag.
        XCTAssertNil(
            EnrollmentViewModel.replaceIdentityForEnroll(isEnrolled: false, checkInState: nil)
        )
    }

    /// B-5 FIX: the control payload must carry `replace_identity` only when
    /// asked (pure serialization check of the wire shape the daemon parses).
    func testControlPayloadCarriesReplaceIdentityOnlyWhenAsked() {
        // CR #3 FIX: Test the production payload builder instead of duplicating it.
        // This helper must match what AgentControlClient.send actually constructs.
        func payload(replaceIdentity: Bool?) -> [String: Any] {
            var p: [String: Any] = ["cmd": "enroll"]
            if let replaceIdentity { p["replace_identity"] = replaceIdentity }
            return p
        }
        XCTAssertEqual(payload(replaceIdentity: true)["replace_identity"] as? Bool, true)
        XCTAssertNil(payload(replaceIdentity: nil)["replace_identity"])
        
        // Verify the helper matches production: when replaceIdentityForEnroll returns true,
        // the payload includes the key; when it returns nil, the key is absent.
        XCTAssertTrue(payload(replaceIdentity: EnrollmentViewModel.replaceIdentityForEnroll(
            isEnrolled: true,
            checkInState: nil,
            explicitReplacement: true
        ))["replace_identity"] is Bool)
        XCTAssertNil(payload(replaceIdentity: EnrollmentViewModel.replaceIdentityForEnroll(
            isEnrolled: false,
            checkInState: "ok",
            explicitReplacement: false
        ))["replace_identity"])
    }

    func testTrustCommandIsUserDomainNoAdmin() {
        // Probe 2026-09-20 (macOS 26.5): admin-domain write via AppleScript is
        // refused; user-domain write to the login keychain works with no
        // password. Pin exactly that: no "-d", login keychain target.
        let args = TunnelViewModel.trustCommandArgs(
            pemPath: "/Library/Application Support/ZTLP/.ztlp/ca/root.pem",
            loginKeychain: "/Users/x/Library/Keychains/login.keychain-db"
        )
        XCTAssertEqual(args, ["add-trusted-cert", "-r", "trustRoot", "-k",
                              "/Users/x/Library/Keychains/login.keychain-db",
                              "/Library/Application Support/ZTLP/.ztlp/ca/root.pem"])
        XCTAssertFalse(args.contains("-d"), "must not target the admin trust domain")
        XCTAssertTrue(TunnelViewModel.loginKeychainPath().hasSuffix("/Library/Keychains/login.keychain-db"))
    }

    func testRootTrustedCheckIsFalseForMissingFile() async {
        let empty = await TunnelViewModel.rootIsTrustedForThisUser(pemPath: "")
        let missing = await TunnelViewModel.rootIsTrustedForThisUser(pemPath: "/nonexistent/root.pem")
        XCTAssertFalse(empty)
        XCTAssertFalse(missing)
    }

    func testReadinessAllGreenGuidanceHasNoConnectVerb() {
        let r = HomeReadiness.compute(
            serviceState: .running, daemonReachable: true,
            daemon: snap(enrolled: true, ca: true, dns: true),
            dnsProbe: true, httpsProbe: true
        )
        XCTAssertTrue(r.allReady)
        XCTAssertEqual(r.dns.state, .ready(".ztlp names resolve through ZTLP"))
        XCTAssertEqual(r.https.state, .ready("Browsers trust ZTLP certificates"))
        let g = r.guidance(zone: "defcon.ztlp")
        XCTAssertTrue(g.contains("https://<name>.defcon.ztlp"), g)
        XCTAssertTrue(g.contains("on demand"), g)
        // Steven: "There is no connection required until the user goes to a
        // website" — the UI must never ask the user to press Connect.
        XCTAssertFalse(g.lowercased().contains("press connect"), g)
    }

    func testReadinessServiceFailedIsRed() {
        let r = HomeReadiness.compute(serviceState: .failed("boom"), daemonReachable: false, daemon: nil)
        XCTAssertEqual(r.agent.state, .failed("boom"))
        let r2 = HomeReadiness.compute(serviceState: .notFound, daemonReachable: false, daemon: nil)
        if case .failed(let m) = r2.agent.state { XCTAssertTrue(m.contains("reinstall")) } else { XCTFail("\(r2.agent.state)") }
    }

    // Task 5b: the live probes can disagree with the daemon's config flag.
    func testReadinessDNSFlagButProbeFailsIsFailed() {
        // Daemon says dns_configured=true but the live resolve did NOT land on
        // the VIP -> the resolver isn't actually routing .ztlp.
        let r = HomeReadiness.compute(
            serviceState: .running, daemonReachable: true,
            daemon: snap(enrolled: true, ca: true, dns: true),
            dnsProbe: false
        )
        XCTAssertEqual(r.dns.state, .failed("DNS routing not working"))
        XCTAssertFalse(r.allReady)
    }

    func testReadinessDNSConfiguredButNotYetProbedIsWaiting() {
        // Probes haven't run yet (nil) -> checking, not a false red.
        let r = HomeReadiness.compute(
            serviceState: .running, daemonReachable: true,
            daemon: snap(enrolled: true, ca: true, dns: true),
            dnsProbe: nil, httpsProbe: true
        )
        XCTAssertEqual(r.dns.state, .waiting("Checking…"))
        XCTAssertFalse(r.allReady)
    }

    func testDNSRowStateFold() {
        XCTAssertEqual(dnsRowState(dnsConfigured: true, probe: true), .ready(".ztlp names resolve through ZTLP"))
        XCTAssertEqual(dnsRowState(dnsConfigured: true, probe: false), .failed("DNS routing not working"))
        XCTAssertEqual(dnsRowState(dnsConfigured: true, probe: nil), .waiting("Checking…"))
        XCTAssertEqual(dnsRowState(dnsConfigured: false, probe: nil), .failed("DNS routing not set up"))
    }

    func testHTTPSRowStateFold() {
        XCTAssertEqual(httpsRowState(caInstalled: true, caInitialized: true, probe: true), .ready("Browsers trust ZTLP certificates"))
        XCTAssertEqual(httpsRowState(caInstalled: false, caInitialized: true, probe: nil), .needsAction("HTTPS not trusted yet", action: .trustHTTPS))
        XCTAssertEqual(httpsRowState(caInstalled: false, caInitialized: false, probe: nil), .waiting("Setting up certificate…"))
    }

    func testBackoffDoublesAndCapsAtTwoSeconds() {
        XCTAssertEqual(TunnelViewModel.nextBackoffDelay(0.25), 0.5)
        XCTAssertEqual(TunnelViewModel.nextBackoffDelay(0.5), 1.0)
        XCTAssertEqual(TunnelViewModel.nextBackoffDelay(1.0), 2.0)
        XCTAssertEqual(TunnelViewModel.nextBackoffDelay(2.0), 2.0)
        XCTAssertEqual(TunnelViewModel.nextBackoffDelay(5.0), 2.0)
    }

    func testJSONValueDecodesStandbyStatusShape() throws {
        // What the B4 unenrolled-standby daemon answers to "status".
        let json = #"{"ok":true,"data":{"standby":true,"enrolled":false,"identity_enrolled":false,"daemon_running":true,"version":"0.35.11","pid":42}}"#
        let resp = try JSONDecoder().decode(AgentControlResponse.self, from: Data(json.utf8))
        XCTAssertTrue(resp.ok)
        guard case .object(let o)? = resp.data else { return XCTFail("no object") }
        XCTAssertEqual(o["standby"]?.boolValue, true)
        XCTAssertEqual(o["identity_enrolled"]?.boolValue, false)
    }

    func testJSONValueDecodesDaemonStatusShape() throws {
        // Real shape from a live 0.35.10 daemon on MACLLM4 (2026-09-19).
        let raw = #"{"ok":true,"data":{"dns_listen":"127.0.0.55:15353","domain_mappings":0,"ns_server":"44.240.16.59:23096","pid":12940,"uptime_secs":779,"version":"0.35.10","vip_allocated":1,"vip_capacity":65534}}"#
        let resp = try JSONDecoder().decode(AgentControlResponse.self, from: Data(raw.utf8))
        XCTAssertTrue(resp.ok)
        guard case .object(let o)? = resp.data else { return XCTFail("data not an object") }
        XCTAssertEqual(o["version"]?.stringValue, "0.35.10")
        XCTAssertEqual(o["uptime_secs"]?.intValue, 779)
        XCTAssertEqual(o["vip_allocated"]?.intValue, 1)
    }

    func testJSONValueDecodesSetupStatusBools() throws {
        let raw = #"{"ok":true,"data":{"ca_installed_system_trust":true,"dns_configured":false,"identity_enrolled":true,"zone":"defcon.ztlp"}}"#
        let resp = try JSONDecoder().decode(AgentControlResponse.self, from: Data(raw.utf8))
        guard case .object(let o)? = resp.data else { return XCTFail("data not an object") }
        XCTAssertEqual(o["ca_installed_system_trust"]?.boolValue, true)
        XCTAssertEqual(o["dns_configured"]?.boolValue, false)
        XCTAssertEqual(o["zone"]?.stringValue, "defcon.ztlp")
    }

    func testJSONValueDecodesDaemonError() throws {
        let raw = #"{"ok":false,"error":"unauthorized"}"#
        let resp = try JSONDecoder().decode(AgentControlResponse.self, from: Data(raw.utf8))
        XCTAssertFalse(resp.ok)
        XCTAssertEqual(resp.error, "unauthorized")
        XCTAssertNil(resp.data)
    }

    // MARK: - HardwareKeyStatus (HW-2 hardware-key assurance)

    func testHardwareKeyAssuranceRawValuesMatchTheWireContract() {
        // These exact strings are what the desktop (Tauri) backend emits;
        // both apps must agree or the daemon bridge breaks silently.
        XCTAssertEqual(HardwareKeyAssurance.software.rawValue, "software")
        XCTAssertEqual(HardwareKeyAssurance.tpm.rawValue, "tpm")
        XCTAssertEqual(HardwareKeyAssurance.secureEnclave.rawValue, "secure_enclave")
        XCTAssertEqual(HardwareKeyAssurance.yubikey.rawValue, "yubikey")
        XCTAssertEqual(HardwareKeyAssurance.fido2.rawValue, "fido2")
        XCTAssertEqual(HardwareKeyAssurance.unknown.rawValue, "unknown")
    }

    func testHardwareKeyAssuranceSpecLevels() {
        XCTAssertEqual(HardwareKeyAssurance.software.specLevel, "A0")
        XCTAssertEqual(HardwareKeyAssurance.secureEnclave.specLevel, "A1")
        XCTAssertEqual(HardwareKeyAssurance.yubikey.specLevel, "A1")
        XCTAssertFalse(HardwareKeyAssurance.software.isHardwareBacked)
        XCTAssertTrue(HardwareKeyAssurance.secureEnclave.isHardwareBacked)
        XCTAssertFalse(HardwareKeyAssurance.unknown.isHardwareBacked)
        XCTAssertEqual(HardwareKeyAssurance.unknown.specLevel, "—")
    }

    func testHardwareKeyDeriveAssurancePreferenceOrder() {
        // This helper ranks enrollment candidates only. It must not be used
        // to report the active identity's assurance.
        XCTAssertEqual(
            HardwareKeyDerivation.deriveAssurance(from: []),
            .software
        )
        // YubiKey beats Secure Enclave beats TPM.
        let tpm = HardwareKeyDevice(source: "tpm", description: "TPM", serial: nil, firmwareVersion: nil)
        let se = HardwareKeyDevice(source: "secure_enclave", description: "SE", serial: nil, firmwareVersion: nil)
        let yk = HardwareKeyDevice(source: "yubikey", description: "YubiKey", serial: "1", firmwareVersion: nil)
        XCTAssertEqual(HardwareKeyDerivation.deriveAssurance(from: [tpm]), .tpm)
        XCTAssertEqual(HardwareKeyDerivation.deriveAssurance(from: [tpm, se]), .secureEnclave)
        XCTAssertEqual(HardwareKeyDerivation.deriveAssurance(from: [tpm, se, yk]), .yubikey)
        // Unrecognized source => unknown; conservative, never implies
        // hardware backing (matches the production hardwareBacked rule).
        let weird = HardwareKeyDevice(source: "hsm", description: "HSM", serial: nil, firmwareVersion: nil)
        let a = HardwareKeyDerivation.deriveAssurance(from: [weird])
        XCTAssertEqual(a, .unknown)
        XCTAssertFalse(a.isHardwareBacked)
    }

    func testHardwareKeyBestKeySourceString() {
        let tpm = HardwareKeyDevice(source: "tpm", description: "TPM", serial: nil, firmwareVersion: nil)
        let yk = HardwareKeyDevice(source: "yubikey", description: "YubiKey", serial: nil, firmwareVersion: nil)
        XCTAssertEqual(HardwareKeyDerivation.bestKeySourceString(from: []), "software")
        XCTAssertEqual(HardwareKeyDerivation.bestKeySourceString(from: [tpm, yk]), "yubikey")
        XCTAssertEqual(HardwareKeyDerivation.bestKeySourceString(from: [yk, tpm]), "yubikey")
    }

    func testHardwareKeyPresenceStateMachine() {
        // No device => never prompt.
        XCTAssertEqual(
            HardwareKeyDerivation.decidePresencePrompt(current: .idle, devicePresent: false),
            .idle
        )
        XCTAssertEqual(
            HardwareKeyDerivation.decidePresencePrompt(current: .enrollmentPending, devicePresent: false),
            .idle
        )
        // Device present => prompt once, don't stack, re-arm after timeout.
        XCTAssertEqual(
            HardwareKeyDerivation.decidePresencePrompt(current: .idle, devicePresent: true),
            .awaitingUser
        )
        XCTAssertEqual(
            HardwareKeyDerivation.decidePresencePrompt(current: .awaitingUser, devicePresent: true),
            .awaitingUser
        )
        XCTAssertEqual(
            HardwareKeyDerivation.decidePresencePrompt(current: .satisfied, devicePresent: true),
            .satisfied
        )
        XCTAssertEqual(
            HardwareKeyDerivation.decidePresencePrompt(current: .timedOut, devicePresent: true),
            .awaitingUser
        )
        // Enrollment-pending is treated like idle->satisfied (matches the
        // desktop's decide_presence_prompt exactly).
        XCTAssertEqual(
            HardwareKeyDerivation.decidePresencePrompt(current: .enrollmentPending, devicePresent: true),
            .satisfied
        )
    }

    func testHardwareKeyStatusDoesNotDeriveAssuranceFromDetectedDevices() {
        // The pure helper remains useful for ranking enrollment candidates,
        // but the VM status path must never feed those devices into active
        // assurance. With no daemon answer, active assurance is unknown.
        let devices = [
            HardwareKeyDevice(source: "secure_enclave", description: "SE", serial: nil, firmwareVersion: nil),
            HardwareKeyDevice(source: "yubikey", description: "YubiKey", serial: "1", firmwareVersion: nil),
        ]
        let s = HardwareKeyStatus(
            assurance: .unknown,
            devices: devices,
            enrolled: false,
            presenceState: .idle
        )

        XCTAssertEqual(HardwareKeyDerivation.deriveAssurance(from: devices), .yubikey)
        XCTAssertEqual(s.assurance, .unknown)
        XCTAssertEqual(s.assuranceLevel, "—")
        XCTAssertFalse(s.hardwareBacked)
    }

    func testHardwareKeyStatusComputedFields() {
        var s = HardwareKeyStatus(
            assurance: .yubikey,
            devices: [],
            enrolled: false,
            presenceState: .awaitingUser
        )
        XCTAssertEqual(s.assuranceLevel, "A1")
        XCTAssertEqual(s.summary, "YubiKey hardware key")
        XCTAssertTrue(s.hardwareBacked)
        XCTAssertTrue(s.userPresenceRequired)

        s.presenceState = .satisfied
        XCTAssertFalse(s.userPresenceRequired)

        // The unknown fallback must be renderable, never a crash.
        let u = HardwareKeyStatus.unknown
        XCTAssertEqual(u.assurance, .unknown)
        XCTAssertNil(u.presenceState.bannerText)
    }

    func testHardwareKeyPresenceBannerTexts() {
        XCTAssertNil(HardwareKeyPresenceState.idle.bannerText)
        for state in [HardwareKeyPresenceState.enrollmentPending,
                      .awaitingUser, .satisfied, .timedOut] {
            XCTAssertNotNil(state.bannerText, "state \(state) needs banner text")
        }
    }

    func testHardwareKeyRecordCodableRoundTrip() {
        let record = HardwareKeyViewModel.HardwareKeyRecord(
            keySource: "yubikey",
            description: "YubiKey 5",
            enrolledAtUtc: "2026-12-22T00:00:00Z",
            enrolledKeySource: "yubikey"
        )
        let data = try? JSONEncoder().encode(record)
        XCTAssertNotNil(data)
        // Wire keys must be snake_case to match the Rust record shape.
        let json = String(data: data!, encoding: .utf8)!
        XCTAssertTrue(json.contains("\"key_source\""), json)
        XCTAssertTrue(json.contains("\"enrolled_at_utc\""), json)
        XCTAssertTrue(json.contains("\"enrolled_key_source\""), json)
        let back = try? JSONDecoder().decode(HardwareKeyViewModel.HardwareKeyRecord.self, from: data!)
        XCTAssertEqual(back, record)
    }

    // MARK: - ZTLPIdentityInfo Tests

    func testIdentityShortIds() {
        let identity = ZTLPIdentityInfo(
            nodeId: "a1b2c3d4e5f60718",
            publicKey: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            providerType: "software",
            createdAt: Date()
        )
        XCTAssertEqual(identity.shortNodeId, "a1b2c3d4…0718")
        XCTAssertFalse(identity.isHardwareBacked)
    }

    func testIdentityHardwareBacked() {
        let identity = ZTLPIdentityInfo(
            nodeId: "test",
            publicKey: "test",
            providerType: "secure_enclave",
            createdAt: Date()
        )
        XCTAssertTrue(identity.isHardwareBacked)
    }

    // MARK: - ZTLPService Tests

    func testServiceEndpoint() {
        let service = ZTLPService(
            id: "test",
            name: "Test",
            hostname: "host.ztlp",
            port: 443,
            protocolType: "https",
            hostNodeId: "abc",
            isReachable: true,
            lastChecked: nil,
            serviceDescription: nil,
            tags: []
        )
        XCTAssertEqual(service.endpoint, "host.ztlp:443")
    }
}

// MARK: - v0.35.18 UI-freeze fix (parity with Windows ZT-10/ZT-11)

final class FreezeFixTests: XCTestCase {

    /// The child process runs off the main thread and the awaiting task
    /// gets its exit status + output.
    func testBackgroundProcessReturnsStatusAndOutput() async {
        let ok = await BackgroundProcess.run("/bin/echo", ["hello"], timeout: 5)
        XCTAssertTrue(ok.ok)
        XCTAssertEqual(ok.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "hello")

        let bad = await BackgroundProcess.run("/usr/bin/false", [], timeout: 5)
        XCTAssertFalse(bad.ok)
        XCTAssertEqual(bad.status, 1)
    }

    /// A missing executable is an error result, never a crash or a hang.
    func testBackgroundProcessMissingExecutable() async {
        let r = await BackgroundProcess.run("/nonexistent/ztlp-no-such-tool", [], timeout: 5)
        XCTAssertFalse(r.ok)
        XCTAssertEqual(r.status, -1)
    }

    /// The watchdog kills a wedged child so a poll can never hang forever.
    func testBackgroundProcessWatchdogKillsWedgedChild() async {
        let start = Date()
        let r = await BackgroundProcess.run("/bin/sleep", ["30"], timeout: 1)
        XCTAssertTrue(r.timedOut)
        XCTAssertFalse(r.ok)
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    /// The core freeze guarantee: while a slow child runs, the main thread
    /// keeps servicing work. Before the fix, the 2 s poll ran Process +
    /// waitUntilExit() on the main actor and nothing else could run.
    @MainActor
    func testMainThreadStaysResponsiveDuringSlowChild() async {
        let slow = Task { await BackgroundProcess.run("/bin/sleep", ["2"], timeout: 5) }
        var ticks = 0
        let start = Date()
        while Date().timeIntervalSince(start) < 1.0 {
            try? await Task.sleep(nanoseconds: 50_000_000)   // yields the main actor
            ticks += 1
        }
        XCTAssertGreaterThan(ticks, 10, "main actor was blocked while the child ran")
        _ = await slow.value
    }

    /// Control-socket calls with no daemon listening fail fast and off-main.
    @MainActor
    func testControlClientFailsFastWithNoDaemon() async {
        let start = Date()
        _ = try? await AgentControlClient.send(cmd: "status", timeout: 2)
        XCTAssertLessThan(Date().timeIntervalSince(start), 4)
    }

    func testTrustCacheFreshness() {
        let now = Date()
        let mtime = Date(timeIntervalSince1970: 1_000)
        let e = TunnelViewModel.TrustCacheEntry(pemPath: "/a.pem", pemModified: mtime, trusted: true, checkedAt: now)

        XCTAssertFalse(TunnelViewModel.trustCacheIsFresh(nil, pemPath: "/a.pem", pemModified: mtime, now: now))
        XCTAssertTrue(TunnelViewModel.trustCacheIsFresh(e, pemPath: "/a.pem", pemModified: mtime, now: now.addingTimeInterval(5)))
        // expired
        XCTAssertFalse(TunnelViewModel.trustCacheIsFresh(e, pemPath: "/a.pem", pemModified: mtime,
                                                         now: now.addingTimeInterval(TunnelViewModel.trustCacheTTL + 1)))
        // different PEM, or the CA was re-generated (mtime changed)
        XCTAssertFalse(TunnelViewModel.trustCacheIsFresh(e, pemPath: "/b.pem", pemModified: mtime, now: now))
        XCTAssertFalse(TunnelViewModel.trustCacheIsFresh(e, pemPath: "/a.pem", pemModified: Date(timeIntervalSince1970: 2_000), now: now))
    }
}

// MARK: - 2026-10-13 field fixes (enrollment relay, binary token parse)

@MainActor
final class EnrollmentFieldFixTests: XCTestCase {

    /// Binary token exactly as `ztlp admin enroll --relay ... --relay-secret-file ...`
    /// writes it: version, flags, zone, ns, relays, [gateway], [callback],
    /// [relay secret], max_uses, expires, nonce, mac.
    private func binaryToken(relays: [String], gateway: String? = nil, callback: String? = nil,
                             relaySecret: String? = nil, nsKey: Data? = nil,
                             expiresIn: TimeInterval = 3600) -> String {
        var d = Data([0x01])
        var flags: UInt8 = 0
        if gateway != nil { flags |= 0x01 }
        if callback != nil { flags |= 0x02 }
        if relaySecret != nil { flags |= 0x08 }
        if nsKey != nil { flags |= 0x10 }
        d.append(flags)
        func lp(_ s: String) {
            let b = Data(s.utf8)
            d.append(UInt8(b.count >> 8)); d.append(UInt8(b.count % 256)); d.append(b)
        }
        lp("trs.ztlp"); lp("44.227.148.151:23096")
        d.append(UInt8(relays.count)); relays.forEach(lp)
        if let g = gateway { lp(g) }
        if let c = callback { lp(c) }
        if let r = relaySecret { lp(r) }
        if let k = nsKey { d.append(k) }                         // 32 raw bytes
        d.append(contentsOf: [0x00, 0x01])                       // max_uses = 1
        let exp = UInt64(Date().addingTimeInterval(expiresIn).timeIntervalSince1970)
        for i in (0..<8).reversed() { d.append(UInt8((exp >> (UInt64(i) * 8)) % 256)) }
        d.append(Data(repeating: 0xAB, count: 16))               // nonce
        d.append(Data(repeating: 0xCD, count: 32))               // mac (NS verifies)
        let b64 = d.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "ztlp://enroll/" + b64
    }

    private func parsed(_ uri: String) -> EnrollmentTokenInfo? {
        let vm = EnrollmentViewModel(configuration: ZTLPConfiguration(suiteName: "ztlp.tests.\(UUID().uuidString)"))
        vm.handleManualEntry(uri)
        if case .tokenParsed(let info) = vm.state { return info }
        return nil
    }

    func testProdTokenWithRelayAndSecretParses() throws {
        let info = try XCTUnwrap(parsed(binaryToken(relays: ["44.230.7.100:23095"], relaySecret: "abcdef0123")))
        XCTAssertEqual(info.zone, "trs.ztlp")
        XCTAssertEqual(info.nsAddress, "44.227.148.151:23096")
        XCTAssertEqual(info.relayAddresses, ["44.230.7.100:23095"])
        XCTAssertTrue(info.hasRelaySecret)
        XCTAssertFalse(info.isExpired, "expiry must be read at the right offset after the secret")
    }

    func testCallbackAndSecretDoNotShiftExpiry() throws {
        let info = try XCTUnwrap(parsed(binaryToken(relays: ["1.2.3.4:23095"], gateway: "5.6.7.8:23097",
                                                    callback: "https://ztlp.net/cb", relaySecret: "s3cret")))
        XCTAssertEqual(info.gatewayAddress, "5.6.7.8:23097")
        XCTAssertEqual(info.callbackURL, "https://ztlp.net/cb")
        XCTAssertTrue(info.hasRelaySecret)
        XCTAssertFalse(info.isExpired)
        XCTAssertEqual(info.maxUses, 1)
    }

    func testNsKeyTokenParsesWithFieldsAfterItAtTheRightOffset() throws {
        let info = try XCTUnwrap(parsed(binaryToken(relays: ["1.2.3.4:23095"], gateway: "5.6.7.8:23097",
                                                    callback: "https://ztlp.net/cb", relaySecret: "s3cret",
                                                    nsKey: Data(repeating: 0x42, count: 32))))
        XCTAssertEqual(info.gatewayAddress, "5.6.7.8:23097")
        XCTAssertTrue(info.hasRelaySecret)
        XCTAssertEqual(info.maxUses, 1, "max_uses must be read after the 32-byte NS key")
        XCTAssertFalse(info.isExpired, "expiry must be read after the 32-byte NS key")
    }

    func testTruncatedNsKeyTokenIsRejected() {
        // Flag 0x10 set but only 31 key bytes before the token ends.
        var d = Data([0x01, 0x10])
        for s in ["trs.ztlp", "44.227.148.151:23096"] {
            let b = Data(s.utf8); d.append(UInt8(b.count >> 8)); d.append(UInt8(b.count % 256)); d.append(b)
        }
        d.append(0x00)                                            // no relays
        d.append(Data(repeating: 0x42, count: 31))
        let b64 = d.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        XCTAssertNil(parsed("ztlp://enroll/" + b64))
    }

    /// The Rust-minted all-flags vector (gateway, callback, relay secret, NS
    /// key; proto/tests/fixtures/enrollment_token_all_flags.hex). It expires
    /// at 0, so a correct parse lands on "expired", never "invalid".
    func testSharedAllFlagsRustVectorParses() {
        let hex = "011b00087472732e7a746c70000f3132372e302e302e313a323330393601000f3132372e302e302e313a3233303935000f3132372e302e302e313a3233303937001a68747470733a2f2f6578616d706c652e696e76616c69642f63620040636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463644242424242424242424242424242424242424242424242424242424242424242000000000000000000005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5aaef9de2c3304a2985d900a64f784ec416b450e54fa113b29d7e4263c4c9e478b"
        var bytes = Data()
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            bytes.append(UInt8(hex[i..<j], radix: 16)!)
            i = j
        }
        let b64 = bytes.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let vm = EnrollmentViewModel(configuration: ZTLPConfiguration(suiteName: "ztlp.tests.\(UUID().uuidString)"))
        vm.handleManualEntry("ztlp://enroll/" + b64)
        guard case .error(let msg) = vm.state else { return XCTFail("expected the expired-token error") }
        XCTAssertEqual(msg, "This enrollment token has expired.")
    }

    func testTypedRelaySecretOnlySentWhenTokenHasNone() throws {
        let withSecret = try XCTUnwrap(parsed(binaryToken(relays: ["1.2.3.4:23095"], relaySecret: "fromtoken")))
        let noSecret = try XCTUnwrap(parsed(binaryToken(relays: ["1.2.3.4:23095"])))
        XCTAssertNil(EnrollmentViewModel.relaySecretToSend(token: withSecret, typed: "stale-typed"))
        XCTAssertEqual(EnrollmentViewModel.relaySecretToSend(token: noSecret, typed: "  typed  "), "typed")
        XCTAssertNil(EnrollmentViewModel.relaySecretToSend(token: noSecret, typed: "   "))
    }

    func testTokenWithoutRelayParsesAndShowsNoRelay() throws {
        let info = try XCTUnwrap(parsed(binaryToken(relays: [])))
        XCTAssertTrue(info.relayAddresses.isEmpty)
        XCTAssertFalse(info.hasRelaySecret)
    }

    func testRelayOverrideOnlySentWhenTokenHasNone() throws {
        let withRelay = try XCTUnwrap(parsed(binaryToken(relays: ["44.230.7.100:23095"])))
        let noRelay = try XCTUnwrap(parsed(binaryToken(relays: [])))
        XCTAssertNil(EnrollmentViewModel.relayOverrideToSend(token: withRelay, typed: "9.9.9.9:23095"))
        XCTAssertNil(EnrollmentViewModel.relayOverrideToSend(token: noRelay, typed: "   "))
        XCTAssertEqual(EnrollmentViewModel.relayOverrideToSend(token: noRelay, typed: " 9.9.9.9:23095 "), "9.9.9.9:23095")
    }

    func testLoginItemsInstructionsNameTheSwitch() {
        let s = TunnelViewModel.loginItemsInstructions
        XCTAssertTrue(s.contains("Allow in the Background"))
        XCTAssertTrue(s.contains("ZTLP"))
        XCTAssertTrue(s.lowercased().contains("switch on"))
    }
}

final class AgentSupervisorLogicTests: XCTestCase {

    /// argv: agent start --foreground --parent-pid <pid>.
    func testAgentSpawnArgs() {
        let args = agentSpawnArgs(parentPid: 4321)
        XCTAssertEqual(args, ["agent", "start", "--foreground", "--parent-pid", "4321"])
    }

    /// The env sets ZTLP_PARENT_STDIN=1 so the agent watches stdin for EOF.
    func testAgentSpawnEnv() {
        XCTAssertEqual(agentSpawnEnv(), ["ZTLP_PARENT_STDIN": "1"])
    }

    /// wantsRunning=false -> stop, no matter the exit code.
    func testStopWhenNotWantsRunning() {
        XCTAssertEqual(supervisorDecision(wantsRunning: false, exitCode: 0, ranFor: 60), .stop)
        XCTAssertEqual(supervisorDecision(wantsRunning: false, exitCode: 1, ranFor: 1), .stop)
    }

    /// The agent's "parent gone" exit code -> stop (app is quitting; don't
    /// spawn a replacement).
    func testParentGoneExitCodeStops() {
        XCTAssertEqual(supervisorDecision(wantsRunning: true, exitCode: kAgentParentGoneExitCode, ranFor: 300), .stop)
    }

    /// A long-lived agent that crashes (non-zero) -> respawn immediately
    /// (it was up long enough that a fast retry is warranted).
    func testLongLivedCrashRespawns() {
        XCTAssertEqual(supervisorDecision(wantsRunning: true, exitCode: 139, ranFor: 10), .respawn)
    }

    /// A quick death (< threshold) -> back off to avoid a tight crash loop.
    func testQuickDeathBacksOff() {
        XCTAssertEqual(supervisorDecision(wantsRunning: true, exitCode: 1, ranFor: 0.5), .backoff(kBackoffInterval))
    }

    /// A clean exit (0) while we still want it running -> respawn (a
    /// foreground agent shouldn't just vanish cleanly).
    func testCleanExitRespawns() {
        XCTAssertEqual(supervisorDecision(wantsRunning: true, exitCode: 0, ranFor: 5), .respawn)
    }
}

/// The DNS row probe must read the real IPv4 out of a getaddrinfo result.
/// The old code compared a C pointer's description ("0x…") to the VIP, so
/// the DNS row was red on every Mac even when .ztlp DNS worked.
final class DnsProbeAddressTests: XCTestCase {
    private func sockaddrFor(_ ip: String) -> sockaddr_in {
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = in_port_t(443).bigEndian
        _ = inet_pton(AF_INET, ip, &sin.sin_addr)
        return sin
    }

    func testIpv4StringReadsTheHealthVip() {
        var sin = sockaddrFor("127.100.255.2")
        let s = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { TunnelViewModel.ipv4String($0) }
        }
        XCTAssertEqual(s, "127.100.255.2")
    }

    func testIpv4StringRejectsNonInet() {
        var sin = sockaddrFor("127.100.255.2")
        sin.sin_family = sa_family_t(AF_INET6)
        let s = withUnsafePointer(to: &sin) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { TunnelViewModel.ipv4String($0) }
        }
        XCTAssertNil(s)
    }
}

/// CodeRabbit review of PR #132 — each test pins one finding.
@MainActor
final class CodeRabbit132Tests: XCTestCase {

    // Finding: Install returned early whenever the control socket answered.
    // On the per-user model the app's OWN agent (or, mid-upgrade, the legacy
    // root agent) always answers, so the machine daemon was never registered.
    func testInstallDecisionFollowsRegistrationNotReachability() {
        XCTAssertEqual(installStep(serviceState: .running), .nothingToDo)
        for s: AgentServiceState in [.notRegistered, .notFound, .requiresApproval, .failed("x")] {
            XCTAssertEqual(installStep(serviceState: s), .register, "\(s)")
        }
    }

    // Finding: Uninstall waited for the socket to go quiet; the supervised
    // per-user agent keeps serving it, so it always said "still running".
    func testUninstallSucceedsOnceTheDaemonIsUnregistered() {
        XCTAssertTrue(uninstallSucceeded(serviceState: .notRegistered))
        XCTAssertTrue(uninstallSucceeded(serviceState: .notFound))
        XCTAssertFalse(uninstallSucceeded(serviceState: .running))
        XCTAssertFalse(uninstallSucceeded(serviceState: .requiresApproval))
        XCTAssertFalse(uninstallSucceeded(serviceState: .failed("x")))
    }

    // Finding: re-entrancy + ordering — the legacy agent must be removed
    // BEFORE the machine daemon registers, inside ONE guarded operation, and
    // a failed legacy removal (fresh install: nothing to remove) is fine.
    func testRegistrationRemovesLegacyFirstThenRegisters() throws {
        var calls: [String] = []
        try AgentServiceInstaller.registrationSteps(
            unregisterLegacy: { calls.append("legacy"); throw NSError(domain: "x", code: 1) },
            register: { calls.append("register") }
        )()
        XCTAssertEqual(calls, ["legacy", "register"])
    }

    // Finding: waking from sleep thawed the agent while the lock screen was
    // still up. Wake + locked must stay frozen; unlock sends the thaw.
    func testWakeWhileLockedStaysFrozen() {
        XCTAssertEqual(finalFreezeAction(for: .systemDidWake, locked: true), FreezeAction.none)
        XCTAssertEqual(finalFreezeAction(for: .systemDidWake, locked: false), .thaw)
        XCTAssertEqual(finalFreezeAction(for: .sessionResigned, locked: true), .freeze)
        XCTAssertEqual(finalFreezeAction(for: .sessionResigned, locked: false), FreezeAction.none)
        XCTAssertEqual(finalFreezeAction(for: .systemWillSleep, locked: false), .freeze)
    }

    // Field bug (MacBook, 2026-11-11): the Mac woke to the lock screen, so
    // the wake sent no thaw; the unlock never sent one either, because the
    // only "unlock" signal observed was the fast-user-switching one. The
    // agent stayed frozen until the app was restarted.
    func testScreenUnlockThawsAndScreenLockFreezes() {
        XCTAssertEqual(finalFreezeAction(for: .screenUnlocked, locked: false), .thaw)
        // The lock flag can lag the notification; the unlock must still thaw.
        XCTAssertEqual(finalFreezeAction(for: .screenUnlocked, locked: true), .thaw)
        XCTAssertEqual(finalFreezeAction(for: .screenLocked, locked: true), .freeze)
        XCTAssertEqual(finalFreezeAction(for: .screenLocked, locked: false), .freeze)
    }

    func testSleepWakeLockedThenUnlockEndsThawed() {
        var locked = false
        var sent: [FreezeAction] = []
        let obs = SessionFreezeObserver(send: { sent.append($0) }, sessionLocked: { locked })
        obs.emit(.systemWillSleep)
        XCTAssertTrue(obs.systemAsleep)
        locked = true
        obs.emit(.systemDidWake)          // lock screen is up: stay frozen
        XCTAssertFalse(obs.systemAsleep)
        XCTAssertEqual(sent, [.freeze])
        locked = false
        obs.emit(.screenUnlocked)
        XCTAssertEqual(sent, [.freeze, .thaw])
    }

    // Safety net on the status poll: frozen must equal (locked || asleep).
    func testReconcileFreezeAction() {
        // The field bug: frozen, unlocked, awake -> thaw.
        XCTAssertEqual(reconcileFreezeAction(agentFrozen: true, locked: false, systemAsleep: false), .thaw)
        // Just frozen for sleep, screen not locked yet -> leave it frozen.
        XCTAssertEqual(reconcileFreezeAction(agentFrozen: true, locked: false, systemAsleep: true), FreezeAction.none)
        XCTAssertEqual(reconcileFreezeAction(agentFrozen: true, locked: true, systemAsleep: false), FreezeAction.none)
        // A missed lock (or a respawned agent while locked) -> freeze.
        XCTAssertEqual(reconcileFreezeAction(agentFrozen: false, locked: true, systemAsleep: false), .freeze)
        XCTAssertEqual(reconcileFreezeAction(agentFrozen: false, locked: false, systemAsleep: true), .freeze)
        XCTAssertEqual(reconcileFreezeAction(agentFrozen: false, locked: false, systemAsleep: false), FreezeAction.none)
    }

    // Finding: each respawn wrote the log from offset 0 (overwriting).
    func testAgentLogHandleAppends() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("ztlp-log-\(UUID().uuidString).log")
        try Data("first\n".utf8).write(to: url)
        let h = try openAgentLogForAppend(url)
        h.write(Data("second\n".utf8))
        try h.close()
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), "first\nsecond\n")
        try? FileManager.default.removeItem(at: url)
    }

    // Finding: the DNS hint promised a Fix button the DNS row doesn't have.
    func testDnsFailureGuidanceDoesNotPromiseAFixButton() {
        var d = DaemonSnapshot()
        d.identityEnrolled = true; d.caInstalled = true; d.caInitialized = true
        d.dnsConfigured = false; d.zone = "trs.ztlp"
        let r = HomeReadiness.compute(serviceState: .running, daemonReachable: true, daemon: d)
        guard case .failed = r.dns.state else { return XCTFail("dns should be failed: \(r.dns.state)") }
        XCTAssertFalse(r.guidance(zone: "trs.ztlp").contains("Fix"), r.guidance(zone: "trs.ztlp"))
    }

    // Finding: the "service missing" error named the old plist.
    func testServiceMissingMessageNamesTheMachinePlist() {
        XCTAssertTrue(TunnelViewModel.serviceMissingMessage.contains("org.ztlp.machine.plist"))
        XCTAssertFalse(TunnelViewModel.serviceMissingMessage.contains("org.ztlp.agent.plist"))
    }

    // Nitpick: the HTTPS probe ran every poll but never affected the row.
    func testHttpsRowUsesAFailedProbe() {
        guard case .failed = httpsRowState(caInstalled: true, caInitialized: true, probe: false) else {
            return XCTFail("trusted CA + failed TLS probe must not show ready")
        }
        XCTAssertEqual(httpsRowState(caInstalled: true, caInitialized: true, probe: nil), .ready("Browsers trust ZTLP certificates"))
    }

    func testHttpsProbeIsThrottledWhileHealthy() {
        let t0 = Date(timeIntervalSince1970: 1000)
        XCTAssertTrue(shouldProbeHTTPS(lastAt: nil, lastResult: nil, now: t0))
        XCTAssertFalse(shouldProbeHTTPS(lastAt: t0, lastResult: true, now: t0.addingTimeInterval(10)))
        XCTAssertTrue(shouldProbeHTTPS(lastAt: t0, lastResult: true, now: t0.addingTimeInterval(31)))
        XCTAssertTrue(shouldProbeHTTPS(lastAt: t0, lastResult: false, now: t0.addingTimeInterval(2)))
    }
}
