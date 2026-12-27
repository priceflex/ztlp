// SettingsView.swift
// ZTLP macOS
//
// Unified settings: General, Service, Identity, Enrollment, About, Danger Zone.
// Task 6c: HTTPS trust + DNS routing are handled by the root agent daemon
// (see the Home status line), so the old CertificateTrustView, VPN/tunnel
// fields and raw relay/node-id fields are gone. Windows-simple.

import SwiftUI
import AppKit

struct SettingsView: View {
    @ObservedObject var viewModel: SettingsViewModel
    @ObservedObject var enrollmentViewModel: EnrollmentViewModel
    @ObservedObject var configuration: ZTLPConfiguration
    @ObservedObject var tunnelVM: TunnelViewModel

    // HW-2: hardware-key assurance card (Settings > Hardware Key).
    @StateObject private var hardwareKeyVM = HardwareKeyViewModel()

    // Task 5.5: root LaunchDaemon control (SMAppService). Shared singleton —
    // observing it here keeps the row in sync with anything else in the app
    // (e.g. an onboarding flow) that also calls register()/refreshState().
    @ObservedObject private var serviceInstaller = AgentServiceInstaller.shared

    @State private var showRegenConfirm = false
    @State private var showResetConfirm = false
    @State private var showEnrollmentSheet = false
    /// B-2/B-3 FIX: re-enroll consent is scoped to THIS Settings sheet, not
    /// the shared EnrollmentViewModel (CodeRabbit PR #220): closing the
    /// Home sheet must not clear the flag this sheet relies on.
    @State private var enrollmentConsent = false
    @State private var copiedField: String?

    var body: some View {
        Form {
            generalSection
            serviceSection
            hardwareKeySection
            identitySection
            enrollmentSection
            aboutSection
            dangerZoneSection
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showEnrollmentSheet) {
            EnrollmentView(
                viewModel: enrollmentViewModel,
                isExplicitReEnroll: enrollmentConsent
            )
                .frame(width: 500, height: 450)
        }
        .onAppear {
            serviceInstaller.refreshState()
            Task { await hardwareKeyVM.refresh() }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            // Task 5.5: pick up a user's approve/revoke in System Settings >
            // General > Login Items & Extensions without requiring a restart.
            serviceInstaller.refreshState()
        }
        .toolbar {
            ToolbarItem(placement: .status) {
                if let msg = viewModel.statusMessage {
                    Text(msg)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .transition(.opacity)
                }
            }
        }
        .overlay(alignment: .bottom) {
            if let field = copiedField {
                copiedToast(field)
            }
        }
        .animation(.easeInOut, value: viewModel.statusMessage)
    }

    // MARK: - General

    private var generalSection: some View {
        Section("General") {
            // 2026-10-13: the old editable "Service: beta" field was a
            // leftover from the connect-to-one-service VPN model. With the
            // .ztlp resolver every name works, so General now SHOWS what this
            // Mac is enrolled into (read-only, from the daemon) instead.
            enrollmentInfoRow("Zone", value: tunnelVM.daemon?.zone, systemImage: "globe")
            enrollmentInfoRow("Name server", value: tunnelVM.daemon?.nsServer, systemImage: "server.rack")
            enrollmentInfoRow("Relay", value: tunnelVM.daemon?.relay, systemImage: "antenna.radiowaves.left.and.right")

            Toggle(isOn: $configuration.autoConnect) {
                Label("Start service on launch", systemImage: "bolt.fill")
            }
        }
    }

    private func enrollmentInfoRow(_ title: String, value: String?, systemImage: String) -> some View {
        HStack {
            Label(title, systemImage: systemImage)
                .foregroundStyle(.secondary)
            Spacer()
            Text((value?.isEmpty == false) ? value! : "Not enrolled")
                .font(.callout.monospaced())
                .foregroundStyle((value?.isEmpty == false) ? .primary : .tertiary)
                .textSelection(.enabled)
        }
    }

    // MARK: - Service (Task 5.5: root LaunchDaemon via SMAppService)
    //
    // "have the sudo commands done by the service that runs at a high
    // privilege so the user doesn't have to sudo the dns thing and the ca
    // thing... the user must be able to control this." — Steven, §0.1.
    // This row is that control surface: register()/unregister() call
    // SMAppService, which shows macOS's own one-time "Allow in Background"
    // system prompt — no sudo, no Terminal.

    private var serviceSection: some View {
        Section("Service") {
            HStack {
                Label("Root Agent Service", systemImage: "gearshape.2")
                    .foregroundStyle(.secondary)
                Spacer()
                serviceStatusBadge
            }

            if case .requiresApproval = serviceInstaller.state {
                VStack(alignment: .leading, spacing: 6) {
                    Text(TunnelViewModel.loginItemsInstructions)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Open Login Items & Extensions…") {
                        serviceInstaller.openLoginItemsSettings()
                    }
                    .font(.callout)
                }
                .padding(.vertical, 2)
            }

            if let error = serviceInstaller.lastError {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                switch serviceInstaller.state {
                case .notRegistered, .notFound, .failed:
                    Button("Install Service") {
                        Task { await serviceInstaller.registerAsync() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color.ztlpBlue)
                    .controlSize(.small)
                    .disabled(serviceInstaller.operationInFlight)
                case .requiresApproval, .running:
                    Button("Uninstall Service", role: .destructive) {
                        Task { await serviceInstaller.unregisterAsync() }
                    }
                    .controlSize(.small)
                    .disabled(serviceInstaller.operationInFlight)
                }
                if serviceInstaller.operationInFlight {
                    ProgressView().controlSize(.small)
                }

                Spacer()

                Button {
                    serviceInstaller.refreshState()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("Refresh service status")
            }
        }
    }

    @ViewBuilder
    private var serviceStatusBadge: some View {
        switch serviceInstaller.state {
        case .running:
            Label("Running", systemImage: "checkmark.circle.fill")
                .foregroundStyle(Color.ztlpGreen)
                .font(.callout)
        case .requiresApproval:
            Label("Needs Approval", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(Color.ztlpOrange)
                .font(.callout)
        case .notRegistered:
            Label("Not Installed", systemImage: "xmark.circle")
                .foregroundStyle(.secondary)
                .font(.callout)
        case .notFound:
            Label("Not Found", systemImage: "questionmark.circle")
                .foregroundStyle(.secondary)
                .font(.callout)
        case .failed:
            Label("Failed", systemImage: "exclamationmark.circle.fill")
                .foregroundStyle(.red)
                .font(.callout)
        }
    }

    // MARK: - Hardware Key (HW-2)

    private var hardwareKeySection: some View {
        HardwareKeyView(viewModel: hardwareKeyVM)
    }

    // MARK: - Identity

    private var identitySection: some View {
        Section("Identity") {
            if let identity = viewModel.identity {
                HStack {
                    Label("Node ID", systemImage: "number")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text(identity.shortNodeId)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    copyButton(identity.nodeId, field: "Node ID")
                }

                HStack {
                    Label("Public Key", systemImage: "key")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text(identity.shortPublicKey)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    copyButton(identity.publicKey, field: "Public Key")
                }

                HStack {
                    Label("Provider", systemImage: identity.isHardwareBacked ? "cpu" : "doc.text")
                        .foregroundStyle(.secondary)
                    Spacer()
                    HStack(spacing: 4) {
                        if identity.isHardwareBacked {
                            Image(systemName: "checkmark.shield.fill")
                                .font(.caption2)
                                .foregroundStyle(Color.ztlpGreen)
                        }
                        Text(identity.providerType.replacingOccurrences(of: "_", with: " ").capitalized)
                            .font(.caption)
                    }
                }

                Button {
                    showRegenConfirm = true
                } label: {
                    Label("Regenerate Identity", systemImage: "arrow.triangle.2.circlepath")
                        .font(.callout)
                }
                .confirmationDialog(
                    "Regenerate Identity?",
                    isPresented: $showRegenConfirm,
                    titleVisibility: .visible
                ) {
                    Button("Regenerate", role: .destructive) {
                        Task { await viewModel.regenerateIdentity() }
                    }
                } message: {
                    Text("This will create a new Node ID. Your existing enrollment and connections will be lost.")
                }
            } else {
                VStack(spacing: 8) {
                    Text("No identity generated")
                        .font(.callout)
                        .foregroundStyle(.secondary)

                    Button("Generate Identity") {
                        Task { await viewModel.regenerateIdentity() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color.ztlpBlue)
                    .controlSize(.small)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
            }
        }
    }

    // MARK: - Enrollment

    private var enrollmentSection: some View {
        Section("Enrollment") {
            HStack {
                Label("Status", systemImage: "checkmark.seal")
                    .foregroundStyle(.secondary)
                Spacer()
                if configuration.isEnrolled {
                    Label("Enrolled", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(Color.ztlpGreen)
                        .font(.callout)
                } else {
                    Label("Not Enrolled", systemImage: "xmark.circle")
                        .foregroundStyle(Color.ztlpOrange)
                        .font(.callout)
                }
            }

            if !configuration.zoneName.isEmpty {
                HStack {
                    Label("Zone", systemImage: "globe")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text(configuration.zoneName)
                        .font(.callout.monospaced())
                }
            }

            Button {
                // B-2/B-3 FIX: scope re-enroll consent to this sheet so the
                // shared EnrollmentViewModel's flag cannot be cleared by a
                // different sheet closing.
                enrollmentConsent = configuration.isEnrolled
                showEnrollmentSheet = true
            } label: {
                Label(
                    configuration.isEnrolled ? "Re-enroll Device" : "Enroll Device",
                    systemImage: "ticket"
                )
                .font(.callout)
            }
        }
    }

    // MARK: - About

    @State private var showLicenses = false

    private var aboutSection: some View {
        Section("About") {
            // App info
            VStack(spacing: 12) {
                Image(systemName: "shield.checkered")
                    .font(.system(size: 36))
                    .foregroundStyle(Color.ztlpBlue)

                Text("ZTLP")
                    .font(.title2.weight(.bold))

                Text("Zero Trust Layer Protocol")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                Text("v\(viewModel.libraryVersion)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.tertiary)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)

            // Author
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Label("Author", systemImage: "person.fill")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("Steven Price")
                        .font(.callout)
                }
                HStack {
                    Label("Organization", systemImage: "building.2")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("Tech Rockstar Academy")
                        .font(.callout)
                }
            }

            // Links
            HStack {
                Label("Website", systemImage: "globe")
                    .foregroundStyle(.secondary)
                Spacer()
                Link("ztlp.org", destination: URL(string: "https://ztlp.org")!)
                    .font(.callout)
            }

            HStack {
                Label("Source", systemImage: "chevron.left.forwardslash.chevron.right")
                    .foregroundStyle(.secondary)
                Spacer()
                Link("GitHub", destination: URL(string: "https://github.com/priceflex/ztlp")!)
                    .font(.callout)
            }

            HStack {
                Label("License", systemImage: "doc.text")
                    .foregroundStyle(.secondary)
                Spacer()
                Text("Apache 2.0")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            // Version info
            infoRow(icon: "app", label: "App Version", value: appVersion)
            infoRow(icon: "desktopcomputer", label: "macOS", value: ProcessInfo.processInfo.operatingSystemVersionString)

            // Open Source
            Button {
                showLicenses.toggle()
            } label: {
                HStack {
                    Label("Open Source Licenses", systemImage: "heart.fill")
                        .foregroundStyle(Color.ztlpBlue)
                    Spacer()
                    Image(systemName: showLicenses ? "chevron.up" : "chevron.down")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
            }
            .buttonStyle(.plain)

            if showLicenses {
                openSourceCredits
            }
        }
        .animation(.easeInOut(duration: 0.25), value: showLicenses)
    }

    // MARK: - Open Source Credits

    private var openSourceCredits: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("ZTLP is built with these outstanding open source projects:")
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.bottom, 4)

            // Cryptography
            licenseSectionHeader("Cryptography")
            licenseRow("snow", desc: "Noise Protocol Framework", license: "Apache-2.0", url: "https://github.com/mcginty/snow")
            licenseRow("chacha20poly1305", desc: "AEAD cipher", license: "Apache-2.0/MIT", url: "https://github.com/RustCrypto/AEADs")
            licenseRow("ed25519-dalek", desc: "Ed25519 signatures", license: "BSD-3-Clause", url: "https://github.com/dalek-cryptography/ed25519-dalek")
            licenseRow("curve25519-dalek", desc: "Elliptic curve operations", license: "BSD-3-Clause", url: "https://github.com/dalek-cryptography/curve25519-dalek")
            licenseRow("blake2", desc: "BLAKE2 hash function", license: "Apache-2.0/MIT", url: "https://github.com/RustCrypto/hashes")
            licenseRow("subtle", desc: "Constant-time operations", license: "BSD-3-Clause", url: "https://github.com/dalek-cryptography/subtle")

            // Runtime & Async
            licenseSectionHeader("Runtime")
            licenseRow("tokio", desc: "Async runtime for Rust", license: "MIT", url: "https://github.com/tokio-rs/tokio")
            licenseRow("tokio-rustls", desc: "TLS for async I/O", license: "Apache-2.0/MIT", url: "https://github.com/rustls/tokio-rustls")
            licenseRow("tracing", desc: "Structured logging", license: "MIT", url: "https://github.com/tokio-rs/tracing")

            // Serialization
            licenseSectionHeader("Serialization & CLI")
            licenseRow("serde", desc: "Serialization framework", license: "Apache-2.0/MIT", url: "https://github.com/serde-rs/serde")
            licenseRow("clap", desc: "Command-line argument parser", license: "Apache-2.0/MIT", url: "https://github.com/clap-rs/clap")
            licenseRow("toml", desc: "TOML parser", license: "Apache-2.0/MIT", url: "https://github.com/toml-rs/toml")
            licenseRow("base64", desc: "Base64 encoding", license: "Apache-2.0/MIT", url: "https://github.com/marshallpierce/rust-base64")
            licenseRow("hex", desc: "Hex encoding", license: "Apache-2.0/MIT", url: "https://github.com/KokaKiwi/rust-hex")

            // Utilities
            licenseSectionHeader("Utilities")
            licenseRow("rand", desc: "Random number generation", license: "Apache-2.0/MIT", url: "https://github.com/rust-random/rand")
            licenseRow("thiserror", desc: "Error derive macros", license: "Apache-2.0/MIT", url: "https://github.com/dtolnay/thiserror")
            licenseRow("dialoguer", desc: "Terminal prompts", license: "MIT", url: "https://github.com/console-rs/dialoguer")
            licenseRow("indicatif", desc: "Progress bars", license: "MIT", url: "https://github.com/console-rs/indicatif")
            licenseRow("colored", desc: "Terminal colors", license: "MPL-2.0", url: "https://github.com/mackwic/colored")
            licenseRow("qr2term", desc: "QR codes in terminal", license: "MIT", url: "https://github.com/nickel-org/qr2term")
            licenseRow("dirs", desc: "Platform directories", license: "Apache-2.0/MIT", url: "https://github.com/dirs-dev/dirs-rs")
            licenseRow("hostname", desc: "System hostname", license: "MIT", url: "https://github.com/svartalf/hostname")
            licenseRow("libc", desc: "C library bindings", license: "Apache-2.0/MIT", url: "https://github.com/rust-lang/libc")

            // Elixir / OTP
            licenseSectionHeader("Server (Elixir/OTP)")
            licenseRow("Elixir", desc: "Dynamic, functional language", license: "Apache-2.0", url: "https://github.com/elixir-lang/elixir")
            licenseRow("Erlang/OTP", desc: "Concurrent runtime system", license: "Apache-2.0", url: "https://github.com/erlang/otp")
        }
        .padding(.vertical, 4)
    }

    private func licenseSectionHeader(_ title: String) -> some View {
        Text(title.uppercased())
            .font(.caption2.weight(.semibold))
            .foregroundStyle(.tertiary)
            .padding(.top, 4)
    }

    private func licenseRow(_ name: String, desc: String, license: String, url: String) -> some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Link(name, destination: URL(string: url)!)
                    .font(.caption.weight(.medium))
                Text(desc)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Text(license)
                .font(.caption2.monospaced())
                .foregroundStyle(.tertiary)
        }
    }

    // MARK: - Danger Zone

    private var dangerZoneSection: some View {
        Section {
            Button(role: .destructive) {
                showResetConfirm = true
            } label: {
                Label("Factory Reset", systemImage: "trash")
                    .font(.callout)
            }
            .confirmationDialog(
                "Factory Reset?",
                isPresented: $showResetConfirm,
                titleVisibility: .visible
            ) {
                Button("Reset Everything", role: .destructive) {
                    Task { await viewModel.factoryReset() }
                }
            } message: {
                Text("This will uninstall the ZTLP service and delete this app's identity, enrollment and settings. This cannot be undone.")
            }
        } header: {
            Text("Danger Zone")
        }
    }

    // MARK: - Helpers

    private func infoRow(icon: String, label: String, value: String) -> some View {
        HStack {
            Label(label, systemImage: icon)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.caption.monospaced())
                .foregroundStyle(.tertiary)
        }
    }

    private func copyButton(_ text: String, field: String) -> some View {
        Button {
            viewModel.copyToClipboard(text)
            withAnimation(.easeInOut(duration: 0.2)) {
                copiedField = field
            }
            Task {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                withAnimation { copiedField = nil }
            }
        } label: {
            Image(systemName: "doc.on.doc")
                .font(.caption)
        }
        .buttonStyle(.borderless)
        .help("Copy \(field)")
    }

    private func copiedToast(_ field: String) -> some View {
        Text("\(field) copied")
            .font(.caption.weight(.medium))
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
            .background(.ultraThinMaterial, in: Capsule())
            .transition(.move(edge: .bottom).combined(with: .opacity))
            .padding(.bottom, 12)
    }

    private var appVersion: String {
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "0"
        return "\(version) (\(build))"
    }
}
