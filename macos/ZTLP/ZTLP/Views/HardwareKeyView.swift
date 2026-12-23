// HardwareKeyView.swift
// ZTLP macOS
//
// HW-2: hardware-key assurance section for the Settings screen. Shows the
// current key assurance (software / TPM / Secure Enclave / YubiKey / FIDO2),
// the devices physically present, an enrollment trigger, and a
// user-presence banner when a key operation is waiting on the user.
//
// Embedded in SettingsView between the Service and Identity sections.
// All state lives in HardwareKeyViewModel; this view is presentation only.

import SwiftUI

struct HardwareKeyView: View {
    @ObservedObject var viewModel: HardwareKeyViewModel

    var body: some View {
        Section("Hardware Key") {
            // Assurance badge row
            HStack {
                Label("Key assurance", systemImage: "key.horizontal")
                    .foregroundStyle(.secondary)
                Spacer()
                assuranceBadge
            }

            // Enrollment status row
            HStack {
                Label("Hardware binding", systemImage: "checkmark.seal")
                    .foregroundStyle(.secondary)
                Spacer()
                if viewModel.status.enrolled {
                    Label("Bound", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(Color.ztlpGreen)
                        .font(.callout)
                } else {
                    Label("Not bound", systemImage: "circle")
                        .foregroundStyle(.secondary)
                        .font(.callout)
                }
            }

            // Detected devices
            if !viewModel.status.devices.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Detected devices")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                    ForEach(viewModel.status.devices) { device in
                        HStack {
                            Image(systemName: device.systemImage)
                                .foregroundStyle(Color.ztlpBlue)
                            Text(device.description)
                                .font(.callout)
                            if let serial = device.serial, !serial.isEmpty {
                                Text("· \(serial)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                }
                .padding(.vertical, 2)
            }

            // User-presence banner
            if let banner = viewModel.status.presenceState.bannerText {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "hand.tap.fill")
                        .foregroundStyle(Color.ztlpOrange)
                    Text(banner)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(
                    Color.ztlpOrange.opacity(0.12),
                    in: RoundedRectangle(cornerRadius: 8)
                )
            }

            // Actions
            HStack {
                Button {
                    Task { await viewModel.enrollHardwareKey() }
                } label: {
                    Label(
                        viewModel.status.hardwareBacked && !viewModel.status.enrolled
                            ? "Enroll Hardware Key"
                            : "Re-enroll Hardware Key",
                        systemImage: "key.fill"
                    )
                    .font(.callout)
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.ztlpBlue)
                .controlSize(.small)
                // Enrollment eligibility comes from detected candidates, not
                // verified assurance: the local probe can see a Secure Enclave
                // or YubiKey while assurance stays .unknown (unverified
                // binding), and users must still be able to prepare enrollment.
                .disabled(viewModel.actionInFlight || viewModel.status.devices.isEmpty)
                .help(
                    viewModel.status.devices.isEmpty
                        ? "No hardware device detected — plug in a YubiKey or enable the TPM first."
                        : "Record the enrollment intent for the detected hardware device."
                )

                Button {
                    Task { await viewModel.requestUserPresence() }
                } label: {
                    Label("Require Presence", systemImage: "hand.tap")
                        .font(.callout)
                }
                .controlSize(.small)
                // Presence stays gated on a verified hardware binding: an
                // unverified (.unknown) key must never claim presence support.
                .disabled(viewModel.actionInFlight || !viewModel.status.hardwareBacked)
                .help("Ask the bound hardware key to confirm your presence (touch / PIN).")

                Spacer()

                Button {
                    Task { await viewModel.refresh() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("Refresh hardware key status")
                .disabled(viewModel.isProbing)

                if viewModel.isProbing || viewModel.actionInFlight {
                    ProgressView()
                        .controlSize(.small)
                }
            }

            // Last message
            if let message = viewModel.message {
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            // Where the record lives
            Text("Binding record: \(HardwareKeyViewModel.recordPath)")
                .font(.caption2.monospaced())
                .foregroundStyle(.quaternary)
                .textSelection(.enabled)
        }
    }

    // MARK: - Badge

    @ViewBuilder
    private var assuranceBadge: some View {
        let assurance = viewModel.status.assurance
        HStack(spacing: 4) {
            if assurance.isHardwareBacked {
                Image(systemName: "checkmark.shield.fill")
                    .font(.caption2)
                    .foregroundStyle(Color.ztlpGreen)
            }
            Text(assurance.summary)
                .font(.caption)
        }
        .accessibilityIdentifier("settings.hardware-key.assurance")
    }
}

// MARK: - Device SF Symbols

private extension HardwareKeyDevice {
    /// SF Symbol matching the device's assurance source.
    var systemImage: String {
        switch source {
        case "yubikey", "fido2": return "key.vertical"
        case "secure_enclave": return "lock.shield"
        case "tpm": return "cpu"
        default: return "questionmark.circle"
        }
    }
}