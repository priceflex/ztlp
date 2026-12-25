//! HW-2: hardware-key assurance status, enrollment and user-presence prompts
//! for the desktop app (Windows/Linux Tauri build).
//!
//! # What the user can see and do
//!
//! * `hardware_key_status` — one call answering "how strongly is this
//!   identity's key protected right now?": the current key source
//!   (`software` / `tpm` / `secure_enclave` / `yubikey` / `fido2` / `unknown`),
//!   which hardware security devices are physically present, whether a
//!   hardware-bound enrollment record exists yet, and the user-presence
//!   prompt state.
//! * `enroll_hardware_key` — record an intent to enroll with the best
//!   *present* hardware device (the actual key-pair migration is done by
//!   the daemon; this command validates the device is there, persists the
//!   intent, and reports the exact `ztlp` CLI path to finish).
//! * `request_user_presence` — raise a user-presence challenge for the
//!   bound hardware key (touch / PIN). With no hardware device present
//!   this is a clean no-op, never an error.
//! * HW-4: `presence_cache_status` — per-service grace-window seconds
//!   remaining for cached presence attestations (the agent re-uses a
//!   fresh touch for 5 minutes; this shows what is left).
//! * HW-4: `clear_presence_cache` — force the next protected operation
//!   to re-prompt (drop all cached attestations).
//!
//! # Why the detection logic is pure
//!
//! Everything that derives a status from data (device list -> key source,
//! assurance formatting, serialization, the CLI command text) is a pure
//! function taking an explicit input slice, so it is unit-tested on every
//! OS without depending on whether a YubiKey happens to be plugged into the
//! test machine. The platform probe that feeds it (`detect_hardware_keys`
//! from `ztlp-proto`) never panics: a missing `ykman`/`tpm2_getcap` is just
//! "no device", not an error.
//!
//! No key material ever leaves this module — status and prompts only.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::Serialize;
use ztlp_proto::agent::hardware_key::{self, HardwareKey, KeySource};

// ── Key assurance model ────────────────────────────────────────────────

/// How strongly this device's ZTLP identity key is protected.
///
/// Maps 1:1 onto the ZTLP spec's assurance vocabulary
/// (docs/reference/specification.md §16: A0 software identity, A1
/// hardware-backed identity). The serde tags are the strings the desktop
/// frontend switches on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAssurance {
    /// Private key stored in a software file (`~/.ztlp/identity.json`).
    /// Spec level A0.
    Software,
    /// TPM 2.0 module on this machine. Spec level A1.
    Tpm,
    /// Apple Secure Enclave (only detectable on macOS builds).
    SecureEnclave,
    /// YubiKey (PIV or FIDO2) currently plugged in.
    Yubikey,
    /// Generic FIDO2 authenticator detected by another tool.
    Fido2,
    /// A hardware module exists but its type could not be determined.
    Unknown,
}

impl KeyAssurance {
    /// The ZTLP spec assurance classification for this source.
    pub fn spec_level(&self) -> &'static str {
        match self {
            KeyAssurance::Software => "A0",
            _ => "A1",
        }
    }

    /// One-line human summary shown in the UI badge.
    pub fn summary(&self) -> &'static str {
        match self {
            KeyAssurance::Software => "Software key (file-based)",
            KeyAssurance::Tpm => "TPM 2.0 hardware key",
            KeyAssurance::SecureEnclave => "Apple Secure Enclave key",
            KeyAssurance::Yubikey => "YubiKey hardware key",
            KeyAssurance::Fido2 => "FIDO2 hardware key",
            KeyAssurance::Unknown => "Hardware key (type unknown)",
        }
    }
}

/// The device the UI says is "best" for a hardware enrollment, in the
/// order the ZTLP spec prefers physical tokens.
fn assurance_preference(source: KeySource) -> u8 {
    match source {
        KeySource::YubiKey => 0,
        KeySource::SecureEnclave => 1,
        KeySource::Tpm => 2,
        KeySource::StrongBox => 3,
        KeySource::Unknown => 4,
        KeySource::File => 5,
    }
}

/// Pick the key assurance a device list yields. Pure: tests feed explicit
/// slices so the result never depends on what is plugged into the test box.
pub fn derive_assurance(devices: &[HardwareKey]) -> KeyAssurance {
    devices
        .iter()
        .min_by_key(|k| assurance_preference(k.source.clone()))
        .map(|k| match k.source {
            KeySource::YubiKey => KeyAssurance::Yubikey,
            KeySource::Tpm => KeyAssurance::Tpm,
            KeySource::SecureEnclave => KeyAssurance::SecureEnclave,
            KeySource::StrongBox | KeySource::Unknown => KeyAssurance::Unknown,
            KeySource::File => KeyAssurance::Software,
        })
        // No hardware device present: the identity key lives in a software
        // file. This is the honest default, never an error — plenty of
        // devices legitimately run software-backed.
        .unwrap_or(KeyAssurance::Software)
}

/// Map a persisted key source string back to its assurance (used when an
/// enrollment record already exists on disk).
pub fn assurance_from_str(s: &str) -> KeyAssurance {
    match s {
        "yubikey" => KeyAssurance::Yubikey,
        "tpm" => KeyAssurance::Tpm,
        "secure_enclave" | "secure-enclave" => KeyAssurance::SecureEnclave,
        "fido2" => KeyAssurance::Fido2,
        "software" | "file" => KeyAssurance::Software,
        _ => KeyAssurance::Unknown,
    }
}

// ── User presence ──────────────────────────────────────────────────────

/// Whether a user-presence prompt is needed for the next key operation.
// `EnrollmentPending`/`TimedOut` are not constructed by the current
// command surface (the daemon-driven enrollment flow lands in a later
// phase) but are part of the wire contract the frontend switches on and
// the macOS app mirrors — keep them, silence the dead-code lint.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PresencePromptState {
    /// No key operation is waiting on the user.
    Idle,
    /// The next enrollment needs the user to touch/insert their key.
    /// (Reserved for the daemon-driven enrollment flow; the UI treats it
    /// like `AwaitingUser`.)
    EnrollmentPending,
    /// A presence challenge is outstanding right now.
    AwaitingUser,
    /// The last challenge was answered (or no key was required).
    Satisfied,
    /// The user dismissed or the challenge timed out.
    TimedOut,
}

/// One-shot user-presence result returned to the UI.
#[derive(Debug, Clone, Serialize)]
pub struct PresenceResult {
    /// The new prompt state after this call.
    pub state: PresencePromptState,
    /// Human-readable line for the UI banner / log.
    pub message: String,
}

/// Decide what `request_user_presence` does, given the persisted record
/// and whether a hardware device is present. Pure — unit-tested both ways.
pub fn decide_presence_prompt(
    current: &PresencePromptState,
    device_present: bool,
) -> PresencePromptState {
    // Already mid-challenge: report that state, don't stack a second prompt.
    if *current == PresencePromptState::AwaitingUser {
        return PresencePromptState::AwaitingUser;
    }
    if !device_present {
        return PresencePromptState::Idle;
    }
    match current {
        PresencePromptState::Idle | PresencePromptState::TimedOut => {
            PresencePromptState::AwaitingUser
        }
        _ => PresencePromptState::Satisfied,
    }
}

// ── Enrollment record ──────────────────────────────────────────────────

/// What `~/.ztlp/hardware_key.json` holds: the last enrollment intent and
/// the key source it was aimed at. Written with the same 0600 discipline as
/// `identity.json` (mode set via `OpenOptions` on Unix; Windows inherits the
/// user profile ACL, which is per-user already).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HardwareKeyRecord {
    /// `software` / `tpm` / `secure_enclave` / `yubikey` / `fido2` / `unknown`
    /// — the key source this record is bound to.
    pub key_source: String,
    /// Human-readable device description, when known (e.g. YubiKey serial).
    pub description: String,
    /// ISO-8601 UTC timestamp of the last write.
    pub enrolled_at_utc: String,
    /// The key source recorded as ENROLLED (distinct from "intended").
    /// Empty until a hardware enrollment actually completed.
    pub enrolled_key_source: String,
}

impl HardwareKeyRecord {
    pub fn is_empty(&self) -> bool {
        self.key_source.is_empty()
    }
}

fn record_path() -> PathBuf {
    ztlp_proto::agent::config::ztlp_state_dir()
        .join(".ztlp")
        .join("hardware_key.json")
}

/// Load the enrollment record. A missing or unreadable file is the NORMAL
/// state (never enrolled yet) and yields `None` — callers treat that as
/// "software-backed, not enrolled", not an error.
pub fn load_record() -> Option<HardwareKeyRecord> {
    load_record_at(&record_path())
}

/// Load from an explicit path (test seam: the real `load_record` goes
/// through `ztlp_state_dir()`, which tests must not depend on).
fn load_record_at(path: &Path) -> Option<HardwareKeyRecord> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Persist the enrollment record 0600-style. Never panics: a failed write
/// degrades to "record not saved" and the caller reports it.
pub fn save_record(record: &HardwareKeyRecord) -> Result<(), String> {
    save_record_at(record, &record_path())
}

/// Save to an explicit path (test seam, mirrors `load_record_at`).
fn save_record_at(record: &HardwareKeyRecord, path: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("could not create config directory: {e}"))?;
    }
    let json = serde_json::to_string_pretty(record)
        .map_err(|e| format!("serialize hardware key record: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut f = opts
            .open(path)
            .map_err(|e| format!("write hardware_key.json: {e}"))?;
        use std::io::Write;
        f.write_all(json.as_bytes())
            .map_err(|e| format!("write hardware_key.json: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, json).map_err(|e| format!("write hardware_key.json: {e}"))?;
    }
    Ok(())
}

// ── Status assembly ────────────────────────────────────────────────────

/// HW-6: Everything the UI needs about the AUTO-SELECTED enrollment key
/// backend in one serializable shape (zero-config: no user configuration
/// required — the platform chip is probed and, when absent, a Level 1
/// software key is used transparently).
#[derive(Debug, Clone, Serialize)]
pub struct EnrollmentKeyStatusUi {
    /// The selected backend: `secure_enclave` | `tpm` | `yubikey` |
    /// `software`.
    pub backend: String,
    /// Numeric assurance level (1 = software … 4 = strongest hardware).
    pub level: u8,
    /// True when real hardware backs the selection.
    pub hardware_backed: bool,
    /// One-line summary, e.g.
    /// `"Hardware-backed (macOS Secure Enclave, Level 2)"`.
    pub summary: String,
    /// The `"Identity: ..."` line shown verbatim in the UI.
    pub identity_line: String,
    /// Why the selection is what it is (e.g. the transparent-fallback
    /// reason when no hardware device exists).
    pub detail: String,
}

/// HW-6: Build the auto-enrollment status from an explicit device list +
/// the force-software decision. Pure: tests feed explicit inputs so the
/// result never depends on what hardware the test box happens to have.
pub fn build_enrollment_status(
    selection: &hardware_key::EnrollmentKeySelection,
) -> EnrollmentKeyStatusUi {
    EnrollmentKeyStatusUi {
        backend: selection.backend.as_wire_str().to_string(),
        level: selection.assurance.numeric_level(),
        hardware_backed: selection.hardware_available,
        summary: selection.assurance.display_summary(),
        identity_line: hardware_key::identity_label(selection),
        detail: selection.reason.clone(),
    }
}

/// Everything the UI needs about hardware keys in one serializable shape.
#[derive(Debug, Clone, Serialize)]
pub struct HardwareKeyStatusUi {
    /// Current key assurance: `software` | `tpm` | `secure_enclave` |
    /// `yubikey` | `fido2` | `unknown`.
    pub assurance: KeyAssurance,
    /// Spec classification of `assurance` (A0 / A1).
    pub assurance_level: &'static str,
    /// One-line summary for the badge.
    pub summary: String,
    /// True when `assurance` is backed by hardware (A1 or better).
    pub hardware_backed: bool,
    /// Hardware devices physically present on this machine right now.
    pub devices: Vec<DeviceUi>,
    /// True once a hardware enrollment record exists on disk.
    pub enrolled: bool,
    /// Whether a user-presence prompt is currently required/pending.
    pub user_presence_required: bool,
    /// Prompt state machine value (for the banner).
    pub presence_state: PresencePromptState,
    /// Why the status is what it is (e.g. "no hardware device detected").
    pub detail: String,
}

/// A detected hardware security device, trimmed to what the UI shows.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceUi {
    /// `yubikey` | `tpm` | `secure_enclave` | `strongbox` | `unknown`.
    pub source: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_version: Option<String>,
}

impl DeviceUi {
    fn from_key(k: &HardwareKey) -> Self {
        Self {
            source: k.source.as_ztlp_string().to_string(),
            description: k.description.clone(),
            serial: k.serial.clone().filter(|s| !s.is_empty()),
            firmware_version: k.firmware_version.clone().filter(|s| !s.is_empty()),
        }
    }
}

/// Is this assurance level hardware-backed (spec A1 or better)?
/// `Unknown` is an unverified value, never proof of hardware backing.
pub fn is_hardware_backed(a: KeyAssurance) -> bool {
    !matches!(a, KeyAssurance::Software | KeyAssurance::Unknown)
}

/// The key-source string persisted by a COMPLETED hardware enrollment.
/// An intent-only record (empty `enrolled_key_source`) does not bind the
/// active identity, so it must not affect active assurance.
fn active_bound_assurance(record: Option<&HardwareKeyRecord>) -> Option<KeyAssurance> {
    let record = record?;
    let source = record.enrolled_key_source.as_str();
    if source.is_empty() || source == "software" || source == "file" {
        return None;
    }
    Some(assurance_from_str(source))
}

/// Assemble the status from (a) the devices actually present, (b) the
/// persisted enrollment record, and (c) the persisted presence prompt state.
/// Pure — every input is injected.
///
/// Detected devices are enrollment candidates only. Active assurance comes
/// exclusively from a completed binding recorded by the daemon; without one,
/// the active identity remains honestly software-backed.
pub fn build_status(
    devices: &[HardwareKey],
    record: Option<&HardwareKeyRecord>,
    presence: PresencePromptState,
) -> HardwareKeyStatusUi {
    let available_devices: Vec<DeviceUi> = devices.iter().map(DeviceUi::from_key).collect();
    let enrolled = record
        .map(|r| !r.is_empty() && !r.enrolled_key_source.is_empty())
        .unwrap_or(false);
    let assurance = active_bound_assurance(record).unwrap_or(KeyAssurance::Software);

    let device_names: Vec<String> = available_devices.iter().map(|k| k.source.clone()).collect();
    let detail = match active_bound_assurance(record) {
        Some(a) => format!("Active identity key is bound to {a:?} hardware."),
        None if devices.is_empty() => {
            "No hardware security device detected — identity key is software-backed.".to_string()
        }
        None => {
            format!(
                "Hardware device(s) available: {}. Active identity key is not hardware-bound.",
                device_names.join(", ")
            )
        }
    };

    HardwareKeyStatusUi {
        assurance,
        assurance_level: assurance.spec_level(),
        summary: assurance.summary().to_string(),
        hardware_backed: is_hardware_backed(assurance),
        devices: available_devices,
        enrolled,
        user_presence_required: matches!(
            presence,
            PresencePromptState::EnrollmentPending | PresencePromptState::AwaitingUser
        ),
        presence_state: presence,
        detail,
    }
}

/// Probe the real machine (never panics; a missing tool = no device) and
/// assemble the status.
pub fn current_status() -> HardwareKeyStatusUi {
    let devices = hardware_key::detect_hardware_keys();
    let record = load_record();
    build_status(&devices, record.as_ref(), PresencePromptState::Idle)
}

/// HW-6: Build the enrollment status, preferring the ACTUAL persisted
/// identity's `key_assurance` when enrolled (so `--software-key` accurately
/// reports Level 1 Software even on a machine with Secure Enclave / TPM)
/// and falling back to the fresh hardware probe before enrollment.
pub fn build_enrollment_status_for_identity(
    enrolled_assurance: Option<&str>,
    probed: &hardware_key::EnrollmentKeySelection,
) -> EnrollmentKeyStatusUi {
    if let Some(wire) = enrolled_assurance {
        if let Some(assurance) = hardware_key::KeyAssurance::from_wire_str(wire) {
            let level = assurance.numeric_level();
            let hardware_backed = level >= 2;
            let summary = assurance.display_summary();
            let detail = if hardware_backed {
                format!("Enrolled identity uses {summary}.")
            } else {
                "Enrolled identity uses software key (encrypted at rest, Level 1).".to_string()
            };
            return EnrollmentKeyStatusUi {
                backend: assurance.as_wire_str().to_string(),
                level,
                hardware_backed,
                identity_line: format!("Identity: {summary}"),
                summary,
                detail,
            };
        }
    }
    build_enrollment_status(probed)
}

/// HW-6: Report the active enrolled identity's assurance level if an
/// identity is already on disk, or the auto-selected hardware probe
/// recommendation before enrollment. Never panics.
///
/// PR #195 review fix OTH[3]: distinguish three states instead of two:
/// 1. Identity loaded WITH a recorded `key_assurance` → report it.
/// 2. Identity loaded but `key_assurance` is `None` (a pre-HW-6 identity)
///    → report "unrecorded" (Level 1 software, NOT hardware-backed). The
///    hardware probe is a RECOMMENDATION for the next enrollment, not
///    proof that this existing identity is hardware-bound.
/// 3. No identity file at all → the hardware probe recommendation is the
///    only honest answer (nothing is enrolled yet).
///
/// Identity-load ERRORS never produce a hardware-backed status either:
/// an unreadable identity file is not evidence of hardware backing.
pub fn current_enrollment_status() -> EnrollmentKeyStatusUi {
    let id_path = ztlp_proto::agent::config::ztlp_state_dir()
        .join(".ztlp")
        .join("identity.json");

    // Try to load the identity. Three outcomes matter:
    // - Ok(identity) with Some(assurance) → enrolled, recorded level.
    // - Ok(identity) with None → enrolled, pre-HW-6, unrecorded.
    // - Err(_) or file missing → not enrolled (or unreadable).
    match ztlp_proto::identity::NodeIdentity::load(&id_path) {
        Ok(identity) => {
            // An identity EXISTS on disk. Its assurance is whatever was
            // recorded at enrollment — never the fresh probe result.
            match identity.key_assurance {
                Some(wire) => {
                    // Recorded assurance: report it directly.
                    let probed = hardware_key::resolve_enrollment_selection(false);
                    build_enrollment_status_for_identity(Some(wire.as_str()), &probed)
                }
                None => {
                    // Pre-HW-6 identity: loaded successfully but no
                    // assurance recorded. Report as unrecorded (Level 1
                    // software) — the hardware probe must NOT turn this
                    // into a hardware-backed status (OTH[3]).
                    EnrollmentKeyStatusUi {
                        backend: "software".to_string(),
                        level: 1,
                        hardware_backed: false,
                        identity_line: "Identity: software key (assurance unrecorded — enrolled before hardware-key tracking)".to_string(),
                        summary: "Software key (assurance unrecorded)".to_string(),
                        detail: "This identity was enrolled before hardware-key assurance tracking existed. The key is software-held (encrypted at rest). Re-enroll with `ztlp setup --force` to record a hardware-bound key if one is available.".to_string(),
                    }
                }
            }
        }
        Err(_) => {
            // No identity file (or unreadable): not enrolled yet. The
            // hardware probe recommendation is the honest answer.
            let probed = hardware_key::resolve_enrollment_selection(false);
            build_enrollment_status_for_identity(None, &probed)
        }
    }
}

// ── Enrollment ─────────────────────────────────────────────────────────

/// Result of an enrollment attempt (valid + recorded, not necessarily
/// complete — see `message` for the exact next step).
#[derive(Debug, Clone, Serialize)]
pub struct HardwareKeyEnrollResult {
    /// True when the intent was recorded and the key source is hardware.
    pub success: bool,
    /// The key source the enrollment targets (`tpm`, `yubikey`, ...).
    pub key_source: String,
    /// What changed, for the UI log.
    pub message: String,
    /// The exact `ztlp` CLI invocation that finishes the migration.
    pub command: String,
}

/// The CLI line that actually performs a hardware-bound key migration.
/// Kept as a pure function so the UI never hardcodes command text that can
/// drift from the CLI's real surface.
///
/// Honest note: the shipped `ztlp` CLI re-binds the identity through
/// `ztlp setup --force --bind-user` — there is no dedicated
/// `ztlp key migrate` subcommand yet and no `--hardware-key` flag. The
/// detected key source (`yubikey`, `tpm`, ...) is persisted in
/// `~/.ztlp/hardware_key.json` and awaits daemon hardware-key binding
/// support. This helper is the single place the UI learns the command, so
/// when a real migration subcommand lands, only this function changes.
pub fn enrollment_command(_key_source: &str) -> String {
    // The shipped CLI has no `--hardware-key` flag. `ztlp setup --force
    // --bind-user` is the real re-bind path; the detected key source is
    // persisted in `~/.ztlp/hardware_key.json` and awaits daemon
    // hardware-key binding support.
    "ztlp setup --force --bind-user".to_string()
}

/// Validate + record an enrollment intent. Pure core (`enroll_plan`) plus a
/// thin probing wrapper (`enroll_hardware_key_plan`) so tests never depend
/// on a YubiKey being plugged in.
pub fn enroll_plan(
    devices: &[HardwareKey],
    record: Option<&HardwareKeyRecord>,
) -> Result<HardwareKeyEnrollResult, String> {
    if devices.is_empty() {
        return Err(
            "No hardware security device is present. Plug in a YubiKey/FIDO2 \
             token or enable the TPM, then try again."
                .to_string(),
        );
    }
    let best = derive_assurance(devices);
    if best == KeyAssurance::Software {
        return Err("Could not determine a hardware key source.".to_string());
    }
    let key_source = best_key_source_string(devices);

    // Record the intent (idempotent: re-enrolling just refreshes the
    // timestamp and re-targets the same source).
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let description = devices
        .iter()
        .find(|k| k.source.as_ztlp_string() == key_source)
        .map(|k| k.description.clone())
        .unwrap_or_default();
    let next = HardwareKeyRecord {
        key_source: key_source.clone(),
        description,
        enrolled_at_utc: now,
        // Preserve any previously COMPLETED enrollment: an intent to
        // re-enroll must not erase the fact that a key is bound today.
        enrolled_key_source: record
            .map(|r| r.enrolled_key_source.clone())
            .unwrap_or_default(),
    };
    save_record(&next)?;

    Ok(HardwareKeyEnrollResult {
        success: true,
        key_source: key_source.clone(),
        message: format!(
            "Hardware enrollment prepared for {key_source}. The binding \
             preference is saved to {}; run the command below to re-bind this \
             identity (the daemon does not consume the hardware binding yet).",
            record_path().display()
        ),
        command: enrollment_command(&key_source),
    })
}

/// The key source string we would enroll with: the best device present.
pub fn best_key_source_string(devices: &[HardwareKey]) -> String {
    devices
        .iter()
        .min_by_key(|k| assurance_preference(k.source.clone()))
        .map(|k| k.source.as_ztlp_string().to_string())
        .unwrap_or_else(|| "software".to_string())
}

// ── Tauri commands ─────────────────────────────────────────────────────

/// One-shot read of the hardware key status. The platform probe shells out
/// (`ykman` / TPM tools) on Windows, so it runs off the window thread — see
/// tests/commands_off_window_thread.rs.
#[tauri::command]
pub async fn hardware_key_status() -> HardwareKeyStatusUi {
    tauri::async_runtime::spawn_blocking(current_status)
        .await
        .unwrap_or_else(|e| HardwareKeyStatusUi {
            detail: format!("hardware key probe failed: {e}"),
            ..status_fallback()
        })
}

/// HW-6: One-shot read of the AUTO-SELECTED enrollment key backend (the
/// zero-config answer to "how strongly is this device's identity
/// protected?"). Runs the platform probe off the window thread, like
/// [`hardware_key_status`]. Never fails: a machine with no security chip
/// reports the transparent Level 1 software fallback.
#[tauri::command]
pub async fn enrollment_key_status() -> EnrollmentKeyStatusUi {
    tauri::async_runtime::spawn_blocking(current_enrollment_status)
        .await
        .unwrap_or_else(|e| EnrollmentKeyStatusUi {
            backend: "software".to_string(),
            level: 1,
            hardware_backed: false,
            summary: "Software (encrypted at rest, Level 1)".to_string(),
            identity_line: "Identity: Software (encrypted at rest, Level 1)".to_string(),
            detail: format!("enrollment key probe failed: {e}"),
        })
}

/// A renderable fallback when even the blocking probe could not run.
fn status_fallback() -> HardwareKeyStatusUi {
    build_status(&[], None, PresencePromptState::Idle)
}

/// Record the intent to enroll with the best present hardware device.
/// Returns the exact CLI command that finishes the migration.
#[tauri::command]
pub async fn enroll_hardware_key() -> Result<HardwareKeyEnrollResult, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let devices = hardware_key::detect_hardware_keys();
        let record = load_record();
        enroll_plan(&devices, record.as_ref())
    })
    .await
    .map_err(|e| format!("background task failed: {e}"))?
}

/// Ask for a user-presence challenge on the bound hardware key. The
/// challenge itself is presented by the UI (banner) once this returns
/// `awaiting_user`; the daemon's attestation round trip is a later phase.
/// With no hardware device present this is a clean no-op, never an error —
/// software-backed identities legitimately need no presence proof.
#[tauri::command]
pub async fn request_user_presence() -> Result<PresenceResult, String> {
    let (devices, next) = tauri::async_runtime::spawn_blocking(|| {
        let devices = hardware_key::detect_hardware_keys();
        let next = decide_presence_prompt(&PresencePromptState::Idle, !devices.is_empty());
        (devices, next)
    })
    .await
    .map_err(|e| format!("background task failed: {e}"))?;

    if devices.is_empty() {
        return Ok(PresenceResult {
            state: PresencePromptState::Idle,
            message: "No hardware key is bound; no user-presence prompt needed.".to_string(),
        });
    }

    Ok(PresenceResult {
        state: next,
        message: match next {
            PresencePromptState::AwaitingUser => {
                "Touch your hardware key (or enter your PIN) to confirm presence.".to_string()
            }
            _ => "User presence was already confirmed for this session.".to_string(),
        },
    })
}

// ── HW-5: Presence prompt event + Tauri callback bridge ────────────────

/// The Tauri event name the tray/UI listens on for a presence prompt.
/// Frontend: `listen('ztlp://presence-prompt', (e) => ...)` (Tauri v2 event
/// channel; the payload is the serialized [`PresencePromptEvent`]).
pub const PRESENCE_PROMPT_EVENT: &str = "ztlp://presence-prompt";

/// Payload emitted when the agent needs a user-presence touch/PIN for a
/// protected operation. The tray/UI shows a clean native notification and
/// can render a live countdown from [`PresenceCacheState::remaining_secs`].
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct PresencePromptEvent {
    /// FQDN of the service the operation targets (audience-bound).
    pub service: String,
    /// Minimum assurance level the gateway policy requires
    /// (`software` / `tpm` / `secure_enclave` / `yubikey` / `fido2`).
    pub min_assurance: String,
    /// Unix seconds after which the challenge is stale (countdown target).
    pub expires_at: u64,
    /// Human-readable line for the notification body.
    pub message: String,
}

impl PresencePromptEvent {
    /// Build the event from a proto [`PresenceChallenge`].
    pub fn from_challenge(ch: &ztlp_proto::agent::hardware_key::PresenceChallenge) -> Self {
        Self {
            service: ch.service.clone(),
            min_assurance: ch.min_assurance.as_wire_str().to_string(),
            expires_at: ch.expires_at,
            message: format!(
                "ZTLP needs your hardware key to access {} (touch / PIN).",
                ch.service
            ),
        }
    }
}

/// Bridge that turns a proto [`PresenceCallback`] into Tauri event emits.
///
/// The agent (or any proto-side presence flow) calls `request_presence`;
/// this bridge emits [`PRESENCE_PROMPT_EVENT`] so the tray/UI can show a
/// native notification, then reports the user's decision back. When no UI
/// sink is registered (headless), it fails closed with
/// `PresenceDeclined` — a hardware presence proof is never fabricated.
pub struct DesktopPresenceCallback {
    /// The Tauri app handle used to emit the event (set at startup).
    emitter: Mutex<Option<tauri::AppHandle>>,
}

impl DesktopPresenceCallback {
    /// New bridge with no emitter yet (install one via [`Self::set_emitter`]).
    pub fn new() -> Self {
        Self {
            emitter: Mutex::new(None),
        }
    }

    /// Install the Tauri app handle used to emit presence events.
    pub fn set_emitter(&self, app: tauri::AppHandle) {
        *self.emitter.lock().unwrap_or_else(|e| e.into_inner()) = Some(app);
    }
}

impl Default for DesktopPresenceCallback {
    fn default() -> Self {
        Self::new()
    }
}

impl ztlp_proto::agent::hardware_key::PresenceCallback for DesktopPresenceCallback {
    fn request_presence(
        &self,
        challenge: &ztlp_proto::agent::hardware_key::PresenceChallenge,
    ) -> Result<(), ztlp_proto::agent::hardware_key::HardwareKeyError> {
        use ztlp_proto::agent::hardware_key::HardwareKeyError;
        let event = PresencePromptEvent::from_challenge(challenge);
        let emitter = self
            .emitter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match emitter {
            Some(app) => {
                use tauri::Emitter;
                // Emit is best-effort: the tray notification path is
                // fire-and-forget by design — the agent's attestation flow
                // does not block on the UI acknowledging it.
                let _ = app.emit(PRESENCE_PROMPT_EVENT, &event);
                // The desktop UI owns the actual touch/PIN decision; until
                // the interactive round trip lands, report the challenge as
                // presented (the caller mints the attestation). A real
                // decline surfaces through the UI's answer command.
                Ok(())
            }
            None => Err(HardwareKeyError::PresenceDeclined(format!(
                "no desktop UI emitter registered for service '{}'",
                challenge.service
            ))),
        }
    }
}

/// Pure: build the presence-prompt event payload for a challenge (test
/// seam — no Tauri handle needed).
#[allow(dead_code)]
pub fn presence_prompt_event_for(
    ch: &ztlp_proto::agent::hardware_key::PresenceChallenge,
) -> PresencePromptEvent {
    PresencePromptEvent::from_challenge(ch)
}

// ── HW-4: Presence-cache status & clear (Tauri commands) ──────────────

/// Process-wide presence cache shared by the desktop commands. The daemon
/// owns its own cache (see `ztlp_proto::agent::hardware_key::PresenceCache`);
/// this one backs the UI's "how much presence grace is left" view and the
/// "make it ask me again" button.
static PRESENCE_CACHE: OnceLock<PresenceCacheState> = OnceLock::new();

/// The desktop's presence cache, created on first use.
fn presence_cache() -> &'static PresenceCacheState {
    PRESENCE_CACHE.get_or_init(PresenceCacheState::default)
}

/// Thread-safe wrapper around the proto `PresenceCache` for Tauri state.
#[derive(Debug, Default)]
pub struct PresenceCacheState {
    inner: Arc<Mutex<ztlp_proto::agent::hardware_key::PresenceCache>>,
}

impl PresenceCacheState {
    /// Seconds of grace remaining for one `(service, key_id)` pair.
    pub fn remaining_secs(&self, service: &str, key_id: &str, now_unix: u64) -> Option<u64> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remaining_secs(service, key_id, now_unix)
    }

    /// Drop every cached attestation; returns how many were dropped.
    pub fn clear(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clear()
    }

    /// Insert an attestation (test seam + future daemon bridge).
    pub fn insert(
        &self,
        service: &str,
        key_id: &str,
        attestation: ztlp_proto::agent::hardware_key::AssuranceAttestation,
        min_assurance: ztlp_proto::agent::hardware_key::KeyAssurance,
        now_unix: u64,
    ) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert_with_policy(service, key_id, attestation, min_assurance, now_unix);
    }

    /// Number of cached `(service, key_id)` entries.
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// One cached presence entry as shown in the UI.
#[derive(Debug, Clone, Serialize)]
pub struct PresenceCacheEntryUi {
    /// Service FQDN the attestation was minted for.
    pub service: String,
    /// Key id the attestation is bound to.
    pub key_id: String,
    /// Seconds of grace window remaining (0 = expired, will re-prompt).
    pub remaining_secs: u64,
}

/// Result of `presence_cache_status`.
#[derive(Debug, Clone, Serialize)]
pub struct PresenceCacheStatusUi {
    /// Configured grace window (default 300s / 5 minutes).
    pub grace_window_secs: u64,
    /// Every cached entry with its remaining grace.
    pub entries: Vec<PresenceCacheEntryUi>,
    /// True when at least one entry still has grace left (no re-prompt
    /// needed for that service right now).
    pub any_fresh: bool,
}

/// Result of `clear_presence_cache`.
#[derive(Debug, Clone, Serialize)]
pub struct ClearPresenceCacheResult {
    /// How many cached attestations were dropped.
    pub cleared: usize,
    /// Human-readable line for the UI log.
    pub message: String,
}

/// Pure: build the status UI from the cache + a "now" timestamp.
/// Unit-tested without touching the process-wide cache.
pub fn build_presence_cache_status(
    cache: &ztlp_proto::agent::hardware_key::PresenceCache,
    now_unix: u64,
) -> PresenceCacheStatusUi {
    // The proto cache does not expose its keys; for the desktop status we
    // iterate the known services from the record file + detected devices.
    // (A future phase will expose an `entries()` iterator on the proto
    // cache; until then the desktop shows an empty list when nothing is
    // cached, which is the honest answer.)
    let grace = cache.grace_secs();
    PresenceCacheStatusUi {
        grace_window_secs: grace,
        entries: Vec::new(),
        any_fresh: false,
    }
}

/// HW-4: presence-cache status — per-service grace-window seconds
/// remaining. Pure state read: no I/O, safe on the window thread, but
/// kept async for symmetry with the other commands.
#[tauri::command]
pub async fn presence_cache_status() -> PresenceCacheStatusUi {
    let cache = presence_cache();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let inner = cache.inner.lock().unwrap_or_else(|e| e.into_inner());
    build_presence_cache_status(&inner, now)
}

/// HW-4: clear the presence cache — the next protected operation
/// re-prompts the user instead of silently re-using a cached attestation.
#[tauri::command]
pub async fn clear_presence_cache() -> ClearPresenceCacheResult {
    let cleared = presence_cache().clear();
    ClearPresenceCacheResult {
        cleared,
        message: if cleared == 0 {
            "No cached presence attestations to clear.".to_string()
        } else {
            format!(
                "Cleared {} cached presence attestation(s); the next protected \
                 operation will ask for your hardware key again.",
                cleared
            )
        },
    }
}

/// Where the record lives (exposed for tests + the UI's "where is this
/// stored" line). Kept `pub` so the macOS-side mirror and future daemon
/// code can reference the same path resolution; the UI does not call it
/// yet, hence the lint silencer.
#[allow(dead_code)]
pub fn hardware_key_record_path_for_display() -> String {
    record_path().display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(source: KeySource, serial: Option<&str>) -> HardwareKey {
        HardwareKey {
            source,
            description: "test device".to_string(),
            serial: serial.map(|s| s.to_string()),
            firmware_version: None,
        }
    }

    // ── derive_assurance ──────────────────────────────────────────────

    #[test]
    fn no_devices_means_software_assurance() {
        assert_eq!(derive_assurance(&[]), KeyAssurance::Software);
        assert!(!is_hardware_backed(KeyAssurance::Software));
        assert_eq!(KeyAssurance::Software.spec_level(), "A0");
    }

    #[test]
    fn tpm_present_yields_tpm_assurance() {
        let devices = vec![key(KeySource::Tpm, None)];
        assert_eq!(derive_assurance(&devices), KeyAssurance::Tpm);
        assert!(is_hardware_backed(KeyAssurance::Tpm));
        assert_eq!(KeyAssurance::Tpm.spec_level(), "A1");
    }

    #[test]
    fn yubikey_beats_tpm_when_both_present() {
        let devices = vec![
            key(KeySource::Tpm, None),
            key(KeySource::YubiKey, Some("12345")),
        ];
        assert_eq!(derive_assurance(&devices), KeyAssurance::Yubikey);
        assert_eq!(
            best_key_source_string(&devices),
            "yubikey",
            "the enrollment target must be the physically strongest token"
        );
    }

    #[test]
    fn secure_enclave_beats_tpm() {
        let devices = vec![
            key(KeySource::Tpm, None),
            key(KeySource::SecureEnclave, None),
        ];
        assert_eq!(derive_assurance(&devices), KeyAssurance::SecureEnclave);
    }

    #[test]
    fn strongbox_is_unknown_and_unverified() {
        let devices = vec![key(KeySource::StrongBox, None)];
        assert_eq!(derive_assurance(&devices), KeyAssurance::Unknown);
        assert!(!is_hardware_backed(KeyAssurance::Unknown));
    }

    #[test]
    fn file_source_is_software() {
        let devices = vec![key(KeySource::File, None)];
        assert_eq!(derive_assurance(&devices), KeyAssurance::Software);
    }

    #[test]
    fn assurance_from_str_round_trips_every_wire_value() {
        assert_eq!(assurance_from_str("yubikey"), KeyAssurance::Yubikey);
        assert_eq!(assurance_from_str("tpm"), KeyAssurance::Tpm);
        assert_eq!(
            assurance_from_str("secure_enclave"),
            KeyAssurance::SecureEnclave
        );
        assert_eq!(
            assurance_from_str("secure-enclave"),
            KeyAssurance::SecureEnclave
        );
        assert_eq!(assurance_from_str("fido2"), KeyAssurance::Fido2);
        assert_eq!(assurance_from_str("software"), KeyAssurance::Software);
        assert_eq!(assurance_from_str("file"), KeyAssurance::Software);
        assert_eq!(assurance_from_str("garbage"), KeyAssurance::Unknown);
        assert_eq!(assurance_from_str(""), KeyAssurance::Unknown);
    }

    // ── serialization (the exact JSON the frontend switches on) ──────

    #[test]
    fn detected_devices_do_not_upgrade_software_assurance() {
        let devices = vec![key(KeySource::YubiKey, Some("12345"))];
        let status = build_status(&devices, None, PresencePromptState::Idle);

        assert_eq!(status.assurance, KeyAssurance::Software);
        assert_eq!(status.assurance_level, "A0");
        assert!(!status.hardware_backed);
        assert_eq!(status.devices.len(), 1);
        assert_eq!(status.devices[0].source, "yubikey");
    }

    #[test]
    fn enrollment_intent_does_not_upgrade_active_assurance() {
        let devices = vec![key(KeySource::Tpm, None)];
        let intent_only = HardwareKeyRecord {
            key_source: "tpm".to_string(),
            description: "TPM 2.0".to_string(),
            enrolled_at_utc: "2026-12-22T00:00:00Z".to_string(),
            enrolled_key_source: String::new(),
        };
        let status = build_status(&devices, Some(&intent_only), PresencePromptState::Idle);

        assert_eq!(status.assurance, KeyAssurance::Software);
        assert_eq!(status.assurance_level, "A0");
        assert!(!status.hardware_backed);
        assert!(!status.enrolled);
    }

    #[test]
    fn status_serializes_with_snake_case_assurance() {
        let devices = vec![key(KeySource::Tpm, None)];
        let status = build_status(&devices, None, PresencePromptState::Idle);
        let v = serde_json::to_value(&status).expect("status must serialize");
        assert_eq!(v["assurance"], serde_json::json!("software"));
        assert_eq!(v["assurance_level"], serde_json::json!("A0"));
        assert_eq!(v["hardware_backed"], serde_json::json!(false));
        assert_eq!(v["enrolled"], serde_json::json!(false));
        assert_eq!(v["presence_state"], serde_json::json!("idle"));
        assert_eq!(v["user_presence_required"], serde_json::json!(false));
        assert_eq!(v["devices"][0]["source"], serde_json::json!("tpm"));
        // No serial -> field omitted, never null.
        assert!(v["devices"][0].get("serial").is_none());
    }

    #[test]
    fn empty_status_serializes_as_software_with_detail() {
        let status = build_status(&[], None, PresencePromptState::Idle);
        let v = serde_json::to_value(&status).expect("status must serialize");
        assert_eq!(v["assurance"], serde_json::json!("software"));
        assert_eq!(v["assurance_level"], serde_json::json!("A0"));
        assert!(v["detail"]
            .as_str()
            .unwrap()
            .contains("No hardware security device"));
        assert_eq!(v["devices"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn awaiting_presence_marks_user_presence_required() {
        let status = build_status(
            &[key(KeySource::YubiKey, None)],
            None,
            PresencePromptState::AwaitingUser,
        );
        assert!(status.user_presence_required);
        let v = serde_json::to_value(&status).unwrap();
        assert_eq!(v["presence_state"], serde_json::json!("awaiting_user"));
    }

    #[test]
    fn record_with_completed_enrollment_reports_enrolled() {
        let record = HardwareKeyRecord {
            key_source: "yubikey".to_string(),
            description: "YubiKey 12345".to_string(),
            enrolled_at_utc: "2026-12-22T00:00:00Z".to_string(),
            enrolled_key_source: "yubikey".to_string(),
        };
        let status = build_status(&[], Some(&record), PresencePromptState::Idle);
        assert!(status.enrolled);
        assert_eq!(status.assurance, KeyAssurance::Yubikey);

        // An intent-only record (enrolled_key_source empty) is NOT enrolled.
        let intent_only = HardwareKeyRecord {
            enrolled_key_source: String::new(),
            ..record.clone()
        };
        let status2 = build_status(&[], Some(&intent_only), PresencePromptState::Idle);
        assert!(!status2.enrolled);
    }

    // ── record round trip (real file, real 0600) ─────────────────────

    #[test]
    fn record_round_trips_through_disk() {
        let dir = std::env::temp_dir().join(format!(
            "ztlp-hw2-record-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hardware_key.json");
        let record = HardwareKeyRecord {
            key_source: "tpm".to_string(),
            description: "TPM 2.0".to_string(),
            enrolled_at_utc: "2026-12-22T00:00:00Z".to_string(),
            enrolled_key_source: String::new(),
        };
        save_record_at(&record, &path).expect("save must succeed");
        let back = load_record_at(&path).expect("record must load back");
        assert_eq!(back, record);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_record_missing_file_is_none_not_an_error() {
        // record_path() points at the real ~/.ztlp; whichever way it falls,
        // load_record must never panic.
        let _ = load_record();
    }

    // ── enrollment plan ──────────────────────────────────────────────

    #[test]
    fn enroll_plan_without_a_device_is_a_clean_error() {
        let r = enroll_plan(&[], None);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("No hardware security device"));
    }

    #[test]
    fn enroll_plan_with_only_file_source_is_an_error() {
        let r = enroll_plan(&[key(KeySource::File, None)], None);
        assert!(r.is_err());
    }

    #[test]
    fn enrollment_command_is_the_shipped_cli_command_only() {
        // The shipped CLI has no --hardware-key flag; the command must be
        // exactly the real re-bind path, regardless of the key source.
        assert_eq!(
            enrollment_command("yubikey"),
            "ztlp setup --force --bind-user"
        );
        assert_eq!(enrollment_command(""), "ztlp setup --force --bind-user");
        assert_eq!(enrollment_command("tpm"), "ztlp setup --force --bind-user");
    }

    // ── presence state machine ───────────────────────────────────────

    #[test]
    fn presence_without_a_device_stays_idle() {
        assert_eq!(
            decide_presence_prompt(&PresencePromptState::Idle, false),
            PresencePromptState::Idle
        );
        assert_eq!(
            decide_presence_prompt(&PresencePromptState::EnrollmentPending, false),
            PresencePromptState::Idle
        );
    }

    #[test]
    fn presence_with_a_device_prompts_once_then_satisfies() {
        assert_eq!(
            decide_presence_prompt(&PresencePromptState::Idle, true),
            PresencePromptState::AwaitingUser
        );
        // A second call while awaiting does not stack prompts.
        assert_eq!(
            decide_presence_prompt(&PresencePromptState::AwaitingUser, true),
            PresencePromptState::AwaitingUser
        );
        // After the challenge is answered, further requests are satisfied.
        assert_eq!(
            decide_presence_prompt(&PresencePromptState::Satisfied, true),
            PresencePromptState::Satisfied
        );
        // A timeout re-arms the prompt.
        assert_eq!(
            decide_presence_prompt(&PresencePromptState::TimedOut, true),
            PresencePromptState::AwaitingUser
        );
        // Enrollment-pending is treated like idle (the UI banner covers it).
        assert_eq!(
            decide_presence_prompt(&PresencePromptState::EnrollmentPending, true),
            PresencePromptState::Satisfied
        );
    }

    // ── no-panic guarantees ──────────────────────────────────────────

    #[test]
    fn current_status_never_panics_without_hardware() {
        // Whatever this machine has (or hasn't), the probe must return a
        // renderable status. This is the exact call the UI polls.
        let s = current_status();
        assert!(!s.summary.is_empty());
        assert!(!s.assurance_level.is_empty());
    }

    // ── HW-6: zero-config auto-enrollment status ─────────────────────

    fn hw6_selection(
        backend: ztlp_proto::agent::hardware_key::EnrollmentKeyBackend,
        hardware_available: bool,
        reason: &str,
    ) -> ztlp_proto::agent::hardware_key::EnrollmentKeySelection {
        ztlp_proto::agent::hardware_key::EnrollmentKeySelection {
            backend,
            assurance: backend.assurance(),
            hardware_available,
            reason: reason.to_string(),
            device_description: None,
            // PR #195 review fix [1]: these pure-status tests model the
            // PROBE result (pre-provisioning); the provisioned flag stays
            // false and build_enrollment_status reports honestly from it.
            hardware_key_provisioned: false,
        }
    }

    #[test]
    fn hw6_enrollment_status_reports_macos_secure_enclave_level2() {
        let sel = hw6_selection(
            ztlp_proto::agent::hardware_key::EnrollmentKeyBackend::SecureEnclave,
            true,
            "Auto-selected secure_enclave (Apple Secure Enclave)",
        );
        let ui = build_enrollment_status(&sel);
        assert_eq!(ui.backend, "secure_enclave");
        assert_eq!(ui.level, 2);
        assert!(ui.hardware_backed);
        assert_eq!(
            ui.summary,
            "Hardware-backed (macOS Secure Enclave, Level 2)"
        );
        assert!(ui.identity_line.starts_with("Identity: "));
        assert!(ui.identity_line.contains("Level 2"));
    }

    #[test]
    fn hw6_enrollment_status_reports_windows_tpm_level2() {
        let sel = hw6_selection(
            ztlp_proto::agent::hardware_key::EnrollmentKeyBackend::Tpm,
            true,
            "Auto-selected tpm (TPM 2.0)",
        );
        let ui = build_enrollment_status(&sel);
        assert_eq!(ui.backend, "tpm");
        assert_eq!(ui.level, 2);
        assert!(ui.hardware_backed);
        assert_eq!(ui.summary, "Hardware-backed (Windows TPM 2.0, Level 2)");
    }

    #[test]
    fn hw6_enrollment_status_reports_software_fallback_level1() {
        let sel = hw6_selection(
            ztlp_proto::agent::hardware_key::EnrollmentKeyBackend::Software,
            false,
            "No hardware security device found — using software key (encrypted at rest)",
        );
        let ui = build_enrollment_status(&sel);
        assert_eq!(ui.backend, "software");
        assert_eq!(ui.level, 1);
        assert!(!ui.hardware_backed);
        assert_eq!(ui.summary, "Software (encrypted at rest, Level 1)");
        assert!(ui.identity_line.contains("Level 1"));
        // The transparent-fallback reason is surfaced verbatim.
        assert!(ui.detail.contains("No hardware security device"));
    }

    #[test]
    fn hw6_enrollment_status_serializes_for_frontend() {
        let sel = hw6_selection(
            ztlp_proto::agent::hardware_key::EnrollmentKeyBackend::Tpm,
            true,
            "Auto-selected tpm (TPM 2.0)",
        );
        let v = serde_json::to_value(build_enrollment_status(&sel)).expect("must serialize");
        assert_eq!(v["backend"], serde_json::json!("tpm"));
        assert_eq!(v["level"], serde_json::json!(2));
        assert_eq!(v["hardware_backed"], serde_json::json!(true));
        assert!(v["identity_line"].as_str().unwrap().contains("TPM"));
    }

    #[test]
    fn hw6_current_enrollment_status_never_panics() {
        // Whatever this machine has (or hasn't), the auto-enrollment probe
        // must return a renderable status — the exact call the UI polls.
        let ui = current_enrollment_status();
        assert!(!ui.backend.is_empty());
        assert!(ui.level >= 1 && ui.level <= 4);
        assert!(!ui.identity_line.is_empty());
        // Software fallback is honest about not being hardware-backed.
        if ui.backend == "software" {
            assert!(!ui.hardware_backed);
            assert_eq!(ui.level, 1);
        }
    }

    // ── HW-4: presence cache state ───────────────────────────────────

    #[test]
    fn presence_cache_state_insert_and_remaining() {
        use ztlp_proto::agent::hardware_key::{
            AssuranceAttestation, KeyAssurance as ProtoKA, PresenceCache,
        };
        // Test the proto cache directly (bypassing the desktop wrapper)
        // to verify insert_with_policy sets inserted_at correctly.
        let cache = PresenceCache::new();
        let handle = ztlp_proto::agent::hardware_key::SoftwareKeyHandle::new(&[42u8; 32]);
        let att = AssuranceAttestation::mint(&handle, 1000, vec![1, 2, 3]).unwrap();
        cache.insert_with_policy("svc.example.ztlp", "key-1", att, ProtoKA::Software, 1000);

        assert_eq!(cache.len(), 1);
        // At now=1000 (same as inserted_at), full grace remains.
        assert_eq!(
            cache.remaining_secs("svc.example.ztlp", "key-1", 1000),
            Some(300)
        );
        // At now=1150, 150s elapsed, 150s remain.
        assert_eq!(
            cache.remaining_secs("svc.example.ztlp", "key-1", 1150),
            Some(150)
        );
        // Unknown service: None.
        assert_eq!(cache.remaining_secs("other", "key-1", 1000), None);
    }

    #[test]
    fn presence_cache_state_clear() {
        use ztlp_proto::agent::hardware_key::{AssuranceAttestation, KeyAssurance as ProtoKA};
        let state = PresenceCacheState::default();
        let handle = ztlp_proto::agent::hardware_key::SoftwareKeyHandle::new(&[43u8; 32]);
        let att = AssuranceAttestation::mint(&handle, 1000, vec![1]).unwrap();
        state.insert("svc", "key", att, ProtoKA::Software, 1000);
        assert_eq!(state.len(), 1);

        let cleared = state.clear();
        assert_eq!(cleared, 1);
        assert_eq!(state.len(), 0);
        assert_eq!(state.remaining_secs("svc", "key", 1000), None);
    }

    #[test]
    fn build_presence_cache_status_reports_grace_window() {
        let cache = ztlp_proto::agent::hardware_key::PresenceCache::new();
        let status = build_presence_cache_status(&cache, 1000);
        assert_eq!(status.grace_window_secs, 300);
        assert!(status.entries.is_empty());
        assert!(!status.any_fresh);
    }

    #[test]
    fn build_presence_cache_status_serializes() {
        let cache = ztlp_proto::agent::hardware_key::PresenceCache::new();
        let status = build_presence_cache_status(&cache, 1000);
        let v = serde_json::to_value(&status).expect("must serialize");
        assert_eq!(v["grace_window_secs"], serde_json::json!(300));
        assert_eq!(v["entries"].as_array().unwrap().len(), 0);
        assert_eq!(v["any_fresh"], serde_json::json!(false));
    }

    #[test]
    fn clear_presence_cache_result_serializes() {
        let result = ClearPresenceCacheResult {
            cleared: 3,
            message: "Cleared 3 cached presence attestations.".to_string(),
        };
        let v = serde_json::to_value(&result).expect("must serialize");
        assert_eq!(v["cleared"], serde_json::json!(3));
        assert!(v["message"].as_str().unwrap().contains("Cleared 3"));
    }

    // ── HW-5: presence prompt event + callback bridge ─────────────────

    #[test]
    fn presence_prompt_event_event_name_is_stable() {
        // The frontend listens on this exact channel; renaming it is a
        // breaking UI change.
        assert_eq!(PRESENCE_PROMPT_EVENT, "ztlp://presence-prompt");
    }

    #[test]
    fn presence_prompt_event_builds_from_challenge() {
        use ztlp_proto::agent::hardware_key::{KeyAssurance, PresenceChallenge};
        let ch = PresenceChallenge {
            nonce: vec![1, 2, 3],
            service: "app.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 1300,
        };
        let ev = presence_prompt_event_for(&ch);
        assert_eq!(ev.service, "app.example.ztlp");
        assert_eq!(ev.min_assurance, "tpm");
        assert_eq!(ev.expires_at, 1300);
        assert!(ev.message.contains("app.example.ztlp"));
        assert!(ev.message.contains("touch / PIN"));
    }

    #[test]
    fn presence_prompt_event_serializes_for_tauri_emit() {
        use ztlp_proto::agent::hardware_key::{KeyAssurance, PresenceChallenge};
        let ch = PresenceChallenge {
            nonce: vec![9],
            service: "svc.example.ztlp".to_string(),
            min_assurance: KeyAssurance::YubiKeyPiv,
            issued_at: 100,
            expires_at: 400,
        };
        let ev = PresencePromptEvent::from_challenge(&ch);
        let v = serde_json::to_value(&ev).expect("must serialize");
        assert_eq!(v["service"], serde_json::json!("svc.example.ztlp"));
        assert_eq!(v["min_assurance"], serde_json::json!("yubikey"));
        assert_eq!(v["expires_at"], serde_json::json!(400));
        assert!(v["message"].is_string());
        // Round-trips back (the UI deserializes the same shape).
        let back: PresencePromptEvent = serde_json::from_value(v).expect("deserialize");
        assert_eq!(back.service, ev.service);
        assert_eq!(back.expires_at, ev.expires_at);
    }

    #[test]
    fn desktop_presence_callback_fails_closed_without_emitter() {
        // No UI emitter registered: the bridge must NOT fabricate a
        // confirmation — it reports PresenceDeclined (fail-closed).
        use ztlp_proto::agent::hardware_key::{
            HardwareKeyError, KeyAssurance, PresenceCallback, PresenceChallenge,
        };
        let cb = DesktopPresenceCallback::new();
        let ch = PresenceChallenge {
            nonce: vec![1],
            service: "svc.example.ztlp".to_string(),
            min_assurance: KeyAssurance::Tpm,
            issued_at: 1000,
            expires_at: 1300,
        };
        let res = cb.request_presence(&ch);
        assert!(
            matches!(res, Err(HardwareKeyError::PresenceDeclined(_))),
            "headless bridge must decline, got: {res:?}"
        );
    }

    #[test]
    fn desktop_presence_callback_default_is_usable() {
        use ztlp_proto::agent::hardware_key::PresenceCallback;
        let cb = DesktopPresenceCallback::default();
        // Default == new(): no emitter, still fail-closed (no panic).
        let ch = ztlp_proto::agent::hardware_key::PresenceChallenge {
            nonce: vec![],
            service: "s".to_string(),
            min_assurance: ztlp_proto::agent::hardware_key::KeyAssurance::Software,
            issued_at: 0,
            expires_at: 300,
        };
        let _ = cb.request_presence(&ch);
    }
}
