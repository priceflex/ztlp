//! Level 4 Desktop & macOS YubiKey UX state machine and status view-model (HW-13, D-5).
//!
//! Covers:
//! - Detected YubiKey enrollment option (`ReadyToBindLevel4` / `InsertYubiKey`)
//! - Hardware-attested status indicator and clear unplugged error messaging
//! - Backup-key recovery reminder (preventing single-YubiKey lockout per HW-18)
//! - HTTP 428 "Tap your YubiKey" (or "Enter PIN and tap your YubiKey") prompt
//!   state transitions with timeout and user cancel handling.

use serde::{Deserialize, Serialize};

/// Observed hardware and enrollment state for a user's YubiKey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YubiKeyHardwareState {
    pub plugged_in: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<String>,
    pub attestation_verified: bool,
    /// Per D-5: Touch-only default (`false`), admin-toggleable PIN + Touch (`true`).
    #[serde(default)]
    pub require_pin: bool,
    /// Number of additional enrolled backup hardware keys (0 triggers recovery reminder).
    #[serde(default)]
    pub backup_key_count: usize,
}

/// Status badge rendered in the desktop status panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YubiKeyUxBadge {
    HardwareAttested,
    DeviceBoundOnly,
    Unplugged,
}

/// Enrollment action surfaced during desktop onboarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum YubiKeyEnrollmentOption {
    ReadyToBindLevel4,
    InsertYubiKey,
}

/// Desktop view-model returned by [`evaluate_yubikey_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YubiKeyStatusView {
    pub badge: YubiKeyUxBadge,
    pub enrollment_option: YubiKeyEnrollmentOption,
    pub status_label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_recovery_warning: Option<String>,
}

/// Map a [`YubiKeyHardwareState`]'s `require_pin` flag to Yubico PIV slot policy bytes
/// `(touch_policy, pin_policy)` per D-5: Touch-only (`0x02, 0x01`) by default,
/// PIN-once + Touch-always (`0x02, 0x02`) when admin enables `require_pin`.
pub fn piv_policy_for_state(state: &YubiKeyHardwareState) -> (u8, u8) {
    const PIV_TOUCH_ALWAYS: u8 = 0x02;
    const PIV_PIN_NEVER: u8 = 0x01;
    const PIV_PIN_ONCE: u8 = 0x02;
    let pin_policy = if state.require_pin {
        PIV_PIN_ONCE
    } else {
        PIV_PIN_NEVER
    };
    (PIV_TOUCH_ALWAYS, pin_policy)
}

/// Evaluate desktop YubiKey UX status, unplugged error copy, and backup-key reminder.
pub fn evaluate_yubikey_status(state: &YubiKeyHardwareState) -> YubiKeyStatusView {
    let backup_recovery_warning = if state.backup_key_count == 0 {
        Some(
            "No backup hardware key enrolled. Add a second YubiKey or confirm admin recovery before relying on Level 4 access.".to_string(),
        )
    } else {
        None
    };

    if !state.plugged_in {
        return YubiKeyStatusView {
            badge: YubiKeyUxBadge::Unplugged,
            enrollment_option: YubiKeyEnrollmentOption::InsertYubiKey,
            status_label: "YubiKey not connected".to_string(),
            serial: None,
            error_message: Some(
                "Insert your enrolled YubiKey to authenticate to Level 4 services.".to_string(),
            ),
            backup_recovery_warning,
        };
    }

    if state.attestation_verified {
        let label = match (&state.serial, &state.firmware) {
            (Some(s), Some(fw)) => format!("Level 4 Hardware-Attested (YubiKey #{s}, fw {fw})"),
            (Some(s), None) => format!("Level 4 Hardware-Attested (YubiKey #{s})"),
            _ => "Level 4 Hardware-Attested".to_string(),
        };
        YubiKeyStatusView {
            badge: YubiKeyUxBadge::HardwareAttested,
            enrollment_option: YubiKeyEnrollmentOption::ReadyToBindLevel4,
            status_label: label,
            serial: state.serial.clone(),
            error_message: None,
            backup_recovery_warning,
        }
    } else {
        YubiKeyStatusView {
            badge: YubiKeyUxBadge::DeviceBoundOnly,
            enrollment_option: YubiKeyEnrollmentOption::ReadyToBindLevel4,
            status_label: "YubiKey detected (attestation not yet verified)".to_string(),
            serial: state.serial.clone(),
            error_message: None,
            backup_recovery_warning,
        }
    }
}

/// Interactive state machine for an HTTP 428 presence challenge prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TouchPromptState {
    Idle,
    WaitingForTouch {
        service_fqsn: String,
        timeout_secs: u64,
        require_pin: bool,
    },
    Verified,
    TimedOut,
    Cancelled,
}

impl TouchPromptState {
    /// Start waiting for physical YubiKey touch (and optional PIN per D-5).
    pub fn waiting_for_touch(
        service_fqsn: impl Into<String>,
        timeout_secs: u64,
        require_pin: bool,
    ) -> Self {
        Self::WaitingForTouch {
            service_fqsn: service_fqsn.into(),
            timeout_secs: timeout_secs.clamp(5, 120),
            require_pin,
        }
    }

    pub fn is_waiting(&self) -> bool {
        matches!(self, Self::WaitingForTouch { .. })
    }

    pub fn mark_verified(&mut self) {
        *self = Self::Verified;
    }

    pub fn mark_timed_out(&mut self) {
        *self = Self::TimedOut;
    }

    pub fn mark_cancelled(&mut self) {
        *self = Self::Cancelled;
    }

    /// Clear user-facing instruction string for the desktop prompt modal.
    pub fn instruction(&self) -> String {
        match self {
            Self::Idle => "No hardware touch requested.".to_string(),
            Self::WaitingForTouch {
                service_fqsn,
                timeout_secs,
                require_pin,
            } => {
                if *require_pin {
                    format!(
                        "Enter your YubiKey PIN and tap your YubiKey to open {service_fqsn} ({timeout_secs}s remaining)."
                    )
                } else {
                    format!("Tap your YubiKey to open {service_fqsn} ({timeout_secs}s remaining).")
                }
            }
            Self::Verified => "YubiKey touch verified.".to_string(),
            Self::TimedOut => {
                "YubiKey touch timed out. Retry the request and tap your YubiKey.".to_string()
            }
            Self::Cancelled => "YubiKey authentication cancelled.".to_string(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn unattested_plugged_key_surfaces_device_bound_only_badge() {
        let state = YubiKeyHardwareState {
            plugged_in: true,
            serial: Some("99999999".to_string()),
            firmware: None,
            attestation_verified: false,
            require_pin: false,
            backup_key_count: 1,
        };
        let view = evaluate_yubikey_status(&state);
        assert_eq!(view.badge, YubiKeyUxBadge::DeviceBoundOnly);
        assert!(view.backup_recovery_warning.is_none());
    }

    #[test]
    fn touch_prompt_verified_transition() {
        let mut p = TouchPromptState::waiting_for_touch("portal.example.ztlp", 20, false);
        assert!(p.is_waiting());
        p.mark_verified();
        assert!(!p.is_waiting());
        assert_eq!(p, TouchPromptState::Verified);
    }
}
