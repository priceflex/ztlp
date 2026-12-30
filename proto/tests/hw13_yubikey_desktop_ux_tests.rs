#![cfg(feature = "tokio-runtime")]

use ztlp_proto::agent::yubikey_ux::{
    evaluate_yubikey_status, TouchPromptState, YubiKeyEnrollmentOption, YubiKeyHardwareState,
    YubiKeyUxBadge,
};

#[test]
fn yubikey_ux_surfaces_attested_status_unplugged_error_and_touch_prompt_transitions() {
    // 1. Plugged in + attested -> HardwareAttested badge + enrollable option
    let present = YubiKeyHardwareState {
        plugged_in: true,
        serial: Some("12345678".to_string()),
        firmware: Some("5.7.1".to_string()),
        attestation_verified: true,
        require_pin: false,
        backup_key_count: 1,
    };
    let view = evaluate_yubikey_status(&present);
    assert_eq!(view.badge, YubiKeyUxBadge::HardwareAttested);
    assert!(view.error_message.is_none());
    assert_eq!(
        view.enrollment_option,
        YubiKeyEnrollmentOption::ReadyToBindLevel4
    );

    // 2. Unplugged -> Unplugged badge + clear actionable error message
    let unplugged = YubiKeyHardwareState {
        plugged_in: false,
        serial: None,
        firmware: None,
        attestation_verified: true,
        require_pin: false,
        backup_key_count: 0,
    };
    let uview = evaluate_yubikey_status(&unplugged);
    assert_eq!(uview.badge, YubiKeyUxBadge::Unplugged);
    assert!(uview
        .error_message
        .as_deref()
        .unwrap_or("")
        .to_lowercase()
        .contains("yubikey"));
    assert!(uview.backup_recovery_warning.is_some());

    // 3. HTTP 428 Tap-your-YubiKey prompt state machine (waiting -> timeout / cancel / verified)
    let mut prompt = TouchPromptState::waiting_for_touch("app.example.ztlp", 30, false);
    assert!(prompt.is_waiting());
    assert!(prompt.instruction().contains("Tap"));
    prompt.mark_cancelled();
    assert_eq!(prompt, TouchPromptState::Cancelled);

    let mut prompt_pin = TouchPromptState::waiting_for_touch("app.example.ztlp", 30, true);
    assert!(prompt_pin.instruction().contains("PIN"));
    prompt_pin.mark_timed_out();
    assert_eq!(prompt_pin, TouchPromptState::TimedOut);
}
