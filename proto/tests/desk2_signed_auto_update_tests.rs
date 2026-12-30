#![cfg(feature = "tokio-runtime")]

use ed25519_dalek::{Signer, SigningKey};
use ztlp_proto::agent::auto_update::{
    compare_semver, evaluate_version_policy, parse_and_verify_manifest, UpdateManifest,
    UpdatePolicyStatus, VersionPolicy,
};

#[test]
fn semver_comparison_and_admin_minimum_version_policy() {
    assert!(compare_semver("0.45.0", "0.44.0").unwrap().is_gt());
    assert!(compare_semver("v0.44.2", "0.44.2").unwrap().is_eq());
    assert!(compare_semver("0.43.9", "0.44.0").unwrap().is_lt());
    assert!(compare_semver("not-a-version", "0.44.0").is_err());

    let policy = VersionPolicy {
        minimum_required: "0.44.0".to_string(),
        recommended: "0.45.0".to_string(),
    };

    assert_eq!(
        evaluate_version_policy("0.45.0", &policy).unwrap(),
        UpdatePolicyStatus::UpToDate
    );
    assert_eq!(
        evaluate_version_policy("0.44.1", &policy).unwrap(),
        UpdatePolicyStatus::UpdateRecommended
    );
    assert_eq!(
        evaluate_version_policy("0.43.5", &policy).unwrap(),
        UpdatePolicyStatus::UpdateRequired
    );
}

#[test]
fn signed_github_releases_manifest_verifies_and_rejects_tampering() {
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let verifying_key = signing_key.verifying_key().to_bytes();

    let payload = r#"{
        "version": "0.45.0",
        "notes": "Security and wake-from-sleep fixes",
        "pub_date": "2026-12-30T00:00:00Z",
        "platforms": {
            "darwin-aarch64": {
                "url": "https://github.com/example/ztlp/releases/download/v0.45.0/ZTLP-aarch64.app.tar.gz",
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "windows-x86_64": {
                "url": "https://github.com/example/ztlp/releases/download/v0.45.0/ZTLP-x64-setup.exe",
                "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            }
        }
    }"#;

    let sig = signing_key.sign(payload.as_bytes()).to_bytes();
    let manifest: UpdateManifest =
        parse_and_verify_manifest(payload.as_bytes(), &sig, &verifying_key)
            .expect("valid signed GitHub Releases manifest must verify");
    assert_eq!(manifest.version, "0.45.0");
    assert!(manifest.platforms.contains_key("darwin-aarch64"));
    assert!(manifest.platforms.contains_key("windows-x86_64"));

    // Tampered payload must fail closed
    let tampered = payload.replace("0.45.0", "0.45.1");
    assert!(parse_and_verify_manifest(tampered.as_bytes(), &sig, &verifying_key).is_err());

    // Wrong signing key must fail closed
    let wrong_key = SigningKey::from_bytes(&[0x99; 32])
        .verifying_key()
        .to_bytes();
    assert!(parse_and_verify_manifest(payload.as_bytes(), &sig, &wrong_key).is_err());
}
