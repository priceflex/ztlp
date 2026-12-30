#![cfg(feature = "tokio-runtime")]

use ztlp_proto::agent::linux_helper::{
    authorize_fqsn_for_uid, render_resolved_dropin, validate_mint_fqsn, HelperMintRequest,
    SYSTEMD_RESOLVED_DROPIN_PATH,
};

#[test]
fn validate_mint_fqsn_accepts_valid_ztlp_names_and_rejects_wildcards_or_traversal() {
    assert!(validate_mint_fqsn("app.example.ztlp").is_ok());
    assert!(validate_mint_fqsn("db-01.corp.ztlp").is_ok());
    assert!(validate_mint_fqsn("*.example.ztlp").is_err());
    assert!(validate_mint_fqsn("../etc/passwd.ztlp").is_err());
    assert!(validate_mint_fqsn("app.example.com").is_err());
    assert!(validate_mint_fqsn("app.example.ztlp\r\nEvil: 1").is_err());
    assert!(validate_mint_fqsn("").is_err());
}

#[test]
fn authorize_fqsn_for_uid_enforces_root_owned_allowlist_and_fails_closed() {
    let dir = std::env::temp_dir().join(format!(
        "ztlp-lnx2-auth-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let uid_dir = dir.join("1000");
    std::fs::create_dir_all(&uid_dir).expect("mkdir");
    std::fs::write(
        uid_dir.join("allowed-fqsns"),
        "app.example.ztlp\n# comment\nadmin.example.ztlp\n",
    )
    .expect("write allowlist");

    assert!(authorize_fqsn_for_uid(&dir, 1000, "app.example.ztlp").is_ok());
    assert!(authorize_fqsn_for_uid(&dir, 1000, "admin.example.ztlp").is_ok());
    assert!(
        authorize_fqsn_for_uid(&dir, 1000, "other.example.ztlp").is_err(),
        "unlisted FQSN must be rejected fail-closed"
    );
    assert!(
        authorize_fqsn_for_uid(&dir, 1001, "app.example.ztlp").is_err(),
        "different UID without allowlist must be rejected fail-closed"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn systemd_resolved_dropin_targets_loopback_stub_and_ztlp_domain() {
    assert_eq!(
        SYSTEMD_RESOLVED_DROPIN_PATH,
        "/etc/systemd/resolved.conf.d/ztlp.conf"
    );
    let dropin = render_resolved_dropin("127.0.0.53:5353", &["example.ztlp", "ztlp"]);
    assert!(dropin.contains("[Resolve]"));
    assert!(dropin.contains("DNS=127.0.0.53:5353"));
    assert!(dropin.contains("Domains=~example.ztlp ~ztlp"));
    assert!(dropin.contains("DNSSEC=no"));

    let req = HelperMintRequest::parse("MINT app.example.ztlp").expect("parse MINT");
    assert_eq!(req.fqsn, "app.example.ztlp");
    assert!(HelperMintRequest::parse("MINT *.example.ztlp").is_err());
    assert!(HelperMintRequest::parse("BIND 127.100.0.1 443").is_err());
}
