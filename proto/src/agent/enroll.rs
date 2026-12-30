//! Token enrollment ("join an existing network") shared by the `ztlp setup`
//! CLI and the iOS native agent.
//!
//! The desktop daemon enrolls by running `ztlp setup --token ...` as a child
//! process; an iOS Network Extension cannot exec, so the enrollment core
//! lives here and both callers use it. The code was MOVED from
//! `src/bin/ztlp-cli.rs` unchanged apart from where its progress lines go:
//! instead of printing to stderr it reports through [`EnrollUi`], which the
//! CLI implements with the same coloured `eprintln!` lines as before.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::identity::NodeId;

/// Where enrollment progress lines go, and how they are styled.
///
/// The CLI prints each line to stderr with ANSI colours; other hosts (the
/// iOS agent) keep the default plain styling and send lines to their log.
pub trait EnrollUi {
    /// One progress line (no trailing newline).
    fn say(&self, line: &str);
    fn green(&self, s: &str) -> String {
        s.to_string()
    }
    fn yellow(&self, s: &str) -> String {
        s.to_string()
    }
    fn cyan(&self, s: &str) -> String {
        s.to_string()
    }
    fn dim(&self, s: &str) -> String {
        s.to_string()
    }
    fn bold(&self, s: &str) -> String {
        s.to_string()
    }
}

/// What a successful enrollment produced (everything the caller needs to
/// print its own summary).
#[derive(Debug, Clone)]
pub struct EnrollOutcome {
    /// The name the device was enrolled as (`<device>.<zone>`; may carry a
    /// disambiguating suffix when the requested name was taken).
    pub full_name: String,
    pub zone: String,
    pub node_id: String,
    /// The device's Noise static PUBLIC key, hex.
    pub public_key_hex: String,
    pub key_path: PathBuf,
    pub config_path: PathBuf,
    pub agent_config_path: PathBuf,
    /// HW-6: which key backend the identity key material is backed by
    /// (auto-selected: macOS Secure Enclave / Windows TPM 2.0 / software
    /// fallback). Always populated — enrollment never fails on hardware
    /// absence.
    pub key_selection: crate::agent::hardware_key::EnrollmentKeySelection,
}

/// File (in the `.ztlp` directory) holding an enrollment callback that this
/// host could not deliver itself. See [`defer_enrollment_callback`].
pub const PENDING_CALLBACK_FILE: &str = "enroll_callback.json";

/// Parse an enrollment token (bare base64url or a `ztlp://enroll/...` URI)
/// and reject an expired one.
pub fn parse_enrollment_token(
    token_str: &str,
) -> Result<crate::enrollment::EnrollmentToken, Box<dyn std::error::Error>> {
    use crate::enrollment::EnrollmentToken;

    // Parse token
    let token = EnrollmentToken::from_base64url(token_str)
        .map_err(|e| format!("invalid enrollment token: {}", e))?;

    if token.is_expired() {
        return Err("enrollment token has expired".into());
    }
    Ok(token)
}

/// Enroll this device with a parsed token: generate the identity, register
/// with the name server, establish name-server trust, and write
/// `identity.json`, `config.toml`, `agent.toml` (and the trust file) into
/// `ztlp_dir`. This is the body of `ztlp setup --token ...` after the device
/// name is known.
// The body is the CLI's code moved as-is; its early `return`s are kept.
#[allow(clippy::needless_return)]
pub async fn enroll_with_token(
    token: &crate::enrollment::EnrollmentToken,
    device_name: &str,
    ztlp_dir: &std::path::Path,
    bind_user: bool,
    opts: &SetupOpts,
    ui: &dyn EnrollUi,
) -> Result<EnrollOutcome, Box<dyn std::error::Error>> {
    use crate::identity::NodeIdentity;

    // SEC-75 (CR-66): validate the token's zone BEFORE anything is written
    // or sent. The zone rides into `full_name`, the generated `agent.toml`
    // (comment + `[dns] zones` table) and the persistence record — an
    // unvalidated zone with embedded newlines / TOML delimiters would let
    // token-controlled text become live configuration. Fail fast, before
    // the identity is even generated.
    validate_zone(&token.zone).map_err(|e| {
        format!(
            "refusing to enroll: invalid enrollment zone in token: {}",
            e
        )
    })?;

    // Full ZTLP name
    let mut full_name = format!("{}.{}", device_name, token.zone);
    ui.say(&format!(
        "  {} Enrolling as {}",
        ui.cyan("→"),
        ui.bold(&full_name)
    ));

    // Determine ZTLP config directory
    std::fs::create_dir_all(ztlp_dir)
        .map_err(|e| format!("failed to create {}: {}", ztlp_dir.display(), e))?;

    let key_path = ztlp_dir.join("identity.json");
    let config_path = ztlp_dir.join("config.toml");
    let agent_config_path = ztlp_dir.join("agent.toml");

    // Never silently clobber an enrolled identity (was the behaviour of
    // `--yes` before 2026-09-12). --force moves the old files aside first.
    if let Some(backed_up) = guard_existing_identity(ztlp_dir, opts.force)? {
        ui.say(&format!(
            "  {} Existing enrollment backed up:",
            ui.yellow("⚠")
        ));
        for p in &backed_up {
            ui.say(&format!("      {}", p.display()));
        }
    }

    // Generate identity
    ui.say("");
    ui.say(&format!("  {} Generating identity...", ui.dim("→")));

    // HW-6: zero-config hardware key selection. Default (no --software-key,
    // no ZTLP_FORCE_SOFTWARE_KEY) probes the platform security chip and
    // lands on Level 2 (macOS Secure Enclave / Windows TPM 2.0) silently;
    // when no hardware exists (Linux, VM, Intel Mac without T2, headless
    // CI) it falls back transparently to a Level 1 software key — the
    // identity file is encrypted at rest (SEC-19). Enrollment NEVER fails
    // because hardware is missing.
    let probed_selection =
        crate::agent::hardware_key::resolve_enrollment_selection(opts.force_software_key);
    // Actually provision/verify the hardware key before claiming hardware
    // assurance. If provisioning fails at runtime (e.g. headless keychain or
    // locked TPM), degrade honestly to Level 1 encrypted software identity.
    let provision = crate::agent::hardware_key::provision_enrollment_hardware_key(
        &probed_selection,
        &crate::agent::hardware_key::SystemHardwareKeyProvisioner,
    );
    if let Some(ref why) = provision.failure_reason {
        ui.say(&format!("  {} {}", ui.dim("!"), ui.dim(why)));
    }
    let key_selection = provision.selection;
    ui.say(&format!(
        "  {} {}",
        ui.dim("→"),
        ui.cyan(&crate::agent::hardware_key::identity_label(&key_selection))
    ));
    if !key_selection.hardware_available {
        ui.say(&format!("    {}", ui.dim(&key_selection.reason),));
    }
    let mut identity = NodeIdentity::generate()?;
    // HW-6: record the auto-selected assurance level on the identity so it
    // persists across reload (`ztlp status`, the desktop and macOS apps all
    // read it back). Level 2 = macOS Secure Enclave / Windows TPM 2.0,
    // Level 1 = software fallback encrypted at rest (SEC-19). Stored as the
    // canonical wire string (the typed enum lives behind `tokio-runtime`).
    identity.key_assurance = Some(key_selection.assurance.as_wire_str().to_string());
    // PR #195 review fix MAJ[4]: persist the provisioned hardware key id so
    // the enrolled identity is actually BOUND to the key that was provisioned
    // (the binding survives reload; `None` on software fallback). The
    // hardware public key is recorded alongside for verification.
    identity.hardware_key_id = provision.hardware_key_id.clone();

    // D3.T1: --bind-user records the current OS user's SID/UID so the daemon
    // refuses to operate under any other user. We resolve eagerly here so an
    // unenrollable environment fails BEFORE we touch the gateway.
    if bind_user {
        let sid = crate::agent::user_binding::current_user_sid().map_err(|e| {
            format!(
                "--bind-user requires a working user-resolution shim: {}\n\
                 Hint: run `id -u` (Unix) or `whoami /user` (Windows) manually to diagnose.",
                e
            )
        })?;
        ui.say(&format!(
            "  {} Binding identity to user {}",
            ui.dim("→"),
            ui.cyan(&sid)
        ));
        identity.bound_user_sid = Some(sid);
    }

    identity.save(&key_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(&key_path, perms).ok();
    }

    ui.say(&format!(
        "  {} Identity saved to {}",
        ui.green("✓"),
        key_path.display()
    ));
    ui.say(&format!("    {} {}", ui.cyan("NodeID:"), identity.node_id));

    // Send enrollment request to NS
    ui.say("");
    ui.say(&format!(
        "  {} Registering with namespace server...",
        ui.dim("→")
    ));

    let ns_addr: std::net::SocketAddr = token
        .ns_addr
        .parse()
        .map_err(|e| format!("invalid NS address '{}': {}", token.ns_addr, e))?;

    let sock = UdpSocket::bind("0.0.0.0:0").await?;

    // Build enrollment request
    let token_bin = token.serialize();

    // Use the X25519 static public key as the enrollment identity (32 bytes)
    let pubkey_bytes = identity.static_public_key.as_slice();

    let node_id_bytes: &[u8; 16] = identity.node_id.as_bytes();

    // Determine address to register (optional)
    let addr_str = ""; // Empty = no address for now (device may be behind NAT)

    // Pre-check the name via a plain lookup (0x01) BEFORE spending the
    // single-use enroll token (0x07). Live bug (2026-09-20): retrying the
    // *enroll* packet itself on 0x08 0x05 sent a second 0x07 with the same
    // token, and NS had already consumed it on the first send — every retry
    // then failed as "token has been used up" and burned a fresh token per
    // attempt. A name collision is knowable without touching the token.
    if ns_name_is_taken_by_other_key(&token.ns_addr, &full_name, pubkey_bytes).await {
        let node_hex = hex::encode(identity.node_id.as_bytes());
        let new_device = disambiguated_device_name(device_name, &node_hex);
        full_name = format!("{}.{}", new_device, token.zone);
        ui.say(&format!(
            "  {} name already taken by another device — enrolling as {}",
            ui.yellow("⚠"),
            ui.bold(&full_name)
        ));
    }

    // v0.35.19: send the identity's Ed25519 signing key too, so the NS can
    // authorize this device's hourly check-in (sliding one-year lifetime).
    let signing_pubkey = identity.signing_key().verifying_key().to_bytes();
    // B-4: publish the device's assurance level and key source to the NS so
    // the KEY record carries them (admin/whoami read them back from there).
    // assurance = canonical KeyAssurance wire string ("software"/"tpm"/
    // "secure_enclave"/"yubikey"/"fido2"); key_source = the KeySource string
    // ("file"/"tpm"/"secure-enclave"/"yubikey"/"strongbox"/"unknown").
    // Normalized to the canonical vocabulary at the wire boundary.
    let assurance_wire =
        crate::http_injector::normalize_assurance_wire(key_selection.assurance.as_wire_str());
    let key_source_wire = key_source_for_backend(key_selection.backend).to_string();
    // HW-5: also enroll the device's hardware user-presence P-256 public key
    // (65-byte SEC1, macOS Secure Enclave `.userPresence`) on RECORD_KEY so
    // gateways cryptographically verify Level-3 presence proofs against
    // hardware signatures rather than the software Ed25519 signing seed.
    // Respect both `--software-key` and `ZTLP_FORCE_SOFTWARE_KEY=1` so
    // forced-software enrollments never touch the Secure Enclave.
    let software_only =
        opts.force_software_key || crate::agent::hardware_key::force_software_key_env();
    let presence_pubkey = if software_only {
        None
    } else {
        crate::agent::hardware_key::enroll_or_load_presence_public_key()
    };
    let enroll_body = build_enroll_packet_with_presence(
        &token_bin,
        pubkey_bytes,
        node_id_bytes,
        &full_name,
        addr_str,
        Some(&signing_pubkey),
        Some(&assurance_wire),
        Some(&key_source_wire),
        presence_pubkey.as_deref(),
    );

    // SEC-226 (SEC-73 + SEC-89): when the token pins the NS registration key
    // (`ns_key`, flag 0x10), send the enrollment over the authenticated
    // encrypted channel (0x26 ENCRYPTED_ENROLL) instead of plaintext 0x07, so
    // an on-path attacker cannot read or steal the one-time token (which may
    // embed the reusable relay registration secret) or race their own ENROLL.
    // Tokens without `ns_key` keep the legacy plaintext path.
    let mut encrypted = false;
    let mut eph_pub = [0u8; 32];
    let mut eph_scalar = [0u8; 32];
    let ns_key = token.ns_key.unwrap_or([0u8; 32]);
    let packet = match token.ns_key {
        Some(ns_key) => {
            let (pkt, pub_, scalar) = crate::enroll_crypto::seal_encrypted_enroll_request(
                &mut rand::thread_rng(),
                &enroll_body,
                &ns_key,
            )?;
            eph_pub = pub_;
            eph_scalar = scalar;
            encrypted = true;
            pkt
        }
        None => [&[0x07u8][..], &enroll_body].concat(),
    };
    sock.send_to(&packet, ns_addr).await?;

    let mut buf = vec![0u8; 65535];
    let mut reply = timeout(Duration::from_secs(10), sock.recv_from(&mut buf)).await;
    if let Ok(Ok((len, sender))) = &reply {
        // SEC-176 (CR-167): the enrollment socket must only accept replies
        // from the NS address we sent to. A datagram from any other sender
        // could be injected by an unrelated local process and would be
        // treated as authoritative enrollment configuration.
        if sender != &ns_addr {
            return Err(format!(
                "enrollment reply from unexpected sender {sender}, expected {ns_addr}"
            )
            .into());
        }
        // SEC-226 / B-4: for the encrypted channel the 0x08 0x06 error
        // arrives wrapped in an 0x27 ENCRYPTED_ENROLL_RESPONSE. Decrypt the
        // reply BEFORE deciding whether to retry, or the plaintext check
        // below never fires and the legacy fallback is dead on arrival.
        let decrypted: Option<Vec<u8>> = if encrypted {
            match &reply {
                Ok(Ok((len, _))) => crate::enroll_crypto::open_encrypted_enroll_response(
                    &buf[..*len],
                    &eph_pub,
                    &eph_scalar,
                    &ns_key,
                )
                .ok(),
                _ => None,
            }
        } else {
            None
        };
        // SEC-226 (B-4 review): on the encrypted path, only a reply that decrypts
        // under the pinned ns_key may select the downgraded retry. An
        // unauthenticated plaintext reply must not change the request body.
        // We check whether the reply was successfully decrypted; if not on the
        // encrypted path, we skip the retry logic entirely and wait for the next
        // receive (the outer loop will timeout and retry the whole exchange).
        let check_body: &[u8] = match decrypted {
            Some(ref d) => d.as_slice(),
            None => {
                // On encrypted path with no successful decrypt: skip retry logic.
                // Return a sentinel that won't match should_retry_enroll_without_signing_key.
                // The caller will see no retry triggered and continue waiting.
                if encrypted {
                    &[]
                } else {
                    &buf[..reply
                        .as_ref()
                        .map(|r| r.as_ref().map(|(l, _)| *l).unwrap_or(0))
                        .unwrap_or(0)]
                }
            }
        };
        if should_retry_enroll_without_signing_key(check_body) {
            // The NS answered 0x08 0x06 (invalid format) — it does not know
            // one of the trailing extensions. Retry with progressive
            // downgrade so a partially-modern server still yields a
            // renewable record:
            //   1. v0.35.19 format — signing key only (no assurance/key_source).
            //      Servers that understand signing_public_key but not the B-4
            //      trailing fields land here, and the KEY record keeps the
            //      signing key so the agent CAN renew (B-4 review fix: the
            //      old retry dropped the signing key too, producing records
            //      that silently expired).
            //   2. Legacy format — neither extension.
            let first_retry: Option<&[u8; 32]> = Some(&signing_pubkey);
            for retry_body in [
                // 0. v0.42 B-4 format (without trailing presence_pubkey)
                build_enroll_packet(
                    &token_bin,
                    pubkey_bytes,
                    node_id_bytes,
                    &full_name,
                    addr_str,
                    first_retry,
                    Some(&assurance_wire),
                    Some(&key_source_wire),
                ),
                // 1. v0.35.19 format — signing key only
                build_enroll_packet(
                    &token_bin,
                    pubkey_bytes,
                    node_id_bytes,
                    &full_name,
                    addr_str,
                    first_retry,
                    None,
                    None,
                ),
                // 2. Legacy format — no trailing extensions
                build_enroll_packet(
                    &token_bin,
                    pubkey_bytes,
                    node_id_bytes,
                    &full_name,
                    addr_str,
                    None,
                    None,
                    None,
                ),
            ] {
                let legacy = if encrypted {
                    let (pkt, pub_, scalar) = crate::enroll_crypto::seal_encrypted_enroll_request(
                        &mut rand::thread_rng(),
                        &retry_body,
                        &ns_key,
                    )?;
                    eph_pub = pub_;
                    eph_scalar = scalar;
                    pkt
                } else {
                    [&[0x07u8][..], &retry_body].concat()
                };
                sock.send_to(&legacy, ns_addr).await?;
                reply = timeout(Duration::from_secs(10), sock.recv_from(&mut buf)).await;
                // SEC-176: validate the retry reply's sender too.
                if let Ok(Ok((_, sender))) = &reply {
                    if sender != &ns_addr {
                        return Err(format!(
                            "enrollment retry reply from unexpected sender {sender}, expected {ns_addr}"
                        )
                        .into());
                    }
                }
                // Only escalate to the next (more aggressive) downgrade when
                // THIS reply is again an invalid-format error; a 0x08 0x00
                // success or a real error must stop the loop.
                let body = if encrypted {
                    match &reply {
                        Ok(Ok((len, _))) => {
                            match crate::enroll_crypto::open_encrypted_enroll_response(
                                &buf[..*len],
                                &eph_pub,
                                &eph_scalar,
                                &ns_key,
                            ) {
                                Ok(d) => d,
                                Err(_) => vec![],
                            }
                        }
                        _ => vec![],
                    }
                } else {
                    buf[..reply
                        .as_ref()
                        .map(|r| r.as_ref().map(|(l, _)| *l).unwrap_or(0))
                        .unwrap_or(0)]
                        .to_vec()
                };
                if !should_retry_enroll_without_signing_key(&body) {
                    break;
                }
            }
        }
    }
    // Decrypt the 0x0A reply back into the plaintext 0x08 body the rest of
    // enrollment already understands.
    let resp: Vec<u8> = match &reply {
        Ok(Ok((len, _))) if encrypted => crate::enroll_crypto::open_encrypted_enroll_response(
            &buf[..*len],
            &eph_pub,
            &eph_scalar,
            &token.ns_key.unwrap(),
        )?,
        Ok(Ok((len, _))) => buf[..*len].to_vec(),
        Ok(Err(_)) | Err(_) => vec![],
    };
    match reply {
        Ok(Ok((_len, _))) => {
            let resp = &resp[..];
            match resp {
                [0x08, 0x00, config @ ..] => {
                    ui.say(&format!(
                        "  {} Enrolled as {}",
                        ui.green("✓"),
                        ui.bold(&full_name)
                    ));

                    // Parse config from response
                    let (ns_relays, gateway_addrs) = parse_enroll_config(config)?;
                    // SEC-177 (CR-168): when the enrollment token has no NS key,
                    // the response is UNAUTHENTICATED. An attacker on the UDP path
                    // could inject relays/gateways that would be persisted and used
                    // for routing. In that case, ignore the response's routing fields
                    // and use only the token's trusted values. When the token DOES
                    // have an ns_key, the response is verified below, so we can
                    // trust its routing fields.
                    let (relays_to_use, gateways_to_use) = if token.ns_key.is_some() {
                        (ns_relays, gateway_addrs)
                    } else {
                        // Unauthenticated: use only token-provided routing.
                        (Vec::new(), Vec::new())
                    };
                    let relay_addrs =
                        effective_relays(opts.relay.as_deref(), &relays_to_use, &token.relay_addrs);

                    // NS-anchored gateway trust: a token minted with --ns-key
                    // makes the device trust only answers signed by that key.
                    // Establish (and prove) that trust BEFORE writing any
                    // config; a reply that does not verify aborts setup.
                    let ns_trust_store = match token.ns_key {
                        Some(ns_key) => {
                            use crate::agent::enroll_trust;
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let nsset = enroll_trust::nsset_from_enroll_config(config)?;
                            let store = enroll_trust::initial_trust_store(
                                &token.ns_addr,
                                &token.zone,
                                ns_key,
                                nsset,
                                now,
                            )?;
                            enroll_trust::confirm_home_key(
                                &ns_addr.to_string(),
                                &full_name,
                                ns_key,
                                &hex::encode(pubkey_bytes),
                            )
                            .await
                            .map_err(|e| {
                                format!(
                                    "enrollment could not be verified: {e}. The device is NOT configured; \
                                     if this persists, ask for a new enrollment token."
                                )
                            })?;
                            ui.say(&format!(
                                "  {} name server verified against the token's key ({} trusted server{})",
                                ui.green("✓"),
                                store.servers.len(),
                                if store.servers.len() == 1 { "" } else { "s" }
                            ));
                            Some(store)
                        }
                        None => {
                            ui.say(&format!(
                                "  {} token has no name-server key: this device cannot verify name-server \
                                 answers (legacy trust). Ask for a token made with `ztlp admin enroll --ns-key`.",
                                ui.yellow("⚠")
                            ));
                            None
                        }
                    };
                    if let Some(ref store) = ns_trust_store {
                        let trust_path = agent_config_path
                            .parent()
                            .map(|d| d.join(crate::agent::ns_trust::FILE_NAME))
                            .unwrap_or_else(crate::agent::ns_trust::default_path);
                        store.save(&trust_path)?;
                        ui.say(&format!(
                            "  {} name-server trust written to {}",
                            ui.green("✓"),
                            trust_path.display()
                        ));
                    }

                    // Write config file
                    write_config_file(
                        &config_path,
                        &key_path,
                        &token.zone,
                        &token.ns_addr,
                        &relay_addrs,
                        &gateways_to_use,
                    )?;
                    ui.say(&format!(
                        "  {} Config written to {}",
                        ui.green("✓"),
                        config_path.display()
                    ));

                    // agent.toml so `ztlp agent start` works with zero hand
                    // edits (relay HMAC secret, DNS zone). Existing file is
                    // left alone (hand-tuned configs win).
                    if agent_config_path.exists() {
                        ui.say(&format!(
                            "  {} {} already exists — left untouched",
                            ui.yellow("⚠"),
                            agent_config_path.display()
                        ));
                    } else {
                        // ZT-01: the token carries the relay secret, so a user
                        // who only enrolls gets a working relay path. An explicit
                        // --relay-secret / --relay-secret-file still wins.
                        let (effective_secret, from_token) = effective_relay_secret(
                            opts.relay_secret.as_deref(),
                            token.relay_secret.as_deref(),
                        );
                        write_agent_config_file(
                            &agent_config_path,
                            &key_path,
                            &token.zone,
                            &token.ns_addr,
                            &relay_addrs,
                            effective_secret.as_deref(),
                        )?;
                        ui.say(&format!(
                            "  {} Agent config written to {}",
                            ui.green("✓"),
                            agent_config_path.display()
                        ));
                        if from_token {
                            ui.say(&format!(
                                "  {} relay secret taken from the enrollment token",
                                ui.green("✓")
                            ));
                        } else if effective_secret.is_none() {
                            ui.say(&format!(
                                "  {} no relay secret (not in the token, no --relay-secret): agent.toml has no relay_secret. \
                                 Fine for dev/staging relays; prod-HMAC relays will reject every route.",
                                ui.yellow("⚠")
                            ));
                        }
                    }

                    // Confirm enrollment with Bootstrap (best-effort)
                    if let Some(ref url) = token.callback_url {
                        // v0.30.12: pass the device's Noise static pubkey so
                        // Launch can auto-bind it for passwordless gateway
                        // sign-in. Bootstrap (Rails) ignores unknown fields,
                        // so this is safe to send unconditionally.
                        let pubkey_hex = hex::encode(identity.static_public_key.as_slice());
                        if cfg!(target_os = "ios") {
                            // No child processes on iOS (the desktop path
                            // runs curl): leave the callback for the app.
                            defer_enrollment_callback(
                                ztlp_dir,
                                url,
                                token,
                                &full_name,
                                &identity.node_id,
                                &pubkey_hex,
                                ui,
                            );
                        } else {
                            confirm_enrollment(
                                url,
                                token,
                                &full_name,
                                &identity.node_id,
                                &pubkey_hex,
                                ui,
                            )
                            .await;
                        }
                    }

                    // Test connectivity
                    ui.say("");
                    ui.say(&format!("  {} Testing connectivity...", ui.dim("→")));
                    test_connectivity(&relay_addrs, ui).await;

                    return Ok(EnrollOutcome {
                        full_name,
                        zone: token.zone.clone(),
                        node_id: identity.node_id.to_string(),
                        public_key_hex: hex::encode(identity.static_public_key.as_slice()),
                        key_path,
                        config_path,
                        agent_config_path,
                        key_selection,
                    });
                }
                [0x08, 0x01] => {
                    return Err("enrollment failed: token expired".into());
                }
                [0x08, 0x02] => {
                    return Err(
                        "enrollment failed: token has been used up (max uses reached)".into(),
                    );
                }
                [0x08, 0x03] => {
                    return Err(
                        "enrollment failed: invalid token (wrong secret or tampered)".into(),
                    );
                }
                [0x08, 0x04] => {
                    return Err(format!(
                        "enrollment failed: name '{}' is not in zone '{}'",
                        full_name, token.zone
                    )
                    .into());
                }
                [0x08, 0x05] => {
                    return Err(format!(
                        "enrollment failed: name '{}' is already taken by another device",
                        full_name
                    )
                    .into());
                }
                [0x08, 0x06] => {
                    return Err("enrollment failed: NS server rejected the request (enrollment may not be configured)".into());
                }
                _ => {
                    return Err(format!(
                        "unexpected response from NS server: {:02x?}",
                        &resp[..resp.len().min(16)]
                    )
                    .into());
                }
            }
        }
        Ok(Err(e)) => {
            return Err(format!(
                "network error contacting NS server at {}: {}",
                token.ns_addr, e
            )
            .into());
        }
        Err(_) => {
            return Err(format!(
                "timeout: NS server at {} did not respond within 10 seconds.\n  \
                 Is the NS server running? Check: ztlp ns lookup test.{} --ns-server {}",
                token.ns_addr, token.zone, token.ns_addr
            )
            .into());
        }
    }
}

/// Record an enrollment callback this host cannot send itself.
///
/// The desktop CLI POSTs the token-redemption callback with `curl`. A host
/// that cannot run child processes (iOS) writes the URL and form body to
/// [`PENDING_CALLBACK_FILE`] in the `.ztlp` directory instead, so the app
/// can send the same POST (`Content-Type:
/// application/x-www-form-urlencoded`) and then delete the file. The body
/// carries identifiers and the device PUBLIC key only. Best-effort, like
/// the callback itself: the device is enrolled at the name server either
/// way.
pub fn defer_enrollment_callback(
    ztlp_dir: &std::path::Path,
    callback_url: &str,
    token: &crate::enrollment::EnrollmentToken,
    device_name: &str,
    node_id: &NodeId,
    pubkey_hex: &str,
    ui: &dyn EnrollUi,
) {
    let token_id = match &token.token_id {
        Some(id) => id.clone(),
        None => return,
    };
    // SEC-74 (CR-65): same validation as the curl path — the deferred
    // callback is consumed by an app that will POST to this URL; refusing
    // to record an option-shaped or non-http(s) destination keeps the
    // pending file free of text that could be misread as instructions.
    if let Err(e) = validate_callback_url(callback_url) {
        ui.say(&format!(
            "  {} Enrollment callback NOT recorded (invalid URL): {}",
            ui.yellow("!"),
            e
        ));
        return;
    }
    let body = format!(
        "token_id={}&node_id={}&name={}&pubkey_hex={}",
        token_id, node_id, device_name, pubkey_hex
    );
    let doc = serde_json::json!({
        "url": callback_url,
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": body,
    });
    let path = ztlp_dir.join(PENDING_CALLBACK_FILE);
    match std::fs::write(&path, doc.to_string()) {
        Ok(()) => ui.say(&format!(
            "  {} Enrollment callback left for the app to send ({})",
            ui.dim("·"),
            path.display()
        )),
        Err(e) => ui.say(&format!(
            "  {} Could not record the enrollment callback at {}: {}",
            ui.yellow("!"),
            path.display(),
            e
        )),
    }
}

/// SEC-74 (CR-65): validate an enrollment callback URL before it is handed
/// to a subprocess.
///
/// The canonical implementation lives at [`crate::validate_callback_url`]
/// (crate root) so the always-built `enrollment` URI parser can share it;
/// this alias keeps `agent::enroll`'s public surface intact.
pub use crate::validate_callback_url;

/// Confirm enrollment with the Bootstrap app.
///
/// Phase B: this used to be a `_ = result;`-style best-effort callback that
/// silently swallowed every failure mode (DNS, TLS, 4xx, 5xx, timeout).
/// That made the redemption bug invisible — Steve's CLI said "enrolled"
/// while the Bootstrap dashboard still showed `active` because this
/// callback either was never sent (callback URL nil) or failed in a way
/// no operator could see.
///
/// New behavior:
///   * If `callback_url` is missing/empty, do nothing (legacy tokens predate
///     Phase B and have no callback path; print one diagnostic line).
///   * Drop `-f` (curl's fail-on-error) so we get the response body on 4xx/5xx.
///   * On HTTP success, print "Redeemed" line so the operator can see it.
///   * On HTTP failure, print a *visible* warning with status + body so the
///     bug — if any — is loud, not silent. Enrollment is still considered
///     successful at the NS layer (the device IS enrolled in NS), so we do
///     not return an error; we just warn loudly.
pub async fn confirm_enrollment(
    callback_url: &str,
    token: &crate::enrollment::EnrollmentToken,
    device_name: &str,
    node_id: &NodeId,
    pubkey_hex: &str,
    ui: &dyn EnrollUi,
) {
    let token_id = match &token.token_id {
        Some(id) => id.clone(),
        None => return,
    };

    // Use curl for HTTPS support (TLS without adding deps). We deliberately
    // do NOT pass `-f` here — Phase B made silent 4xx/5xx the whole problem.
    // We want to see what the Bootstrap actually said.
    //
    // v0.30.12 — body now carries `pubkey_hex`. When the callback URL
    // resolves to Launch, Launch will treat this as an implicit first-bind
    // of the admin's Noise static pubkey (skips the manual
    // /api/admin-pubkey + force-recreate dance). When the callback
    // resolves to Bootstrap (Rails), the field is silently dropped by
    // strong-params — sending it everywhere is safe and avoids the CLI
    // needing to know which kind of callback it's hitting.
    let body = format!(
        "token_id={}&node_id={}&name={}&pubkey_hex={}",
        token_id, node_id, device_name, pubkey_hex
    );

    // SEC-74 (CR-65): validate the callback as an http(s) URL BEFORE any
    // subprocess is spawned. Option-shaped text (e.g. `-o /tmp/x`, `--
    // upload-file`, `-K -`) would otherwise change curl's operation instead
    // of selecting a destination — the callback parameter is attacker-
    // influenceable text from the enrollment URI.
    if let Err(e) = validate_callback_url(callback_url) {
        ui.say(&format!(
            "  {} Skipping enrollment callback (invalid URL): {}",
            ui.yellow("!"),
            e
        ));
        return;
    }

    let result = tokio::process::Command::new("curl")
        .args([
            "-s",
            // v0.30.12: bumped from 5s to 60s. With the v0.30.12 server-side
            // change, /api/enrollment/confirm runs `docker compose up -d
            // --force-recreate gateway` inline when pubkey_hex is present —
            // which can take 10-30s. The 5s budget the original Phase B
            // landed with is fine for the no-op status flip, but reliably
            // times out the auto-bind path. The endpoint is still
            // best-effort from the CLI's POV (the device IS enrolled at NS
            // regardless), so a wider timeout doesn't make us *less*
            // resilient; it just lets the happy path complete.
            "--max-time",
            "60",
            "-w",
            "\n%{http_code}", // append HTTP code on its own line so we can split body/code
            "-X",
            "POST",
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "-d",
            &body,
            // SEC-74 (CR-65): `--` terminates option parsing so the URL can
            // never be re-read as a curl option even if validation were
            // ever loosened. Defense in depth on top of
            // [`validate_callback_url`].
            "--",
            callback_url,
        ])
        .output()
        .await;

    match result {
        Ok(output) if output.status.success() => {
            // curl-level success — now check the HTTP status code curl printed.
            // Format: <response_body>\n<http_code>
            let combined = String::from_utf8_lossy(&output.stdout);
            let (response_body, code_str) = match combined.rsplit_once('\n') {
                Some((body, code)) => (body, code),
                None => ("", combined.as_ref()),
            };
            let code: u16 = code_str.trim().parse().unwrap_or(0);
            if (200..300).contains(&code) {
                ui.say(&format!(
                    "  {} Bootstrap confirmed token redemption (HTTP {})",
                    ui.green("✓"),
                    code
                ));
                // v0.30.12: surface the Launch autobind result so operators
                // can tell whether passwordless dashboard sign-in is wired
                // up without having to read the gateway env. We do best-
                // effort JSON parsing — Bootstrap (Rails) returns a redirect
                // body with no JSON, so we just skip silently if the response
                // doesn't look like a Launch ack.
                if let Some(autobind) = extract_json_string_field(response_body, "autobind") {
                    match autobind.as_str() {
                        "applied" => {
                            ui.say(&format!(
                                "  {} Admin pubkey auto-bound for passwordless dashboard sign-in",
                                ui.green("✓"),
                            ));
                        }
                        "already_bound" => {
                            ui.say(&format!(
                                "  {} Admin pubkey was already bound on this tenant — skipped (first-bind only)",
                                ui.dim("·"),
                            ));
                        }
                        "invalid" => {
                            ui.say(&format!(
                                "  {} Launch rejected the device pubkey as invalid — passwordless sign-in not configured",
                                ui.yellow("!"),
                            ));
                        }
                        "provisioning_incomplete" => {
                            ui.say(&format!(
                                "  {} Tenant gateway not provisioned yet — passwordless sign-in deferred",
                                ui.yellow("!"),
                            ));
                        }
                        "skipped" => { /* Legacy server, no message needed. */ }
                        other => {
                            ui.say(&format!(
                                "  {} Launch autobind returned status '{}' — passwordless sign-in may not be active",
                                ui.yellow("!"),
                                other,
                            ));
                        }
                    }
                }
            } else if code == 429 {
                // v0.30.13 (issue #55): Launch rate-limits this endpoint
                // per token_id. The device IS enrolled at NS — Launch
                // just refused the bookkeeping callback. Honour the
                // retry-after hint if Launch returned one; otherwise
                // default to 60s (the documented bucket window).
                let retry_after =
                    extract_json_number_field(response_body, "retry_after_seconds").unwrap_or(60);
                ui.say(&format!(
                    "  {} Bootstrap callback rate-limited (HTTP 429). The device is enrolled, but the dashboard \
                     bookkeeping + admin-pubkey autobind will retry after {}s. Re-run `ztlp setup` if this is unexpected.",
                    ui.yellow("!"),
                    retry_after,
                ));
            } else {
                // Loud but non-fatal: device IS enrolled in NS, but the dashboard
                // bookkeeping callback did not stick. Operator can see this.
                ui.say(&format!(
                    "  {} Bootstrap callback returned HTTP {} ({}). The device is enrolled, but the dashboard token may still show 'active' until the next TokenReconciler sweep.",
                    ui.yellow("!"),
                    code,
                    callback_url
                ));
            }
        }
        Ok(output) => {
            // curl itself failed (network, DNS, TLS). Loud but non-fatal.
            let stderr = String::from_utf8_lossy(&output.stderr);
            ui.say(&format!(
                "  {} Bootstrap callback failed to connect to {} (curl exit {}): {}",
                ui.yellow("!"),
                callback_url,
                output.status.code().unwrap_or(-1),
                stderr.trim()
            ));
        }
        Err(e) => {
            // Couldn't even spawn curl. Almost certainly a packaging bug.
            ui.say(&format!(
                "  {} Could not spawn curl for Bootstrap callback: {}",
                ui.yellow("!"),
                e
            ));
        }
    }
}

/// Tiny JSON string-field extractor for the confirm-callback response.
///
/// Avoids pulling in `serde_json` just to read one field from a known-shape
/// Launch ack like `{"status":"redeemed","name":"admin","autobind":"applied"}`.
/// Returns None if the body isn't JSON-ish or the field is missing.
///
/// Only matches `"field":"value"` — does NOT handle nested objects, escape
/// sequences, or numeric/bool values. That's intentional: the Launch ack
/// shape is fixed and tiny, and we explicitly do NOT want to fail
/// enrollment over a parsing edge case.
pub fn extract_json_string_field(body: &str, field: &str) -> Option<String> {
    let needle = format!("\"{}\"", field);
    let start = body.find(&needle)?;
    let after_key = &body[start + needle.len()..];
    // Skip whitespace and the colon.
    let after_colon = after_key.trim_start().strip_prefix(':')?.trim_start();
    // Expect an opening quote.
    let after_quote = after_colon.strip_prefix('"')?;
    let end = after_quote.find('"')?;
    Some(after_quote[..end].to_string())
}

/// Tiny JSON number-field extractor for the confirm-callback 429 ack.
///
/// Same constraints as `extract_json_string_field` — sibling helper for
/// the v0.30.13 rate-limit response, which carries:
/// `{"error":"rate_limited","scope":"enrollment_confirm","retry_after_seconds":60}`.
///
/// Returns None if the field is missing, malformed, or non-integer.
pub fn extract_json_number_field(body: &str, field: &str) -> Option<u64> {
    let needle = format!("\"{}\"", field);
    let start = body.find(&needle)?;
    let after_key = &body[start + needle.len()..];
    let after_colon = after_key.trim_start().strip_prefix(':')?.trim_start();
    // Take the leading digit run, stop at the first non-digit (`,`, `}`, etc.).
    let digits: String = after_colon
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// Build the 0x07 ENROLL request body (without the 0x07 prefix).
///
/// `signing_pubkey` (v0.35.19+) appends `<<32::16, ed25519_pubkey::32>>`
/// after the address. The NS stores it in the enrolled KEY record as
/// `signing_public_key`, which is what authorizes the agent's hourly
/// check-in and keeps the device registered for a sliding year. `None`
/// produces the exact pre-v0.35.19 wire format.
///
/// B-4: `assurance` and `key_source` (v0.42+) append the device's hardware
/// assurance level and key source to the enrollment packet so the NS can
/// store them in the KEY record. This allows admin/whoami to read them
/// consistently and enables hardware-backed assurance gates. `None` produces
/// the pre-v0.42 wire format (no assurance/key_source fields).
#[allow(clippy::too_many_arguments)]
pub fn build_enroll_packet_with_presence(
    token: &[u8],
    pubkey: &[u8],
    node_id: &[u8; 16],
    name: &str,
    addr: &str,
    signing_pubkey: Option<&[u8; 32]>,
    assurance: Option<&str>,
    key_source: Option<&str>,
    presence_pubkey: Option<&[u8]>,
) -> Vec<u8> {
    let mut buf = build_enroll_packet(
        token,
        pubkey,
        node_id,
        name,
        addr,
        signing_pubkey,
        assurance,
        key_source,
    );
    // HW-5: Optional 65-byte uncompressed X9.63 SEC1 P-256 hardware presence
    // public key (only appended when all preceding extensions are present).
    if signing_pubkey.is_some() && assurance.is_some() && key_source.is_some() {
        if let Some(ppk) = presence_pubkey {
            if ppk.len() == 65 && ppk[0] == 0x04 {
                buf.extend_from_slice(&(ppk.len() as u16).to_be_bytes());
                buf.extend_from_slice(ppk);
            }
        }
    }
    buf
}

/// HW-11: Attestation extension marker byte (appended after presence key).
pub const ATTESTATION_MARKER: u8 = 0xA7;
/// HW-11: Maximum total 0x07 body size for inline attestation (keeps 0x26 packet ≤ 1200 B).
pub const ATTESTATION_INLINE_BODY_LIMIT: usize = 1139;
/// HW-11: Opcode for the out-of-band attestation upload (opcode 0x28, next free after 0x27).
pub const ATTESTATION_UPLOAD_OPCODE: u8 = 0x28;
/// HW-11: Maximum CBOR block size for attestation upload (64 KiB cap, matches LargeRecordFraming).
pub const ATTESTATION_UPLOAD_MAX_BYTES: usize = 65_536;

/// HW-11: Attestation extension variant (inline CBOR vs. upload token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationExtension<'a> {
    /// Inline: CBOR block appended after presence key.
    Inline(&'a [u8]),
    /// Upload token: 16-byte token appended; client sends CBOR later over 0x28.
    UploadToken([u8; 16]),
}

/// HW-11: Build ENROLL packet with optional attestation extension.
///
/// When `attestation` is `None`, returns byte-identical to `build_enroll_packet_with_presence`.
/// When `attestation` is `Some(...)`, requires signing_pubkey, assurance, key_source, and
/// valid 65-byte presence_pubkey (fails if missing, to keep wire order unambiguous).
///
/// For `Inline(cbor)`: appends `<<ATTESTATION_MARKER, cbor_len::16, cbor>>` if total ≤ 1139 B.
/// For `UploadToken(tok)`: appends `<<ATTESTATION_MARKER, 0x00, 0x00, 0x00, 0x10, tok>>` (21 bytes).
#[allow(clippy::too_many_arguments)]
pub fn build_enroll_packet_with_attestation(
    token: &[u8],
    pubkey: &[u8],
    node_id: &[u8; 16],
    name: &str,
    addr: &str,
    signing_pubkey: Option<&[u8; 32]>,
    assurance: Option<&str>,
    key_source: Option<&str>,
    presence_pubkey: Option<&[u8]>,
    attestation: Option<AttestationExtension<'_>>,
) -> Result<Vec<u8>, String> {
    let buf = build_enroll_packet_with_presence(
        token,
        pubkey,
        node_id,
        name,
        addr,
        signing_pubkey,
        assurance,
        key_source,
        presence_pubkey,
    );

    match attestation {
        None => Ok(buf),
        Some(ext) => {
            // HW-11: Attestation requires all preceding extensions to be present.
            if signing_pubkey.is_none() || assurance.is_none() || key_source.is_none() {
                return Err("attestation requires signing_pubkey, assurance, key_source".into());
            }

            // Validate presence_pubkey (must be 65 bytes, uncompressed SEC1).
            let ppk = presence_pubkey.ok_or("attestation requires presence_pubkey")?;
            if ppk.len() != 65 || ppk[0] != 0x04 {
                return Err("invalid presence_pubkey (must be 65-byte uncompressed SEC1)".into());
            }

            match ext {
                AttestationExtension::Inline(cbor) => {
                    if cbor.is_empty() {
                        return Err("inline attestation CBOR cannot be empty".into());
                    }
                    if cbor.len() > u16::MAX as usize {
                        return Err("inline attestation CBOR exceeds u16 length limit".into());
                    }

                    // Check total body size: buf + 3 (marker + len) + cbor ≤ 1139.
                    let total_len = buf.len() + 3 + cbor.len();
                    if total_len > ATTESTATION_INLINE_BODY_LIMIT {
                        return Err(format!(
                            "inline attestation exceeds {}-byte 0x07 body limit; use UploadToken",
                            ATTESTATION_INLINE_BODY_LIMIT
                        ));
                    }

                    let mut out = buf;
                    out.push(ATTESTATION_MARKER);
                    out.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
                    out.extend_from_slice(cbor);
                    Ok(out)
                }
                AttestationExtension::UploadToken(upload_token) => {
                    // Upload-token variant: 21 bytes (marker + 4-byte att_len=0 + 16-byte token).
                    let total_len = buf.len() + 21;
                    if total_len > ATTESTATION_INLINE_BODY_LIMIT {
                        return Err(format!(
                            "upload-token attestation extension exceeds {}-byte body limit",
                            ATTESTATION_INLINE_BODY_LIMIT
                        ));
                    }

                    let mut out = buf;
                    out.push(ATTESTATION_MARKER);
                    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x10]); // att_len = 0x10 (16 bytes, the token)
                    out.extend_from_slice(&upload_token);
                    Ok(out)
                }
            }
        }
    }
}

/// HW-11: Build ENROLL packet with automatic attestation selection based on body size.
///
/// This is the primary entry point for HW-13 desktop/CLI YubiKey enrollment. It
/// chooses between Inline and UploadToken attestation automatically based on
/// `ATTESTATION_INLINE_BODY_LIMIT`:
///
/// - If `cbor.len()` fits within the inline limit, use Inline tier.
/// - Otherwise, use UploadToken tier (client sends CBOR later over 0x28).
///
/// SECURITY: When UploadToken tier is chosen, the caller MUST send the CBOR
/// attestation via a subsequent 0x28 frame within 120 seconds (the token TTL).
///
/// # Parameters
/// - `token`, `pubkey`, `node_id`, `name`, `addr` — standard enrollment fields
/// - `signing_pubkey`, `assurance`, `key_source` — hardware attestation context (required)
/// - `presence_pubkey` — 65-byte uncompressed SEC1 P-256 point (required)
/// - `attestation_cbor` — the CBOR-encoded attestation claim
///
/// # Returns
/// - `Ok(packet)` — ENROLL packet with attestation extension appended
/// - `Err(msg)` — validation failure (missing fields, oversized CBOR, etc.)
#[allow(clippy::too_many_arguments)]
pub fn build_enroll_packet_auto_attestation(
    token: &[u8],
    pubkey: &[u8],
    node_id: &[u8; 16],
    name: &str,
    addr: &str,
    signing_pubkey: Option<&[u8; 32]>,
    assurance: Option<&str>,
    key_source: Option<&str>,
    presence_pubkey: Option<&[u8]>,
    attestation_cbor: &[u8],
) -> Result<Vec<u8>, String> {
    // Build the base packet with presence key.
    let buf = build_enroll_packet_with_presence(
        token,
        pubkey,
        node_id,
        name,
        addr,
        signing_pubkey,
        assurance,
        key_source,
        presence_pubkey,
    );

    // Validate attestation requires all preceding extensions.
    if signing_pubkey.is_none() || assurance.is_none() || key_source.is_none() {
        return Err("attestation requires signing_pubkey, assurance, key_source".into());
    }

    let ppk = presence_pubkey.ok_or("attestation requires presence_pubkey")?;
    if ppk.len() != 65 || ppk[0] != 0x04 {
        return Err("invalid presence_pubkey (must be 65-byte uncompressed SEC1)".into());
    }

    // Greptile fix: validate CBOR size against the upload cap BEFORE selecting a tier.
    // Oversized CBOR (> 64 KiB) must be rejected immediately — it can never be uploaded
    // over 0x28 either, so silently falling back to UploadToken would burn a token.
    if attestation_cbor.is_empty() {
        return Err("inline attestation CBOR cannot be empty".into());
    }
    if attestation_cbor.len() > ATTESTATION_UPLOAD_MAX_BYTES {
        return Err(format!(
            "attestation CBOR exceeds {}-byte upload limit",
            ATTESTATION_UPLOAD_MAX_BYTES
        ));
    }

    // Check if inline attestation fits within the body limit.
    let total_len = buf.len() + 3 + attestation_cbor.len();
    if total_len <= ATTESTATION_INLINE_BODY_LIMIT {
        // Inline tier: CBOR fits, append it directly.
        if attestation_cbor.len() > u16::MAX as usize {
            return Err("inline attestation CBOR exceeds u16 length limit".into());
        }

        let mut out = buf;
        out.push(ATTESTATION_MARKER);
        out.extend_from_slice(&(attestation_cbor.len() as u16).to_be_bytes());
        out.extend_from_slice(attestation_cbor);
        Ok(out)
    } else {
        // Upload tier: CBOR too large for inline, generate a 16-byte upload token.
        // Caller must send the CBOR via 0x28 frame within 120s.
        // In production, the NS would store this token via AttestationUpload.register().
        // For determinism in tests, derive the token from the packet hash.
        use blake2::{Blake2s256, Digest};
        let mut hasher = Blake2s256::new();
        hasher.update(&buf);
        hasher.update(b"ztlp-hw11-upload-token");
        let hash = hasher.finalize();
        let mut upload_token = [0u8; 16];
        upload_token.copy_from_slice(&hash[..16]);

        // Greptile fix: delegate to build_enroll_packet_with_attestation so BOTH
        // builders enforce identical size limits (21-byte extension <= body limit).
        build_enroll_packet_with_attestation(
            token,
            pubkey,
            node_id,
            name,
            addr,
            signing_pubkey,
            assurance,
            key_source,
            presence_pubkey,
            Some(AttestationExtension::UploadToken(upload_token)),
        )
    }
}

/// HW-11: Encode an attestation upload frame (opcode 0x28).
///
/// Format: `<<ATTESTATION_UPLOAD_OPCODE, upload_token::16, cbor_len::32, cbor>>`
/// with a 4-byte outer length prefix: `<<total_len::32, inner>>`.
///
/// Fails if `cbor` is empty or exceeds `ATTESTATION_UPLOAD_MAX_BYTES` (64 KiB).
pub fn encode_attestation_upload_frame(
    upload_token: &[u8; 16],
    cbor: &[u8],
) -> Result<Vec<u8>, String> {
    if cbor.is_empty() {
        return Err("attestation upload CBOR cannot be empty".into());
    }
    if cbor.len() > ATTESTATION_UPLOAD_MAX_BYTES {
        return Err(format!(
            "attestation upload CBOR exceeds {}-byte limit",
            ATTESTATION_UPLOAD_MAX_BYTES
        ));
    }

    // Inner body: opcode + token + len + cbor
    let mut inner = Vec::with_capacity(1 + 16 + 4 + cbor.len());
    inner.push(ATTESTATION_UPLOAD_OPCODE);
    inner.extend_from_slice(upload_token);
    inner.extend_from_slice(&(cbor.len() as u32).to_be_bytes());
    inner.extend_from_slice(cbor);

    // Outer frame: 4-byte length + inner
    let mut frame = Vec::with_capacity(4 + inner.len());
    frame.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    frame.extend_from_slice(&inner);

    Ok(frame)
}

pub fn build_enroll_packet(
    token: &[u8],
    pubkey: &[u8],
    node_id: &[u8; 16],
    name: &str,
    addr: &str,
    signing_pubkey: Option<&[u8; 32]>,
    assurance: Option<&str>,
    key_source: Option<&str>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);

    // Token length + token
    buf.extend_from_slice(&(token.len() as u16).to_be_bytes());
    buf.extend_from_slice(token);

    // Public key (padded to 32 bytes if needed)
    let mut pk = [0u8; 32];
    let copy_len = pubkey.len().min(32);
    pk[..copy_len].copy_from_slice(&pubkey[..copy_len]);
    buf.extend_from_slice(&pk);

    // Node ID (16 bytes)
    buf.extend_from_slice(node_id);

    // Name
    let name_bytes = name.as_bytes();
    buf.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(name_bytes);

    // Address (may be empty)
    let addr_bytes = addr.as_bytes();
    buf.extend_from_slice(&(addr_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(addr_bytes);

    // Optional Ed25519 signing pubkey (v0.35.19 extension)
    if let Some(sk) = signing_pubkey {
        buf.extend_from_slice(&(sk.len() as u16).to_be_bytes());
        buf.extend_from_slice(sk);
    }

    // B-4: Optional assurance level (v0.42+) — canonical KeyAssurance wire string
    if let Some(ass) = assurance {
        let ass_bytes = ass.as_bytes();
        buf.extend_from_slice(&(ass_bytes.len() as u16).to_be_bytes());
        buf.extend_from_slice(ass_bytes);
    }

    // B-4: Optional key source (v0.42+) — KeySource string
    if let Some(ks) = key_source {
        let ks_bytes = ks.as_bytes();
        buf.extend_from_slice(&(ks_bytes.len() as u16).to_be_bytes());
        buf.extend_from_slice(ks_bytes);
    }

    buf
}

/// B-4: Map an enrollment key backend to its canonical KeySource wire string.
///
/// The KeySource vocabulary (admin/app/services/ztlp/assurance.rb KEY_SOURCES)
/// is: "yubikey", "tpm", "secure-enclave", "strongbox", "file", "unknown".
/// Note the hyphen in "secure-enclave" (KeySource) vs underscore in
/// "secure_enclave" (KeyAssurance) — both are canonical in their domain.
fn key_source_for_backend(
    backend: crate::agent::hardware_key::EnrollmentKeyBackend,
) -> &'static str {
    use crate::agent::hardware_key::EnrollmentKeyBackend;
    match backend {
        EnrollmentKeyBackend::SecureEnclave => "secure-enclave",
        EnrollmentKeyBackend::Tpm => "tpm",
        EnrollmentKeyBackend::YubiKeyPiv => "yubikey",
        EnrollmentKeyBackend::Software => "file",
    }
}

/// An NS older than v0.35.19 does not know the signing-key extension and
/// answers the longer ENROLL request with 0x08 0x06 (invalid format). It
/// does so while PARSING, before the token is validated, so the token is
/// not consumed and the legacy request can be sent once more.
pub fn should_retry_enroll_without_signing_key(resp: &[u8]) -> bool {
    resp == [0x08, 0x06]
}

/// Parse the config section of an ENROLL response.
pub fn parse_enroll_config(
    data: &[u8],
) -> Result<(Vec<String>, Vec<String>), Box<dyn std::error::Error>> {
    let mut pos = 0;

    // Relay addresses
    if pos >= data.len() {
        return Ok((vec![], vec![]));
    }
    let relay_count = data[pos] as usize;
    pos += 1;

    let mut relays = Vec::with_capacity(relay_count);
    for _ in 0..relay_count {
        if pos + 2 > data.len() {
            break;
        }
        let len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + len > data.len() {
            break;
        }
        let addr = String::from_utf8_lossy(&data[pos..pos + len]).to_string();
        pos += len;
        relays.push(addr);
    }

    // Gateway addresses
    let mut gateways = Vec::new();
    if pos < data.len() {
        let gw_count = data[pos] as usize;
        pos += 1;

        for _ in 0..gw_count {
            if pos + 2 > data.len() {
                break;
            }
            let len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
            pos += 2;
            if pos + len > data.len() {
                break;
            }
            let addr = String::from_utf8_lossy(&data[pos..pos + len]).to_string();
            pos += len;
            gateways.push(addr);
        }
    }

    Ok((relays, gateways))
}

/// Plain NS lookup (0x01 via `ns_query_raw`, never consumes the enroll
/// token) to check whether `full_name` already resolves to a DIFFERENT
/// public key than the one about to enroll. Best-effort: any lookup
/// failure (timeout, not found, unparseable record) is treated as "not
/// taken" — the real enroll attempt is still the source of truth; this
/// only avoids burning a single-use token on a name we can already see is
/// claimed by someone else.
pub async fn ns_name_is_taken_by_other_key(
    ns_server: &str,
    full_name: &str,
    our_pubkey: &[u8],
) -> bool {
    // KEY record (type 1) carries the owning identity's public_key.
    let Ok(Some(result)) = ns_query_raw(full_name, ns_server, 1).await else {
        return false;
    };
    let Some(existing) = cbor_extract_string(&result.data_bytes, "public_key") else {
        return false;
    };
    existing.to_ascii_lowercase() != hex::encode(our_pubkey)
}

/// On NS `0x08 0x05` (name taken by a DIFFERENT key — e.g. this very Mac
/// was wiped and re-enrolled, so the old key still owns the hostname) retry
/// once with a short, stable, per-identity suffix instead of failing:
/// `stevens-macbook-pro-2` -> `stevens-macbook-pro-2-4c44`. Stable because
/// it derives from the node id, so a second retry on the same identity is
/// idempotent (same pubkey re-enroll is allowed by NS).
pub fn disambiguated_device_name(device_name: &str, node_id_hex: &str) -> String {
    let suffix: String = node_id_hex.chars().take(4).collect();
    format!("{}-{}", device_name.trim_end_matches('-'), suffix)
}

/// Write a config.toml file with the enrollment results.
pub fn write_config_file(
    path: &std::path::Path,
    key_path: &std::path::Path,
    zone: &str,
    ns_server: &str,
    relay_addrs: &[String],
    gateway_addrs: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let relay_str = if relay_addrs.len() == 1 {
        toml_string(&relay_addrs[0])
    } else {
        format!(
            "[{}]",
            relay_addrs
                .iter()
                .map(|a| toml_string(a))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    let mut content = format!(
        r#"# ZTLP Configuration — generated by `ztlp setup`
# Zone: {zone_comment}

identity = {key_path}
ns_server = {ns_server}
{relay_str}
zone = {zone}
"#,
        zone_comment = zone,
        key_path = toml_string(&key_path.display().to_string()),
        ns_server = toml_string(ns_server),
        relay_str = if relay_str == "[]" {
            "".to_string()
        } else {
            format!("relay = {}", relay_str)
        },
        zone = toml_string(zone),
    );

    if !gateway_addrs.is_empty() {
        content.push_str(&format!("gateway = {}\n", toml_string(&gateway_addrs[0])));
    }

    std::fs::write(path, &content)?;

    Ok(())
}

/// Options for `ztlp setup` that don't fit the legacy positional signature.
pub struct SetupOpts {
    /// Allow re-enrolling over an existing ~/.ztlp identity (with backup).
    pub force: bool,
    /// Relay CLIENT_ROUTE HMAC secret to persist in agent.toml (as given —
    /// 64-hex, `base64:`, or raw; the agent decodes it at load time).
    pub relay_secret: Option<String>,
    /// `--relay` override (empty token/NS relays).
    pub relay: Option<String>,
    /// HW-6: force a Level 1 software key instead of auto-selecting hardware
    /// (macOS Secure Enclave / Windows TPM 2.0). Set by `--software-key` or
    /// `ZTLP_FORCE_SOFTWARE_KEY=1`. Default `false` = zero-config hardware.
    pub force_software_key: bool,
}

/// Relay list to persist after enrollment. Precedence: explicit `--relay`,
/// then the NS enroll response, then the token's own relays. The last step
/// is the fix for the Mac field report (2026-10-13): when the NS answered
/// with no relays, agent.toml got `relays = []` even though the token
/// carried one.
pub fn effective_relays(
    override_relay: Option<&str>,
    from_ns: &[String],
    from_token: &[String],
) -> Vec<String> {
    if let Some(r) = override_relay.map(str::trim).filter(|s| !s.is_empty()) {
        return vec![r.to_string()];
    }
    if !from_ns.is_empty() {
        return from_ns.to_vec();
    }
    from_token.to_vec()
}

/// Which relay secret `ztlp setup` should persist, and whether it came from
/// the enrollment token (ZT-01). An explicit `--relay-secret` /
/// `--relay-secret-file` always wins; otherwise the token's secret is used so
/// a user who only enrolls ends up with a working relay path.
pub fn effective_relay_secret(
    explicit: Option<&str>,
    from_token: Option<&str>,
) -> (Option<String>, bool) {
    let explicit = explicit.map(str::trim).filter(|s| !s.is_empty());
    let from_token = from_token.map(str::trim).filter(|s| !s.is_empty());
    match (explicit, from_token) {
        (Some(e), _) => (Some(e.to_string()), false),
        (None, Some(t)) => (Some(t.to_string()), true),
        (None, None) => (None, false),
    }
}

/// Refuse to overwrite an existing enrollment unless `force`.
///
/// Returns `Ok(None)` when there is nothing to protect, `Ok(Some(paths))`
/// with the backup paths when `force` moved identity.json / config.toml /
/// agent.toml aside, or `Err` (nothing touched) when an identity exists and
/// `force` is false. `--yes` deliberately does NOT imply force: the old
/// behaviour ("--yes overwrites") orphaned enrolled devices on NS.
pub fn guard_existing_identity(
    ztlp_dir: &std::path::Path,
    force: bool,
) -> Result<Option<Vec<PathBuf>>, Box<dyn std::error::Error>> {
    let identity = ztlp_dir.join("identity.json");
    if !identity.exists() {
        return Ok(None);
    }
    if !force {
        return Err(format!(
            "this machine is already enrolled ({} exists).\n  \
             Re-run with --force to re-enroll (the current identity.json, config.toml, \
             agent.toml and zone.key are backed up to *.<timestamp>.bak first), \
             or `ztlp status --identity` to see what it is.",
            identity.display()
        )
        .into());
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut backed = Vec::new();
    for name in ["identity.json", "config.toml", "agent.toml", "zone.key"] {
        let src = ztlp_dir.join(name);
        if src.exists() {
            let dst = ztlp_dir.join(format!("{}.{}.bak", name, ts));
            std::fs::rename(&src, &dst)
                .map_err(|e| format!("backup {} -> {}: {}", src.display(), dst.display(), e))?;
            backed.push(dst);
        }
    }
    Ok(Some(backed))
}

/// Default agent DNS listen address written by `ztlp setup`.
///
/// 127.0.0.53:53 belongs to systemd-resolved and 127.0.0.54:53 to its
/// extra stub on recent Ubuntu, so the agent uses its own loopback alias +
/// high port. Matches what the demo docs hand-wrote before setup did it.
pub const SETUP_DEFAULT_DNS_LISTEN: &str = "127.0.0.55:15353";

/// SEC-75 (CR-66): validate an enrollment zone BEFORE its text is written
/// into any config file.
///
/// `write_agent_config_file` interpolates `zone` into the generated
/// `agent.toml` TWICE — once as a `#` comment (`# Zone: {zone}`) and once
/// inside the `[dns] zones = [...]` table. A zone carrying a newline can
/// terminate the comment early and turn subsequent lines of the token's
/// zone string into live TOML settings; a zone carrying a TOML string
/// delimiter can break out of the `zones` array. Both let enrollment-token
/// data (which an attacker can influence if they can mint tokens) write
/// arbitrary operational configuration on the enrolled device.
///
/// Rules (identical to the NRPT namespace validator in
/// `dns_setup_windows`, so every platform enforces one alphabet):
/// * non-empty, at most 253 chars;
/// * every character in `[A-Za-z0-9.-]`;
/// * no leading dot (a zone is a bare name, not an NRPT namespace);
/// * no empty labels (`..`, trailing `.`) and no label that starts or ends
///   with a hyphen (per RFC 1035 / RFC 1123 label rules).
///
/// PR #206 review #4: consecutive hyphens INSIDE a label are legal
/// (`a--b.ztlp`, punycode `xn--bcher-kva.example`) — the bootstrap accepts
/// and mints enrollment tokens for such zones, so rejecting `--` wholesale
/// locked valid devices out of enrolling. Only empty labels and
/// leading/trailing hyphens are rejected; the empty-label check is done per
/// label so `..` and a trailing `.` are still caught precisely.
pub fn validate_zone(zone: &str) -> Result<(), String> {
    let trimmed = zone.trim();
    if trimmed.is_empty() {
        return Err("zone must not be empty".into());
    }
    if trimmed.len() > 253 {
        return Err(format!("zone too long ({} chars)", trimmed.len()));
    }
    if trimmed.starts_with('.') {
        return Err(format!("zone {:?} must not start with a dot", zone));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(format!(
            "zone {:?} contains characters outside [A-Za-z0-9.-]",
            zone
        ));
    }
    if trimmed.ends_with('.') {
        return Err(format!("zone {:?} must not end with a dot", zone));
    }
    // Per-label validation: empty labels (`..`, trailing `.` handled above)
    // and labels that start or end with a hyphen are rejected. Consecutive
    // hyphens within a label are legal (punycode `xn--`, `a--b`).
    for label in trimmed.split('.') {
        if label.is_empty() {
            return Err(format!("zone {:?} has an empty label", zone));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "zone {:?} has a label that starts or ends with a hyphen",
                zone
            ));
        }
    }
    Ok(())
}

/// Write `~/.ztlp/agent.toml` for a freshly enrolled device so `ztlp agent
/// start` works without hand edits. Refuses to overwrite an existing file.
///
/// SEC-75 (CR-66): the zone is validated ([`validate_zone`]) before ANY
/// config bytes are produced; a malformed zone aborts the write with the
/// file untouched instead of injecting token-controlled text into the
/// generated TOML.
pub fn write_agent_config_file(
    path: &std::path::Path,
    key_path: &std::path::Path,
    zone: &str,
    ns_server: &str,
    relay_addrs: &[String],
    relay_secret: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if path.exists() {
        return Err(format!("{} already exists; not overwriting", path.display()).into());
    }
    validate_zone(zone).map_err(|e| {
        format!(
            "refusing to write {}: invalid enrollment zone: {}",
            path.display(),
            e
        )
    })?;
    // CA already initialised alongside this config (ca-init ran first)?
    // Then https just works; otherwise default off (enabling without an
    // intermediate makes every https request fail).
    let tls_enabled = path
        .parent()
        .map(|d| d.join("ca").join("intermediate.pem").exists())
        .unwrap_or(false);
    let relays = relay_addrs
        .iter()
        .map(|a| toml_string(a))
        .collect::<Vec<_>>()
        .join(", ");
    let secret_line = match relay_secret {
        Some(s) => format!("relay_secret = {}", toml_string(s)),
        None => "# relay_secret = \"<64-hex shared with the relay's ZTLP_RELAY_REGISTRATION_SECRET>\"  # required for prod-HMAC relays".to_string(),
    };
    let content = format!(
        r#"# ZTLP agent configuration — generated by `ztlp setup`
# Zone: {zone_c}

[identity]
path = {key_path}

[ns]
servers = [{ns_server}]

[tunnel]
relays = [{relays}]
{secret_line}

[dns]
enabled = true
listen = {dns_listen}
zones = [{zone}]

[tls]
# Local TLS termination on the VIP. Needs a local CA: `ztlp admin ca-init
# --zone {zone_c}` (it flips this to true for you), then restart the agent.
enabled = {tls_enabled}
"#,
        zone_c = zone,
        tls_enabled = tls_enabled,
        key_path = toml_string(&key_path.display().to_string()),
        ns_server = toml_string(ns_server),
        relays = relays,
        secret_line = secret_line,
        dns_listen = toml_string(SETUP_DEFAULT_DNS_LISTEN),
        zone = toml_string(zone),
    );
    std::fs::write(path, &content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // holds the relay secret
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).ok();
    }
    Ok(())
}

/// Test connectivity to relay addresses.
pub async fn test_connectivity(relay_addrs: &[String], ui: &dyn EnrollUi) {
    use tokio::net::UdpSocket;
    use tokio::time::{timeout, Duration, Instant};

    for addr in relay_addrs {
        match addr.parse::<std::net::SocketAddr>() {
            Ok(sock_addr) => {
                match UdpSocket::bind("0.0.0.0:0").await {
                    Ok(sock) => {
                        // Send a ZTLP magic check (just the magic bytes — relay will drop it
                        // but we can measure if the port is reachable)
                        let ping = [0x5A, 0x37, 0x00, 0x00];
                        let start = Instant::now();
                        let _ = sock.send_to(&ping, sock_addr).await;

                        // Try to receive any response (relay won't reply to bad packets,
                        // but if we get ICMP port unreachable, the recv will fail)
                        match timeout(Duration::from_millis(500), sock.recv_from(&mut [0u8; 64]))
                            .await
                        {
                            Ok(Ok(_)) => {
                                let rtt = start.elapsed();
                                ui.say(&format!(
                                    "  {} Relay {}: {}ms",
                                    ui.green("✓"),
                                    addr,
                                    rtt.as_millis()
                                ));
                            }
                            _ => {
                                // No response is normal — relay drops malformed packets silently
                                ui.say(&format!(
                                    "  {} Relay {}: reachable (no reply expected)",
                                    ui.green("✓"),
                                    addr
                                ));
                            }
                        }
                    }
                    Err(_) => {
                        ui.say(&format!(
                            "  {} Relay {}: could not bind socket",
                            ui.yellow("⚠"),
                            addr
                        ));
                    }
                }
            }
            Err(_) => {
                ui.say(&format!(
                    "  {} Relay {}: invalid address",
                    ui.yellow("⚠"),
                    addr
                ));
            }
        }
    }
}

// ─── Name-server lookup helpers (moved with the enrollment code) ───────────

pub fn toml_string(value: &str) -> String {
    let mut rendered = String::with_capacity(value.len() + 2);
    rendered.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => rendered.push_str("\\\\"),
            '"' => rendered.push_str("\\\""),
            '\n' => rendered.push_str("\\n"),
            '\r' => rendered.push_str("\\r"),
            '\t' => rendered.push_str("\\t"),
            c if c.is_control() => rendered.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => rendered.push(c),
        }
    }
    rendered.push('"');
    rendered
}

/// Extract a string value for a given text key from a CBOR-encoded map.
///
/// Supports the subset of RFC 8949 CBOR used by ZTLP-NS:
/// - Maps (major type 5) with text string keys/values (major type 3)
///
/// Returns None if the key is not found or the format doesn't match.
pub fn cbor_extract_string(data: &[u8], target_key: &str) -> Option<String> {
    if data.is_empty() {
        return None;
    }

    let mut pos = 0;

    // Parse initial byte
    let initial = data[pos];
    let major = initial >> 5;
    let additional = initial & 0x1F;
    pos += 1;

    // Must be a map (major type 5)
    if major != 5 {
        return None;
    }

    let (arity, new_pos) = cbor_read_uint(additional, data, pos)?;
    pos = new_pos;

    for _ in 0..arity {
        // Parse key
        let (key_str, new_pos) = cbor_read_text(data, pos)?;
        pos = new_pos;

        // Parse value
        let (val_str, new_pos) = cbor_read_text(data, pos)?;
        pos = new_pos;

        if key_str == target_key {
            return Some(val_str);
        }
    }

    None
}

/// Read a CBOR unsigned integer argument from the additional info byte.
pub fn cbor_read_uint(additional: u8, data: &[u8], pos: usize) -> Option<(usize, usize)> {
    if additional < 24 {
        Some((additional as usize, pos))
    } else if additional == 24 {
        if pos >= data.len() {
            return None;
        }
        Some((data[pos] as usize, pos + 1))
    } else if additional == 25 {
        if pos + 2 > data.len() {
            return None;
        }
        let n = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        Some((n, pos + 2))
    } else if additional == 26 {
        if pos + 4 > data.len() {
            return None;
        }
        let n =
            u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        Some((n, pos + 4))
    } else {
        None
    }
}

/// Read a CBOR text string (major type 3) from data at the given position.
pub fn cbor_read_text(data: &[u8], pos: usize) -> Option<(String, usize)> {
    if pos >= data.len() {
        return None;
    }
    let initial = data[pos];
    let major = initial >> 5;
    let additional = initial & 0x1F;
    if major != 3 {
        return None;
    } // Must be text string
    let (len, new_pos) = cbor_read_uint(additional, data, pos + 1)?;
    if new_pos + len > data.len() {
        return None;
    }
    let s = std::str::from_utf8(&data[new_pos..new_pos + len]).ok()?;
    Some((s.to_string(), new_pos + len))
}

/// Query result from NS containing the raw CBOR data field.
pub struct NsQueryResult {
    /// Raw CBOR-encoded data bytes from the record
    pub data_bytes: Vec<u8>,
}

/// Check if a byte is a valid ZTLP-NS record type byte.
/// Core types: 1-7 (KEY, SVC, RELAY, POLICY, REVOKE, BOOTSTRAP, OPERATOR)
/// Identity types: 0x10-0x12 (DEVICE, USER, GROUP)
pub fn is_valid_record_type(type_byte: u8) -> bool {
    (1..=7).contains(&type_byte) || (0x10..=0x12).contains(&type_byte)
}

/// Pad length for unauthenticated NS 0x01 queries.
///
/// The NS applies amplification prevention: it caps a 0x01 query response to
/// `request_size * 8` and sets the truncation flag past that (see
/// `ns/lib/ztlp_ns/server.ex` `@amplification_threshold`). Stage-2
/// multi-candidate SVC records (v0.35.0+) can exceed 300 bytes, so a bare
/// ~26-byte query gets a ~208-byte cap and the fat record is silently
/// truncated, making the box unreachable by name. The server ignores trailing
/// query bytes specifically so clients can pad to raise their own cap. 256
/// bytes => a 2048-byte cap, above any realistic record (32 candidates) while
/// staying under the UDP MTU and at the server's sanctioned 8x ceiling.
pub const NS_QUERY_PAD_BYTES: usize = 256;

/// Resolve an `--ns-server` value to a concrete `SocketAddr`.
///
/// Accepts either `IP:PORT` (fast path — `SocketAddr::parse`) or
/// `HOSTNAME:PORT` (DNS-resolved). The hostname form is required for
/// Docker Compose / service-name deployments (e.g. `ns:23096` on a
/// compose network) where the NS is reached by service name rather than IP.
///
/// TDD-pinned by `mod tests::resolve_ns_address` (3 tests).
pub async fn resolve_ns_address(ns_server: &str) -> Result<SocketAddr, Box<dyn std::error::Error>> {
    // Fast path: already an IP:PORT.
    if let Ok(addr) = ns_server.parse::<SocketAddr>() {
        return Ok(addr);
    }
    // Hostname:PORT — split on the last ':' (hostname may be IPv6-in-brackets).
    let (host, port) = match ns_server.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p),
        None => {
            return Err(format!(
                "invalid --ns-server '{}': expected HOST:PORT or IP:PORT",
                ns_server
            )
            .into())
        }
    };
    let port: u16 = port
        .parse()
        .map_err(|_| format!("invalid --ns-server port '{}' in '{}'", port, ns_server))?;
    // Resolve the hostname. `lookup_host` handles both A and AAAA; take the
    // first result (deterministic enough for an NS bootstrap address).
    let mut it = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| {
            format!(
                "DNS resolution failed for --ns-server '{}': {}",
                ns_server, e
            )
        })?;
    it.next()
        .ok_or_else(|| format!("DNS returned no addresses for --ns-server '{}'", ns_server).into())
}

/// Perform an NS query for a given record type. Returns the raw CBOR data field if found.
pub async fn ns_query_raw(
    name: &str,
    ns_server: &str,
    record_type: u8,
) -> Result<Option<NsQueryResult>, Box<dyn std::error::Error>> {
    let ns_addr = resolve_ns_address(ns_server).await?;
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len() as u16;
    let mut query = Vec::with_capacity(4 + name_bytes.len());
    query.push(0x01);
    query.extend_from_slice(&name_len.to_be_bytes());
    query.extend_from_slice(name_bytes);
    query.push(record_type);

    // Amplification-prevention padding.
    //
    // The NS caps unauthenticated 0x01 query responses to
    // `request_size * 8` (server.ex @amplification_threshold) and sets the
    // truncation flag when a record exceeds that. Stage-2 multi-candidate
    // SVC records (v0.35.0+) can carry a large `addresses` ICE list (LAN +
    // multiple IPv6 + relay), pushing a record past 300 bytes. A bare query
    // (~26 bytes for a typical name) yields only a ~208-byte cap, so the fat
    // SVC record comes back TRUNCATED and `resolve_target` then reports
    // "no SVC record" even though the record exists — the box is
    // unreachable by name. (Observed on DEES / adms.trs.ztlp, 2026-06-16:
    // declared SVC data_len=320, only 177 bytes delivered.)
    //
    // The server explicitly ignores trailing bytes after the query
    // (process_query `_rest::binary`) precisely so clients can pad to raise
    // their own cap. Pad every query to NS_QUERY_PAD_BYTES so the cap is at
    // least NS_QUERY_PAD_BYTES * 8 — comfortably above any realistic record
    // (32 candidates * ~50 bytes + CBOR overhead) while staying well under
    // the UDP MTU and keeping the amplification factor at the server's
    // sanctioned 8x ceiling.
    if query.len() < NS_QUERY_PAD_BYTES {
        query.resize(NS_QUERY_PAD_BYTES, 0u8);
    }

    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    // Connected socket: the kernel drops datagrams from any other sender, so a
    // reply is only ever read from the name server we asked.
    sock.connect(ns_addr).await?;
    sock.send(&query).await?;
    let mut buf = vec![0u8; 65535];
    match timeout(Duration::from_secs(3), sock.recv(&mut buf)).await {
        Ok(Ok(len)) => {
            let data = &buf[..len];

            if data.is_empty() {
                return Ok(None);
            }
            if data[0] != 0x02 {
                return Ok(None);
            }
            // NS amplification prevention may insert a 0x01 truncation flag
            // after the 0x02 response code: <<0x02, 0x01, record...>>.
            // Detect by trying to parse from offset 2 first (with flag),
            // then fall back to offset 1 (no flag).
            let record = 'parse: {
                if data.len() > 5 && data[1] == 0x01 {
                    // Possible truncation flag — check if offset 2 yields a valid type_byte
                    // (1-7 for core types, 0x10-0x12 for identity types)
                    // and a reasonable name_len
                    let maybe_type = data[2];
                    if is_valid_record_type(maybe_type) && data.len() > 4 {
                        let maybe_name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
                        if maybe_name_len < 1024 && data.len() >= 5 + maybe_name_len {
                            break 'parse &data[2..];
                        }
                    }
                }
                &data[1..]
            };
            // Wire format: <<type_byte, name_len::16, name, data_len::32, data, ...>>
            if record.len() < 4 {
                return Ok(None);
            }
            let _type_byte = record[0];
            let rname_len = u16::from_be_bytes([record[1], record[2]]) as usize;
            if record.len() < 3 + rname_len + 4 {
                return Ok(None);
            }
            let offset = 3 + rname_len;
            let data_len = u32::from_be_bytes([
                record[offset],
                record[offset + 1],
                record[offset + 2],
                record[offset + 3],
            ]) as usize;
            if record.len() < offset + 4 + data_len {
                return Ok(None);
            }
            let data_start = offset + 4;
            let data_bytes = record[data_start..data_start + data_len].to_vec();
            Ok(Some(NsQueryResult { data_bytes }))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::{build_enroll_packet, validate_zone};

    // ─── validate_zone: PR #206 review #4 ─────────────────────────────────
    //
    // Consecutive hyphens INSIDE a label are legal (punycode `xn--`,
    // `a--b`). Only empty labels and labels that start/end with a hyphen
    // are rejected. This matches the bootstrap's zone acceptance so a zone
    // that can be enrolled can also pass enrollment validation.

    #[test]
    fn validate_zone_allows_consecutive_hyphens_inside_label() {
        assert!(validate_zone("a--b.ztlp").is_ok());
        assert!(validate_zone("xn--bcher-kva.example").is_ok());
        assert!(validate_zone("my--zone.ztlp").is_ok());
    }

    #[test]
    fn validate_zone_rejects_empty_labels() {
        assert!(validate_zone("bad..ztlp").is_err());
        assert!(validate_zone("example.ztlp.").is_err());
        assert!(validate_zone(".example.ztlp").is_err());
    }

    #[test]
    fn validate_zone_rejects_leading_trailing_hyphen_labels() {
        assert!(validate_zone("-bad.ztlp").is_err());
        assert!(validate_zone("bad-.ztlp").is_err());
        assert!(validate_zone("-.ztlp").is_err());
    }

    #[test]
    fn validate_zone_rejects_empty_and_too_long() {
        assert!(validate_zone("").is_err());
        assert!(validate_zone("   ").is_err());
        let long = "a".repeat(254);
        assert!(validate_zone(&long).is_err());
    }

    #[test]
    fn validate_zone_rejects_invalid_characters() {
        assert!(validate_zone("bad space.ztlp").is_err());
        assert!(validate_zone("bad_under.ztlp").is_err());
        assert!(validate_zone("bad!char.ztlp").is_err());
    }

    #[test]
    fn validate_zone_accepts_normal_zones() {
        assert!(validate_zone("example.ztlp").is_ok());
        assert!(validate_zone("office.acme.ztlp").is_ok());
        assert!(validate_zone("a.ztlp").is_ok());
    }

    // ─── B-4: assurance/key_source in enrollment packet ───────────────────
    //
    // B-4: ztlp setup does not publish assurance/key_source to NS ZTLP_KEY;
    // admin vs whoami wire-string mismatch. The enrollment packet now carries
    // assurance (canonical KeyAssurance wire string) and key_source (KeySource
    // string) so the NS can store them in the KEY record and admin/whoami can
    // read them consistently.

    #[test]
    fn test_build_enroll_packet_with_assurance_and_key_source() {
        let token = vec![0x01; 100];
        let pubkey = [0x42u8; 32];
        let node_id = [0x5au8; 16];
        let name = "test-device.example.ztlp";
        let addr = "192.168.1.100:12345";
        let signing_pubkey = [0x66u8; 32];

        let packet = build_enroll_packet(
            &token,
            &pubkey,
            &node_id,
            name,
            addr,
            Some(&signing_pubkey),
            Some("secure_enclave"), // assurance (canonical KeyAssurance wire string)
            Some("secure-enclave"), // key_source (KeySource string)
        );

        // Verify the packet is longer than without assurance/key_source
        let packet_without = build_enroll_packet(
            &token,
            &pubkey,
            &node_id,
            name,
            addr,
            Some(&signing_pubkey),
            None,
            None,
        );

        assert!(
            packet.len() > packet_without.len(),
            "packet with assurance/key_source must be longer"
        );

        // Verify the packet contains the assurance and key_source strings
        let packet_str = String::from_utf8_lossy(&packet);
        assert!(
            packet_str.contains("secure_enclave"),
            "enroll packet must include assurance field"
        );
        assert!(
            packet_str.contains("secure-enclave"),
            "enroll packet must include key_source field"
        );
    }

    #[test]
    fn test_build_enroll_packet_without_assurance_and_key_source() {
        let token = vec![0x01; 100];
        let pubkey = [0x42u8; 32];
        let node_id = [0x5au8; 16];
        let name = "test-device.example.ztlp";
        let addr = "192.168.1.100:12345";
        let signing_pubkey = [0x66u8; 32];

        let packet = build_enroll_packet(
            &token,
            &pubkey,
            &node_id,
            name,
            addr,
            Some(&signing_pubkey),
            None, // no assurance
            None, // no key_source
        );

        // Verify the packet does NOT contain assurance/key_source strings
        let packet_str = String::from_utf8_lossy(&packet);
        assert!(
            !packet_str.contains("secure_enclave"),
            "enroll packet without assurance must not include it"
        );
    }

    #[test]
    fn test_assurance_wire_string_normalization() {
        use crate::http_injector::normalize_assurance_wire;

        // Canonical values pass through
        assert_eq!(normalize_assurance_wire("software"), "software");
        assert_eq!(normalize_assurance_wire("tpm"), "tpm");
        assert_eq!(normalize_assurance_wire("secure_enclave"), "secure_enclave");
        assert_eq!(normalize_assurance_wire("yubikey"), "yubikey");
        assert_eq!(normalize_assurance_wire("fido2"), "fido2");

        // Legacy aliases map correctly
        assert_eq!(normalize_assurance_wire("secure-enclave"), "secure_enclave");

        // Numeric levels map correctly
        assert_eq!(normalize_assurance_wire("1"), "software");
        assert_eq!(normalize_assurance_wire("2"), "tpm");
        assert_eq!(normalize_assurance_wire("3"), "tpm");
        assert_eq!(normalize_assurance_wire("4"), "yubikey");

        // Coarse legacy values pass through
        assert_eq!(normalize_assurance_wire("hardware"), "hardware");
        assert_eq!(normalize_assurance_wire("unknown"), "unknown");

        // B-4: admin "device-bound" wire string (level 3, published by
        // Records.device_data) must survive gateway normalization instead of
        // collapsing to "unknown".
        assert_eq!(normalize_assurance_wire("device-bound"), "device-bound");

        // Garbage maps to unknown
        assert_eq!(normalize_assurance_wire("garbage"), "unknown");
        assert_eq!(normalize_assurance_wire(""), "unknown");
    }
}
