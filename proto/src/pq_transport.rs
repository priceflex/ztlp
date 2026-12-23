//! PQ-5: post-quantum transport configuration and hybrid (0x0002) handshake
//! adapter for the live ZTLP transport.
//!
//! This module wires the `ztlp-crypto` `Engine` — which implements the hybrid
//! `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s` suite (suite id `0x0002`,
//! X25519 + ML-KEM-768) — into the live `ztlp` CLI/daemon/gateway transport.
//!
//! ## Opt-in design (100% backwards compatible)
//!
//! The **default remains `0x0001` (classic X25519)**. Every deployed gateway,
//! relay, and client keeps working unchanged. Post-quantum transport is
//! enabled only when the operator explicitly opts in:
//!
//! | Source | Values | Meaning |
//! |---|---|---|
//! | `--crypto-suite classic` | `classic`, `0x0001`, `1` | suite `0x0001` only (default) |
//! | `--crypto-suite hybrid-pq` | `hybrid-pq`, `0x0002`, `2` | prefer `0x0002`, fall back to `0x0001` |
//! | `--crypto-suite hybrid-pq-only` | `hybrid-pq-only` | require `0x0002`, fail closed otherwise |
//! | `--pq` (shorthand) | flag | equivalent to `hybrid-pq` |
//! | `ZTLP_CRYPTO_SUITE` env | same strings as the flag | fallback when the flag is absent |
//!
//! Precedence: CLI flag > `ZTLP_CRYPTO_SUITE` env > default (`classic`).
//!
//! ## Downgrade protection
//!
//! - `hybrid-pq` (fallback allowed): a peer that only speaks `0x0001` may
//!   negotiate `0x0001` — but only when the policy minimum is `0x0001` and
//!   the peer is not known to support `0x0002`. A *silent* downgrade (peer
//!   known-new, or minimum above `0x0001`, yet the Offer/Ack TLV is absent)
//!   is rejected with `CryptoError::DowngradeDetected`.
//! - `hybrid-pq-only`: the policy allows *only* `0x0002` with minimum
//!   `0x0002`. Any peer that cannot satisfy `0x0002` fails closed
//!   (`PolicyViolation` / `DowngradeDetected`) — no fallback, ever.
//!
//! The suite negotiation itself (Offer/Ack TLVs, chosen-suite checks,
//! minimum/allowed enforcement, higher-common-suite downgrade detection) is
//! performed by `ztlp_crypto::Engine` inside [`PqTransportHandshake`]; this
//! module only selects the policy and adapts the engine's handshake to the
//! transport layer.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::sync::Arc;

use ztlp_crypto::backend::DefaultBackend;
use ztlp_crypto::engine::{Engine, InitiatorConfig, ResponderConfig};
use ztlp_crypto::error::Result as CryptoResult;
use ztlp_crypto::policy::Policy;
use ztlp_crypto::suite::{SuiteId, SuiteRegistry};

// ─── CryptoSuiteConfig ──────────────────────────────────────────────────────

/// Operator-selected cryptographic suite configuration for the live
/// transport.
///
/// Defaults to [`CryptoSuiteConfig::Classic`] (suite `0x0001`) so that
/// behavior is 100% backwards compatible with every deployed gateway, relay,
/// and client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoSuiteConfig {
    /// Classic X25519 only (suite `0x0001`). The default.
    Classic,
    /// Prefer the hybrid PQ suite `0x0002` (X25519 + ML-KEM-768) but allow a
    /// graceful fallback to `0x0001` when the peer is a legacy
    /// `0x0001`-only peer.
    HybridPq,
    /// Require the hybrid PQ suite `0x0002`. Fail closed (no fallback) when
    /// the peer cannot satisfy it.
    HybridPqOnly,
}

impl Default for CryptoSuiteConfig {
    fn default() -> Self {
        Self::Classic
    }
}

impl CryptoSuiteConfig {
    /// Parse a suite configuration from a CLI flag value or the
    /// `ZTLP_CRYPTO_SUITE` environment variable.
    ///
    /// Accepted spellings (case-sensitive):
    /// - `classic`, `0x0001`, `1` → [`CryptoSuiteConfig::Classic`]
    /// - `hybrid-pq`, `0x0002`, `2` → [`CryptoSuiteConfig::HybridPq`]
    /// - `hybrid-pq-only` → [`CryptoSuiteConfig::HybridPqOnly`]
    ///
    /// Anything else is rejected with a clear error (no silent fallback).
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "classic" | "0x0001" | "1" => Ok(Self::Classic),
            "hybrid-pq" | "0x0002" | "2" => Ok(Self::HybridPq),
            "hybrid-pq-only" => Ok(Self::HybridPqOnly),
            other => Err(format!(
                "invalid crypto suite {other:?}: expected one of \
                 classic|0x0001|1, hybrid-pq|0x0002|2, hybrid-pq-only"
            )),
        }
    }

    /// Resolve the `--pq` shorthand flag: `true` enables `HybridPq`,
    /// `false` leaves the default (`Classic`).
    pub fn from_pq_shorthand(enabled: bool) -> Self {
        if enabled {
            Self::HybridPq
        } else {
            Self::Classic
        }
    }

    /// The suite this configuration attempts/prefers first.
    pub fn preferred_suite(&self) -> SuiteId {
        match self {
            Self::Classic => SuiteId::DEFAULT_CLASSIC,
            Self::HybridPq | Self::HybridPqOnly => SuiteId::DEFAULT_HYBRID_KEX,
        }
    }

    /// Build the `ztlp_crypto::Policy` that enforces this configuration.
    ///
    /// - `Classic`: allowed `[0x0001]`, minimum `0x0001`.
    /// - `HybridPq`: allowed `[0x0002, 0x0001]` (preference order), minimum
    ///   `0x0001`, preferred `0x0002`. Fallback to a legacy `0x0001` peer is
    ///   permitted; silent downgrades are still rejected by the engine.
    /// - `HybridPqOnly`: allowed `[0x0002]`, minimum `0x0002`, preferred
    ///   `0x0002`. Hard fail-closed — no fallback.
    pub fn to_policy(&self) -> Policy {
        match self {
            Self::Classic => {
                let mut p = Policy::new(vec![SuiteId::DEFAULT_CLASSIC], SuiteId::DEFAULT_CLASSIC);
                p.preferred = Some(SuiteId::DEFAULT_CLASSIC);
                p
            }
            Self::HybridPq => {
                let mut p = Policy::new(
                    vec![SuiteId::DEFAULT_HYBRID_KEX, SuiteId::DEFAULT_CLASSIC],
                    SuiteId::DEFAULT_CLASSIC,
                );
                p.preferred = Some(SuiteId::DEFAULT_HYBRID_KEX);
                p
            }
            Self::HybridPqOnly => {
                let mut p = Policy::new(
                    vec![SuiteId::DEFAULT_HYBRID_KEX],
                    SuiteId::DEFAULT_HYBRID_KEX,
                );
                p.preferred = Some(SuiteId::DEFAULT_HYBRID_KEX);
                p
            }
        }
    }
}

/// Resolve the effective [`CryptoSuiteConfig`] from the CLI flag value and
/// the `ZTLP_CRYPTO_SUITE` environment variable.
///
/// Precedence: `flag` (when `Some`) > `env` (when `Some`) > default
/// (`Classic`). Invalid values in either source are rejected cleanly with an
/// error — never silently ignored.
pub fn resolve_crypto_suite_config(
    flag: Option<String>,
    env: Option<String>,
) -> Result<CryptoSuiteConfig, String> {
    if let Some(v) = flag {
        return CryptoSuiteConfig::from_str(&v);
    }
    if let Some(v) = env {
        return CryptoSuiteConfig::from_str(&v);
    }
    Ok(CryptoSuiteConfig::default())
}

/// Convenience: resolve from the process environment (`ZTLP_CRYPTO_SUITE`)
/// plus an optional explicit flag override. Used by the CLI/daemon/gateway
/// entry points.
pub fn crypto_suite_config_from_env(flag: Option<String>) -> Result<CryptoSuiteConfig, String> {
    let env = std::env::var("ZTLP_CRYPTO_SUITE").ok();
    resolve_crypto_suite_config(flag, env)
}

// ─── Engine construction ────────────────────────────────────────────────────

/// Build a `ztlp_crypto::Engine` (registry + policy) for the given
/// [`CryptoSuiteConfig`].
///
/// Uses the built-in [`DefaultBackend`] (X25519 + ChaCha20Poly1305 +
/// BLAKE2s + aws-lc-rs ML-KEM-768), which supports both `0x0001` and
/// `0x0002`.
pub fn engine_for_config(config: &CryptoSuiteConfig) -> Engine {
    let registry = SuiteRegistry::builtin(Some(Arc::new(DefaultBackend)), None);
    Engine::new(registry, config.to_policy())
}

/// Build an [`InitiatorConfig`] for the given config, identity, and node id,
/// attempting the config's preferred suite.
pub fn initiator_config<'a>(
    config: &CryptoSuiteConfig,
    static_key: &'a dyn ztlp_crypto::keys::KeyHandle,
    node_id: [u8; 16],
    peer_known_new: bool,
) -> InitiatorConfig<'a> {
    InitiatorConfig {
        static_key,
        node_id,
        attempt: config.preferred_suite(),
        peer_known_new,
        channel_binding: None,
    }
}

/// Build a [`ResponderConfig`] for the given config, identity, and node id.
///
/// The responder runs the config's preferred suite; the engine still enforces
/// policy (allowed/minimum/revoked) and rejects the handshake if the peer's
/// Offer does not include it.
pub fn responder_config<'a>(
    config: &CryptoSuiteConfig,
    static_key: &'a dyn ztlp_crypto::keys::KeyHandle,
    node_id: [u8; 16],
    peer_known_new: bool,
) -> ResponderConfig<'a> {
    ResponderConfig {
        static_key,
        node_id,
        suite: config.preferred_suite(),
        peer_known_new,
        channel_binding: None,
    }
}

// ─── PqTransportHandshake ───────────────────────────────────────────────────

/// Live-transport handshake adapter over the `ztlp_crypto::Engine`.
///
/// Wraps `ztlp_crypto::engine::Handshake` (the suite-negotiating,
/// Offer/Ack-carrying Noise handshake) and exposes the same
/// `write_message` / `read_message` / `finish` surface the transport layer
/// uses, so opting in to `0x0002` performs the real ML-KEM-768 hybrid Noise
/// handshake over the wire and derives distinct transport + header-auth keys.
pub struct PqTransportHandshake {
    inner: ztlp_crypto::engine::Handshake,
}

impl PqTransportHandshake {
    /// Build an initiator handshake from an engine + config.
    pub fn initiator(engine: &Engine, cfg: InitiatorConfig<'_>) -> CryptoResult<Self> {
        Ok(Self {
            inner: engine.initiator(cfg)?,
        })
    }

    /// Build a responder handshake from an engine + config.
    pub fn responder(engine: &Engine, cfg: ResponderConfig<'_>) -> CryptoResult<Self> {
        Ok(Self {
            inner: engine.responder(cfg)?,
        })
    }

    /// Drive the next handshake message (initiator or responder, per the
    /// underlying state machine).
    pub fn write_message(&mut self, app_payload: &[u8]) -> CryptoResult<Vec<u8>> {
        self.inner.write_message(app_payload)
    }

    /// Process a received handshake message.
    pub fn read_message(&mut self, msg: &[u8]) -> CryptoResult<Vec<u8>> {
        self.inner.read_message(msg)
    }

    /// Disable sending an Offer TLV (for testing legacy-peer
    /// interoperability). Mirrors `ztlp_crypto::engine::Handshake::set_legacy_mode`.
    pub fn set_legacy_mode(&mut self, legacy: bool) {
        self.inner.set_legacy_mode(legacy);
    }

    /// Finalize the handshake: verify completion and extract the
    /// bidirectional transport + header-auth AEADs, negotiated suite, peer
    /// node id, and rekey chain.
    pub fn finish(self) -> CryptoResult<ztlp_crypto::engine::Established> {
        self.inner.finish()
    }
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;
    use ztlp_crypto::keys::SoftwareKeyHandle;

    fn test_key(seed: u8) -> SoftwareKeyHandle {
        SoftwareKeyHandle::new_x25519(Zeroizing::new(vec![seed; 32])).expect("valid key")
    }

    #[test]
    fn default_is_classic() {
        assert_eq!(CryptoSuiteConfig::default(), CryptoSuiteConfig::Classic);
        assert_eq!(
            CryptoSuiteConfig::default().preferred_suite(),
            SuiteId::DEFAULT_CLASSIC
        );
    }

    #[test]
    fn parses_all_accepted_spellings() {
        for s in ["classic", "0x0001", "1"] {
            assert_eq!(
                CryptoSuiteConfig::from_str(s).unwrap(),
                CryptoSuiteConfig::Classic
            );
        }
        for s in ["hybrid-pq", "0x0002", "2"] {
            assert_eq!(
                CryptoSuiteConfig::from_str(s).unwrap(),
                CryptoSuiteConfig::HybridPq
            );
        }
        assert_eq!(
            CryptoSuiteConfig::from_str("hybrid-pq-only").unwrap(),
            CryptoSuiteConfig::HybridPqOnly
        );
    }

    #[test]
    fn rejects_invalid_spellings() {
        for s in [
            "",
            "quantum",
            "0x9999",
            "99",
            "HYBRID-PQ",
            "Hybrid-Pq",
            "classic-only",
        ] {
            assert!(
                CryptoSuiteConfig::from_str(s).is_err(),
                "should reject {s:?}"
            );
        }
    }

    #[test]
    fn pq_shorthand_maps_to_hybrid_pq() {
        assert_eq!(
            CryptoSuiteConfig::from_pq_shorthand(true),
            CryptoSuiteConfig::HybridPq
        );
        assert_eq!(
            CryptoSuiteConfig::from_pq_shorthand(false),
            CryptoSuiteConfig::Classic
        );
    }

    #[test]
    fn resolve_precedence_flag_over_env_over_default() {
        assert_eq!(
            resolve_crypto_suite_config(None, None).unwrap(),
            CryptoSuiteConfig::Classic
        );
        assert_eq!(
            resolve_crypto_suite_config(None, Some("hybrid-pq".into())).unwrap(),
            CryptoSuiteConfig::HybridPq
        );
        assert_eq!(
            resolve_crypto_suite_config(Some("hybrid-pq-only".into()), Some("classic".into()))
                .unwrap(),
            CryptoSuiteConfig::HybridPqOnly
        );
        assert!(resolve_crypto_suite_config(None, Some("bogus".into())).is_err());
        assert!(resolve_crypto_suite_config(Some("bogus".into()), None).is_err());
    }

    #[test]
    fn policy_shapes() {
        let p = CryptoSuiteConfig::Classic.to_policy();
        assert_eq!(p.allowed, vec![SuiteId::DEFAULT_CLASSIC]);
        assert_eq!(p.minimum, SuiteId::DEFAULT_CLASSIC);
        assert_eq!(p.preferred, Some(SuiteId::DEFAULT_CLASSIC));

        let p = CryptoSuiteConfig::HybridPq.to_policy();
        assert_eq!(
            p.allowed,
            vec![SuiteId::DEFAULT_HYBRID_KEX, SuiteId::DEFAULT_CLASSIC]
        );
        assert_eq!(p.minimum, SuiteId::DEFAULT_CLASSIC);
        assert_eq!(p.preferred, Some(SuiteId::DEFAULT_HYBRID_KEX));

        let p = CryptoSuiteConfig::HybridPqOnly.to_policy();
        assert_eq!(p.allowed, vec![SuiteId::DEFAULT_HYBRID_KEX]);
        assert_eq!(p.minimum, SuiteId::DEFAULT_HYBRID_KEX);
        assert_eq!(p.preferred, Some(SuiteId::DEFAULT_HYBRID_KEX));
    }

    #[test]
    fn engine_builds_for_each_config() {
        for cfg in [
            CryptoSuiteConfig::Classic,
            CryptoSuiteConfig::HybridPq,
            CryptoSuiteConfig::HybridPqOnly,
        ] {
            let engine = engine_for_config(&cfg);
            // The engine's policy must match the config's policy.
            assert_eq!(engine.policy().allowed, cfg.to_policy().allowed);
            assert_eq!(engine.policy().minimum, cfg.to_policy().minimum);
        }
    }

    #[test]
    fn initiator_responder_configs_use_preferred_suite() {
        let key = test_key(0x01);
        let cfg = CryptoSuiteConfig::HybridPq;
        let ic = initiator_config(&cfg, &key, [0xAA; 16], true);
        assert_eq!(ic.attempt, SuiteId::DEFAULT_HYBRID_KEX);
        let rc = responder_config(&cfg, &key, [0xBB; 16], true);
        assert_eq!(rc.suite, SuiteId::DEFAULT_HYBRID_KEX);

        let cfg = CryptoSuiteConfig::Classic;
        let ic = initiator_config(&cfg, &key, [0xAA; 16], true);
        assert_eq!(ic.attempt, SuiteId::DEFAULT_CLASSIC);
    }
}
