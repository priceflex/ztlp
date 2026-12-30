//! Signed desktop auto-update manifest verification, Sparkle appcast XML
//! rendering, and Admin Panel minimum-version policy evaluation (DESK-2, D-11).
//!
//! Update manifests are hosted on GitHub Releases and verified fail-closed
//! against a pinned Ed25519 release signing key before any JSON is parsed.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// A single platform installer artifact inside a signed [`UpdateManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformArtifact {
    pub url: String,
    pub sha256: String,
}

/// Signed GitHub Releases desktop update manifest (Tauri updater + Sparkle metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub notes: String,
    pub pub_date: String,
    pub platforms: BTreeMap<String, PlatformArtifact>,
}

/// Admin Panel fleet version policy for desktop agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionPolicy {
    pub minimum_required: String,
    pub recommended: String,
}

/// Result of evaluating a running desktop agent version against [`VersionPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdatePolicyStatus {
    UpToDate,
    UpdateRecommended,
    UpdateRequired,
}

fn parse_semver(raw: &str) -> Result<(u64, u64, u64), String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let mut parts = stripped.split('.');
    let major = parts
        .next()
        .ok_or_else(|| format!("invalid semver '{raw}': missing major"))?;
    let minor = parts
        .next()
        .ok_or_else(|| format!("invalid semver '{raw}': missing minor"))?;
    let patch = parts
        .next()
        .ok_or_else(|| format!("invalid semver '{raw}': missing patch"))?;
    if parts.next().is_some() {
        return Err(format!(
            "invalid semver '{raw}': unexpected extra components"
        ));
    }
    let parse_part = |p: &str| -> Result<u64, String> {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "invalid semver '{raw}': non-numeric component '{p}'"
            ));
        }
        p.parse::<u64>()
            .map_err(|e| format!("invalid semver '{raw}': {e}"))
    };
    Ok((parse_part(major)?, parse_part(minor)?, parse_part(patch)?))
}

/// Compare two `major.minor.patch` semantic version strings (with optional leading `v`/`V`).
pub fn compare_semver(a: &str, b: &str) -> Result<Ordering, String> {
    let va = parse_semver(a)?;
    let vb = parse_semver(b)?;
    Ok(va.cmp(&vb))
}

/// Evaluate `current` agent version against the Admin Panel [`VersionPolicy`].
pub fn evaluate_version_policy(
    current: &str,
    policy: &VersionPolicy,
) -> Result<UpdatePolicyStatus, String> {
    let cur = parse_semver(current)?;
    let min_req = parse_semver(&policy.minimum_required)?;
    let rec = parse_semver(&policy.recommended)?;
    if rec < min_req {
        return Err(format!(
            "invalid version policy: recommended ({}) < minimum_required ({})",
            policy.recommended, policy.minimum_required
        ));
    }
    if cur < min_req {
        Ok(UpdatePolicyStatus::UpdateRequired)
    } else if cur < rec {
        Ok(UpdatePolicyStatus::UpdateRecommended)
    } else {
        Ok(UpdatePolicyStatus::UpToDate)
    }
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verify an Ed25519 signature over `payload` BEFORE deserializing and validating
/// the [`UpdateManifest`]. Fails closed on any signature, JSON, URL, or hash error.
pub fn parse_and_verify_manifest(
    payload: &[u8],
    signature: &[u8; 64],
    trusted_pubkey: &[u8; 32],
) -> Result<UpdateManifest, String> {
    let vk = VerifyingKey::from_bytes(trusted_pubkey)
        .map_err(|e| format!("invalid trusted update public key: {e}"))?;
    let sig = Signature::from_bytes(signature);
    vk.verify(payload, &sig)
        .map_err(|e| format!("update manifest signature verification failed: {e}"))?;

    let manifest: UpdateManifest = serde_json::from_slice(payload)
        .map_err(|e| format!("invalid update manifest JSON: {e}"))?;

    parse_semver(&manifest.version)?;
    if manifest.platforms.is_empty() {
        return Err("update manifest must contain at least one platform artifact".to_string());
    }
    for (platform, artifact) in &manifest.platforms {
        if !artifact.url.starts_with("https://") {
            return Err(format!(
                "platform '{platform}' artifact URL must use https://"
            ));
        }
        if !is_valid_sha256_hex(&artifact.sha256) {
            return Err(format!(
                "platform '{platform}' artifact sha256 must be 64 hex characters"
            ));
        }
    }
    Ok(manifest)
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a Sparkle 2 `<rss>` appcast XML document for a verified [`UpdateManifest`].
pub fn render_sparkle_appcast_xml(
    manifest: &UpdateManifest,
    platform_key: &str,
    ed_signature_b64: &str,
) -> Result<String, String> {
    if ed_signature_b64.trim().is_empty() {
        return Err("Sparkle edSignature must not be empty".to_string());
    }
    let artifact = manifest
        .platforms
        .get(platform_key)
        .ok_or_else(|| format!("platform '{platform_key}' not present in manifest"))?;
    let version = escape_xml(&manifest.version);
    let notes = escape_xml(&manifest.notes);
    let pub_date = escape_xml(&manifest.pub_date);
    let url = escape_xml(&artifact.url);
    let sig = escape_xml(ed_signature_b64.trim());
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<rss version=\"2.0\" xmlns:sparkle=\"http://www.andymatuschak.org/xml-namespaces/sparkle\">\n\
  <channel>\n\
    <title>ZTLP Desktop Updates</title>\n\
    <item>\n\
      <title>Version {version}</title>\n\
      <description>{notes}</description>\n\
      <pubDate>{pub_date}</pubDate>\n\
      <enclosure url=\"{url}\" sparkle:shortVersionString=\"{version}\" sparkle:edSignature=\"{sig}\" type=\"application/octet-stream\" />\n\
    </item>\n\
  </channel>\n\
</rss>\n"
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn signed_manifest(payload: &str) -> (Vec<u8>, [u8; 64], [u8; 32]) {
        let sk = SigningKey::from_bytes(&[0x33; 32]);
        let vk = sk.verifying_key().to_bytes();
        let sig = sk.sign(payload.as_bytes()).to_bytes();
        (payload.as_bytes().to_vec(), sig, vk)
    }

    #[test]
    fn rejects_http_artifact_url() {
        let payload = r#"{
            "version": "0.45.0",
            "notes": "bad url",
            "pub_date": "2026-12-30T00:00:00Z",
            "platforms": {
                "darwin-aarch64": {
                    "url": "http://example.com/ZTLP.tar.gz",
                    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }
            }
        }"#;
        let (bytes, sig, vk) = signed_manifest(payload);
        let err = parse_and_verify_manifest(&bytes, &sig, &vk).unwrap_err();
        assert!(err.contains("https://"));
    }

    #[test]
    fn rejects_invalid_sha256() {
        let payload = r#"{
            "version": "0.45.0",
            "notes": "bad hash",
            "pub_date": "2026-12-30T00:00:00Z",
            "platforms": {
                "windows-x86_64": {
                    "url": "https://example.com/ZTLP.exe",
                    "sha256": "not-a-sha256"
                }
            }
        }"#;
        let (bytes, sig, vk) = signed_manifest(payload);
        let err = parse_and_verify_manifest(&bytes, &sig, &vk).unwrap_err();
        assert!(err.contains("64 hex"));
    }

    #[test]
    fn rejects_inconsistent_version_policy() {
        let policy = VersionPolicy {
            minimum_required: "0.45.0".to_string(),
            recommended: "0.44.0".to_string(),
        };
        assert!(evaluate_version_policy("0.45.0", &policy).is_err());
    }

    #[test]
    fn renders_escaped_sparkle_appcast_xml() {
        let mut platforms = BTreeMap::new();
        platforms.insert(
            "darwin-aarch64".to_string(),
            PlatformArtifact {
                url: "https://github.com/example/ztlp/releases/download/v0.45.0/ZTLP.tar.gz"
                    .to_string(),
                sha256: "a".repeat(64),
            },
        );
        let manifest = UpdateManifest {
            version: "0.45.0".to_string(),
            notes: "Fixes <wake> & \"sleep\" bugs".to_string(),
            pub_date: "2026-12-30T00:00:00Z".to_string(),
            platforms,
        };
        let xml = render_sparkle_appcast_xml(&manifest, "darwin-aarch64", "AAAA==").unwrap();
        assert!(xml.contains("Fixes &lt;wake&gt; &amp; &quot;sleep&quot; bugs"));
        assert!(xml.contains("sparkle:shortVersionString=\"0.45.0\""));
        assert!(xml.contains("sparkle:edSignature=\"AAAA==\""));
    }
}
