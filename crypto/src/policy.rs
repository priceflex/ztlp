use crate::error::{CryptoError, Result};
use crate::suite::{Family, SuiteId};

#[derive(Clone, Debug)]
pub enum PolicySource {
    Default,
    SignedRecord,
    Cached,
}

#[derive(Clone, Debug)]
pub struct Policy {
    pub allowed: Vec<SuiteId>,
    pub minimum: SuiteId,
    pub preferred: Option<SuiteId>,
    pub revoked: Vec<SuiteId>,
    pub source: PolicySource,
}

impl Policy {
    pub fn new(allowed: Vec<SuiteId>, minimum: SuiteId) -> Self {
        Self {
            allowed,
            minimum,
            preferred: None,
            revoked: vec![],
            source: PolicySource::Default,
        }
    }

    pub fn is_allowed(&self, suite: SuiteId) -> bool {
        !self.revoked.contains(&suite) && self.allowed.contains(&suite)
    }

    pub fn is_above_minimum(&self, suite: SuiteId) -> bool {
        suite >= self.minimum
    }

    pub fn family_minimum(&self, family: Family) -> SuiteId {
        // Find the minimum suite in the given family
        self.allowed
            .iter()
            .filter(|&&s| s.family() == family)
            .min()
            .copied()
            .unwrap_or(SuiteId(0))
    }
}

/// Choose the best attempt suite based on peer capabilities and local policy
pub fn choose_attempt_suite(peer_suites: &[SuiteId], local_policy: &Policy) -> Result<SuiteId> {
    // Filter peer suites by policy
    let valid_peers: Vec<SuiteId> = peer_suites
        .iter()
        .filter(|&&s| local_policy.is_allowed(s))
        .filter(|&&s| local_policy.is_above_minimum(s))
        .copied()
        .collect();

    if valid_peers.is_empty() {
        return Err(CryptoError::PolicyViolation(
            "No common suite between peer and policy".to_string(),
        ));
    }

    // Prefer explicit preferred if in intersection
    if let Some(pref) = local_policy.preferred {
        if valid_peers.contains(&pref) {
            return Ok(pref);
        }
    }

    // Otherwise pick highest (best) from intersection
    valid_peers
        .into_iter()
        .max()
        .ok_or_else(|| CryptoError::PolicyViolation("No valid suite found".to_string()))
}

/// Check negotiated suite against policy and detect downgrade
pub fn check_negotiated_suite(
    attempt: SuiteId,
    negotiated: SuiteId,
    local_policy: &Policy,
) -> Result<()> {
    // Both must be valid
    if !local_policy.is_allowed(attempt) {
        return Err(CryptoError::PolicyViolation(format!(
            "Attempt suite {:#06x} not allowed",
            attempt.0
        )));
    }

    if !local_policy.is_allowed(negotiated) {
        return Err(CryptoError::PolicyViolation(format!(
            "Negotiated suite {:#06x} not allowed",
            negotiated.0
        )));
    }

    // Must not be below minimum
    if !local_policy.is_above_minimum(negotiated) {
        return Err(CryptoError::PolicyViolation(format!(
            "Negotiated suite {:#06x} below minimum {:#06x}",
            negotiated.0, local_policy.minimum.0
        )));
    }

    // Check for downgrade: negotiated should not be less than attempt
    if negotiated < attempt {
        return Err(CryptoError::DowngradeDetected);
    }

    Ok(())
}
