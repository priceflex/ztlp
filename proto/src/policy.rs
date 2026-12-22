//! Access control policy engine for the ZTLP CLI tunnel.
//!
//! Provides per-service access control based on client identity.
//! Policies are loaded from a TOML config file (`~/.ztlp/policy.toml`).
//!
//! # Policy File Format
//!
//! ```toml
//! # Default policy: deny all unless explicitly allowed
//! default = "deny"
//!
//! [[services]]
//! name = "ssh"
//! allow = ["steve.ops.techrockstars.ztlp", "*.admins.techrockstars.ztlp"]
//!
//! [[services]]
//! name = "rdp"
//! allow = ["*.techs.techrockstars.ztlp"]
//!
//! [[services]]
//! name = "web"
//! allow = ["*"]  # any authenticated node
//! ```
//!
//! # Identity Matching
//!
//! - Exact match: `"steve.ops.techrockstars.ztlp"`
//! - Wildcard suffix: `"*.ops.techrockstars.ztlp"` matches any name ending in `.ops.techrockstars.ztlp`
//! - Universal: `"*"` matches all authenticated identities
//! - Group membership: `"group:techs@zone.ztlp"` checks if the identity's
//!   owner user is a member of the named group (requires NS query)
//! - Role matching: `"role:admin"` checks if the identity's owner user has
//!   the specified role (requires NS query)
//! - Hex pubkey fallback: if no NS name is available, the client's X25519
//!   public key (hex-encoded) is used as identity

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tracing::{debug, error, info, warn};

/// The policy engine — holds rules for all services.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    /// Per-service rules: service name → allowed patterns.
    rules: HashMap<String, Vec<String>>,
    /// Default policy when no rule exists for a service.
    /// `true` = allow (open), `false` = deny (zero trust).
    default_allow: bool,
}

impl PolicyEngine {
    /// Create a new policy engine with no rules (default deny).
    pub fn new() -> Self {
        Self {
            rules: HashMap::new(),
            default_allow: false,
        }
    }

    /// Create an open policy engine that allows everything.
    /// Used when no policy file is configured.
    pub fn allow_all() -> Self {
        Self {
            rules: HashMap::new(),
            default_allow: true,
        }
    }

    /// Load policy from a TOML file.
    ///
    /// Returns `Ok(PolicyEngine)` on success, or an error string.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed to read policy file '{}': {}", path.display(), e))?;

        Self::from_toml(&content)
    }

    /// Parse policy from a TOML string.
    pub fn from_toml(content: &str) -> Result<Self, String> {
        // Minimal, STRICT TOML subset: `default = "allow"|"deny"`, `[[services]]`
        // blocks with `name = "<svc>"` and a one-line `allow = [..]`, comments
        // and blank lines. Anything else is an error rather than being skipped:
        // a skipped line can silently drop a service's rule (and fall through to
        // `default`), and load_or_deny turns any error into deny-all.
        let mut rules: HashMap<String, Vec<String>> = HashMap::new();
        let mut default_allow = false;

        let mut in_service = false;
        let mut current_service: Option<String> = None;
        let mut current_allow: Vec<String> = Vec::new();

        fn finish(
            rules: &mut HashMap<String, Vec<String>>,
            name: Option<String>,
            allow: Vec<String>,
            line_no: usize,
        ) -> Result<(), String> {
            let name = name.ok_or_else(|| {
                format!("policy: [[services]] block ending at line {line_no} has no name")
            })?;
            if rules.insert(name.clone(), allow).is_some() {
                return Err(format!(
                    "policy: service '{name}' is defined more than once"
                ));
            }
            Ok(())
        }

        let mut last_line = 0;
        for (idx, raw) in content.lines().enumerate() {
            let line_no = idx + 1;
            last_line = line_no;
            let line = raw.trim();

            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            if line == "[[services]]" {
                if in_service {
                    finish(
                        &mut rules,
                        current_service.take(),
                        std::mem::take(&mut current_allow),
                        line_no,
                    )?;
                }
                in_service = true;
                continue;
            }

            let (key, _) = line
                .split_once('=')
                .ok_or_else(|| format!("policy line {line_no}: cannot read `{line}`"))?;
            match key.trim() {
                "default" => {
                    if in_service {
                        return Err(format!(
                            "policy line {line_no}: `default` must come before any [[services]]"
                        ));
                    }
                    default_allow = match extract_quoted_value(line).as_deref() {
                        Some("allow") => true,
                        Some("deny") => false,
                        _ => {
                            return Err(format!(
                                "policy line {line_no}: default must be \"allow\" or \"deny\""
                            ))
                        }
                    };
                }
                "name" => {
                    if !in_service {
                        return Err(format!(
                            "policy line {line_no}: `name` outside a [[services]] block"
                        ));
                    }
                    let val = extract_quoted_value(line)
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| {
                            format!("policy line {line_no}: name must be a quoted string")
                        })?;
                    if current_service.replace(val).is_some() {
                        return Err(format!(
                            "policy line {line_no}: a [[services]] block has two names"
                        ));
                    }
                }
                "allow" => {
                    if !in_service {
                        return Err(format!(
                            "policy line {line_no}: `allow` outside a [[services]] block"
                        ));
                    }
                    current_allow = extract_string_array(line).ok_or_else(|| {
                        format!(
                            "policy line {line_no}: allow must be a one-line list like [\"a\", \"b\"]"
                        )
                    })?;
                }
                other => {
                    return Err(format!("policy line {line_no}: unknown key `{other}`"));
                }
            }
        }

        if in_service {
            finish(&mut rules, current_service, current_allow, last_line)?;
        }

        let engine = Self {
            rules,
            default_allow,
        };

        info!(
            "loaded {} policy rules (default: {})",
            engine.rules.len(),
            if engine.default_allow {
                "allow"
            } else {
                "deny"
            }
        );

        Ok(engine)
    }

    /// Check if an identity is authorized to access a service (synchronous).
    ///
    /// `identity` is either a ZTLP-NS zone name or hex-encoded public key.
    /// `service` is the service name from the DstSvcID field.
    ///
    /// **Note:** This method does NOT support `group:` or `role:` patterns.
    /// Use `authorize_async` with an `NsResolver` for full policy support.
    pub fn authorize(&self, identity: &str, service: &str) -> bool {
        match self.rules.get(service) {
            Some(patterns) => {
                let allowed = patterns.iter().any(|p| matches_pattern(identity, p));
                if allowed {
                    debug!("policy ALLOW: {} → {}", identity, service);
                } else {
                    warn!(
                        "policy DENY: {} → {} (not in allow list)",
                        identity, service
                    );
                }
                allowed
            }
            None => {
                // No rule for this service — use default
                if self.default_allow {
                    debug!("policy ALLOW (default): {} → {}", identity, service);
                } else {
                    warn!("policy DENY (no rule): {} → {}", identity, service);
                }
                self.default_allow
            }
        }
    }

    /// Check if an identity is authorized, with full `group:` and `role:` support.
    ///
    /// When a pattern starts with `group:`, queries NS for the GROUP record
    /// and checks if the identity (or its owning user) is in the members list.
    ///
    /// When a pattern starts with `role:`, queries NS for the identity's owner
    /// USER record and checks the role field.
    ///
    /// Falls back to synchronous pattern matching for exact/wildcard patterns.
    pub async fn authorize_async(
        &self,
        identity: &str,
        service: &str,
        resolver: &dyn NsResolver,
    ) -> bool {
        match self.rules.get(service) {
            Some(patterns) => {
                let mut allowed = false;
                for p in patterns {
                    if matches_pattern_async(identity, p, resolver).await {
                        allowed = true;
                        break;
                    }
                }
                if allowed {
                    debug!("policy ALLOW: {} → {}", identity, service);
                } else {
                    warn!(
                        "policy DENY: {} → {} (not in allow list)",
                        identity, service
                    );
                }
                allowed
            }
            None => {
                if self.default_allow {
                    debug!("policy ALLOW (default): {} → {}", identity, service);
                } else {
                    warn!("policy DENY (no rule): {} → {}", identity, service);
                }
                self.default_allow
            }
        }
    }

    /// The gateway's tunnel-admission decision (QUIC and UDP paths alike).
    ///
    /// `identity` is the peer's NS name (from the pubkey reverse lookup) or,
    /// when the NS has no name for that key, its pubkey hex. With a resolver,
    /// `group:`/`role:` patterns are evaluated through the NS; without one
    /// they can never match (exact and wildcard patterns still do).
    pub async fn authorize_peer(
        &self,
        identity: &str,
        service: &str,
        resolver: Option<&dyn NsResolver>,
    ) -> bool {
        match resolver {
            Some(r) if self.has_identity_patterns() => {
                self.authorize_async(identity, service, r).await
            }
            _ => self.authorize(identity, service),
        }
    }

    /// The engine a gateway runs with: no `--policy` = allow all (unchanged);
    /// a `--policy` file that loads = its rules; a `--policy` file that does
    /// NOT load (missing, unreadable, malformed) = deny everything. The last
    /// case used to fall back to allow-all, so a broken policy file silently
    /// opened every service.
    pub fn load_or_deny(path: Option<&Path>) -> Self {
        match path {
            None => Self::allow_all(),
            Some(p) => match Self::from_file(p) {
                Ok(engine) => engine,
                Err(e) => {
                    error!(
                        "--policy file '{}' did not load ({}): DENYING ALL connections until it is fixed",
                        p.display(),
                        e
                    );
                    eprintln!(
                        "✗ --policy file '{}' did not load: {} — denying all connections until it is fixed",
                        p.display(),
                        e
                    );
                    Self::new()
                }
            },
        }
    }

    /// Returns true if any pattern in the loaded rules uses `group:` or `role:`.
    ///
    /// FED-4: Also recognizes federated group shorthand `domain:group` patterns.
    pub fn has_identity_patterns(&self) -> bool {
        self.rules.values().any(|patterns| {
            patterns.iter().any(|p| {
                p.starts_with("group:")
                    || p.starts_with("role:")
                    || canonicalize_group_pattern(p).is_some()
            })
        })
    }

    /// Resolve WHICH `group:` rule (if any) authorizes `identity` for
    /// `service` — for surfacing "this is the group that granted access"
    /// in signed identity headers, without disclosing the identity's full
    /// group membership list.
    ///
    /// Returns `Some(group_name)` for the first matching `group:` pattern
    /// (patterns are evaluated in the order they were configured, same as
    /// `authorize_async`), or `None` if no `group:` pattern matched (either
    /// an exact/wildcard rule matched instead, or nothing matched at all).
    ///
    /// FED-4: Also recognizes federated group shorthand `domain:group` and returns
    /// the shorthand form (not the canonical NS name) for UI display.
    pub async fn matched_group_for(
        &self,
        identity: &str,
        service: &str,
        resolver: &dyn NsResolver,
    ) -> Option<String> {
        let patterns = self.rules.get(service)?;
        for p in patterns {
            if let Some(group_name) = p.strip_prefix("group:") {
                if matches_pattern_async(identity, p, resolver).await {
                    return Some(group_name.to_string());
                }
            } else if let Some(_) = canonicalize_group_pattern(p) {
                // FED-4: Federated group shorthand like "company-b.example.ztlp:bookkeepers"
                if matches_pattern_async(identity, p, resolver).await {
                    // Return the pattern as-is (shorthand form) for UI display
                    return Some(p.to_string());
                }
            }
        }
        None
    }

    /// Add or update a policy rule at runtime.
    pub fn put_rule(&mut self, service: &str, allow: Vec<String>) {
        self.rules.insert(service.to_string(), allow);
    }

    /// Remove a policy rule.
    pub fn remove_rule(&mut self, service: &str) {
        self.rules.remove(service);
    }

    /// List all rules.
    pub fn rules(&self) -> &HashMap<String, Vec<String>> {
        &self.rules
    }

    /// Number of rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether any rules are defined.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

use std::future::Future;
use std::pin::Pin;

/// Trait for resolving identity information from ZTLP-NS.
///
/// Implementations query the NS server to resolve group membership,
/// user roles, and device-to-user ownership mappings.
///
/// Methods return boxed futures for dyn-compatibility.
pub trait NsResolver: Send + Sync {
    /// Get the members of a group by name (e.g., "techs@tunnel.ztlp").
    /// Returns a list of user names, or empty vec on error/not found.
    fn group_members(
        &self,
        group_name: &str,
    ) -> Pin<Box<dyn Future<Output = Vec<String>> + Send + '_>>;

    /// Get the role of a user by name (e.g., "alice@tunnel.ztlp").
    /// Returns the role string (e.g., "admin", "tech", "user") or None.
    fn user_role(
        &self,
        user_name: &str,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + '_>>;

    /// Resolve a device/KEY name to its owning user name.
    /// E.g., "alice.tunnel.ztlp" → "alice@tunnel.ztlp"
    /// Returns None if no DEVICE record exists or no owner is set.
    fn device_owner(
        &self,
        device_name: &str,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + '_>>;
}

/// Check if an identity matches a pattern.
///
/// - `"*"` matches everything
/// - `"*.zone.ztlp"` matches any identity ending in `.zone.ztlp`
/// - FED-4: Also matches federated user shorthand patterns (e.g., `alice@company-b.example.ztlp` matches `alice.users.company-b.example.ztlp`)
/// - Otherwise, exact match
fn matches_pattern(identity: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return identity.ends_with(&format!(".{}", suffix)) || identity == suffix;
    }

    // FED-4: Also check for federated user matching in synchronous path
    // This ensures allow = ["alice@company-b.example.ztlp"] works in authorize_peer()
    if let Some(pattern_canon) = canonicalize_user_pattern(pattern) {
        if let Some(identity_canon) = canonicalize_user_pattern(identity) {
            if pattern_canon == identity_canon {
                return true;
            }
        }
        // Also try matching the pattern directly against identity
        if identity == pattern_canon {
            return true;
        }
    }

    identity == pattern
}

/// Async pattern matcher that supports `group:` and `role:` prefixes.
///
/// For `group:techs@zone.ztlp`:
///   1. Query GROUP record → get members list
///   2. Check if the identity name is directly in members (user identity)
///   3. If not, resolve device → owner, check if owner is in members
///
/// For `role:admin`:
///   1. Try querying USER record for the identity directly
///   2. If not found, resolve device → owner, then query owner's USER record
///   3. Check if the role matches
async fn matches_pattern_async(identity: &str, pattern: &str, resolver: &dyn NsResolver) -> bool {
    // Fast path: non-identity patterns use sync matching
    if !pattern.starts_with("group:") && !pattern.starts_with("role:") {
        // FED-4: Check for federated group shorthand: domain:group -> group.groups.domain
        if let Some(canonical_group) = canonicalize_group_pattern(pattern) {
            // This is a federated group rule, query members
            let members = resolver.group_members(&canonical_group).await;
            if !members.is_empty() {
                // Check if identity is directly in members
                if members.iter().any(|m| m == identity) {
                    debug!(
                        "identity '{}' is a member of federated group '{}' (canonical: '{}')",
                        identity, pattern, canonical_group
                    );
                    return true;
                }

                // Check canonicalized identity match
                let identity_canonical = canonicalize_user_pattern(identity);
                if let Some(ref ident_canon) = identity_canonical {
                    if members
                        .iter()
                        .any(|m| canonicalize_user_pattern(m).as_ref() == Some(ident_canon))
                    {
                        debug!("identity '{}' (canonical: '{}') is a member of federated group '{}' (canonicalized match)", identity, ident_canon, pattern);
                        return true;
                    }
                }

                // Check device -> owner -> member chain
                if let Some(owner) = resolver.device_owner(identity).await {
                    if members.iter().any(|m| m == &owner) {
                        debug!(
                            "identity '{}' owner '{}' is a member of federated group '{}'",
                            identity, owner, pattern
                        );
                        return true;
                    }

                    // Check canonicalized owner match
                    let owner_canonical = canonicalize_user_pattern(&owner);
                    if let Some(ref owner_canon) = owner_canonical {
                        if members
                            .iter()
                            .any(|m| canonicalize_user_pattern(m).as_ref() == Some(owner_canon))
                        {
                            debug!("identity '{}' owner '{}' (canonical: '{}') is a member of federated group '{}' (canonicalized match)", identity, owner, owner_canon, pattern);
                            return true;
                        }
                    }
                }
            }
            // If we got here, the group rule didn't match, but we should still try exact/wildcard
        }

        // FED-4: Check for federated user shorthand: alice@domain -> alice.users.domain
        if let Some(canonical) = canonicalize_user_pattern(pattern) {
            if identity == canonical {
                debug!(
                    "federated user pattern '{}' matches identity '{}' (canonical: '{}')",
                    pattern, identity, canonical
                );
                return true;
            }
        }

        return matches_pattern(identity, pattern);
    }

    if let Some(group_name) = pattern.strip_prefix("group:") {
        // FED-4: Canonicalize the group pattern to handle all formats
        let canonical_group = canonicalize_group_pattern(&format!("group:{}", group_name))
            .or_else(|| canonicalize_group_pattern(group_name));

        let members = if let Some(ref canon) = canonical_group {
            // FED-4 SECURITY FIX: Query ONLY the canonical key, no fallback on empty/revoked groups
            // An empty/revoked canonical group MUST NOT fall back to stale legacy entries
            resolver.group_members(canon).await
        } else {
            // Not a valid group pattern, try legacy lookup
            resolver.group_members(group_name).await
        };

        if members.is_empty() {
            debug!("group '{}' has no members or not found", group_name);
            return false;
        }

        // Check 1: Is the identity itself in the members list?
        // (handles case where identity IS a user name, e.g., "alice@tunnel.ztlp")
        if members.iter().any(|m| m == identity) {
            debug!(
                "identity '{}' is directly a member of '{}'",
                identity, group_name
            );
            return true;
        }

        // FED-4: Check if identity matches a canonicalized form of any member
        let identity_canonical = canonicalize_user_pattern(identity);
        if let Some(ref ident_canon) = identity_canonical {
            if members
                .iter()
                .any(|m| canonicalize_user_pattern(m).as_ref() == Some(ident_canon))
            {
                debug!(
                    "identity '{}' (canonical: '{}') is a member of '{}' (canonicalized match)",
                    identity, ident_canon, group_name
                );
                return true;
            }
        }

        // Check 2: Resolve device → owner, check if owner is in members
        if let Some(owner) = resolver.device_owner(identity).await {
            if members.iter().any(|m| m == &owner) {
                debug!(
                    "identity '{}' owner '{}' is a member of '{}'",
                    identity, owner, group_name
                );
                return true;
            }

            // FED-4: Check if owner matches canonical form of any member
            let owner_canonical = canonicalize_user_pattern(&owner);
            if let Some(ref owner_canon) = owner_canonical {
                if members
                    .iter()
                    .any(|m| canonicalize_user_pattern(m).as_ref() == Some(owner_canon))
                {
                    debug!(
                        "identity '{}' owner '{}' (canonical: '{}') is a member of '{}' (canonicalized match)",
                        identity, owner, owner_canon, group_name
                    );
                    return true;
                }
            }
        }

        debug!(
            "identity '{}' is NOT a member of '{}'",
            identity, group_name
        );
        false
    } else if let Some(required_role) = pattern.strip_prefix("role:") {
        // Check 1: Try the identity as a user name directly
        if let Some(role) = resolver.user_role(identity).await {
            if role == required_role {
                debug!("identity '{}' has role '{}'", identity, required_role);
                return true;
            }
        }

        // Check 2: Resolve device → owner, check owner's role
        if let Some(owner) = resolver.device_owner(identity).await {
            if let Some(role) = resolver.user_role(&owner).await {
                if role == required_role {
                    debug!(
                        "identity '{}' owner '{}' has role '{}'",
                        identity, owner, required_role
                    );
                    return true;
                }
            }
        }

        debug!(
            "identity '{}' does NOT have role '{}'",
            identity, required_role
        );
        false
    } else {
        false
    }
}

/// The value of `key = "value"`, only when it is a single double-quoted string
/// with nothing after it.
fn extract_quoted_value(line: &str) -> Option<String> {
    let eq = line.find('=')?;
    let val = line[eq + 1..].trim();
    let inner = val.strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') {
        return None;
    }
    Some(inner.to_string())
}

/// Canonicalize a user pattern from shorthand to canonical NS name.
///
/// Accepts:
/// - Shorthand: `alice@company-b.example.ztlp` → `alice.users.company-b.example.ztlp`
/// - Canonical: `alice.users.company-b.example.ztlp` → same
///
/// Returns `None` if the input is invalid (non-`.ztlp` domain, empty parts, invalid labels).
pub fn canonicalize_user_pattern(input: &str) -> Option<String> {
    let input = input.trim().to_lowercase();

    // Try canonical format: <user>.users.<domain>
    if let Some(rest) = input.strip_prefix('.') {
        // Skip leading dot
        return canonicalize_user_pattern(rest);
    }

    // FED-4 FIX: Check @ shorthand FIRST (before .users. check)
    // This ensures alice@dept.users.example.ztlp parses as alice.users.dept.users.example.ztlp
    if let Some((user, domain)) = input.split_once('@') {
        if is_valid_label(user) && is_valid_zone(domain) {
            return Some(format!("{}.users.{}", user, domain));
        }
        return None;
    }

    // Check for canonical NS name: username.users.domain.ztlp
    if let Some(pos) = input.find(".users.") {
        let username = &input[..pos];
        let domain = &input[pos + 7..]; // skip ".users."

        if is_valid_label(username) && is_valid_zone(domain) {
            return Some(format!("{}.users.{}", username, domain));
        }
        return None;
    }

    None
}

/// Canonicalize a group pattern from shorthand or legacy format to canonical NS name.
///
/// Accepts:
/// - Domain-first shorthand: `company-b.example.ztlp:bookkeepers` → `bookkeepers.groups.company-b.example.ztlp`
/// - Legacy format: `group:bookkeepers@company-b.example.ztlp` → `bookkeepers.groups.company-b.example.ztlp`
/// - Canonical: `bookkeepers.groups.company-b.example.ztlp` → same
///
/// Returns `None` if the input is invalid (non-`.ztlp` domain, empty parts, invalid labels).
pub fn canonicalize_group_pattern(input: &str) -> Option<String> {
    let input = input.trim().to_lowercase();

    // Try canonical format: <group>.groups.<domain>
    if input.starts_with('.') {
        return canonicalize_group_pattern(&input[1..]);
    }

    // FED-4 FIX: Check : shorthand and group: FIRST (before .groups. check)
    // This ensures dept.groups.example.ztlp:bookkeepers parses cleanly

    // Try legacy format: group:<name>@<domain>
    if let Some(rest) = input.strip_prefix("group:") {
        if let Some(at_pos) = rest.find('@') {
            let group_name = &rest[..at_pos];
            let domain = &rest[at_pos + 1..];

            if is_valid_label(group_name) && is_valid_zone(domain) {
                return Some(format!("{}.groups.{}", group_name, domain));
            }
        }
        return None;
    }

    // Try domain-first shorthand: <domain>:<group>
    if let Some((domain, group_name)) = input.split_once(':') {
        if is_valid_zone(domain) && is_valid_label(group_name) {
            return Some(format!("{}.groups.{}", group_name, domain));
        }
        return None;
    }

    if let Some(pos) = input.find(".groups.") {
        let group_name = &input[..pos];
        let domain = &input[pos + 8..]; // skip ".groups."

        if is_valid_label(group_name) && is_valid_zone(domain) {
            return Some(format!("{}.groups.{}", group_name, domain));
        }
        return None;
    }

    None
}

/// Format a canonical or legacy group pattern as a domain-first badge for UI display.
///
/// Accepts:
/// - Canonical: `bookkeepers.groups.company-b.example.ztlp` → `company-b.example.ztlp:bookkeepers`
/// - Legacy: `group:bookkeepers@company-b.example.ztlp` → `company-b.example.ztlp:bookkeepers`
///
/// Returns `None` if the input is not a valid group pattern.
pub fn format_group_badge(canonical_or_shorthand: &str) -> Option<String> {
    let input = canonical_or_shorthand.trim().to_lowercase();

    // Try canonical format: <group>.groups.<domain>
    if let Some(pos) = input.find(".groups.") {
        let group_name = &input[..pos];
        let domain = &input[pos + 8..];

        if is_valid_label(group_name) && is_valid_zone(domain) {
            return Some(format!("{}:{}", domain, group_name));
        }
    }

    // Try legacy format: group:<name>@<domain>
    if let Some(rest) = input.strip_prefix("group:") {
        if let Some(at_pos) = rest.find('@') {
            let group_name = &rest[..at_pos];
            let domain = &rest[at_pos + 1..];

            if is_valid_label(group_name) && is_valid_zone(domain) {
                return Some(format!("{}:{}", domain, group_name));
            }
        }
    }

    None
}

/// Check if a string is a valid DNS label (lowercase alphanumeric with hyphens, not starting/ending with hyphen).
fn is_valid_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }

    let mut chars = s.chars();
    let first = chars.next().unwrap();
    let last = chars.next_back().unwrap_or(first);

    // Must start and end with alphanumeric
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return false;
    }

    // All chars must be alphanumeric or hyphen
    s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Check if a string is a valid `.ztlp` zone (ends with `.ztlp`, valid labels).
fn is_valid_zone(domain: &str) -> bool {
    if !domain.ends_with(".ztlp") {
        return false;
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }

    // All labels must be valid (except the empty last one after the final dot)
    labels
        .iter()
        .take(labels.len() - 1)
        .all(|label| is_valid_label(label))
}

/// Extract a string array from a line like `allow = ["a", "b", "c"]`.
fn extract_string_array(line: &str) -> Option<Vec<String>> {
    let eq = line.find('=')?;
    let val = line[eq + 1..].trim();
    if !val.starts_with('[') || !val.ends_with(']') {
        return None;
    }
    let inner = &val[1..val.len() - 1];
    let items: Vec<String> = inner
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    Some(items)
}

// ==========================================================================
// Tests
// ==========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_matches_pattern_exact() {
        assert!(matches_pattern("steve.ops.ztlp", "steve.ops.ztlp"));
        assert!(!matches_pattern("steve.ops.ztlp", "mike.ops.ztlp"));
    }

    #[test]
    fn test_matches_pattern_wildcard() {
        assert!(matches_pattern("steve.ops.ztlp", "*.ops.ztlp"));
        assert!(matches_pattern("mike.ops.ztlp", "*.ops.ztlp"));
        assert!(!matches_pattern("steve.techs.ztlp", "*.ops.ztlp"));
    }

    #[test]
    fn test_matches_pattern_wildcard_exact_suffix() {
        // "*.ops.ztlp" should also match "ops.ztlp" itself
        assert!(matches_pattern("ops.ztlp", "*.ops.ztlp"));
    }

    #[test]
    fn test_matches_pattern_universal() {
        assert!(matches_pattern("anything", "*"));
        assert!(matches_pattern("", "*"));
    }

    #[test]
    fn test_policy_from_toml() {
        let toml = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["steve.ops.ztlp", "*.admins.ztlp"]

[[services]]
name = "rdp"
allow = ["*.techs.ztlp"]

[[services]]
name = "web"
allow = ["*"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        assert_eq!(engine.len(), 3);
        assert!(!engine.default_allow);

        // SSH rules
        assert!(engine.authorize("steve.ops.ztlp", "ssh"));
        assert!(engine.authorize("bob.admins.ztlp", "ssh"));
        assert!(!engine.authorize("mike.techs.ztlp", "ssh"));

        // RDP rules
        assert!(engine.authorize("mike.techs.ztlp", "rdp"));
        assert!(!engine.authorize("steve.ops.ztlp", "rdp"));

        // Web — open to all
        assert!(engine.authorize("anyone.anywhere.ztlp", "web"));

        // Unknown service — default deny
        assert!(!engine.authorize("steve.ops.ztlp", "database"));
    }

    #[test]
    fn test_policy_default_allow() {
        let toml = r#"
default = "allow"

[[services]]
name = "ssh"
allow = ["*.admins.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();

        // SSH restricted
        assert!(engine.authorize("bob.admins.ztlp", "ssh"));
        assert!(!engine.authorize("mike.techs.ztlp", "ssh"));

        // Unknown service — default allow
        assert!(engine.authorize("anyone", "anything"));
    }

    #[test]
    fn test_policy_no_rules() {
        let engine = PolicyEngine::new();
        // Default deny, no rules
        assert!(!engine.authorize("anyone", "ssh"));
    }

    #[test]
    fn test_policy_allow_all() {
        let engine = PolicyEngine::allow_all();
        // No rules, but default is allow
        assert!(engine.authorize("anyone", "anything"));
    }

    #[test]
    fn test_policy_put_remove_rule() {
        let mut engine = PolicyEngine::new();
        engine.put_rule("ssh", vec!["*.ops.ztlp".to_string()]);

        assert!(engine.authorize("steve.ops.ztlp", "ssh"));
        assert!(!engine.authorize("mike.techs.ztlp", "ssh"));

        engine.remove_rule("ssh");
        assert!(!engine.authorize("steve.ops.ztlp", "ssh")); // default deny
    }

    #[test]
    fn test_policy_hex_pubkey_identity() {
        let toml = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["a1b2c3d4e5f6"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();

        // Hex pubkey as identity
        assert!(engine.authorize("a1b2c3d4e5f6", "ssh"));
        assert!(!engine.authorize("ffffff000000", "ssh"));
    }

    #[test]
    fn test_extract_quoted_value() {
        assert_eq!(
            extract_quoted_value(r#"name = "ssh""#),
            Some("ssh".to_string())
        );
        assert_eq!(
            extract_quoted_value(r#"default = "deny""#),
            Some("deny".to_string())
        );
        assert_eq!(extract_quoted_value("default = deny"), None);
        assert_eq!(extract_quoted_value(r#"name = "a" "b""#), None);
    }

    #[test]
    fn test_extract_string_array() {
        let result = extract_string_array(r#"allow = ["a", "b", "*.c.ztlp"]"#).unwrap();
        assert_eq!(result, vec!["a", "b", "*.c.ztlp"]);
    }

    #[test]
    fn test_has_identity_patterns() {
        let toml = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["group:techs@tunnel.ztlp", "group:admins@tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        assert!(engine.has_identity_patterns());

        let toml2 = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["alice.tunnel.ztlp"]
"#;
        let engine2 = PolicyEngine::from_toml(toml2).unwrap();
        assert!(!engine2.has_identity_patterns());
    }

    #[test]
    fn test_role_pattern_detection() {
        let toml = r#"
default = "deny"

[[services]]
name = "admin"
allow = ["role:admin"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        assert!(engine.has_identity_patterns());
    }

    // ── Async tests with mock NsResolver ────────────────────────────

    /// Mock NS resolver for testing group/role policy evaluation.
    struct MockResolver {
        groups: HashMap<String, Vec<String>>,
        users: HashMap<String, String>,   // user_name → role
        devices: HashMap<String, String>, // device_name → owner
    }

    impl MockResolver {
        fn new() -> Self {
            Self {
                groups: HashMap::new(),
                users: HashMap::new(),
                devices: HashMap::new(),
            }
        }
    }

    impl NsResolver for MockResolver {
        fn group_members(
            &self,
            group_name: &str,
        ) -> Pin<Box<dyn Future<Output = Vec<String>> + Send + '_>> {
            let result = self.groups.get(group_name).cloned().unwrap_or_default();
            Box::pin(async move { result })
        }

        fn user_role(
            &self,
            user_name: &str,
        ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + '_>> {
            let result = self.users.get(user_name).cloned();
            Box::pin(async move { result })
        }

        fn device_owner(
            &self,
            device_name: &str,
        ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + '_>> {
            let result = self.devices.get(device_name).cloned();
            Box::pin(async move { result })
        }
    }

    // ── QUIC gateway enforcement (authorize_peer / load_or_deny) ──────
    //
    // The QUIC accept path in `ztlp listen --gateway` must make the same
    // decision as the legacy UDP path: the tunnel peer's NS name (or its
    // pubkey hex when the NS has no name for it) against the service's
    // allow list, with group:/role: resolved through the NS.

    const WHOAMI_POLICY: &str = r#"
default = "deny"

[[services]]
name = "whoami"
allow = ["workstation-a.example.ztlp", "group:ops@example.ztlp"]
"#;

    #[tokio::test]
    async fn authorize_peer_allows_a_listed_device_and_refuses_an_unlisted_one() {
        let engine = PolicyEngine::from_toml(WHOAMI_POLICY).unwrap();
        let resolver = MockResolver::new();
        assert!(
            engine
                .authorize_peer("workstation-a.example.ztlp", "whoami", Some(&resolver))
                .await
        );
        assert!(
            !engine
                .authorize_peer("stevens-macbook-pro-2.trs.ztlp", "whoami", Some(&resolver))
                .await
        );
    }

    #[tokio::test]
    async fn authorize_peer_resolves_group_rules_through_the_ns() {
        let engine = PolicyEngine::from_toml(WHOAMI_POLICY).unwrap();
        let mut resolver = MockResolver::new();
        // FIX #2: Use canonical key format for groups
        resolver.groups.insert(
            "ops.groups.example.ztlp".to_string(),
            vec!["steve@trs.ztlp".to_string()],
        );
        resolver.devices.insert(
            "stevens-macbook-pro-2.trs.ztlp".to_string(),
            "steve@trs.ztlp".to_string(),
        );
        assert!(
            engine
                .authorize_peer("stevens-macbook-pro-2.trs.ztlp", "whoami", Some(&resolver))
                .await
        );
    }

    #[tokio::test]
    async fn authorize_peer_without_a_resolver_never_lets_a_group_rule_match() {
        let engine = PolicyEngine::from_toml(WHOAMI_POLICY).unwrap();
        assert!(
            !engine
                .authorize_peer("stevens-macbook-pro-2.trs.ztlp", "whoami", None)
                .await
        );
        assert!(
            engine
                .authorize_peer("workstation-a.example.ztlp", "whoami", None)
                .await
        );
    }

    #[tokio::test]
    async fn authorize_peer_refuses_an_unknown_service_under_default_deny() {
        let engine = PolicyEngine::from_toml(WHOAMI_POLICY).unwrap();
        assert!(
            !engine
                .authorize_peer("workstation-a.example.ztlp", "admin", None)
                .await
        );
    }

    #[tokio::test]
    async fn authorize_peer_refuses_a_bare_pubkey_when_the_ns_has_no_name() {
        let engine = PolicyEngine::from_toml(WHOAMI_POLICY).unwrap();
        let resolver = MockResolver::new();
        assert!(
            !engine
                .authorize_peer(&"ab".repeat(32), "whoami", Some(&resolver))
                .await
        );
    }

    #[tokio::test]
    async fn no_policy_file_still_means_allow_all() {
        let engine = PolicyEngine::load_or_deny(None);
        assert!(engine.authorize_peer("anyone.trs.ztlp", "www", None).await);
    }

    #[tokio::test]
    async fn a_policy_file_that_fails_to_load_denies_everything() {
        let dir = std::env::temp_dir().join(format!("ztlp-policy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("does-not-exist.toml");
        let engine = PolicyEngine::load_or_deny(Some(&missing));
        assert!(
            !engine
                .authorize_peer("workstation-a.example.ztlp", "whoami", None)
                .await,
            "a policy file the operator configured but that cannot load must fail closed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_loadable_policy_file_is_used() {
        let path = std::env::temp_dir().join(format!("ztlp-policy-ok-{}.toml", std::process::id()));
        std::fs::write(&path, WHOAMI_POLICY).unwrap();
        let engine = PolicyEngine::load_or_deny(Some(&path));
        assert!(
            engine
                .authorize_peer("workstation-a.example.ztlp", "whoami", None)
                .await
        );
        assert!(
            !engine
                .authorize_peer("stevens-macbook-pro-2.trs.ztlp", "whoami", None)
                .await
        );
        let _ = std::fs::remove_file(&path);
    }

    // ── Strict parsing: a policy the parser cannot fully read must not load ──

    fn rejects(toml: &str) {
        assert!(
            PolicyEngine::from_toml(toml).is_err(),
            "should be rejected:\n{}",
            toml
        );
    }

    #[test]
    fn strict_parser_accepts_the_panel_format_with_comments() {
        let toml = r#"
# policy.toml for gateway whoami (ztlp listen --policy)
# Rule changes need a gateway restart; group membership changes are live.
default = "deny"

# whoami.trs.ztlp
[[services]]
name = "whoami"
allow = ["workstation-a.example.ztlp", "group:ops@example.ztlp"]
# --forward whoami:127.0.0.1:8095

[[services]]
name = "ssh"
allow = []
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        assert!(engine.authorize("workstation-a.example.ztlp", "whoami"));
        assert!(!engine.authorize("workstation-a.example.ztlp", "ssh"));
    }

    #[test]
    fn strict_parser_rejects_a_misspelled_key() {
        rejects("default = \"allow\"\n[[services]]\nnmae = \"whoami\"\nallow = [\"x\"]\n");
    }

    #[test]
    fn strict_parser_rejects_an_unknown_key() {
        rejects("default = \"deny\"\nowner = \"steve\"\n");
    }

    #[test]
    fn strict_parser_rejects_a_default_that_is_not_allow_or_deny() {
        rejects("default = \"alow\"\n");
        rejects("default = allow\n");
    }

    #[test]
    fn strict_parser_rejects_name_or_allow_outside_a_service_block() {
        rejects("default = \"deny\"\nname = \"whoami\"\n");
        rejects("default = \"deny\"\nallow = [\"x\"]\n");
    }

    #[test]
    fn strict_parser_rejects_a_service_block_without_a_name() {
        rejects("default = \"deny\"\n[[services]]\nallow = [\"x\"]\n");
    }

    #[test]
    fn strict_parser_rejects_arrays_it_cannot_read() {
        rejects("[[services]]\nname = \"whoami\"\nallow = [\n  \"x\",\n]\n");
        rejects("[[services]]\nname = \"whoami\"\nallow = [\"x\"] # trailing comment\n");
    }

    #[test]
    fn strict_parser_rejects_duplicate_services() {
        rejects("[[services]]\nname = \"a\"\nallow = [\"x\"]\n[[services]]\nname = \"a\"\nallow = [\"*\"]\n");
    }

    #[tokio::test]
    async fn a_malformed_policy_file_denies_all_even_with_default_allow() {
        let path =
            std::env::temp_dir().join(format!("ztlp-policy-bad-{}.toml", std::process::id()));
        std::fs::write(
            &path,
            "default = \"allow\"\n[[services]]\nnmae = \"whoami\"\nallow = [\"x\"]\n",
        )
        .unwrap();
        let engine = PolicyEngine::load_or_deny(Some(&path));
        assert!(
            !engine
                .authorize_peer("anyone.trs.ztlp", "whoami", None)
                .await
        );
        assert!(!engine.authorize_peer("anyone.trs.ztlp", "www", None).await);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn test_group_policy_direct_user() {
        let toml = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["group:techs@tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        // FIX #2: Use canonical key format for groups
        resolver.groups.insert(
            "techs.groups.tunnel.ztlp".to_string(),
            vec![
                "alice@tunnel.ztlp".to_string(),
                "bob@tunnel.ztlp".to_string(),
            ],
        );

        // User identity directly in group
        assert!(
            engine
                .authorize_async("alice@tunnel.ztlp", "ssh", &resolver)
                .await
        );
        assert!(
            !engine
                .authorize_async("eve@tunnel.ztlp", "ssh", &resolver)
                .await
        );
    }

    #[tokio::test]
    async fn test_group_policy_device_to_owner() {
        let toml = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["group:techs@tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        // FIX #2: Use canonical key format for groups
        resolver.groups.insert(
            "techs.groups.tunnel.ztlp".to_string(),
            vec!["alice@tunnel.ztlp".to_string()],
        );
        // Device "alice.tunnel.ztlp" is owned by user "alice@tunnel.ztlp"
        resolver.devices.insert(
            "alice.tunnel.ztlp".to_string(),
            "alice@tunnel.ztlp".to_string(),
        );
        // Eve's device
        resolver
            .devices
            .insert("eve.tunnel.ztlp".to_string(), "eve@tunnel.ztlp".to_string());

        // Device resolves to owner who IS in the group
        assert!(
            engine
                .authorize_async("alice.tunnel.ztlp", "ssh", &resolver)
                .await
        );
        // Device resolves to owner who is NOT in the group
        assert!(
            !engine
                .authorize_async("eve.tunnel.ztlp", "ssh", &resolver)
                .await
        );
    }

    #[tokio::test]
    async fn test_role_policy() {
        let toml = r#"
default = "deny"

[[services]]
name = "admin"
allow = ["role:admin"]

[[services]]
name = "ssh"
allow = ["role:tech", "role:admin"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        resolver
            .users
            .insert("bob@tunnel.ztlp".to_string(), "admin".to_string());
        resolver
            .users
            .insert("alice@tunnel.ztlp".to_string(), "tech".to_string());
        resolver
            .users
            .insert("eve@tunnel.ztlp".to_string(), "user".to_string());
        // Device mappings
        resolver.devices.insert(
            "alice.tunnel.ztlp".to_string(),
            "alice@tunnel.ztlp".to_string(),
        );
        resolver
            .devices
            .insert("eve.tunnel.ztlp".to_string(), "eve@tunnel.ztlp".to_string());

        // Admin service: only admin role
        assert!(
            engine
                .authorize_async("bob@tunnel.ztlp", "admin", &resolver)
                .await
        );
        assert!(
            !engine
                .authorize_async("alice@tunnel.ztlp", "admin", &resolver)
                .await
        );

        // SSH service: tech or admin
        assert!(
            engine
                .authorize_async("alice.tunnel.ztlp", "ssh", &resolver)
                .await
        );
        assert!(
            !engine
                .authorize_async("eve.tunnel.ztlp", "ssh", &resolver)
                .await
        );
    }

    #[tokio::test]
    async fn test_mixed_patterns() {
        let toml = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["group:techs@tunnel.ztlp", "bob.tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        // FIX #2: Use canonical key format for groups
        resolver.groups.insert(
            "techs.groups.tunnel.ztlp".to_string(),
            vec!["alice@tunnel.ztlp".to_string()],
        );
        resolver.devices.insert(
            "alice.tunnel.ztlp".to_string(),
            "alice@tunnel.ztlp".to_string(),
        );

        // bob.tunnel.ztlp matches exact pattern
        assert!(
            engine
                .authorize_async("bob.tunnel.ztlp", "ssh", &resolver)
                .await
        );
        // alice.tunnel.ztlp matches via group (device → owner → group member)
        assert!(
            engine
                .authorize_async("alice.tunnel.ztlp", "ssh", &resolver)
                .await
        );
        // eve matches nothing
        assert!(
            !engine
                .authorize_async("eve.tunnel.ztlp", "ssh", &resolver)
                .await
        );
    }

    #[tokio::test]
    async fn test_group_not_found() {
        let toml = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["group:nonexistent@tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let resolver = MockResolver::new(); // Empty — no groups

        assert!(
            !engine
                .authorize_async("alice.tunnel.ztlp", "ssh", &resolver)
                .await
        );
    }

    #[tokio::test]
    async fn test_sync_authorize_ignores_group_patterns() {
        // The sync `authorize` doesn't resolve groups — it treats "group:..." as a
        // literal string, which won't match any identity. This is expected.
        let toml = r#"
default = "deny"

[[services]]
name = "ssh"
allow = ["group:techs@tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        // Sync authorize: "group:techs@tunnel.ztlp" is not == "alice.tunnel.ztlp"
        assert!(!engine.authorize("alice.tunnel.ztlp", "ssh"));
    }

    #[tokio::test]
    async fn test_matched_group_for_returns_matching_group_name() {
        // Two group: rules for the same service; identity is only in the
        // second one. matched_group_for must surface WHICH group matched,
        // not just true/false.
        let toml = r#"
default = "deny"

[[services]]
name = "web"
allow = ["group:sales@tunnel.ztlp", "group:techs@tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        // FIX #2: Use canonical key format for groups
        resolver.groups.insert(
            "sales.groups.tunnel.ztlp".to_string(),
            vec!["alice@tunnel.ztlp".to_string()],
        );
        resolver.groups.insert(
            "techs.groups.tunnel.ztlp".to_string(),
            vec!["bob@tunnel.ztlp".to_string()],
        );

        assert_eq!(
            engine
                .matched_group_for("bob@tunnel.ztlp", "web", &resolver)
                .await,
            Some("techs@tunnel.ztlp".to_string())
        );
        assert_eq!(
            engine
                .matched_group_for("alice@tunnel.ztlp", "web", &resolver)
                .await,
            Some("sales@tunnel.ztlp".to_string())
        );
    }

    #[tokio::test]
    async fn test_matched_group_for_none_when_exact_rule_matched_instead() {
        // Exact-match rule (not group:) grants access — matched_group_for
        // must return None since no GROUP record authorized it.
        let toml = r#"
default = "deny"

[[services]]
name = "web"
allow = ["alice.tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let resolver = MockResolver::new();

        assert!(
            engine.authorize("alice.tunnel.ztlp", "web"),
            "exact match should authorize"
        );
        assert_eq!(
            engine
                .matched_group_for("alice.tunnel.ztlp", "web", &resolver)
                .await,
            None
        );
    }

    #[tokio::test]
    async fn test_matched_group_for_none_when_denied() {
        let toml = r#"
default = "deny"

[[services]]
name = "web"
allow = ["group:techs@tunnel.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        resolver.groups.insert(
            "techs@tunnel.ztlp".to_string(),
            vec!["bob@tunnel.ztlp".to_string()],
        );

        assert_eq!(
            engine
                .matched_group_for("eve@tunnel.ztlp", "web", &resolver)
                .await,
            None
        );
    }

    // ── FED-4: Federated identity & group canonicalization tests ────────

    #[test]
    fn test_canonicalize_user_pattern_shorthand_to_canonical() {
        // alice@company-b.example.ztlp -> alice.users.company-b.example.ztlp
        assert_eq!(
            canonicalize_user_pattern("alice@company-b.example.ztlp"),
            Some("alice.users.company-b.example.ztlp".to_string())
        );
        assert_eq!(
            canonicalize_user_pattern("bob@company-a.example.ztlp"),
            Some("bob.users.company-a.example.ztlp".to_string())
        );
    }

    #[test]
    fn test_canonicalize_user_pattern_canonical_passthrough() {
        // alice.users.company-b.example.ztlp -> alice.users.company-b.example.ztlp
        assert_eq!(
            canonicalize_user_pattern("alice.users.company-b.example.ztlp"),
            Some("alice.users.company-b.example.ztlp".to_string())
        );
        assert_eq!(
            canonicalize_user_pattern("bob.users.company-a.example.ztlp"),
            Some("bob.users.company-a.example.ztlp".to_string())
        );
    }

    #[test]
    fn test_canonicalize_user_pattern_normalizes_whitespace_case() {
        assert_eq!(
            canonicalize_user_pattern("  Alice@Company-B.Example.Ztlp  "),
            Some("alice.users.company-b.example.ztlp".to_string())
        );
        assert_eq!(
            canonicalize_user_pattern("BOB@company-a.example.ztlp"),
            Some("bob.users.company-a.example.ztlp".to_string())
        );
    }

    #[test]
    fn test_canonicalize_user_pattern_rejects_invalid() {
        // Non-.ztlp domain
        assert_eq!(canonicalize_user_pattern("alice@example.com"), None);
        // Invalid label (empty, special chars)
        assert_eq!(
            canonicalize_user_pattern("alice@company-.example.ztlp"),
            None
        );
        assert_eq!(canonicalize_user_pattern("@company.example.ztlp"), None);
        // Empty input
        assert_eq!(canonicalize_user_pattern(""), None);
        // Malformed
        assert_eq!(canonicalize_user_pattern("alicecompany.example.ztlp"), None);
    }

    #[test]
    fn test_canonicalize_group_pattern_shorthand_to_canonical() {
        // company-b.example.ztlp:bookkeepers -> bookkeepers.groups.company-b.example.ztlp
        assert_eq!(
            canonicalize_group_pattern("company-b.example.ztlp:bookkeepers"),
            Some("bookkeepers.groups.company-b.example.ztlp".to_string())
        );
        assert_eq!(
            canonicalize_group_pattern("company-a.example.ztlp:sales"),
            Some("sales.groups.company-a.example.ztlp".to_string())
        );
    }

    #[test]
    fn test_canonicalize_group_pattern_legacy_format_to_canonical() {
        // group:bookkeepers@company-b.example.ztlp -> bookkeepers.groups.company-b.example.ztlp
        assert_eq!(
            canonicalize_group_pattern("group:bookkeepers@company-b.example.ztlp"),
            Some("bookkeepers.groups.company-b.example.ztlp".to_string())
        );
        assert_eq!(
            canonicalize_group_pattern("group:sales@company-a.example.ztlp"),
            Some("sales.groups.company-a.example.ztlp".to_string())
        );
    }

    #[test]
    fn test_canonicalize_group_pattern_canonical_passthrough() {
        // bookkeepers.groups.company-b.example.ztlp -> bookkeepers.groups.company-b.example.ztlp
        assert_eq!(
            canonicalize_group_pattern("bookkeepers.groups.company-b.example.ztlp"),
            Some("bookkeepers.groups.company-b.example.ztlp".to_string())
        );
        assert_eq!(
            canonicalize_group_pattern("sales.groups.company-a.example.ztlp"),
            Some("sales.groups.company-a.example.ztlp".to_string())
        );
    }

    #[test]
    fn test_canonicalize_group_pattern_normalizes_whitespace_case() {
        assert_eq!(
            canonicalize_group_pattern("  Company-B.Example.Ztlp:Bookkeepers  "),
            Some("bookkeepers.groups.company-b.example.ztlp".to_string())
        );
        assert_eq!(
            canonicalize_group_pattern("group:Sales@Company-A.Example.Ztlp"),
            Some("sales.groups.company-a.example.ztlp".to_string())
        );
    }

    #[test]
    fn test_canonicalize_group_pattern_rejects_invalid() {
        // Non-.ztlp domain
        assert_eq!(
            canonicalize_group_pattern("company-b.example.com:bookkeepers"),
            None
        );
        // Invalid group name (empty, special chars)
        assert_eq!(canonicalize_group_pattern("company.example.ztlp:"), None);
        assert_eq!(
            canonicalize_group_pattern("company.example.ztlp:book_keepers"),
            None
        );
        // Empty input
        assert_eq!(canonicalize_group_pattern(""), None);
        // Malformed
        assert_eq!(canonicalize_group_pattern("company.example.ztlp"), None);
    }

    #[test]
    fn test_format_group_badge_from_canonical() {
        // bookkeepers.groups.company-b.example.ztlp -> company-b.example.ztlp:bookkeepers
        assert_eq!(
            format_group_badge("bookkeepers.groups.company-b.example.ztlp"),
            Some("company-b.example.ztlp:bookkeepers".to_string())
        );
        assert_eq!(
            format_group_badge("sales.groups.company-a.example.ztlp"),
            Some("company-a.example.ztlp:sales".to_string())
        );
    }

    #[test]
    fn test_format_group_badge_from_legacy_format() {
        // group:bookkeepers@company-b.example.ztlp -> company-b.example.ztlp:bookkeepers
        assert_eq!(
            format_group_badge("group:bookkeepers@company-b.example.ztlp"),
            Some("company-b.example.ztlp:bookkeepers".to_string())
        );
        assert_eq!(
            format_group_badge("group:sales@company-a.example.ztlp"),
            Some("company-a.example.ztlp:sales".to_string())
        );
    }

    #[test]
    fn test_format_group_badge_rejects_invalid() {
        // Not a valid group pattern
        assert_eq!(format_group_badge("alice.users.company.example.ztlp"), None);
        assert_eq!(format_group_badge(""), None);
        assert_eq!(format_group_badge("company.example.ztlp:bookkeepers"), None);
    }

    #[tokio::test]
    async fn test_federated_group_rule_with_shorthand() {
        // Rule: company-b.example.ztlp:bookkeepers
        // Identity: alice.users.company-b.example.ztlp (member of bookkeepers.groups.company-b.example.ztlp)
        // Expected: ALLOW
        let toml = r#"
default = "deny"

[[services]]
name = "powerbooks"
allow = ["company-b.example.ztlp:bookkeepers"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        resolver.groups.insert(
            "bookkeepers.groups.company-b.example.ztlp".to_string(),
            vec!["alice.users.company-b.example.ztlp".to_string()],
        );

        assert!(
            engine
                .authorize_async(
                    "alice.users.company-b.example.ztlp",
                    "powerbooks",
                    &resolver
                )
                .await,
            "Federated group rule with shorthand should authorize member"
        );
        assert!(
            !engine
                .authorize_async("bob.users.company-b.example.ztlp", "powerbooks", &resolver)
                .await,
            "Non-member should be denied"
        );
    }

    #[tokio::test]
    async fn test_federated_group_rule_with_legacy_format() {
        // Rule: group:bookkeepers@company-b.example.ztlp
        // Identity: alice.users.company-b.example.ztlp (member of bookkeepers.groups.company-b.example.ztlp)
        // Expected: ALLOW
        let toml = r#"
default = "deny"

[[services]]
name = "powerbooks"
allow = ["group:bookkeepers@company-b.example.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        resolver.groups.insert(
            "bookkeepers.groups.company-b.example.ztlp".to_string(),
            vec!["alice.users.company-b.example.ztlp".to_string()],
        );

        assert!(
            engine
                .authorize_async(
                    "alice.users.company-b.example.ztlp",
                    "powerbooks",
                    &resolver
                )
                .await,
            "Legacy format rule should authorize member"
        );
        assert!(
            !engine
                .authorize_async("bob.users.company-b.example.ztlp", "powerbooks", &resolver)
                .await,
            "Non-member should be denied"
        );
    }

    #[tokio::test]
    async fn test_federated_user_rule_shorthand() {
        // Rule: alice@company-b.example.ztlp
        // Identity: alice.users.company-b.example.ztlp
        // Expected: ALLOW (exact match after canonicalization)
        let toml = r#"
default = "deny"

[[services]]
name = "powerbooks"
allow = ["alice@company-b.example.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let resolver = MockResolver::new();

        assert!(
            engine
                .authorize_async(
                    "alice.users.company-b.example.ztlp",
                    "powerbooks",
                    &resolver
                )
                .await,
            "Federated user rule with shorthand should authorize canonical user"
        );
        assert!(
            !engine
                .authorize_async("bob.users.company-b.example.ztlp", "powerbooks", &resolver)
                .await,
            "Different user should be denied"
        );
    }

    #[tokio::test]
    async fn test_federated_group_revoke_immediately_denies() {
        // Simulate partner domain revocation: group becomes empty
        let toml = r#"
default = "deny"

[[services]]
name = "powerbooks"
allow = ["company-b.example.ztlp:bookkeepers"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        resolver.groups.insert(
            "bookkeepers.groups.company-b.example.ztlp".to_string(),
            vec!["alice.users.company-b.example.ztlp".to_string()],
        );

        // First: member is authorized
        assert!(
            engine
                .authorize_async(
                    "alice.users.company-b.example.ztlp",
                    "powerbooks",
                    &resolver
                )
                .await
        );

        // Simulate revoke: remove all members from the group
        resolver.groups.insert(
            "bookkeepers.groups.company-b.example.ztlp".to_string(),
            vec![],
        );

        // Now: member is denied immediately
        assert!(
            !engine
                .authorize_async(
                    "alice.users.company-b.example.ztlp",
                    "powerbooks",
                    &resolver
                )
                .await,
            "Revoked member should be denied immediately"
        );
    }

    #[tokio::test]
    async fn test_matched_group_for_federated_shorthand() {
        // Rule: company-b.example.ztlp:bookkeepers
        // Identity: alice.users.company-b.example.ztlp (member)
        // Expected: Some("company-b.example.ztlp:bookkeepers")
        let toml = r#"
default = "deny"

[[services]]
name = "powerbooks"
allow = ["company-b.example.ztlp:bookkeepers"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        resolver.groups.insert(
            "bookkeepers.groups.company-b.example.ztlp".to_string(),
            vec!["alice.users.company-b.example.ztlp".to_string()],
        );

        let matched = engine
            .matched_group_for(
                "alice.users.company-b.example.ztlp",
                "powerbooks",
                &resolver,
            )
            .await;
        assert_eq!(
            matched,
            Some("company-b.example.ztlp:bookkeepers".to_string()),
            "matched_group_for should return the shorthand form"
        );
    }

    #[tokio::test]
    async fn test_federated_device_to_owner_with_group_rule() {
        // Rule: company-b.example.ztlp:bookkeepers
        // Identity: alice-laptop.company-b.example.ztlp (device owned by alice.users.company-b.example.ztlp)
        // Expected: ALLOW via device -> owner -> group member chain
        let toml = r#"
default = "deny"

[[services]]
name = "powerbooks"
allow = ["company-b.example.ztlp:bookkeepers"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();
        resolver.groups.insert(
            "bookkeepers.groups.company-b.example.ztlp".to_string(),
            vec!["alice.users.company-b.example.ztlp".to_string()],
        );
        resolver.devices.insert(
            "alice-laptop.company-b.example.ztlp".to_string(),
            "alice.users.company-b.example.ztlp".to_string(),
        );

        assert!(
            engine
                .authorize_async(
                    "alice-laptop.company-b.example.ztlp",
                    "powerbooks",
                    &resolver
                )
                .await,
            "Device should authorize via owner group membership"
        );
    }

    // ==================== CodeRabbit Fix Tests ====================

    #[tokio::test]
    async fn test_fix1_sync_authorize_peer_federated_user_matching() {
        // FIX #1: Synchronous authorize_peer() with allow = ["alice@company-b.example.ztlp"]
        // should authorize alice.users.company-b.example.ztlp and deny bob.users.company-b.example.ztlp
        let toml = r#"
default = "deny"

[[services]]
name = "powerbooks"
allow = ["alice@company-b.example.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();

        // Synchronous authorize_peer with NO resolver (tests sync match_pattern)
        assert!(
            engine
                .authorize_peer("alice.users.company-b.example.ztlp", "powerbooks", None)
                .await,
            "FIX #1: Sync path should match alice@domain shorthand against canonical identity"
        );

        assert!(
            !engine
                .authorize_peer("bob.users.company-b.example.ztlp", "powerbooks", None)
                .await,
            "FIX #1: Sync path should deny non-matching user"
        );
    }

    #[tokio::test]
    async fn test_fix2_empty_canonical_group_no_legacy_fallback() {
        // FIX #2: Revoked/empty canonical group should NOT fall back to stale legacy entry
        // bookkeepers.groups.company-b.example.ztlp -> [] should NOT query bookkeepers@company-b.example.ztlp
        let toml = r#"
default = "deny"

[[services]]
name = "powerbooks"
allow = ["bookkeepers.groups.company-b.example.ztlp"]
"#;
        let engine = PolicyEngine::from_toml(toml).unwrap();
        let mut resolver = MockResolver::new();

        // Canonical group is EMPTY (revoked)
        resolver.groups.insert(
            "bookkeepers.groups.company-b.example.ztlp".to_string(),
            vec![],
        );

        // Legacy group has stale members (should NOT be used!)
        resolver.groups.insert(
            "bookkeepers@company-b.example.ztlp".to_string(),
            vec!["alice.users.company-b.example.ztlp".to_string()],
        );

        // FIX #2: Empty canonical group MUST NOT fall back to legacy across all 3 group syntaxes
        assert!(
            !engine
                .authorize_async(
                    "alice.users.company-b.example.ztlp",
                    "powerbooks",
                    &resolver
                )
                .await,
            "FIX #2: Empty canonical group should NOT fall back to stale legacy members"
        );
        for pattern in [
            "group:bookkeepers@company-b.example.ztlp",
            "company-b.example.ztlp:bookkeepers",
        ] {
            let case_toml = format!(
                "default = \"deny\"\n\n[[services]]\nname = \"powerbooks\"\nallow = [\"{pattern}\"]\n"
            );
            let case_engine = PolicyEngine::from_toml(&case_toml).unwrap();
            assert!(
                !case_engine
                    .authorize_async(
                        "alice.users.company-b.example.ztlp",
                        "powerbooks",
                        &resolver
                    )
                    .await,
                "pattern {pattern} must not fall back to stale legacy entry when canonical group is empty"
            );
        }
    }

    #[test]
    fn test_fix3_parse_at_delimiter_before_users_marker() {
        // FIX #3: canonicalize_user_pattern should parse @ BEFORE .users.
        // alice@dept.users.example.ztlp should parse as alice.users.dept.users.example.ztlp
        assert_eq!(
            canonicalize_user_pattern("alice@dept.users.example.ztlp"),
            Some("alice.users.dept.users.example.ztlp".to_string()),
            "FIX #3: @ shorthand should be parsed before .users. marker"
        );
    }

    #[test]
    fn test_fix3_parse_colon_before_groups_marker() {
        // FIX #3: canonicalize_group_pattern should parse : and group: BEFORE .groups.
        // dept.groups.example.ztlp:bookkeepers should parse cleanly
        assert_eq!(
            canonicalize_group_pattern("dept.groups.example.ztlp:bookkeepers"),
            Some("bookkeepers.groups.dept.groups.example.ztlp".to_string()),
            "FIX #3: : shorthand should be parsed before .groups. marker"
        );

        // Also test legacy format works
        assert_eq!(
            canonicalize_group_pattern("group:bookkeepers@company-b.example.ztlp"),
            Some("bookkeepers.groups.company-b.example.ztlp".to_string()),
            "FIX #3: Legacy format should still work"
        );
    }
}
