//! Stage-2 multi-candidate SVC record helpers (v0.35.x).
//!
//! Background: a gateway bound to `0.0.0.0` (required for multi-NIC /
//! split-tunnel-VPN hosts) historically published a SVC record carrying a
//! single `address`, or — when bound to the wildcard — surrendered and
//! published KEY only (no SVC), leaving whole customer fleets undialable.
//!
//! Stage 2 makes the gateway enumerate every reachable address (all NICs +
//! the relay backstop) and publish them ALL as an ordered candidate set, so
//! the CLIENT can rank them against its own local subnets (ICE-style) and
//! dial the reachable one. The SVC wire record stays backward compatible:
//!
//! - `address`  — the single best candidate (UNCHANGED; old clients read it).
//! - `addresses`— comma-joined `ip:port` list of ALL candidates, best-first
//!                (NEW; new clients split + rank + race/failover over it).
//!
//! The NS stores SVC `data` as an opaque CBOR map and re-encodes it verbatim
//! on serve (`validate_record_data(:svc,_) -> :ok`), so adding the `addresses`
//! key requires NO NS (Elixir) change. Back-compat matrix:
//!
//! | gateway \ client | OLD (reads `address`)        | NEW (reads `addresses`)      |
//! |------------------|------------------------------|------------------------------|
//! | OLD (no `addresses`) | single addr (today)      | absent → falls back to `address` |
//! | NEW (`addresses`)    | reads `address`=best, ignores unknown key | full list → rank → dial |
//!
//! This module holds the PURE, dependency-light pieces so they're trivially
//! unit-testable; the gateway-publish and client-resolve call sites in
//! `ztlp-cli.rs` wire them into the live NS heartbeat / connect paths.

use std::net::{IpAddr, SocketAddr};

/// Hard cap on advertised candidates (mirrors `local_candidates::MAX_CANDIDATES`
/// plus one slot for the relay backstop). Keeps the SVC CBOR comfortably under
/// the NS UDP response budget even with long IPv6 literals.
pub const MAX_ADVERTISED: usize = 9;

/// Whether a relay SocketAddr is a publicly reachable endpoint worth
/// advertising in the SVC record (CodeRabbit PR#164 [3]).
///
/// Hosted stacks pass `--relay relay:23095`; resolving that name yields a
/// Docker-internal (RFC1918 / link-local / loopback) address that works for
/// in-network registration but is UNREACHABLE for remote clients. Advertising
/// it wastes a candidate slot and forces clients to fall through to other
/// candidates. Only globally-routable addresses (or an explicit numeric
/// `--relay` IP) belong in the public SVC record.
///
/// Excludes: loopback (127.0.0.0/8, ::1), private RFC1918 (10.0.0.0/8,
/// 172.16.0.0/12, 192.168.0.0/16), link-local (169.254.0.0/16, fe80::/10),
/// unique-local IPv6 (fc00::/7), unspecified (0.0.0.0, ::), and multicast.
pub fn is_globally_routable_relay(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                // 100.64.0.0/10 (CGNAT) and 192.0.0.0/24 etc. are also
                // non-globally-routable; treat anything in shared/common
                // local space as unreachable.
                && !is_shared_address_space_v4(&v4)
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                // Unique-local fc00::/7 — first 7 bits are 1111110/1111111.
                && (v6.octets()[0] & 0xFE) != 0xFC
                // Link-local fe80::/10 — top 10 bits are 111110.
                && !(v6.octets()[0] == 0xFE && (v6.octets()[1] & 0xC0) == 0x80)
        }
    }
}

/// IPv4 shared/common address space beyond the classic RFC1918 ranges:
/// 100.64.0.0/10 (CGNAT), 192.0.2.0/24 (TEST-NET-1), 198.51.100.0/24
/// (TEST-NET-2), 203.0.113.0/24 (TEST-NET-3), 192.0.0.0/24 (IETF protocol
/// assignments), 198.18.0.0/15 (benchmarking), 240.0.0.0/4 (reserved).
fn is_shared_address_space_v4(v4: &std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    // 100.64.0.0/10
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return true;
    }
    // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (documentation)
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return true;
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return true;
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if o[0] == 198 && (18..=19).contains(&o[1]) {
        return true;
    }
    // 240.0.0.0/4 (reserved for future use)
    if o[0] >= 240 {
        return true;
    }
    false
}

/// Assemble the ordered advertised-candidate set a gateway publishes in its
/// SVC record.
///
/// `local` is the gateway's enumerated, already-filtered local NIC addresses
/// (from `local_candidates::enumerate_local_candidates`), in deterministic OS
/// order. `relay` is the optional relay backstop the box registers with.
///
/// Ordering: locals first (a same-LAN operator should prefer them), relay
/// LAST (it's the universal backstop — class `Relay` on the client ranker).
/// De-duplicated (stable, first occurrence wins) and capped at
/// [`MAX_ADVERTISED`]. Returns the addresses as `ip:port` strings ready for
/// the CBOR `addresses` field; element 0 is also used as the legacy single
/// `address` field for old clients.
///
/// May return empty (wildcard bind, no usable NIC, no relay) — the caller
/// then publishes KEY only, exactly as before, so this never regresses a box
/// that genuinely has nothing routable to advertise.
pub fn assemble_advertised(local: &[SocketAddr], relay: Option<SocketAddr>) -> Vec<String> {
    let mut ordered: Vec<SocketAddr> = Vec::with_capacity(local.len() + 1);
    for a in local {
        ordered.push(*a);
    }
    if let Some(r) = relay {
        ordered.push(r);
    }
    // Stable de-dup preserving first-seen order.
    let mut seen: Vec<SocketAddr> = Vec::with_capacity(ordered.len());
    let mut out: Vec<String> = Vec::with_capacity(ordered.len());
    for a in ordered {
        if seen.contains(&a) {
            continue;
        }
        seen.push(a);
        out.push(a.to_string());
        if out.len() >= MAX_ADVERTISED {
            break;
        }
    }
    out
}

/// Encode a candidate list into the SVC `addresses` CBOR field value
/// (comma-joined `ip:port`). The inverse of [`parse_addresses_field`].
pub fn encode_addresses_field(candidates: &[String]) -> String {
    candidates.join(",")
}

/// Parse the SVC `addresses` field value back into socket addresses.
///
/// Splits on commas, trims whitespace, parses each as a `SocketAddr`, and
/// SKIPS any element that doesn't parse (forward-compat: a future gateway
/// could append a candidate shape an older client doesn't understand without
/// breaking the whole list). Order is preserved (best-first as published).
pub fn parse_addresses_field(value: &str) -> Vec<SocketAddr> {
    value
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .collect()
}

/// Resolve the effective ordered candidate list from a parsed SVC record's
/// two fields, applying back-compat precedence:
///
/// 1. If `addresses` is present and yields ≥1 parseable candidate, use it.
/// 2. Otherwise fall back to the single `address` (old-gateway records).
/// 3. Otherwise empty.
///
/// Pass the raw field strings exactly as extracted from the CBOR map
/// (`None` when the key is absent).
pub fn resolve_candidates(address: Option<&str>, addresses: Option<&str>) -> Vec<SocketAddr> {
    if let Some(list) = addresses {
        let parsed = parse_addresses_field(list);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    match address.and_then(|a| a.trim().parse::<SocketAddr>().ok()) {
        Some(a) => vec![a],
        None => Vec::new(),
    }
}

/// Rank a resolved candidate list client-side using the shared ICE-style
/// priority ladder ([`crate::candidate_priority`]) against the client's own
/// local subnets, returning addresses ordered best-first (highest priority
/// dialed first). A stable sort preserves publish order within a priority
/// tier. This is the "only the client can judge reachability" half of the
/// ICE design: the same published set ranks differently for a same-LAN
/// operator (LAN candidate → 250) vs a remote operator (relay/public → lower).
pub fn rank_candidates(
    candidates: &[SocketAddr],
    client_subnets: &[(std::net::IpAddr, u8)],
) -> Vec<SocketAddr> {
    let ranked = crate::candidate_priority::prioritize(candidates, None, None, client_subnets);
    ranked.into_iter().map(|c| c.addr).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    fn sa(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port))
    }

    // ── is_globally_routable_relay (CodeRabbit PR#164 [3]) ──────────

    #[test]
    fn relay_private_ipv4_ranges_are_not_globally_routable() {
        // RFC1918 private space — Docker-internal relay addresses.
        assert!(!is_globally_routable_relay(sa(10, 0, 0, 5, 23095)));
        assert!(!is_globally_routable_relay(sa(172, 16, 0, 5, 23095)));
        assert!(!is_globally_routable_relay(sa(172, 31, 255, 254, 23095)));
        assert!(!is_globally_routable_relay(sa(192, 168, 1, 50, 23095)));
        // Loopback.
        assert!(!is_globally_routable_relay(sa(127, 0, 0, 1, 23095)));
        // Link-local.
        assert!(!is_globally_routable_relay(sa(169, 254, 1, 1, 23095)));
        // Unspecified.
        assert!(!is_globally_routable_relay(sa(0, 0, 0, 0, 23095)));
        // CGNAT shared space.
        assert!(!is_globally_routable_relay(sa(100, 64, 0, 1, 23095)));
        assert!(!is_globally_routable_relay(sa(100, 127, 255, 254, 23095)));
        // Documentation / benchmark / reserved.
        assert!(!is_globally_routable_relay(sa(192, 0, 2, 1, 23095)));
        assert!(!is_globally_routable_relay(sa(198, 51, 100, 1, 23095)));
        assert!(!is_globally_routable_relay(sa(203, 0, 113, 1, 23095)));
        assert!(!is_globally_routable_relay(sa(198, 18, 0, 1, 23095)));
        assert!(!is_globally_routable_relay(sa(240, 0, 0, 1, 23095)));
    }

    #[test]
    fn relay_public_ipv4_is_globally_routable() {
        assert!(is_globally_routable_relay(sa(44, 230, 7, 100, 23095)));
        assert!(is_globally_routable_relay(sa(8, 8, 8, 8, 23095)));
        // 172.32.x is OUTSIDE the RFC1918 172.16/12 block.
        assert!(is_globally_routable_relay(sa(172, 32, 0, 1, 23095)));
        // 100.63.x is OUTSIDE CGNAT 100.64/10.
        assert!(is_globally_routable_relay(sa(100, 63, 255, 255, 23095)));
    }

    #[test]
    fn relay_private_ipv6_ranges_are_not_globally_routable() {
        fn sa6(octets: [u8; 16], port: u16) -> SocketAddr {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0))
        }
        // Loopback ::1
        let mut lo = [0u8; 16];
        lo[15] = 1;
        assert!(!is_globally_routable_relay(sa6(lo, 23095)));
        // Unique-local fc00::/7 and fd00::/8.
        let mut ul = [0u8; 16];
        ul[0] = 0xfc;
        assert!(!is_globally_routable_relay(sa6(ul, 23095)));
        ul[0] = 0xfd;
        assert!(!is_globally_routable_relay(sa6(ul, 23095)));
        // Link-local fe80::/10.
        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        assert!(!is_globally_routable_relay(sa6(ll, 23095)));
        // Unspecified ::
        assert!(!is_globally_routable_relay(sa6([0u8; 16], 23095)));
    }

    #[test]
    fn relay_public_ipv6_is_globally_routable() {
        fn sa6(octets: [u8; 16], port: u16) -> SocketAddr {
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0))
        }
        // 2001:db8::/32 documentation is technically non-globally-routable
        // per RFC3849, but we only filter the private/link-local/ULA spaces
        // called out by the remark; a public GUA passes.
        let mut gua = [0u8; 16];
        gua[0] = 0x20;
        gua[1] = 0x01;
        gua[2] = 0x0d;
        gua[3] = 0xb8;
        assert!(is_globally_routable_relay(sa6(gua, 23095)));
    }

    // ── assemble_advertised ──────────────────────────────────────────

    #[test]
    fn assemble_locals_then_relay_in_order() {
        let local = vec![sa(10, 69, 94, 151, 23095), sa(192, 168, 1, 5, 23095)];
        let relay = Some(sa(44, 230, 7, 100, 23095));
        let out = assemble_advertised(&local, relay);
        assert_eq!(
            out,
            vec![
                "10.69.94.151:23095".to_string(),
                "192.168.1.5:23095".to_string(),
                "44.230.7.100:23095".to_string(),
            ]
        );
    }

    #[test]
    fn assemble_dedups_relay_that_equals_a_local() {
        // A box bound concretely to the relay's own addr shouldn't list it twice.
        let local = vec![sa(44, 230, 7, 100, 23095)];
        let relay = Some(sa(44, 230, 7, 100, 23095));
        let out = assemble_advertised(&local, relay);
        assert_eq!(out, vec!["44.230.7.100:23095".to_string()]);
    }

    #[test]
    fn assemble_relay_only_when_no_locals() {
        // NAT'd box bound 0.0.0.0 with no routable NIC enumerated but a relay
        // configured → publishes the relay as its sole candidate (this is what
        // replaces the decaying out-of-band `ns register --address relay` hack).
        let out = assemble_advertised(&[], Some(sa(44, 230, 7, 100, 23095)));
        assert_eq!(out, vec!["44.230.7.100:23095".to_string()]);
    }

    #[test]
    fn assemble_empty_when_nothing_to_advertise() {
        // Wildcard bind, no NIC, no relay → empty → caller publishes KEY only
        // (no regression vs today's surrender path).
        assert!(assemble_advertised(&[], None).is_empty());
    }

    #[test]
    fn assemble_caps_at_max_advertised() {
        let local: Vec<SocketAddr> = (0..20).map(|i| sa(10, 0, 0, i as u8 + 1, 23095)).collect();
        let out = assemble_advertised(&local, Some(sa(44, 230, 7, 100, 23095)));
        assert_eq!(out.len(), MAX_ADVERTISED);
    }

    // ── encode / parse round-trip ────────────────────────────────────

    #[test]
    fn encode_then_parse_round_trips() {
        let cands = vec![
            "10.69.94.151:23095".to_string(),
            "44.230.7.100:23095".to_string(),
        ];
        let field = encode_addresses_field(&cands);
        assert_eq!(field, "10.69.94.151:23095,44.230.7.100:23095");
        let parsed = parse_addresses_field(&field);
        assert_eq!(
            parsed,
            vec![sa(10, 69, 94, 151, 23095), sa(44, 230, 7, 100, 23095)]
        );
    }

    #[test]
    fn parse_skips_unparseable_elements_forward_compat() {
        // A future gateway appends a candidate shape we don't grok; we keep the
        // ones we DO understand rather than discarding the whole list.
        let parsed = parse_addresses_field("10.0.0.1:23095,garbage,192.168.1.9:23095");
        assert_eq!(
            parsed,
            vec![sa(10, 0, 0, 1, 23095), sa(192, 168, 1, 9, 23095)]
        );
    }

    #[test]
    fn parse_tolerates_whitespace_and_empties() {
        let parsed = parse_addresses_field(" 10.0.0.1:23095 , ,192.168.1.9:23095,");
        assert_eq!(
            parsed,
            vec![sa(10, 0, 0, 1, 23095), sa(192, 168, 1, 9, 23095)]
        );
    }

    // ── resolve_candidates back-compat precedence ────────────────────

    #[test]
    fn resolve_prefers_addresses_list_when_present() {
        let out = resolve_candidates(
            Some("44.230.7.100:23095"),
            Some("10.69.94.151:23095,44.230.7.100:23095"),
        );
        assert_eq!(
            out,
            vec![sa(10, 69, 94, 151, 23095), sa(44, 230, 7, 100, 23095)]
        );
    }

    #[test]
    fn resolve_falls_back_to_single_address_when_no_addresses_key() {
        // OLD gateway record: only `address`. NEW client must still resolve it.
        let out = resolve_candidates(Some("10.69.94.151:23095"), None);
        assert_eq!(out, vec![sa(10, 69, 94, 151, 23095)]);
    }

    #[test]
    fn resolve_falls_back_when_addresses_all_unparseable() {
        let out = resolve_candidates(Some("10.69.94.151:23095"), Some("garbage,more-garbage"));
        assert_eq!(out, vec![sa(10, 69, 94, 151, 23095)]);
    }

    #[test]
    fn resolve_empty_when_nothing_resolvable() {
        assert!(resolve_candidates(None, None).is_empty());
        assert!(resolve_candidates(Some("not-an-addr"), Some("also-bad")).is_empty());
    }

    // ── rank_candidates (client-side ICE ranking) ────────────────────

    #[test]
    fn rank_same_lan_operator_prefers_lan_over_relay() {
        // Operator on 10.69.94.0/24; box published [10.69.94.151 (LAN), relay].
        let cands = vec![sa(44, 230, 7, 100, 23095), sa(10, 69, 94, 151, 23095)];
        let subnets = vec![(IpAddr::V4(Ipv4Addr::new(10, 69, 94, 10)), 24u8)];
        let ranked = rank_candidates(&cands, &subnets);
        // LAN (same-subnet, 250) must rank ahead of the public relay (160).
        assert_eq!(ranked[0], sa(10, 69, 94, 151, 23095));
        assert_eq!(ranked[1], sa(44, 230, 7, 100, 23095));
    }

    #[test]
    fn rank_remote_operator_still_includes_relay_path() {
        // Remote operator: no matching local subnet. Both candidates survive so
        // a failover dial can still reach the box via the relay even though the
        // published LAN addr is unroutable for this operator.
        let cands = vec![sa(192, 168, 1, 5, 23095), sa(44, 230, 7, 100, 23095)];
        let ranked = rank_candidates(&cands, &[]);
        assert_eq!(ranked.len(), 2);
        assert!(ranked.contains(&sa(44, 230, 7, 100, 23095)));
    }
}
