//! Interop vector: CLIENT_ROUTE_V3 (0x5A 0x37 0x10) and GATEWAY_REGISTER_V3
//! (0x5A 0x37 0x11) frames signed with an Ed25519 identity key, exactly as
//! `ztlp agent` / `ztlp connect` will emit them under V3 relay authorization.
//!
//! The Elixir relay (`relay/test/ztlp_relay/relay_auth_v3_test.exs`) reads
//! the fixture written here and verifies the signatures byte-for-byte, proving
//! the cross-language wire format is identical.

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use ztlp_proto::relay_auth_v3::{build_client_route_v3, build_gateway_register_v3};

/// Deterministic test seed (NOT a real key — this is a golden vector).
const TEST_SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

#[test]
fn relay_auth_v3_golden_vectors_are_written_for_elixir_verification() {
    let seed: [u8; 32] = hex::decode(TEST_SEED_HEX).unwrap().try_into().unwrap();
    let signing_key = SigningKey::from_bytes(&seed);

    // CLIENT_ROUTE_V3 vector
    let node_id_cr = [0x01u8; 16];
    let zone_cr = "example.ztlp";
    let service_cr = "demo-dashboard";
    let ts_cr: i64 = 1_800_000_000;

    let frame_cr = build_client_route_v3(&node_id_cr, zone_cr, service_cr, ts_cr, &signing_key)
        .expect("build_client_route_v3 failed");

    // GATEWAY_REGISTER_V3 vector
    let node_id_gr = [0x02u8; 16];
    let zone_gr = "example.ztlp";
    let mut service_gr = [0u8; 16];
    service_gr[..3].copy_from_slice(b"gw-");
    let ttl_gr: u32 = 60;
    let ts_gr: i64 = 1_800_000_000;

    let frame_gr = build_gateway_register_v3(
        &node_id_gr,
        zone_gr,
        &service_gr,
        ttl_gr,
        ts_gr,
        &signing_key,
    )
    .expect("build_gateway_register_v3 failed");

    // Write fixture for Elixir relay test
    let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
    let pubkey_hex = hex(&signing_key.verifying_key().to_bytes());

    let json = format!(
        r#"{{
  "client_route_v3": {{
    "node_id_hex": "{}",
    "zone_id": "{}",
    "service": "{}",
    "timestamp": {},
    "ed25519_pubkey_hex": "{}",
    "ed25519_privkey_seed_hex": "{}",
    "frame_hex": "{}"
  }},
  "gateway_register_v3": {{
    "node_id_hex": "{}",
    "zone_id": "{}",
    "service_hex": "{}",
    "ttl": {},
    "timestamp": {},
    "ed25519_pubkey_hex": "{}",
    "ed25519_privkey_seed_hex": "{}",
    "frame_hex": "{}"
  }}
}}
"#,
        hex(&node_id_cr),
        zone_cr,
        service_cr,
        ts_cr,
        pubkey_hex,
        TEST_SEED_HEX,
        hex(&frame_cr),
        hex(&node_id_gr),
        zone_gr,
        hex(&service_gr),
        ttl_gr,
        ts_gr,
        pubkey_hex,
        TEST_SEED_HEX,
        hex(&frame_gr)
    );

    let out: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("relay")
        .join("test")
        .join("fixtures")
        .join("relay_auth_v3_vector.json");

    fs::create_dir_all(out.parent().unwrap()).unwrap();
    fs::write(&out, &json).unwrap();

    // Sanity check: the fixture was written and contains the expected fields
    let content = fs::read_to_string(&out).unwrap();
    assert!(content.contains("client_route_v3"));
    assert!(content.contains("gateway_register_v3"));
    assert!(content.contains("frame_hex"));
}
