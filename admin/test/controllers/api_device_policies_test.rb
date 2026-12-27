# frozen_string_literal: true

# Admin Panel Phase 3B (spec §11): the SIGNED agent policy-pull endpoint
#   GET /api/v1/devices/:node_id/policy
#
# The device authenticates with its own Ed25519 key over the canonical request
# string ("GET\n<path>\n<timestamp>\n", ±300 s replay window); the response
# policy is signed with the zone authority key (zone.authority_seed_ct).
#
# Verified here end to end with real OpenSSL Ed25519 keys: signature
# verification, replay rejection, disabled/revoked refusal, unknown device,
# unconfigured zone authority (503), and the returned policy signature is
# verified against the zone's public key over the EXACT canonical JSON bytes.
require "test_helper"

class ApiDevicePoliciesTest < ActionDispatch::IntegrationTest
  setup do
    @zone_seed, @zone_pub = Ztlp::Ed25519.generate
    @zone = Zone.create!(name: "policytest.ztlp",
                         ns_addr: "127.0.0.1:23096",
                         authority_seed_ct: @zone_seed,
                         relay_addrs: [ "relay1.example.ztlp:23099", "relay2.example.ztlp:23099" ])

    @device_seed, @device_pub = Ztlp::Ed25519.generate
    @node_id = "ab" * 16
    @device = @zone.devices.create!(name: "policy-laptop", status: "enrolled",
                                    node_id_hex: @node_id, signing_pubkey_hex: @device_pub,
                                    key_source: "unknown", assurance: 1)
  end

  # ── helpers ──────────────────────────────────────────────────────

  def policy_url(node_id = @node_id)
    "/api/v1/devices/#{node_id}/policy"
  end

  # Sign the canonical request string with the device key and GET the policy.
  def get_policy(node_id = @node_id, seed: @device_seed, timestamp: Time.now.to_i, signature: nil)
    path = "/api/v1/devices/#{node_id}/policy"
    canonical = "GET\n#{path}\n#{timestamp}\n"
    sig = signature || Ztlp::Ed25519.sign(seed_hex: seed, message: canonical)
    get policy_url(node_id), headers: { "X-ZTLP-Timestamp" => timestamp.to_s,
                                        "X-ZTLP-Signature" => sig }
  end

  # ── happy path ───────────────────────────────────────────────────

  test "signed pull returns the zone policy signed by the zone authority" do
    get_policy
    assert_response :success, "expected 200, got #{response.status}: #{response.body}"
    body = response.parsed_body
    assert body["policy"], "missing policy in response"
    assert body["signature_hex"], "missing signature_hex"
    assert body["signer_pubkey_hex"], "missing signer_pubkey_hex"

    policy = body["policy"]
    assert_equal 1, policy["version"]
    assert_equal @zone.name, policy["zone"]
    # expires_at must be an integer (u64) — the Rust consumer requires it;
    # an ActiveSupport::Duration would serialize as a string and fail verify.
    assert_kind_of Integer, policy["issued_at"]
    assert_kind_of Integer, policy["expires_at"]
    assert_operator policy["issued_at"], :<=, Time.now.to_i
    assert_operator policy["expires_at"], :>, policy["issued_at"]
    assert_equal @zone.relay_addrs.sort, policy["tunnel"]["relays"].sort
    assert_equal false, policy["tunnel"]["prefer_relay"]
    assert_includes policy["dns"]["zones"], @zone.name
    assert_kind_of Array, policy["pinned_gateways"]
    assert_kind_of Array, policy["service_allow_list"]

    # The signer is the zone authority's public key...
    assert_equal @zone_pub, body["signer_pubkey_hex"]

    # ...and the signature verifies over the EXACT canonical JSON bytes.
    canonical = Ztlp::Ed25519.canonical_json(policy)
    assert Ztlp::Ed25519.verify(pubkey_hex: @zone_pub, message: canonical,
                                signature_hex: body["signature_hex"]),
           "policy signature does not verify over the canonical JSON"
  end

  test "policy signature is verifiable with raw OpenSSL (independent of the app helper)" do
    get_policy
    assert_response :success
    body = response.parsed_body
    canonical = Ztlp::Ed25519.canonical_json(body["policy"])

    pub_key = OpenSSL::PKey.new_raw_public_key("ED25519", [ @zone_pub ].pack("H*"))
    assert pub_key.verify(nil, [ body["signature_hex"] ].pack("H*"), canonical),
           "OpenSSL Ed25519 verification of the policy signature failed"
  end

  test "a tampered policy body fails signature verification" do
    get_policy
    assert_response :success
    body = response.parsed_body
    tampered = body["policy"].merge("zone" => "evil.ztlp")
    canonical = Ztlp::Ed25519.canonical_json(tampered)
    refute Ztlp::Ed25519.verify(pubkey_hex: @zone_pub, message: canonical,
                                signature_hex: body["signature_hex"]),
           "tampered policy must NOT verify"
  end

  # ── policy content ───────────────────────────────────────────────

  test "pinned gateways and service allow list reflect the zone" do
    gw = @zone.gateways.create!(name: "gw1", kind: "rust_listen",
                                node_id_hex: "cd" * 16, signing_pubkey_hex: "ef" * 32)
    svc = gw.services.create!(name: "internal-api", enabled: true)
    grp = @zone.groups.create!(name: "eng")
    PolicyRule.create!(service: svc, subject_type: "group", subject_id: grp.id,
                       subject_value: grp.ns_name, position: 1)
    PolicyRule.create!(service: svc, subject_type: "any", position: 2)
    disabled = gw.services.create!(name: "legacy-app", enabled: false)

    get_policy
    assert_response :success
    policy = response.parsed_body["policy"]

    assert_equal [ { "node_id" => "cd" * 16, "signing_pubkey_hex" => "ef" * 32 } ],
                 policy["pinned_gateways"]

    allow = policy["service_allow_list"]
    assert_equal 1, allow.length, "disabled services must be excluded"
    assert_equal "internal-api", allow[0]["name"]
    assert_includes allow[0]["allow"], "group:#{grp.ns_name}"
    assert_includes allow[0]["allow"], "*"
    refute_includes allow.map { |s| s["name"] }, disabled.name
  end

  # ── cross-language interoperability fixture ──────────────────────

  test "the checked-in cross-language envelope fixture is consistent (Ruby side)" do
    # The fixture at test/fixtures/policy_envelope_fixture.json was produced
    # by the Ruby policy builder and signer (Ztlp::Ed25519.sign over
    # canonical_json). proto/src/agent/policy_pull.rs verifies the SAME
    # envelope unchanged, so a drift between the panel's JSON bytes / field
    # types and what the Rust verifier expects fails both suites.
    fixture_path = Rails.root.join("test/fixtures/policy_envelope_fixture.json")
    envelope = JSON.parse(File.read(fixture_path))

    # The signer is the deterministic test zone key (seed [0x11; 32])...
    seed_hex = "11" * 32
    assert_equal Ztlp::Ed25519.pubkey_hex(seed_hex: seed_hex), envelope["signer_pubkey_hex"]

    # ...and the signature verifies over the canonical JSON bytes HERE, with
    # OpenSSL — the same verification the Rust agent performs.
    canonical = Ztlp::Ed25519.canonical_json(envelope["policy"])
    assert Ztlp::Ed25519.verify(pubkey_hex: envelope["signer_pubkey_hex"],
                                message: canonical,
                                signature_hex: envelope["signature_hex"]),
           "fixture signature must verify over the canonical JSON"

    # The policy shape matches what build_policy emits: integer timestamps
    # (u64 on the Rust side), the tunnel/dns nesting, pins and allow-list.
    policy = envelope["policy"]
    assert_equal 1, policy["version"]
    assert_kind_of Integer, policy["issued_at"]
    assert_kind_of Integer, policy["expires_at"]
    assert_equal false, policy["tunnel"]["prefer_relay"].is_a?(String),
                 "prefer_relay must serialize as a boolean, not a string"
    assert_kind_of Array, policy["tunnel"]["relays"]
    assert_kind_of Array, policy["dns"]["zones"]
    assert_kind_of Array, policy["pinned_gateways"]
    assert_kind_of Array, policy["service_allow_list"]
  end

  # ── authentication failures ──────────────────────────────────────

  test "unsigned request is rejected with 401" do
    get policy_url
    assert_response :unauthorized
    assert_equal "request is not signed", response.parsed_body["error"]
  end

  test "signature by the wrong device key is rejected with 401" do
    other_seed, = Ztlp::Ed25519.generate
    get_policy(seed: other_seed)
    assert_response :unauthorized
  end

  test "stale timestamp (older than 300 s) is rejected with 401" do
    get_policy(timestamp: Time.now.to_i - 301)
    assert_response :unauthorized
  end

  test "future timestamp (beyond 300 s) is rejected with 401" do
    get_policy(timestamp: Time.now.to_i + 301)
    assert_response :unauthorized
  end

  test "timestamp at the edge of the replay window is accepted" do
    get_policy(timestamp: Time.now.to_i - 299)
    assert_response :success
  end

  test "malformed signature header is rejected with 401" do
    ts = Time.now.to_i
    get policy_url, headers: { "X-ZTLP-Timestamp" => ts.to_s, "X-ZTLP-Signature" => "not-hex" }
    assert_response :unauthorized
  end

  test "device without a signing key on file is rejected with 401" do
    @device.update!(signing_pubkey_hex: nil)
    get_policy
    assert_response :unauthorized
    assert_equal "device has no signing key on file", response.parsed_body["error"]
  end

  test "unknown node id is rejected with 404" do
    get_policy("ff" * 16)
    assert_response :not_found
    assert_equal "device not found", response.parsed_body["error"]
  end

  # ── device state refusals ────────────────────────────────────────

  test "disabled device is refused with 403" do
    @device.update!(status: "disabled")
    get_policy
    assert_response :forbidden
    assert_equal "device is disabled", response.parsed_body["error"]
  end

  test "revoked device is refused with 403" do
    @device.update!(status: "revoked")
    get_policy
    assert_response :forbidden
    assert_equal "device is revoked", response.parsed_body["error"]
  end

  test "device owned by a revoked user still pulls policy (owner state is not device state)" do
    # Documented behavior: suspension of the OWNER does not block the pull;
    # the device row itself decides. (The NS drops it from rendered policy.)
    revoked_user = @zone.users.create!(username: "revoked-owner", status: "revoked")
    @device.update!(user: revoked_user)
    get_policy
    assert_response :success
  end

  # ── zone authority ───────────────────────────────────────────────

  test "zone without a configured authority is 503" do
    @zone.update!(authority_seed_ct: nil)
    get_policy
    assert_response :service_unavailable
    assert_equal "zone authority is not configured", response.parsed_body["error"]
  end

  # ── isolation ────────────────────────────────────────────────────

  test "a device signed by a different key cannot pull another device's policy" do
    # node_id_hex is globally unique (idx_devices_node_id), so there is exactly
    # one device row for this node id. A request signed by ANY other key must
    # be refused — the signature is checked against the stored key, never the
    # requester's claim.
    attacker_seed, attacker_pub = Ztlp::Ed25519.generate
    path = "/api/v1/devices/#{@node_id}/policy"
    canonical = "GET\n#{path}\n#{Time.now.to_i}\n"
    sig = Ztlp::Ed25519.sign(seed_hex: attacker_seed, message: canonical)
    get policy_url, headers: { "X-ZTLP-Timestamp" => Time.now.to_i.to_s,
                               "X-ZTLP-Signature" => sig }
    assert_response :unauthorized
    refute_includes response.body, attacker_pub # never echoes the requester's key
  end
end
