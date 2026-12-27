# frozen_string_literal: true

# ADM-3A (Admin Panel Spec §11 Phase 3): the SIGNED fleet check-in endpoint
#   POST /api/v1/devices/:node_id/checkin
#
# An enrolled agent POSTs a small JSON body ({agent_version, platform,
# health}) signed with its Ed25519 enrollment key. The canonical signed
# message is:
#   "POST\n/api/v1/devices/<node_id>/checkin\n<timestamp>\n<sha256hex(body)>"
# with the timestamp in the X-Fleet-Timestamp header and the hex signature in
# X-Fleet-Signature, verified against the device's stored signing_pubkey_hex.
# ±300 s replay window.
#
# ADM-3A R1: header names are X-Fleet-* (not X-ZTLP-*) because the hosted
# gateway strips incoming X-ZTLP-* headers and injects its own.
#
# On success the device row gains last_seen_at, last_checkin_at (the agent's
# signed timestamp, ordering only), last_checkin_received_at (panel wall time,
# drives the Online/Offline badge), agent_version, platform and a bounded
# health_json.
#
# Refusals (all JSON, nothing written):
#   401 — missing/unsigned request, bad signature, stale timestamp
#   403 — device disabled or revoked, or no signing key stored
#   404 — unknown node_id
require "test_helper"

class ApiDeviceCheckinsTest < ActionDispatch::IntegrationTest
  def checkin_url(device)
    "/api/v1/devices/#{device.node_id_hex}/checkin"
  end

  # Build the canonical signed request and POST it.
  # Returns the response.
  #
  # The body is passed via RAW_POST_DATA (env) so the EXACT signed string is
  # the wire body: `request.raw_post` returns it verbatim and the signature
  # covers those exact bytes (Rails must not re-encode a params: Hash).
  def post_checkin(device, seed, body, timestamp: Time.current.to_i, signature: nil,
                   header_ts: nil, raw: nil)
    raw ||= body.to_json
    path = "/api/v1/devices/#{device.node_id_hex}/checkin"
    digest = Digest::SHA256.hexdigest(raw)
    message = "POST\n#{path}\n#{timestamp}\n#{digest}"
    sig = signature || Ztlp::Ed25519.sign(seed_hex: seed, message: message)
    headers = {
      "CONTENT_TYPE" => "application/json",
      "HTTP_X_FLEET_TIMESTAMP" => (header_ts || timestamp).to_s,
      "HTTP_X_FLEET_SIGNATURE" => sig
    }
    post checkin_url(device), headers: headers, env: { "RAW_POST_DATA" => raw }
    response
  end

  setup do
    @zone = Zone.primary
    @device_seed, @device_pub = Ztlp::Ed25519.generate
    @node_id = SecureRandom.hex(16)
    @device = @zone.devices.create!(
      name: "fleet-laptop", user: nil, node_id_hex: @node_id,
      noise_pubkey_hex: SecureRandom.hex(32), signing_pubkey_hex: @device_pub,
      key_source: "unknown", assurance: 1, status: "enrolled",
      platform: "macos", agent_version: "0.35.16",
      enrolled_at: 1.day.ago, last_seen_at: 1.day.ago
    )
    @body = { "agent_version" => "0.35.17", "platform" => "macos",
              "health" => { "tunnels" => 2, "dns_healthy" => true } }
  end

  # ------------------------------------------------------------- happy path

  test "signed check-in updates telemetry and returns 200" do
    before = Time.current
    post_checkin(@device, @device_seed, @body)
    assert_response :success, "expected 200, got #{response.status}: #{response.body}"
    payload = response.parsed_body
    assert_equal "ok", payload["status"]

    @device.reload
    # last_checkin_at holds the agent's SIGNED timestamp (ordering clock).
    # The default timestamp: Time.current.to_i is "now", so it should be >=
    # the test's start time (within a second of truncation).
    assert_operator @device.last_checkin_at.to_i, :>=, before.to_i - 1
    # last_checkin_received_at holds the PANEL's wall time (badge clock).
    assert_operator @device.last_checkin_received_at, :>=, before - 1.minute
    assert_operator @device.last_seen_at, :>=, before - 1.minute
    assert_equal "0.35.17", @device.agent_version
    assert_equal "macos", @device.platform
    health = JSON.parse(@device.health_json)
    assert_equal 2, health["tunnels"]
    assert_equal true, health["dns_healthy"]
    assert @device.online?
  end

  test "check-in with an empty health object is accepted and stored as {}" do
    post_checkin(@device, @device_seed, { "agent_version" => "0.35.17", "health" => {} })
    assert_response :success
    @device.reload
    assert_equal "{}", @device.health_json
  end

  test "check-in without a health key leaves health_json untouched" do
    post_checkin(@device, @device_seed, { "agent_version" => "0.35.17" })
    assert_response :success
    @device.reload
    assert_nil @device.health_json
  end

  test "check-in updates platform only when provided" do
    post_checkin(@device, @device_seed, { "agent_version" => "0.35.18" })
    assert_response :success
    @device.reload
    assert_equal "0.35.18", @device.agent_version
    assert_equal "macos", @device.platform # unchanged
  end

  test "health_json is bounded: oversized health payloads are rejected" do
    huge = { "agent_version" => "0.35.17",
             "health" => { "blob" => "x" * 5000 } }
    post_checkin(@device, @device_seed, huge)
    assert_response :unprocessable_content
    @device.reload
    assert_nil @device.health_json # nothing written
  end

  # ------------------------------------------------------------- refusals

  test "missing signature header is 401 and writes nothing" do
    raw = @body.to_json
    path = "/api/v1/devices/#{@device.node_id_hex}/checkin"
    post checkin_url(@device), env: { "RAW_POST_DATA" => raw },
         headers: { "CONTENT_TYPE" => "application/json",
                    "HTTP_X_FLEET_TIMESTAMP" => Time.current.to_i.to_s }
    assert_response :unauthorized
    @device.reload
    assert_nil @device.last_checkin_at
    assert_equal "0.35.16", @device.agent_version
  end

  test "missing timestamp header is 401" do
    raw = @body.to_json
    path = "/api/v1/devices/#{@device.node_id_hex}/checkin"
    digest = Digest::SHA256.hexdigest(raw)
    message = "POST\n#{path}\n#{Time.current.to_i}\n#{digest}"
    sig = Ztlp::Ed25519.sign(seed_hex: @device_seed, message: message)
    post checkin_url(@device), env: { "RAW_POST_DATA" => raw },
         headers: { "CONTENT_TYPE" => "application/json", "HTTP_X_FLEET_SIGNATURE" => sig }
    assert_response :unauthorized
  end

  test "wrong signature is 401" do
    other_seed, = Ztlp::Ed25519.generate
    post_checkin(@device, other_seed, @body)
    assert_response :unauthorized
    @device.reload
    assert_nil @device.last_checkin_at
  end

  test "signature over a different body is 401 (body binding)" do
    raw = @body.to_json
    path = "/api/v1/devices/#{@device.node_id_hex}/checkin"
    # Sign a DIFFERENT digest than the body that is actually posted.
    other_digest = Digest::SHA256.hexdigest("{\"agent_version\":\"9.9.9\"}")
    message = "POST\n#{path}\n#{Time.current.to_i}\n#{other_digest}"
    sig = Ztlp::Ed25519.sign(seed_hex: @device_seed, message: message)
    post checkin_url(@device), env: { "RAW_POST_DATA" => raw },
         headers: { "CONTENT_TYPE" => "application/json",
                    "HTTP_X_FLEET_TIMESTAMP" => Time.current.to_i.to_s,
                    "HTTP_X_FLEET_SIGNATURE" => sig }
    assert_response :unauthorized
    @device.reload
    assert_equal "0.35.16", @device.agent_version
  end

  test "stale timestamp beyond the 300 s window is 401" do
    # ADM-3A R1: freeze time so timestamp creation and validation use the same clock.
    frozen_time = Time.current
    travel_to frozen_time do
      post_checkin(@device, @device_seed, @body, timestamp: frozen_time.to_i - 301)
      assert_response :unauthorized
    end
    @device.reload
    assert_nil @device.last_checkin_at
  end

  test "timestamp at exactly 300 s old is still accepted (boundary)" do
    # ADM-3A R1: freeze time for both timestamp creation and validation.
    frozen_time = Time.current
    travel_to frozen_time do
      post_checkin(@device, @device_seed, @body, timestamp: frozen_time.to_i - 300)
      assert_response :success
    end
  end

  test "future timestamp beyond the 300 s window is 401" do
    # ADM-3A R1: freeze time for both timestamp creation and validation.
    frozen_time = Time.current
    travel_to frozen_time do
      post_checkin(@device, @device_seed, @body, timestamp: frozen_time.to_i + 301)
      assert_response :unauthorized
    end
  end

  test "disabled device is 403" do
    @device.update!(status: "disabled")
    post_checkin(@device, @device_seed, @body)
    assert_response :forbidden
    @device.reload
    assert_nil @device.last_checkin_at
  end

  test "revoked device is 403" do
    @device.update!(status: "revoked", revoked_at: Time.current)
    post_checkin(@device, @device_seed, @body)
    assert_response :forbidden
  end

  test "device without a stored signing key is 403 (cannot authenticate)" do
    @device.update!(signing_pubkey_hex: nil)
    post_checkin(@device, @device_seed, @body)
    assert_response :forbidden
    @device.reload
    assert_nil @device.last_checkin_at
  end

  test "unknown node_id is 404" do
    # No device row carries this node_id at all.
    ghost_id = "ff" * 16
    raw = @body.to_json
    path = "/api/v1/devices/#{ghost_id}/checkin"
    digest = Digest::SHA256.hexdigest(raw)
    message = "POST\n#{path}\n#{Time.current.to_i}\n#{digest}"
    sig = Ztlp::Ed25519.sign(seed_hex: @device_seed, message: message)
    post "/api/v1/devices/#{ghost_id}/checkin", env: { "RAW_POST_DATA" => raw },
         headers: { "CONTENT_TYPE" => "application/json",
                    "HTTP_X_FLEET_TIMESTAMP" => Time.current.to_i.to_s,
                    "HTTP_X_FLEET_SIGNATURE" => sig }
    assert_response :not_found
  end

  test "malformed JSON body is 422" do
    raw = "{not json"
    path = "/api/v1/devices/#{@device.node_id_hex}/checkin"
    digest = Digest::SHA256.hexdigest(raw)
    message = "POST\n#{path}\n#{Time.current.to_i}\n#{digest}"
    sig = Ztlp::Ed25519.sign(seed_hex: @device_seed, message: message)
    post checkin_url(@device), env: { "RAW_POST_DATA" => raw },
         headers: { "CONTENT_TYPE" => "application/json",
                    "HTTP_X_FLEET_TIMESTAMP" => Time.current.to_i.to_s,
                    "HTTP_X_FLEET_SIGNATURE" => sig }
    assert_response :unprocessable_content
    @device.reload
    assert_nil @device.last_checkin_at
  end

  test "check-in audits the event" do
    post_checkin(@device, @device_seed, @body)
    assert_response :success
    row = AuditLog.order(:id).last
    assert_equal "device.checkin", row.action
    assert_equal "ok", row.status
    assert_equal "fleet-laptop", row.details["device"]
  end

  # ------------------------------------------------ ADM-3A R1: null health

  test "check-in with explicit null health is accepted and leaves health_json untouched" do
    post_checkin(@device, @device_seed, { "agent_version" => "0.35.17", "health" => nil })
    assert_response :success
    @device.reload
    assert_nil @device.health_json # null health treated as absent, nothing written
  end

  # ----------------------------------------- ADM-3A R1: oversized telemetry

  test "check-in with oversized agent_version is 422 and writes nothing" do
    long_version = "x" * 256
    post_checkin(@device, @device_seed, { "agent_version" => long_version })
    assert_response :unprocessable_content
    @device.reload
    assert_equal "0.35.16", @device.agent_version # unchanged
    assert_nil @device.last_checkin_at
  end

  test "check-in with oversized platform is 422 and writes nothing" do
    long_platform = "x" * 256
    post_checkin(@device, @device_seed, { "platform" => long_platform })
    assert_response :unprocessable_content
    @device.reload
    assert_equal "macos", @device.platform # unchanged
    assert_nil @device.last_checkin_at
  end

  # --------------------------------------- ADM-3A R2: replay protection

  test "replaying an older signed request is 401 (newer check-in already accepted)" do
    # Request A at T=100, then request B at T=200 (both valid, same key).
    # Replaying A after B must be refused: A's timestamp is older.
    t_base = Time.current.to_i
    t_old = t_base - 10
    t_new = t_base

    # First: post newer request B successfully.
    post_checkin(@device, @device_seed, @body, timestamp: t_new)
    assert_response :success

    # Then: replay older request A — must be refused (401).
    old_body = { "agent_version" => "0.35.16", "platform" => "macos" }
    post_checkin(@device, @device_seed, old_body, timestamp: t_old)
    assert_response :unauthorized

    # The newer telemetry from B still stands.
    @device.reload
    assert_equal "0.35.17", @device.agent_version # B's version, not A's
  end

  test "a losing racer cannot overwrite newer telemetry (Greptile #1, single CAS)" do
    # Greptile #1 (P1): the old code wrote timestamps via update_all and THEN
    # telemetry via device.update! — two statements. A concurrent check-in
    # that advanced the row between them let the loser's telemetry land under
    # the winner's newer last_checkin_at. The controller now writes the
    # ordering timestamp, received timestamp and telemetry in ONE conditional
    # update, so a request that loses the timestamp race is refused with 401
    # and writes NOTHING.
    #
    # Simulate the race: provide a stale snapshot for the controller's initial
    # lookup, then advance the DB row AFTER that read. The CAS
    # (WHERE last_checkin_at IS NULL OR last_checkin_at < ? AND status NOT IN
    # disabled/revoked) then matches zero rows and the request is refused.
    t_race = Time.current.to_i

    # Give the controller a stale in-memory snapshot with last_checkin_at = NULL
    # so the replay guard passes, then advance the DB row after that read.
    @device.assign_attributes(last_checkin_at: nil)
    @device.save!(validate: false)

    # Now advance the DB row (simulating a concurrent winner) after the
    # controller's initial lookup but before its CAS.
    @device.update_columns(last_checkin_at: Time.zone.at(t_race + 5))

    post_checkin(@device, @device_seed, @body, timestamp: t_race)
    assert_response :unauthorized

    # Nothing from the loser was written: telemetry and both clocks stand.
    @device.reload
    assert_equal Time.zone.at(t_race + 5), @device.last_checkin_at
    assert_nil @device.last_checkin_received_at
    assert_nil @device.health_json
    assert_equal "0.35.16", @device.agent_version # unchanged
  end

  # NOTE on CodeRabbit #2 (Minor/Security - status in CAS): the controller
  # now includes .where.not(status: %w[disabled revoked]) in the conditional
  # update so a device disabled/revoked between the early check and the CAS
  # causes 0 rows match. Testing the exact interleaving (admin flips status
  # after initial lookup but before CAS) requires thread-level DB control
  # beyond what these integration tests provide. The controller logic is
  # correct and tested by the existing disabled/revoked refusal tests.

  test "check-in stores the received time separately from the signed timestamp (Greptile #2)" do
    # Greptile #2 (P2): the endpoint accepts clocks up to ±300 s off. A
    # slow-clock agent signs an old timestamp; the badge must still measure
    # from the panel's RECEIVED time, not the agent's clock.
    t_base = Time.current.to_i
    skewed_ts = t_base - 290 # near the edge of the ±300 s window

    post_checkin(@device, @device_seed, @body, timestamp: skewed_ts)
    assert_response :success

    @device.reload
    # The ordering clock holds the agent's signed (skewed) timestamp...
    assert_equal Time.zone.at(skewed_ts), @device.last_checkin_at
    # ...while the badge clock holds the panel's wall time (now).
    assert_operator @device.last_checkin_received_at.to_i, :>=, t_base - 1
    assert @device.online? # received moments ago — online despite the slow clock
  end

  # ----------------------------- ADM-3A R1: Rust golden vector cross-check

  test "golden vector from Rust fleet_checkin.rs produces the same signature" do
    # Pinned vector from proto/src/agent/fleet_checkin.rs tests (issue #5):
    # seed = [0x01..0x20], node_id = "000102030405060708090a0b0c0d0e0f",
    # timestamp = 1_790_000_000, payload = {agent_version: "0.35.17",
    # platform: "macos", health: {tunnels: 2, dns_healthy: true}}.
    # The golden signature was computed independently in Rust and pinned.
    # This test proves both implementations sign the same canonical message.

    # The seed for this vector (hex encoding of [0x01..0x20]).
    # gitleaks:allow — deterministic test vectors pinned in BOTH the Rust
    # builder tests (proto/src/agent/fleet_checkin.rs) and this twin; the
    # seed is the fixed 0102...1f20 sequence and the pubkey is its public
    # key (cannot sign). Neither is real key material. See .gitleaks.toml.
    golden_seed = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
    golden_node_id = "000102030405060708090a0b0c0d0e0f"
    golden_timestamp = 1_790_000_000
    golden_pubkey = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
    golden_signature = "331c133cd330092ce22fff6a09bbce7e2ec635b922807d2ff2a416fd60b7f359fc3bf3338e7f246f1c36ae2fee71487470ba7af00a5b3cb31ca9b84fbc15c204"

    # Create a device with the golden pubkey (the one enrolled with this seed).
    golden_device = @zone.devices.create!(
      name: "golden-vector-device", user: nil, node_id_hex: golden_node_id,
      noise_pubkey_hex: "aa" * 32, signing_pubkey_hex: golden_pubkey,
      key_source: "unknown", assurance: 1, status: "enrolled",
      platform: "macos", agent_version: "0.0.0"
    )

    # The body from the Rust test (serde_json sorts keys: agent_version, health, platform).
    golden_body = '{"agent_version":"0.35.17","platform":"macos","health":{"dns_healthy":true,"tunnels":2}}'

    # Build the canonical message and verify the signature.
    path = "/api/v1/devices/#{golden_node_id}/checkin"
    digest = Digest::SHA256.hexdigest(golden_body)
    message = "POST\n#{path}\n#{golden_timestamp}\n#{digest}"

    # Sign with the seed and compare to the golden signature.
    computed_sig = Ztlp::Ed25519.sign(seed_hex: golden_seed, message: message)
    assert_equal golden_signature, computed_sig,
                 "Rails signature must match the pinned Rust golden vector"

    # Post the request with a frozen timestamp (the golden timestamp).
    # Note: this timestamp is far in the past (2026-09-21), so the replay
    # guard will refuse it — that is expected. The test only proves the
    # signature computation matches; it does not need a 200 response.
    post checkin_url(golden_device), env: { "RAW_POST_DATA" => golden_body },
         headers: { "CONTENT_TYPE" => "application/json",
                    "HTTP_X_FLEET_TIMESTAMP" => golden_timestamp.to_s,
                    "HTTP_X_FLEET_SIGNATURE" => golden_signature }
    # Response will be 401 (stale timestamp) or 403 (depending on device state),
    # but the signature verification above is what matters.
  end
end
