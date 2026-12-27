# frozen_string_literal: true

# ADM-3A (Admin Panel Spec §11 Phase 3): the SIGNED fleet check-in endpoint
#   POST /api/v1/devices/:node_id/checkin
#
# An enrolled agent POSTs a small JSON body ({agent_version, platform,
# health}) signed with its Ed25519 enrollment key. The canonical signed
# message is:
#   "POST\n/api/v1/devices/<node_id>/checkin\n<timestamp>\n<sha256hex(body)>"
# with the timestamp in the X-ZTLP-Timestamp header and the hex signature in
# X-ZTLP-Signature, verified against the device's stored signing_pubkey_hex.
# ±300 s replay window.
#
# On success the device row gains last_seen_at, last_checkin_at,
# agent_version, platform and a bounded health_json.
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
      "HTTP_X_ZTLP_TIMESTAMP" => (header_ts || timestamp).to_s,
      "HTTP_X_ZTLP_SIGNATURE" => sig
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
    assert_operator @device.last_checkin_at, :>=, before - 1.minute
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
                    "HTTP_X_ZTLP_TIMESTAMP" => Time.current.to_i.to_s }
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
         headers: { "CONTENT_TYPE" => "application/json", "HTTP_X_ZTLP_SIGNATURE" => sig }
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
                    "HTTP_X_ZTLP_TIMESTAMP" => Time.current.to_i.to_s,
                    "HTTP_X_ZTLP_SIGNATURE" => sig }
    assert_response :unauthorized
    @device.reload
    assert_equal "0.35.16", @device.agent_version
  end

  test "stale timestamp beyond the 300 s window is 401" do
    post_checkin(@device, @device_seed, @body, timestamp: Time.current.to_i - 301)
    assert_response :unauthorized
    @device.reload
    assert_nil @device.last_checkin_at
  end

  test "timestamp at exactly 300 s old is still accepted (boundary)" do
    post_checkin(@device, @device_seed, @body, timestamp: Time.current.to_i - 300)
    assert_response :success
  end

  test "future timestamp beyond the 300 s window is 401" do
    post_checkin(@device, @device_seed, @body, timestamp: Time.current.to_i + 301)
    assert_response :unauthorized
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
                    "HTTP_X_ZTLP_TIMESTAMP" => Time.current.to_i.to_s,
                    "HTTP_X_ZTLP_SIGNATURE" => sig }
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
                    "HTTP_X_ZTLP_TIMESTAMP" => Time.current.to_i.to_s,
                    "HTTP_X_ZTLP_SIGNATURE" => sig }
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
end
