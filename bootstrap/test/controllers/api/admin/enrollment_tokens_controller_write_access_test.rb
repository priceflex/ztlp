# frozen_string_literal: true

require "test_helper"
require "ztlp/header_verifier"

# SEC-30: Read-only administrators can issue enrollment tokens via gateway API
class Api::Admin::EnrollmentTokensControllerWriteAccessTest < ActionDispatch::IntegrationTest
  GATEWAY_SECRET = "test-gateway-secret-key-for-sec30"

  setup do
    @readonly_admin = admin_users(:read_only_admin)
    @regular_admin = admin_users(:regular_admin)
    @network = networks(:office)
    # Ensure exactly one Network for resolve_network
    Network.where.not(id: @network.id).destroy_all
  end

  test "read_only admin cannot issue enrollment token via gateway API" do
    assert_no_difference "EnrollmentToken.count" do
      post_gateway_authed(email: @readonly_admin.email, body: { computer_name: "test-laptop" })
    end

    assert_response :forbidden
    body = JSON.parse(response.body)
    assert_equal "forbidden", body["error"]
    assert_match(/write access/i, body["message"])
  end

  test "regular admin can issue enrollment token via gateway API" do
    assert_difference "EnrollmentToken.count", 1 do
      post_gateway_authed(email: @regular_admin.email, body: { computer_name: "admin-laptop" })
    end

    assert_response :created
  end

  test "super_admin can issue enrollment token via gateway API" do
    assert_difference "EnrollmentToken.count", 1 do
      post_gateway_authed(email: admin_users(:super_admin).email, body: { computer_name: "super-laptop" })
    end

    assert_response :created
  end

  private

  def post_gateway_authed(email:, body:)
    headers = signed_gateway_headers(email: email)
    with_gateway_env do
      post "/api/admin/enrollment_tokens",
           params: body.to_json,
           headers: headers.merge("Content-Type" => "application/json")
    end
  end

  def signed_gateway_headers(email:, secret: GATEWAY_SECRET, timestamp: Time.now.utc.iso8601)
    base = {
      "X-ZTLP-Authenticated" => "1",
      "X-ZTLP-Admin-Email"   => email,
      "X-ZTLP-Timestamp"     => timestamp
    }
    canonical = Ztlp::HeaderVerifier.canonical_string(base.to_a)
    sig = Ztlp::HeaderVerifier.hmac_hex(canonical, secret)
    base.merge("X-ZTLP-Signature" => sig)
  end

  def with_gateway_env
    prev_trust  = ENV["ZTLP_TRUST_GATEWAY_AUTH"]
    prev_secret = ENV["ZTLP_GATEWAY_HEADER_SECRET"]
    ENV["ZTLP_TRUST_GATEWAY_AUTH"]    = "true"
    ENV["ZTLP_GATEWAY_HEADER_SECRET"] = GATEWAY_SECRET
    yield
  ensure
    prev_trust.nil?  ? ENV.delete("ZTLP_TRUST_GATEWAY_AUTH")    : ENV["ZTLP_TRUST_GATEWAY_AUTH"]    = prev_trust
    prev_secret.nil? ? ENV.delete("ZTLP_GATEWAY_HEADER_SECRET") : ENV["ZTLP_GATEWAY_HEADER_SECRET"] = prev_secret
  end
end