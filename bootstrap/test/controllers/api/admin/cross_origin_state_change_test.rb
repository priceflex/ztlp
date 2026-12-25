# frozen_string_literal: true

require "test_helper"
require "ztlp/header_verifier"

# SEC-31: Gateway admin APIs accept cross-origin state changes.
#
# The gateway-auth APIs (Api::Admin::*) skip CSRF protection on the theory
# that the signed X-ZTLP-* headers are stronger than a CSRF token. That
# holds for pure machine clients — but a browser form on an attacker page
# can still reach the local forwarding listener and submit ordinary
# url-encoded params; the gateway then injects the victim's identity and
# Rails honors the request.
#
# Fix: browser-reachable state changes on these endpoints must also pass a
# trusted-Origin check. Machine clients (curl, Z2LS) send no Origin header
# and are unaffected; browser requests carrying a foreign Origin are
# rejected with 403 before any state change happens.
class Api::Admin::CrossOriginStateChangeTest < ActionDispatch::IntegrationTest
  GATEWAY_SECRET = "***"

  setup do
    @admin = admin_users(:super_admin)
    # Ensure exactly one Network row exists so the single-zone fallback
    # in `resolve_network` deterministically picks `networks(:office)`.
    @network = networks(:office)
    Network.where.not(id: @network.id).destroy_all
  end

  # -- Networks endpoint --

  test "networks create with a foreign Origin header is rejected" do
    assert_no_difference -> { Network.count } do
      post_gateway_authed(
        path: "/api/admin/networks",
        body: { zone: "evil-cross-origin.ztlp", name: "Evil" },
        origin: "https://evil.example.com"
      )
    end

    assert_response :forbidden
    assert_equal "forbidden_origin", JSON.parse(response.body)["error"]
    assert_nil Network.find_by(zone: "evil-cross-origin.ztlp")
  end

  test "networks create with a same-origin header still succeeds" do
    assert_difference -> { Network.count }, 1 do
      post_gateway_authed(
        path: "/api/admin/networks",
        body: { zone: "same-origin-ok.ztlp", name: "Same Origin" },
        origin: "http://www.example.com"
      )
    end

    assert_response :created
  end

  test "networks create with no Origin header (machine client) still succeeds" do
    assert_difference -> { Network.count }, 1 do
      post_gateway_authed(
        path: "/api/admin/networks",
        body: { zone: "no-origin-ok.ztlp", name: "No Origin" },
        origin: nil
      )
    end

    assert_response :created
  end

  # -- Enrollment tokens endpoint --

  test "enrollment token create with a foreign Origin header is rejected" do
    pre_count = EnrollmentToken.count

    post_gateway_authed(
      path: "/api/admin/enrollment_tokens",
      body: { computer_name: "evil-laptop" },
      origin: "https://evil.example.com"
    )

    assert_response :forbidden
    assert_equal "forbidden_origin", JSON.parse(response.body)["error"]
    assert_equal pre_count, EnrollmentToken.count
  end

  test "enrollment token create with no Origin header (machine client) still succeeds" do
    post_gateway_authed(
      path: "/api/admin/enrollment_tokens",
      body: { computer_name: "alice-laptop" },
      origin: nil
    )

    assert_response :created
  end

  test "enrollment token create with same-host Origin still succeeds" do
    post_gateway_authed(
      path: "/api/admin/enrollment_tokens",
      body: { computer_name: "bob-laptop" },
      origin: "http://www.example.com"
    )

    assert_response :created
  end

  private

  def post_gateway_authed(path:, body:, origin:)
    headers = signed_gateway_headers(email: @admin.email)
    headers["Origin"] = origin if origin.present?

    with_gateway_env do
      post path,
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