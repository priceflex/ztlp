# frozen_string_literal: true

# docs/PLAN-gateway-tokens.md 4a (panel side): every time the install script is rendered (first
# show and Regenerate) the panel mints a single-use gateway token bound to the gateway's name. The
# gateway row keeps only the token's fingerprint; the audit row never carries the token.
require "test_helper"

class GatewayTokenFlowTest < ActionDispatch::IntegrationTest
  RELAY = "relay-secret-NOT-hex_value"
  NS_KEY = "42" * 32
  TOKEN_RE = %r{ztlp://enroll/[A-Za-z0-9_-]+}

  setup do
    @zone = Zone.primary
    @zone.update!(ns_addr: "203.0.113.10:23096", relay_addrs: [ "203.0.113.10:23095" ], relay_secret_ct: RELAY,
                  enrollment_secret_ct: "07" * 32, ns_pubkey_hex: NS_KEY)
    @gw = @zone.gateways.create!(name: "www", kind: "rust_listen", status: "planned", inject_headers: false,
                                 policy_file: true, image_tag: "ztlp-gateway-rust:v0.39.0")
    @svc = @gw.services.create!(name: "www", backend: "172.20.0.2:80", protocol: "http")
    admin, seed = make_admin(role: "admin", username: "admin-1")
    sign_in_as(admin, seed)
  end

  def shown_token
    uri = response.body[TOKEN_RE]
    assert uri, "no gateway token in the script"
    Ztlp::TokenMinter.from_uri(uri)
  end

  test "showing the script mints a single-use token bound to the gateway's name" do
    freeze_time do
      post install_script_service_path(@svc)
      assert_response :success
      assert_includes response.body, "gateway enroll --token-file /data/gateway.token"
      bin = shown_token
      t = Ztlp::TokenMinter.parse(bin)
      assert_equal "www.#{@zone.name}", t[:bound_name]
      assert_equal 1, t[:max_uses]
      assert_equal 24.hours.from_now.to_i, t[:expires_at]
      assert_equal NS_KEY, t[:ns_key_hex]
      assert Ztlp::TokenMinter.valid_mac?(bin, [ "07" * 32 ].pack("H*"))

      @gw.reload
      nonce = bin.byteslice(-48, 16)
      assert_equal Enrollment.token_ref_for(nonce), @gw.gateway_token_ref
      assert_equal Time.current, @gw.gateway_token_minted_at
    end
  end

  test "the audit row names the token by fingerprint only" do
    post install_script_service_path(@svc)
    uri = response.body[TOKEN_RE]
    log = AuditLog.find_by!(action: "gateway.token_minted")
    assert_equal({ "fqdn" => "www.#{@zone.name}", "token_ref" => @gw.reload.gateway_token_ref }, log.details)
    AuditLog.find_each do |row|
      assert_not_includes row.details.to_json, uri.delete_prefix("ztlp://enroll/")
    end
  end

  test "Regenerate mints a new token" do
    post install_script_service_path(@svc)
    first = @gw.reload.gateway_token_ref
    travel 31.minutes do
      post install_script_service_path(@svc), params: { regenerate: "1" }
      assert_response :success
      assert_not_equal first, @gw.reload.gateway_token_ref
      assert_equal 2, AuditLog.where(action: "gateway.token_minted").count
    end
  end

  test "an older image gets no token and the backup command instead" do
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.37.2")
    post install_script_service_path(@svc)
    assert_response :success
    assert_no_match TOKEN_RE, response.body
    assert_includes response.body, "--allow-gateway www.#{@zone.name}="
    assert_nil @gw.reload.gateway_token_ref
    refute AuditLog.exists?(action: "gateway.token_minted")
  end

  test "a zone without an enrollment secret gets no token" do
    @zone.update!(enrollment_secret_ct: nil)
    post install_script_service_path(@svc)
    assert_response :success
    assert_no_match TOKEN_RE, response.body
    assert_nil @gw.reload.gateway_token_ref
  end

  test "a script that cannot be built records no token" do
    @gw.update!(gateway_token_ref: "aa" * 16)
    # Enough relays that the token URI is longer than the install script accepts.
    @zone.update_column(:relay_addrs, (1..90).map { |i| "relay-#{i}.example.net:23095" })
    post install_script_service_path(@svc)
    assert_redirected_to service_path(@svc)
    follow_redirect!
    assert_match(/Cannot build the install script/, response.body)
    assert_equal "aa" * 16, @gw.reload.gateway_token_ref, "the reference must not name a token nobody saw"
    refute AuditLog.exists?(action: "gateway.token_minted")
  end
end
