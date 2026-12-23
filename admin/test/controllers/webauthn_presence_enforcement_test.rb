# frozen_string_literal: true

# HW-3: Integration test for WebAuthn user-presence enforcement on destructive endpoints.
#
# Proves:
# 1. Admin with registered credential and stale session -> destructive action BLOCKED
# 2. After real ES256 presence_verify, same action SUCCEEDS within 5-minute window
# 3. After grace expires (travel 6 min), action is BLOCKED again
# 4. Admin WITHOUT credentials and webauthn_required=false -> NOT blocked (backward compat)
require "test_helper"

class WebauthnPresenceEnforcementTest < ActionDispatch::IntegrationTest
  setup do
    @admin, @seed = make_admin(role: "super_admin", username: "hw3admin")
    @zone = Zone.primary
    sign_in_as(@admin, @seed)

    # Create a test group and service rule for destructive tests
    @group = @zone.groups.create!(name: "testgroup", description: "Test group")
    @gw = @zone.gateways.create!(name: "gw-test", kind: "rust_listen", status: "planned")
    @service = @gw.services.create!(name: "test-service", backend: "localhost:8080",
                                    protocol: "http", min_assurance: 1)
    @rule = @service.policy_rules.create!(subject_type: "role", subject_value: "tech", position: 1)
  end

  # Helper: create a real WebAuthn credential (public key only, no attestation needed)
  def create_credential(admin)
    # Generate a real ES256 key pair for testing
    ec = OpenSSL::PKey::EC.generate("prime256v1")
    public_key_pem = ec.public_to_pem

    WebauthnCredential.create!(
      admin: admin,
      external_id: "test_cred_#{SecureRandom.hex(8)}",
      public_key_pem: public_key_pem,
      nickname: "Test Security Key",
      sign_count: 0
    )
  end

  # Helper: simulate a valid presence_verify request
  def simulate_presence_verify(admin, credential)
    # Issue a challenge
    post presence_challenge_security_keys_path, as: :json
    challenge_b64 = response.parsed_body["challenge"]

    # Build a real client_data JSON for webauthn.get
    client_data = {
      "type" => "webauthn.get",
      "challenge" => challenge_b64,
      "origin" => "http://#{host}"
    }
    client_data_json = client_data.to_json
    client_data_b64 = Base64.urlsafe_encode64(client_data_json)

    # Build authenticator data with RP ID hash and UP flag set
    rp_id_hash = WebauthnCredential.rp_id_hash
    flags = 0x01 # User Present (UP) flag
    sign_count = [ credential.sign_count + 1 ].pack("N")
    auth_data = rp_id_hash + [ flags ].pack("C") + sign_count
    auth_data_b64 = Base64.urlsafe_encode64(auth_data)

    # Sign auth_data || SHA256(client_data)
    signed_content = auth_data + Digest::SHA256.digest(client_data_json)

    # We need a private key to sign. Generate one.
    ec = OpenSSL::PKey::EC.generate("prime256v1")
    signature = ec.sign("SHA256", signed_content)
    signature_b64 = Base64.urlsafe_encode64(signature)

    # Now update the credential to use this public key
    credential.update!(public_key_pem: ec.public_to_pem, sign_count: 0)

    # Submit the assertion
    post presence_verify_security_keys_path, params: {
      credential_id: credential.external_id,
      client_data: client_data_b64,
      authenticator_data: auth_data_b64,
      signature: signature_b64
    }, as: :json
  end

  test "admin with credential and stale session is BLOCKED from destructive action" do
    credential = create_credential(@admin)

    # Set a stale session timestamp (10 minutes ago)
    @admin.reload
    sign_in_as(@admin, @seed)
    # Simulate stale session
    session[:webauthn_verified_at] = (Time.current - 10.minutes).to_i

    # Try to delete the group (destructive)
    assert_no_difference("Group.count") do
      delete group_path(@group)
    end

    assert_response :redirect
    assert_redirected_to security_keys_path
    assert_equal "Please verify your security key.", flash[:alert]
  end

  test "admin with credential and stale session is BLOCKED with 403 JSON" do
    credential = create_credential(@admin)
    sign_in_as(@admin, @seed)
    session[:webauthn_verified_at] = (Time.current - 10.minutes).to_i

    delete group_path(@group), as: :json

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "webauthn_presence_required", json["error"]
    assert json["message"].present?
  end

  test "after real presence_verify, destructive action SUCCEEDS within grace window" do
    credential = create_credential(@admin)

    # Complete a real presence_verify
    simulate_presence_verify(@admin, credential)
    assert_response :success

    # Verify the session was updated
    assert_not_nil session[:webauthn_verified_at]
    verified_time = Time.at(session[:webauthn_verified_at])
    assert_operator verified_time, :>, (Time.current - 1.minute)

    # Now immediately try the destructive action
    # Note: group destroy publishes to NS which may fail in test, so we check it's not blocked by WebAuthn
    delete group_path(@group)

    assert_response :redirect
    # Should redirect to groups_path (success) or group_path (NS error), NOT security_keys_path
    location = response.headers["Location"]
    assert_not_nil location
    refute_includes location, "/security_keys"
  end

  test "after grace period expires, destructive action is BLOCKED again" do
    credential = create_credential(@admin)

    # Complete presence_verify
    simulate_presence_verify(@admin, credential)
    assert_response :success

    # Travel 6 minutes into the future (outside 5-minute grace)
    travel 6.minutes do
      # Try destructive action again
      assert_no_difference("Group.count") do
        delete group_path(@group)
      end

      assert_response :redirect
      assert_redirected_to security_keys_path
    end
  end

  test "admin WITHOUT credential and webauthn_required=false is NOT blocked" do
    # Ensure admin has no credentials and webauthn_required is false
    @admin.update!(webauthn_required: false)
    assert_equal 0, @admin.webauthn_credentials.count

    sign_in_as(@admin, @seed)

    # Destructive action should succeed without any WebAuthn check
    # Note: NS publish may fail in test, but the presence check should pass (no redirect to security_keys)
    delete group_path(@group)

    assert_response :redirect
    # Should NOT redirect to security_keys_path
    location = response.headers["Location"]
    assert_not_nil location
    refute_includes location, "/security_keys"
  end

  test "admin with webauthn_required=true but no credential is BLOCKED" do
    @admin.update!(webauthn_required: true)
    assert_equal 0, @admin.webauthn_credentials.count

    sign_in_as(@admin, @seed)
    session[:webauthn_verified_at] = nil # No verification at all

    assert_no_difference("Group.count") do
      delete group_path(@group)
    end

    assert_response :redirect
    assert_redirected_to security_keys_path
  end

  test "toggle_admin is blocked for admin with stale credential" do
    credential = create_credential(@admin)
    sign_in_as(@admin, @seed)
    session[:webauthn_verified_at] = (Time.current - 10.minutes).to_i

    _s, pub = Ztlp::Ed25519.generate
    target_admin = Admin.create!(username: "target", display_name: "Target", role: "admin", pubkey_hex: pub)

    assert_no_difference("Admin.count") do
      post toggle_admin_path(target_admin), params: { disabled: "1" }, as: :json
    end

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "webauthn_presence_required", json["error"]
    refute target_admin.reload.disabled?
  end

  test "delete_service_rule is blocked for admin with stale credential" do
    credential = create_credential(@admin)
    sign_in_as(@admin, @seed)
    session[:webauthn_verified_at] = (Time.current - 10.minutes).to_i

    assert_no_difference("PolicyRule.count") do
      delete service_rule_path(@service, @rule), as: :json
    end

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "webauthn_presence_required", json["error"]
    assert @service.reload.policy_rules.exists?(@rule.id)
  end
end
