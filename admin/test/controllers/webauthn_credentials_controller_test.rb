# frozen_string_literal: true

require "test_helper"

class WebauthnCredentialsControllerTest < ActionDispatch::IntegrationTest
  setup do
    @admin, @seed = make_admin(role: "super_admin", username: "testadmin")
    sign_in_as(@admin, @seed)
  end

  test "GET /security_keys should list credentials" do
    WebauthnCredential.create!(
      admin: @admin,
      external_id: "key1",
      public_key_pem: "pem",
      nickname: "YubiKey 1"
    )

    get security_keys_path, as: :json

    assert_response :success
    json = JSON.parse(response.body)
    assert json.is_a?(Array)
  end

  test "GET /security_keys/challenge should return challenge JSON" do
    get challenge_security_keys_path, as: :json

    assert_response :success
    json = JSON.parse(response.body)

    assert json["challenge"].present?
    assert json["rp_id"].present?
    assert json["user"]["id"] == @admin.id.to_s
  end

  test "POST /security_keys/register should handle invalid registration" do
    post register_security_keys_path, params: {
      client_data: "invalid",
      authenticator_data: "invalid",
      attestation: "invalid"
    }, as: :json

    assert_response :unprocessable_content
  end

  test "DELETE /security_keys/:id should remove credential after fresh presence" do
    # Register a real credential through the real endpoint, then establish
    # fresh presence (>=1 credential already exists -> removal is gated).
    register_credential_for(@admin)
    verify_presence!(@admin.webauthn_credentials.first)
    assert_response :success

    cred = @admin.webauthn_credentials.first
    assert_difference("WebauthnCredential.count", -1) do
      delete security_key_path(cred), as: :json
    end

    assert_response :success
  end

  test "DELETE /security_keys/:id is BLOCKED without fresh presence when a credential exists" do
    # An existing credential makes key removal a gated security action: with a
    # stale/missing verification the delete must be rejected (403 JSON) and the
    # credential must survive.
    register_credential_for(@admin)
    # Do NOT verify presence — the session has no webauthn_verified_at.

    cred = @admin.webauthn_credentials.first
    assert_no_difference("WebauthnCredential.count") do
      delete security_key_path(cred), as: :json
    end

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "webauthn_presence_required", json["error"]
    assert @admin.webauthn_credentials.exists?(cred.id)
  end

  test "DELETE /security_keys/:id is BLOCKED even for the only credential without presence" do
    # The gate is "admin already has >=1 credential": removing the last key is
    # exactly the attack the review flagged (remove every key -> subsequent
    # protected requests become exempt). So removal always requires fresh
    # presence once any credential exists.
    cred = WebauthnCredential.create!(
      admin: @admin,
      external_id: "only_key",
      public_key_pem: "pem",
      nickname: "Only Key"
    )

    assert_no_difference("WebauthnCredential.count") do
      delete security_key_path(cred), as: :json
    end

    assert_response :forbidden
    assert @admin.webauthn_credentials.exists?(cred.id)
  end

  test "POST /security_keys/register is allowed without presence when bootstrapping the first key" do
    # Zero credentials -> the first-key enrollment stays open even for an admin
    # with webauthn_required, so a required account can bootstrap a key.
    @admin.update!(webauthn_required: true)
    assert_equal 0, @admin.webauthn_credentials.count

    register_credential_for(@admin, nickname: "Bootstrap Key")
    assert_response :success
    assert_equal 1, @admin.webauthn_credentials.count
  end

  test "POST /security_keys/register is BLOCKED without fresh presence when a credential exists" do
    # Adding a second key requires fresh presence once one credential exists.
    register_credential_for(@admin)
    # No presence verification -> register must be rejected.

    assert_no_difference("WebauthnCredential.count") do
      post register_security_keys_path, params: {
        client_data: "invalid",
        authenticator_data: "invalid",
        attestation: "invalid"
      }, as: :json
    end

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "webauthn_presence_required", json["error"]
  end

  test "POST /security_keys/presence_challenge should return challenge" do
    post presence_challenge_security_keys_path, as: :json

    assert_response :success
    json = JSON.parse(response.body)

    assert json["challenge"].present?
    assert json["timeout"] == 60_000
  end

  test "POST /security_keys/presence_verify should validate assertion" do
    post presence_verify_security_keys_path, params: {
      credential_id: "nonexistent",
      client_data: "invalid"
    }, as: :json

    assert_response :not_found
  end
end
