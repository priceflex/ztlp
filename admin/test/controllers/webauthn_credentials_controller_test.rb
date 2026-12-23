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
    
    assert_response :unprocessable_entity
  end

  test "DELETE /security_keys/:id should remove credential" do
    cred = WebauthnCredential.create!(
      admin: @admin,
      external_id: "to_delete",
      public_key_pem: "pem",
      nickname: "Delete Me"
    )
    
    assert_difference("WebauthnCredential.count", -1) do
      delete security_key_path(cred), as: :json
    end
    
    assert_response :success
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