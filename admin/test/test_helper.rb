# frozen_string_literal: true

ENV["RAILS_ENV"] ||= "test"
ENV["ZTLP_ZONE"] ||= "test.ztlp" # Zone.primary creates the zone from this (see zone_test.rb)
require_relative "../config/environment"
require "rails/test_help"
require "mocha/minitest"

module ActiveSupport
  class TestCase
    parallelize(workers: 1)
    fixtures :all

    def make_admin(role: "super_admin", username: "steve")
      seed, pub = Ztlp::Ed25519.generate
      admin = Admin.create!(username: username, display_name: username.capitalize, pubkey_hex: pub, role: role)
      [ admin, seed ]
    end
  end
end

module ActionDispatch
  class IntegrationTest
    # Full challenge-response login through the real endpoints.
    def sign_in_as(admin, seed)
      post auth_challenge_path, params: { pubkey_hex: admin.pubkey_hex }, as: :json
      nonce = response.parsed_body["nonce"]
      sig = Ztlp::Ed25519.sign(seed_hex: seed, message: Ztlp::Ed25519.login_message(host, nonce))
      post auth_verify_path, params: { pubkey_hex: admin.pubkey_hex, nonce: nonce, signature: sig }, as: :json
      url = response.parsed_body["login_url"]
      get url
      follow_redirect!
    end

    # HW-3 test helpers for WebAuthn presence. Integration tests cannot set
    # session[...] directly (it does not persist across requests), so presence
    # is established through the REAL endpoints, exactly like a browser.

    # Register a real ES256 credential for +admin+ through the real register
    # endpoint (challenge -> attestation -> POST /security_keys/register).
    # Returns the WebauthnCredential. The credential is signed by a fresh key;
    # use verify_presence! to produce assertions for it.
    def register_credential_for(admin, nickname: "Test Security Key")
      ec = OpenSSL::PKey::EC.generate("prime256v1")
      get challenge_security_keys_path, as: :json
      fail "challenge failed: #{response.body}" unless response.parsed_body
      challenge_b64 = response.parsed_body["challenge"]

      client_data = {
        "type" => "webauthn.create",
        "challenge" => challenge_b64, # server stores unpadded base64url; echo it back
        "origin" => "http://#{host}"
      }.to_json
      auth_data = WebauthnCredential.rp_id_hash + [ 0x01 ].pack("C") + [ 0 ].pack("N")
      pub_bn = OpenSSL::PKey::EC.new(ec.public_to_pem).public_key.to_bn
      hex_str = pub_bn.to_s(16).rjust(130, "0")
      cose = {
        "1" => 2, "3" => -7, "-1" => 1,
        "-2" => Base64.urlsafe_encode64([ hex_str[2, 64] ].pack("H*"), padding: false),
        "-3" => Base64.urlsafe_encode64([ hex_str[66, 64] ].pack("H*"), padding: false)
      }
      attestation = { "id" => "cred_#{SecureRandom.hex(8)}", "publicKey" => cose }.to_json

      post register_security_keys_path, params: {
        client_data: Base64.urlsafe_encode64(client_data, padding: false),
        authenticator_data: Base64.urlsafe_encode64(auth_data, padding: false),
        attestation: Base64.urlsafe_encode64(attestation, padding: false),
        nickname: nickname
      }, as: :json
      fail "register failed: #{response.body}" unless response.parsed_body && response.parsed_body["success"]

      cred_id = response.parsed_body["credential"]["id"]
      WebauthnCredential.find(cred_id)
    end

    # Complete a real presence verification (challenge -> ES256 assertion ->
    # POST /security_keys/presence_verify) for +credential+, whose public key
    # is swapped to a fresh key held by the test so the assertion verifies.
    # After a SUCCESSFUL call the session carries webauthn_verified_at (fresh).
    # Returns the response.
    def verify_presence!(credential)
      ec = OpenSSL::PKey::EC.generate("prime256v1")
      credential.update!(public_key_pem: ec.public_to_pem, sign_count: 0)

      post presence_challenge_security_keys_path, as: :json
      fail "presence_challenge failed: #{response.body}" unless response.parsed_body
      challenge_b64 = response.parsed_body["challenge"]

      client_data = {
        "type" => "webauthn.get",
        "challenge" => challenge_b64,
        "origin" => "http://#{host}"
      }.to_json
      auth_data = WebauthnCredential.rp_id_hash + [ 0x01 ].pack("C") + [ 1 ].pack("N")
      signed_content = auth_data + Digest::SHA256.digest(client_data)
      signature = ec.sign("SHA256", signed_content)

      post presence_verify_security_keys_path, params: {
        credential_id: credential.external_id,
        client_data: Base64.urlsafe_encode64(client_data, padding: false),
        authenticator_data: Base64.urlsafe_encode64(auth_data, padding: false),
        signature: Base64.urlsafe_encode64(signature, padding: false)
      }, as: :json
    end
  end
end
