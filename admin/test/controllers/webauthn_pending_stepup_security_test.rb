# frozen_string_literal: true

# HW-3 CodeRabbit [5] (CRITICAL): a PENDING step-up session (Ed25519 login for
# a WebAuthn-enforcing admin) must NOT be able to enroll additional security
# keys while it already has credentials. Without this gate, an attacker holding
# the admin's primary login credential could bypass WebAuthn entirely:
#   1. Sign in via Ed25519 (creates pending session, no full auth yet)
#   2. Enroll their OWN key via POST /security_keys/register
#   3. Verify presence with that attacker key -> promoted to full session
# The fix: require_fresh_presence_for_key_changes now resolves pending_webauthn_admin
# and rejects register/destroy from a pending session when the admin already has
# >=1 credential. Only the FIRST-key bootstrap (zero credentials) stays open.
require "test_helper"

class WebauthnPendingStepupSecurityTest < ActionDispatch::IntegrationTest
  setup do
    @admin, @seed = make_admin(role: "super_admin", username: "pendingadmin")
    @admin.update!(webauthn_required: true)
  end

  # Drive Ed25519 login up to (but not through) the session exchange, return
  # the one-time login URL.
  def login_url_for(admin, seed)
    post auth_challenge_path, params: { pubkey_hex: admin.pubkey_hex }, as: :json
    nonce = response.parsed_body["nonce"]
    sig = Ztlp::Ed25519.sign(seed_hex: seed, message: Ztlp::Ed25519.login_message(host, nonce))
    post auth_verify_path, params: { pubkey_hex: admin.pubkey_hex, nonce: nonce, signature: sig }, as: :json
    response.parsed_body["login_url"]
  end

  test "pending step-up session CANNOT register a second key when one already exists" do
    # Establish a full session first (bootstrap one key, verify presence).
    url = login_url_for(@admin, @seed)
    get url
    follow_redirect!
    register_credential_for(@admin, nickname: "First Key")
    assert_response :success
    verify_presence!(@admin.webauthn_credentials.first)
    assert_response :success
    get root_path
    assert_response :success, "verified session reaches panel"

    # Now log out and start a fresh pending step-up session (same admin).
    delete logout_path
    url2 = login_url_for(@admin, @seed)
    get url2
    assert_redirected_to security_keys_path
    follow_redirect! # pending session (no full auth)

    # The admin already has one credential, so register must be BLOCKED.
    assert_no_difference("WebauthnCredential.count") do
      post register_security_keys_path, params: {
        client_data: "invalid",
        authenticator_data: "invalid",
        attestation: "invalid"
      }, as: :json
    end

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "stepup_required", json["error"],
                 "pending step-up with existing credentials must be blocked from registering another key"
  end

  test "pending step-up session CAN bootstrap the FIRST key when zero exist" do
    # Fresh admin, webauthn_required=true, zero credentials -> step-up login
    # creates a pending session; the FIRST-key enrollment is allowed.
    url = login_url_for(@admin, @seed)
    get url
    assert_redirected_to security_keys_path
    follow_redirect!

    # Bootstrap: zero credentials -> register succeeds (first-key bootstrap).
    register_credential_for(@admin, nickname: "Bootstrap Key")
    assert_response :success, "first-key bootstrap must stay open for pending sessions"
    assert_equal 1, @admin.webauthn_credentials.count
  end

  test "pending step-up session CANNOT destroy a key when one exists" do
    # Establish a full session with one credential.
    url = login_url_for(@admin, @seed)
    get url
    follow_redirect!
    register_credential_for(@admin, nickname: "Only Key")
    assert_response :success
    verify_presence!(@admin.webauthn_credentials.first)
    assert_response :success
    get root_path
    assert_response :success

    # Log out and start a fresh pending step-up.
    delete logout_path
    url2 = login_url_for(@admin, @seed)
    get url2
    assert_redirected_to security_keys_path
    follow_redirect!

    # The admin has one credential; destroy must be BLOCKED from pending.
    # (require_sign_in_or_pending lets the pending session through, but the
    # gate in require_fresh_presence_for_key_changes renders 403 JSON.)
    cred = @admin.webauthn_credentials.first
    assert_no_difference("WebauthnCredential.count") do
      delete security_key_path(cred), as: :json
    end

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "stepup_required", json["error"],
                 "pending step-up with existing credentials must be blocked from destroying keys"
    assert @admin.webauthn_credentials.exists?(cred.id), "the credential must survive"
  end
end
