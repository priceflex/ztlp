# frozen_string_literal: true

# HW-3: Major [1] — the login step-up must NOT issue a full authenticated
# session before WebAuthn succeeds. An admin that enforces WebAuthn lands on a
# PENDING session (session[:pending_webauthn_admin_id]) that cannot reach the
# panel; only a successful presence_verify promotes it to session[:admin_id].
require "test_helper"

class WebauthnStepupLoginTest < ActionDispatch::IntegrationTest
  setup do
    @admin, @seed = make_admin(role: "super_admin", username: "stepupadmin")
  end

  # Drive the Ed25519 login up to (but not through) the session exchange, and
  # return the one-time login URL.
  def login_url_for(admin, seed)
    post auth_challenge_path, params: { pubkey_hex: admin.pubkey_hex }, as: :json
    nonce = response.parsed_body["nonce"]
    sig = Ztlp::Ed25519.sign(seed_hex: seed, message: Ztlp::Ed25519.login_message(host, nonce))
    post auth_verify_path, params: { pubkey_hex: admin.pubkey_hex, nonce: nonce, signature: sig }, as: :json
    response.parsed_body["login_url"]
  end

  test "WebAuthn-enforcing admin gets a PENDING session, not a full one" do
    @admin.update!(webauthn_required: true)
    url = login_url_for(@admin, @seed)

    get url # exchange -> 302 to the step-up page
    assert_redirected_to security_keys_path
    follow_redirect! # land on /security_keys (pending session)

    # The session is PENDING: no full admin session, so the panel is unreachable.
    get root_path
    assert_response :redirect
    assert_redirected_to login_path, "a pending session must not reach the panel"
  end

  test "non-WebAuthn admin login flow is unchanged (full session, straight to panel)" do
    @admin.update!(webauthn_required: false)
    assert_equal 0, @admin.webauthn_credentials.count
    url = login_url_for(@admin, @seed)

    get url # exchange -> 302 to the panel root (unchanged path)
    assert_redirected_to root_path
    follow_redirect!

    get root_path
    assert_response :success, "a non-WebAuthn admin reaches the panel directly"
  end

  test "presence_verify PROMOTES a pending session to a full session" do
    @admin.update!(webauthn_required: true)
    url = login_url_for(@admin, @seed)
    get url
    follow_redirect! # pending session on /security_keys

    # Enroll the first key (bootstrap: allowed with zero credentials), then
    # verify presence — which must promote the pending session.
    register_credential_for(@admin)
    assert_response :success

    # Re-issue a presence challenge and verify (the registered key's public key
    # is swapped by verify_presence! so the assertion verifies).
    verify_presence!(@admin.webauthn_credentials.first)
    assert_response :success

    # The pending session is now a FULL session: the panel is reachable.
    get root_path
    assert_response :success, "after presence_verify the promoted session reaches the panel"
  end

  test "a pending session cannot run destructive actions" do
    @admin.update!(webauthn_required: true)
    url = login_url_for(@admin, @seed)
    get url
    follow_redirect! # pending session

    group = Zone.primary.groups.create!(name: "pendinggroup")
    assert_no_difference("Group.count") do
      delete group_path(group)
    end
    assert_response :redirect
    assert_redirected_to login_path
  end
end
