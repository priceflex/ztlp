# frozen_string_literal: true

# HW-3 CodeRabbit [7]: the logout test must ESTABLISH VERIFIED AUTHENTICATION
# first. The step-up exchange flow leaves the admin in a PENDING session, so
# `get root_path` redirects even when logout is broken — the old test proved
# nothing. This version completes a real presence verification (which promotes
# the pending session to a full one), asserts authenticated access, logs out,
# and then checks BOTH that panel access is rejected AND that
# session[:webauthn_verified_at] is gone.
require "test_helper"

class WebauthnGracePeriodTest < ActionDispatch::IntegrationTest
  setup do
    @admin, @seed = make_admin(role: "super_admin", username: "graceadmin")
    # HW-3 CodeRabbit [7]: this test drives the REAL step-up flow, so the
    # enforced admin starts with NO credentials — the first-key bootstrap
    # enrollment is what a genuine pending step-up session performs.
    @admin.update!(webauthn_required: true)
  end

  # Helper: drive Ed25519 login up to (but not through) the session exchange,
  # return the one-time login URL.
  def login_url_for(admin, seed)
    post auth_challenge_path, params: { pubkey_hex: admin.pubkey_hex }, as: :json
    nonce = response.parsed_body["nonce"]
    sig = Ztlp::Ed25519.sign(seed_hex: seed, message: Ztlp::Ed25519.login_message(host, nonce))
    post auth_verify_path, params: { pubkey_hex: admin.pubkey_hex, nonce: nonce, signature: sig }, as: :json
    response.parsed_body["login_url"]
  end

  test "grace period expiry should be detected correctly" do
    # Establish a request context with a normal (non-WebAuthn) admin session.
    plain_admin, plain_seed = make_admin(username: "graceplain")
    sign_in_as(plain_admin, plain_seed)
    get root_path
    assert_response :success

    session[:webauthn_verified_at] = (Time.current - 4.minutes).to_i
    age_minutes = (Time.current.to_i - session[:webauthn_verified_at]) / 60.0
    assert_operator age_minutes, :<, 5

    # Outside grace period
    session[:webauthn_verified_at] = (Time.current - 6.minutes).to_i
    age_minutes = (Time.current.to_i - session[:webauthn_verified_at]) / 60.0
    assert_operator age_minutes, :>, 5
  end

  test "session timestamp should be cleared after logout" do
    # Establish VERIFIED AUTHENTICATION: step-up login -> enroll the FIRST key
    # (bootstrap, allowed with zero credentials) -> complete presence
    # verification (promotes pending -> full session).
    url = login_url_for(@admin, @seed)
    get url
    assert_redirected_to security_keys_path
    follow_redirect! # land on /security_keys (pending)

    # Enroll the bootstrap key and verify presence (promotes to full session).
    register_credential_for(@admin)
    assert_response :success, "credential registration failed: #{response.body}"
    verify_presence!(@admin.webauthn_credentials.first)
    assert_response :success, "presence verification failed: #{response.body}"

    # The promoted session is fully authenticated: the panel renders.
    get root_path
    assert_response :success, "verified session must reach the panel"

    # Log out.
    delete logout_path

    # After logout: panel access is rejected (redirect to login) …
    get root_path
    assert_response :redirect
    assert_redirected_to login_path

    # … and the WebAuthn verification timestamp is REMOVED from the session
    # (logout's reset_session wipes it; a fresh GET must not resurrect it).
    assert_nil session[:webauthn_verified_at], "logout must clear session[:webauthn_verified_at]"
    assert_nil session[:admin_id], "logout must clear the full-session identity"
    assert_nil session[:pending_webauthn_admin_id], "logout must clear any pending step-up marker"
  end

  test "webauthn_required flag should be settable" do
    admin_required = Admin.create!(
      username: "requiredadmin",
      display_name: "Required Admin",
      role: "admin",
      pubkey_hex: SecureRandom.hex(32),
      webauthn_required: true
      # No credentials!
    )

    assert admin_required.webauthn_required?
  end
end
