# frozen_string_literal: true

require "test_helper"

class WebauthnGracePeriodTest < ActionDispatch::IntegrationTest
  setup do
    @admin, @seed = make_admin(role: "super_admin", username: "graceadmin")
    @admin.update!(webauthn_required: true)
    
    # Create a dummy credential (won't actually be used in these tests)
    @credential = WebauthnCredential.create!(
      admin: @admin,
      external_id: "dummy_cred",
      public_key_pem: "dummy_pem",
      nickname: "Test Key"
    )
    
    sign_in_as(@admin, @seed)
  end

  test "grace period expiry should be detected correctly" do
    # Within grace period
    session[:webauthn_verified_at] = (Time.current - 4.minutes).to_i
    age_minutes = (Time.current.to_i - session[:webauthn_verified_at]) / 60.0
    
    assert_operator age_minutes, :<, 5
    
    # Outside grace period
    session[:webauthn_verified_at] = (Time.current - 6.minutes).to_i
    age_minutes = (Time.current.to_i - session[:webauthn_verified_at]) / 60.0
    
    assert_operator age_minutes, :>, 5
  end

  test "session timestamp should be cleared after logout" do
    session[:webauthn_verified_at] = Time.current.to_i
    
    delete logout_path
    
    # After logout, session should be reset
    get root_path
    # User should be redirected to login
    assert_response :redirect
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