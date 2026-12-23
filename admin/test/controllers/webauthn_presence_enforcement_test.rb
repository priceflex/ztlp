# frozen_string_literal: true

# HW-3: Integration test for WebAuthn user-presence enforcement on destructive endpoints.
#
# Proves:
# 1. Admin with registered credential and stale session -> destructive action BLOCKED
# 2. After real ES256 presence_verify, same action SUCCEEDS within 5-minute window
# 3. After grace expires (travel 6 min), action is BLOCKED again
# 4. Admin WITHOUT credentials and webauthn_required=false -> NOT blocked (backward compat)
#
# Presence is established through the REAL endpoints (register_credential_for /
# verify_presence! in test_helper.rb) because integration tests cannot set
# session[...] directly — it does not persist across requests.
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

  # Register a real credential, verify presence (fresh session), then age the
  # verification past the 5-minute grace window by traveling time — the honest
  # way to make a session stale in an integration test.
  def stale_presence!
    register_credential_for(@admin)
    verify_presence!(@admin.webauthn_credentials.first)
    assert_response :success, "presence_verify should succeed: #{response.body}"
    travel 6.minutes # outside the 5-minute grace window
  end

  test "admin with credential and stale session is BLOCKED from destructive action" do
    stale_presence!

    # Try to delete the group (destructive)
    assert_no_difference("Group.count") do
      delete group_path(@group)
    end

    assert_response :redirect
    assert_redirected_to security_keys_path
    assert_equal "Please verify your security key.", flash[:alert]
  end

  test "admin with credential and stale session is BLOCKED with 403 JSON" do
    stale_presence!

    delete group_path(@group), as: :json

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "webauthn_presence_required", json["error"]
    assert json["message"].present?
  end

  test "after real presence_verify, destructive action SUCCEEDS within grace window" do
    register_credential_for(@admin)

    # Complete a real presence_verify (session is fresh now)
    verify_presence!(@admin.webauthn_credentials.first)
    assert_response :success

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
    register_credential_for(@admin)

    # Complete presence_verify
    verify_presence!(@admin.webauthn_credentials.first)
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

  test "admin with webauthn_required=true but no credential gets a PENDING session (cannot reach panel)" do
    @admin.update!(webauthn_required: true)
    assert_equal 0, @admin.webauthn_credentials.count

    # sign_in_as follows the exchange redirect, which now lands on a PENDING
    # step-up session (no full session[:admin_id]). Any panel action therefore
    # redirects to /login — the admin cannot reach the panel or run destructive
    # actions until a WebAuthn assertion promotes the pending session.
    sign_in_as(@admin, @seed)

    assert_no_difference("Group.count") do
      delete group_path(@group)
    end

    assert_response :redirect
    assert_redirected_to login_path
  end

  test "toggle_admin is blocked for admin with stale credential" do
    stale_presence!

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
    stale_presence!

    assert_no_difference("PolicyRule.count") do
      delete service_rule_path(@service, @rule), as: :json
    end

    assert_response :forbidden
    json = JSON.parse(response.body)
    assert_equal "webauthn_presence_required", json["error"]
    assert @service.reload.policy_rules.exists?(@rule.id)
  end
end
