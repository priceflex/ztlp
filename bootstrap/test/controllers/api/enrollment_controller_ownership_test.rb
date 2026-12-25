# frozen_string_literal: true

require "test_helper"

# SEC-32: Enrollment confirmation overwrites device ownership
class Api::EnrollmentControllerOwnershipTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @token = enrollment_tokens(:active_token)
    @existing_device = ztlp_devices(:alice_laptop) # owned by alice
    @unassigned_device = ztlp_devices(:unassigned_device)
  end

  test "confirm cannot overwrite owner of an existing device with a different token owner" do
    # Create a token bound to a different user (bob)
    bob = ztlp_users(:bob)
    bob_token = EnrollmentToken.create!(
      network: @network,
      token_id: "bobtoken123",
      max_uses: 1,
      expires_at: 24.hours.from_now,
      ztlp_user_id: bob.id
    )

    # Try to confirm enrollment for alice's device using bob's token
    post api_enrollment_confirm_path, params: {
      token_id: bob_token.token_id,
      node_id: @existing_device.node_id, # alice's device
      name: @existing_device.name
    }

    # Should be rejected: 403 Forbidden or 422 Unprocessable
    assert_response :forbidden
    body = JSON.parse(response.body)
    assert_match(/not authorized/i, body["error"])

    # Device ownership must NOT change
    @existing_device.reload
    assert_equal "alice", @existing_device.ztlp_user.name
  end

  test "confirm can update name on an unassigned device" do
    # Unassigned device has no ztlp_user
    assert_nil @unassigned_device.ztlp_user_id

    post api_enrollment_confirm_path, params: {
      token_id: @token.token_id,
      node_id: @unassigned_device.node_id,
      name: "Updated Device Name"
    }

    assert_response :success
    @unassigned_device.reload
    assert_equal "Updated Device Name", @unassigned_device.name
  end

  test "confirm can set owner on an unassigned device when token has user" do
    # Create a token bound to a user
    alice = ztlp_users(:alice)
    user_token = EnrollmentToken.create!(
      network: @network,
      token_id: "usertoken123",
      max_uses: 1,
      expires_at: 24.hours.from_now,
      ztlp_user_id: alice.id
    )

    post api_enrollment_confirm_path, params: {
      token_id: user_token.token_id,
      node_id: @unassigned_device.node_id,
      name: @unassigned_device.name
    }

    assert_response :success
    @unassigned_device.reload
    assert_equal "alice", @unassigned_device.ztlp_user.name
  end

  test "confirm rejects node_id collision with revoked device" do
    revoked = ztlp_devices(:revoked_device)

    post api_enrollment_confirm_path, params: {
      token_id: @token.token_id,
      node_id: revoked.node_id,
      name: revoked.name
    }

    # Should be rejected — cannot re-enroll a revoked device
    assert_response :forbidden
    body = JSON.parse(response.body)
    assert_match(/revoked/i, body["error"])
  end
end