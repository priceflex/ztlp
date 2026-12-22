# frozen_string_literal: true

require "test_helper"

# Integration tests for the read_only write-access guard on
# ZtlpUsersController (SEC-11 / CWE-862). Read-only admins must not be
# able to create network identities, change their roles, or revoke,
# suspend, reactivate, or cascade-revoke them. Write-capable admins
# (admin, super_admin) keep full access.
class ZtlpUsersControllerWriteAccessTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @user = ztlp_users(:alice)
    @suspended = ztlp_users(:suspended_user)
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  # -- read_only user must be blocked from all mutating actions --

  test "read_only user is blocked from create" do
    sign_in_as(@readonly)
    assert_no_difference "ZtlpUser.count" do
      post network_ztlp_users_path(@network), params: {
        ztlp_user: { name: "blocked-user", role: "admin", email: "blocked@example.com" }
      }
    end
    assert_redirected_to network_ztlp_users_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user is blocked from destroy (revoke)" do
    sign_in_as(@readonly)
    delete network_ztlp_user_path(@network, @user), params: { reason: "blocked" }
    assert_redirected_to network_ztlp_users_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
    @user.reload
    assert_equal "active", @user.status
    assert_nil @user.revoked_at
  end

  test "read_only user is blocked from suspend" do
    sign_in_as(@readonly)
    post suspend_network_ztlp_user_path(@network, @user)
    assert_redirected_to network_ztlp_users_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
    @user.reload
    assert_equal "active", @user.status
  end

  test "read_only user is blocked from reactivate" do
    sign_in_as(@readonly)
    post reactivate_network_ztlp_user_path(@network, @suspended)
    assert_redirected_to network_ztlp_users_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
    @suspended.reload
    assert_equal "suspended", @suspended.status
  end

  test "read_only user is blocked from cascade_revoke" do
    sign_in_as(@readonly)
    post cascade_revoke_network_ztlp_user_path(@network, @user), params: { reason: "blocked" }
    assert_redirected_to network_ztlp_users_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
    @user.reload
    assert_equal "active", @user.status
    assert_nil @user.revoked_at
  end

  test "read_only user is blocked from update_role" do
    sign_in_as(@readonly)
    patch update_role_network_ztlp_user_path(@network, @user), params: { role: "user" }
    assert_redirected_to network_ztlp_users_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
    @user.reload
    assert_equal "admin", @user.role
  end

  # -- read_only user can still read --

  test "read_only user can view index" do
    sign_in_as(@readonly)
    get network_ztlp_users_path(@network)
    assert_response :success
  end

  test "read_only user can view show" do
    sign_in_as(@readonly)
    get network_ztlp_user_path(@network, @user)
    assert_response :success
  end

  # -- write-capable admins can still mutate --

  test "regular admin can create" do
    sign_in_as(@admin)
    assert_difference "ZtlpUser.count", 1 do
      post network_ztlp_users_path(@network), params: {
        ztlp_user: { name: "admin-created", role: "user", email: "admin-created@example.com" }
      }
    end
    assert_redirected_to network_ztlp_user_path(@network, ZtlpUser.last)
  end

  test "regular admin can destroy (revoke)" do
    sign_in_as(@admin)
    delete network_ztlp_user_path(@network, @user)
    assert_redirected_to network_ztlp_users_path(@network)
    @user.reload
    assert_equal "revoked", @user.status
  end

  test "regular admin can suspend" do
    sign_in_as(@admin)
    post suspend_network_ztlp_user_path(@network, @user)
    assert_redirected_to network_ztlp_user_path(@network, @user)
    @user.reload
    assert_equal "suspended", @user.status
  end

  test "regular admin can reactivate" do
    sign_in_as(@admin)
    post reactivate_network_ztlp_user_path(@network, @suspended)
    assert_redirected_to network_ztlp_user_path(@network, @suspended)
    @suspended.reload
    assert_equal "active", @suspended.status
  end

  test "regular admin can cascade_revoke" do
    sign_in_as(@admin)
    post cascade_revoke_network_ztlp_user_path(@network, @user), params: { reason: "offboarding" }
    assert_redirected_to network_ztlp_user_path(@network, @user)
    @user.reload
    assert_equal "revoked", @user.status
  end

  test "regular admin can update_role" do
    sign_in_as(@admin)
    patch update_role_network_ztlp_user_path(@network, @user), params: { role: "user" }
    assert_redirected_to network_ztlp_user_path(@network, @user)
    @user.reload
    assert_equal "user", @user.role
  end

  test "super_admin can create" do
    sign_in_as(admin_users(:super_admin))
    assert_difference "ZtlpUser.count", 1 do
      post network_ztlp_users_path(@network), params: {
        ztlp_user: { name: "super-created", role: "user" }
      }
    end
  end
end