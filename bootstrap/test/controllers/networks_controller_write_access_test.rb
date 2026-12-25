# frozen_string_literal: true

require "test_helper"

# SEC-35: Read-only accounts can delete managed networks (and create/update).
# NetworksController had no write-role guard on create/update/destroy.
class NetworksControllerWriteAccessTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  test "read_only user cannot destroy a network" do
    sign_in_as(@readonly)

    target = networks(:production)
    assert_no_difference "Network.count" do
      delete network_path(target)
    end

    assert_redirected_to networks_path
    follow_redirect!
    assert_match(/permission/i, response.body)
    assert Network.exists?(target.id), "network must not be destroyed"
  end

  test "read_only user cannot create a network" do
    sign_in_as(@readonly)

    assert_no_difference "Network.count" do
      post networks_path, params: {
        network: { name: "Blocked Net", zone: "blocked.ztlp" }
      }
    end

    assert_redirected_to networks_path
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot update a network" do
    sign_in_as(@readonly)

    patch network_path(@network), params: {
      network: { name: "Hijacked Name", zone: "hijacked.ztlp" }
    }

    assert_redirected_to networks_path
    follow_redirect!
    assert_match(/permission/i, response.body)

    @network.reload
    assert_not_equal "Hijacked Name", @network.name
    assert_not_equal "hijacked.ztlp", @network.zone
  end

  test "admin user can still destroy a network" do
    sign_in_as(@admin)

    target = networks(:production)
    assert_difference "Network.count", -1 do
      delete network_path(target)
    end

    assert_redirected_to networks_path
  end

  test "read_only user can still view networks" do
    sign_in_as(@readonly)

    get networks_path
    assert_response :success

    get network_path(@network)
    assert_response :success

    get new_network_path
    assert_response :success

    get edit_network_path(@network)
    assert_response :success
  end
end