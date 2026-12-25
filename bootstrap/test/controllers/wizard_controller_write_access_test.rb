# frozen_string_literal: true

require "test_helper"

# SEC-38: Read-only accounts can mutate network records via the setup
# wizard (create_network, add_machine, remove_machine, start_deploy),
# revoke devices, and mutate groups/memberships. None of these routes
# enforce the write-role restriction.
class WizardControllerWriteAccessTest < ActionDispatch::IntegrationTest
  setup do
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  # -- Wizard mutations --

  test "read_only user cannot create a network via the wizard" do
    sign_in_as(@readonly)

    assert_no_difference "Network.count" do
      post wizard_create_network_path, params: {
        network: { name: "Blocked Wizard Net", zone: "blocked-wiz.ztlp" }
      }
    end

    assert_redirected_to wizard_new_path
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot add a machine via the wizard" do
    sign_in_as(@readonly)
    setup_wizard_session

    assert_no_difference "Machine.count" do
      post wizard_add_machine_path, params: {
        machine: {
          hostname: "blocked-wiz-machine", ip_address: "10.99.1.10", ssh_port: 22,
          ssh_user: "root", ssh_auth_method: "key", ssh_private_key_ciphertext: "k", roles: "ns"
        }
      }
    end

    assert_redirected_to wizard_new_path
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot remove a machine via the wizard" do
    sign_in_as(@readonly)
    network = setup_wizard_session_with_machine

    assert_no_difference "Machine.count" do
      delete wizard_remove_machine_path(machine_id: network.machines.first.id)
    end

    assert_redirected_to wizard_new_path
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot start a wizard deployment" do
    sign_in_as(@readonly)
    network = setup_wizard_session_with_machine

    assert_no_enqueued_jobs do
      post wizard_start_deploy_path
    end

    assert_redirected_to wizard_new_path
    follow_redirect!
    assert_match(/permission/i, response.body)

    assert_not_equal "deploying", network.reload.status
  end

  test "admin user can still run the wizard" do
    sign_in_as(@admin)

    assert_difference "Network.count", 1 do
      post wizard_create_network_path, params: {
        network: { name: "Admin Wizard Net", zone: "admin-wiz.ztlp" }
      }
    end

    assert_redirected_to wizard_machines_path
  end

  test "read_only user can still view wizard pages" do
    sign_in_as(@readonly)

    get wizard_new_path
    assert_response :success
  end

  # -- Device revocation --

  test "read_only user cannot revoke a device" do
    sign_in_as(@readonly)
    network = networks(:office)
    device = ztlp_devices(:alice_laptop)

    delete network_ztlp_device_path(network, device), params: { reason: "blocked" }

    assert_redirected_to network_ztlp_devices_path(network)
    follow_redirect!
    assert_match(/permission/i, response.body)

    device.reload
    assert_equal "enrolled", device.status
  end

  test "admin user can still revoke a device" do
    sign_in_as(@admin)
    network = networks(:office)
    device = ztlp_devices(:alice_laptop)

    delete network_ztlp_device_path(network, device), params: { reason: "admin revoke" }

    device.reload
    assert_equal "revoked", device.status
  end

  # -- Group / membership mutations --

  test "read_only user cannot create a group" do
    sign_in_as(@readonly)
    network = networks(:office)

    assert_no_difference "ZtlpGroup.count" do
      post network_ztlp_groups_path(network), params: {
        ztlp_group: { name: "blocked-group", description: "nope" }
      }
    end

    assert_redirected_to network_ztlp_groups_path(network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot destroy a group" do
    sign_in_as(@readonly)
    network = networks(:office)
    group = ztlp_groups(:engineering)

    assert_no_difference "ZtlpGroup.count" do
      delete network_ztlp_group_path(network, group)
    end

    assert_redirected_to network_ztlp_groups_path(network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot add or remove group members" do
    sign_in_as(@readonly)
    network = networks(:office)
    group = ztlp_groups(:empty_group)
    user = ztlp_users(:charlie)

    # PR201: the removal test previously ran with no membership because
    # the add below is blocked — so it never proved an EXISTING
    # membership is protected. Create one directly first.
    membership = GroupMembership.create!(ztlp_group: group, ztlp_user: user)

    assert_no_difference "GroupMembership.count" do
      post add_member_network_ztlp_group_path(network, group), params: { user_id: user.id }
    end

    assert_redirected_to network_ztlp_groups_path(network)
    follow_redirect!
    assert_match(/permission/i, response.body)

    # PR201: query the membership AFTER the attempted delete, not the
    # stale pre-request object.
    assert_no_difference "GroupMembership.count" do
      delete remove_member_network_ztlp_group_path(network, group), params: { user_id: user.id }
    end
    assert membership.reload.persisted?, "existing membership must survive a blocked removal"
  end

  test "admin user can still mutate groups" do
    sign_in_as(@admin)
    network = networks(:office)

    assert_difference "ZtlpGroup.count", 1 do
      post network_ztlp_groups_path(network), params: {
        ztlp_group: { name: "admin-group", description: "ok" }
      }
    end
  end

  private

  # Create a network and put it in the wizard session (as super_admin would)
  def setup_wizard_session
    sign_in_as(@admin)
    post wizard_create_network_path, params: {
      network: { name: "Wiz Setup #{SecureRandom.hex(4)}", zone: "wiz-setup-#{SecureRandom.hex(4)}.ztlp" }
    }
    # Re-authenticate as readonly for the actual test request
    post login_path, params: { email: @readonly.email, password: "password123" }
    Network.order(created_at: :desc).first
  end

  def setup_wizard_session_with_machine
    network = setup_wizard_session
    network.machines.create!(
      hostname: "wiz-setup-machine", ip_address: "10.99.2.10", ssh_port: 22,
      ssh_user: "root", ssh_auth_method: "key", ssh_private_key_ciphertext: "k", roles: "ns"
    )
    network
  end
end