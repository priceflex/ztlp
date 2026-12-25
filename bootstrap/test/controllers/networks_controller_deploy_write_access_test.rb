# frozen_string_literal: true

require "test_helper"

# SEC-36: Read-only accounts can redeploy managed machines via
# NetworksController#deploy (bulk network deployment). The write-role
# guard is missing — read_only can exercise stored SSH authority.
class NetworksControllerDeployWriteAccessTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  test "read_only user cannot trigger bulk network deployment" do
    sign_in_as(@readonly)

    SshProvisioner.any_instance.expects(:provision!).never
    NsRegistrar.any_instance.expects(:register!).never

    post deploy_network_path(@network)

    assert_redirected_to networks_path
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot trigger deployment even on empty network" do
    sign_in_as(@readonly)

    empty = Network.create!(name: "Empty Deploy Net", zone: "empty-deploy.ztlp", status: "created")

    post deploy_network_path(empty)

    assert_redirected_to networks_path
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "admin user can trigger bulk network deployment" do
    sign_in_as(@admin)

    # Stub the provisioner so no real SSH happens
    SshProvisioner.any_instance.stubs(:provision!).returns(true)
    NsRegistrar.any_instance.stubs(:register!).returns({ name: "test", addr: "1.2.3.4", ns: "ns" })
    HealthChecker.any_instance.stubs(:check_all).returns([])

    post deploy_network_path(@network)

    assert_redirected_to network_path(@network)
  end

  test "read_only user can still view the network show page" do
    sign_in_as(@readonly)
    get network_path(@network)
    assert_response :success
  end
end