# frozen_string_literal: true

require "test_helper"

# SEC-34: Read-only users can initiate remote health checks via
# HealthController#check_health, HealthController#check_machine_health,
# and NetworksController#run_health_check. The write-role guard is missing.
class HealthControllerWriteAccessTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @machine = machines(:ns1)
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  # -- HealthController#check_health (queued) --

  test "read_only user cannot enqueue a network-wide health check" do
    sign_in_as(@readonly)

    assert_no_enqueued_jobs do
      post network_check_health_path(@network)
    end

    assert_redirected_to network_health_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "admin user can enqueue a network-wide health check" do
    sign_in_as(@admin)

    assert_enqueued_with(job: HealthCheckJob) do
      post network_check_health_path(@network)
    end

    assert_redirected_to network_health_path(@network)
  end

  # -- HealthController#check_machine_health (synchronous) --

  test "read_only user cannot run a synchronous machine health check" do
    sign_in_as(@readonly)

    HealthChecker.any_instance.expects(:check_all).never

    post check_health_network_machine_path(@network, @machine)

    assert_redirected_to network_health_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "admin user can run a synchronous machine health check" do
    sign_in_as(@admin)

    HealthChecker.any_instance.stubs(:check_all).returns([])

    post check_health_network_machine_path(@network, @machine)

    assert_redirected_to health_network_machine_path(@network, @machine)
  end

  # -- NetworksController#run_health_check (synchronous, all machines) --

  test "read_only user cannot run network health checks via NetworksController" do
    sign_in_as(@readonly)

    HealthChecker.any_instance.expects(:check_all).never

    post run_health_check_network_path(@network)

    assert_redirected_to networks_path
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "admin user can run network health checks via NetworksController" do
    sign_in_as(@admin)

    HealthChecker.any_instance.stubs(:check_all).returns([])

    post run_health_check_network_path(@network)

    assert_redirected_to network_path(@network)
  end

  # -- Read access remains open --

  test "read_only user can still view health dashboards" do
    sign_in_as(@readonly)

    get network_health_path(@network)
    assert_response :success

    get health_network_machine_path(@network, @machine)
    assert_response :success
  end
end