# frozen_string_literal: true

require "test_helper"

# SEC-39: Health checks forward SSH agents to public hosts.
# HealthChecker#build_ssh_options sets forward_agent=true for agent auth
# without the destination restriction SshProvisioner enforces.
class HealthCheckerAgentForwardingTest < ActiveSupport::TestCase
  setup do
    @machine = machines(:relay1)
  end

  test "build_ssh_options never sets forward_agent for agent auth" do
    @machine.ssh_auth_method = "agent"
    checker = HealthChecker.new(@machine)

    opts = checker.send(:build_ssh_options)

    assert_nil opts[:forward_agent],
      "health checks must not forward the SSH agent — using a local agent for " \
      "authentication does not require forwarding it (SEC-39 / CWE-863)"
    assert_nil opts[:keys]
    assert_nil opts[:password]
  end

  test "build_ssh_options for agent auth to a public IP does not forward the agent" do
    @machine.ssh_auth_method = "agent"
    @machine.ip_address = "203.0.113.50" # TEST-NET-3 public range
    checker = HealthChecker.new(@machine)

    opts = checker.send(:build_ssh_options)

    assert_nil opts[:forward_agent],
      "agent forwarding to a public destination must never be enabled (SEC-39)"
  end

  test "build_ssh_options for agent auth to a private IP does not forward the agent" do
    @machine.ssh_auth_method = "agent"
    @machine.ip_address = "10.0.1.20"
    checker = HealthChecker.new(@machine)

    opts = checker.send(:build_ssh_options)

    assert_nil opts[:forward_agent],
      "agent forwarding is removed entirely from health checks, private or public (SEC-39)"
  end

  test "key and password auth options are unchanged" do
    @machine.ssh_auth_method = "key"
    checker = HealthChecker.new(@machine)
    opts = checker.send(:build_ssh_options)
    assert opts[:keys].is_a?(Array)
    assert opts[:keys_only]
    assert_nil opts[:forward_agent]

    @machine.ssh_auth_method = "password"
    @machine.ssh_password_ciphertext = "secret123"
    opts = checker.send(:build_ssh_options)
    assert_equal "secret123", opts[:password]
    assert_nil opts[:forward_agent]
  end

  test "health check SSH session is established without agent forwarding for agent machines" do
    @machine.ssh_auth_method = "agent"
    checker = HealthChecker.new(@machine)

    captured_opts = nil
    # Mocha parameter matchers DO receive the call arguments (blocks do
    # not in this mocha version) — capture the real Net::SSH.start opts.
    Net::SSH.stubs(:start).with { |_host, _user, opts| captured_opts = opts; true }.returns(nil)

    checker.check_component("relay")

    assert_not_nil captured_opts, "Net::SSH.start should have been invoked"
    assert_nil captured_opts[:forward_agent],
      "the actual Net::SSH.start call must not carry forward_agent (SEC-39)"
  end
end