# frozen_string_literal: true

require "test_helper"

# SEC-42: Namespace sync forwards SSH agents to public hosts.
# ZtlpAdmin#build_ssh_options sets forward_agent=true for agent auth
# without the destination restriction SshProvisioner enforces.
class ZtlpAdminAgentForwardingTest < ActiveSupport::TestCase
  setup do
    @network = networks(:office)
  end

  test "build_ssh_options never sets forward_agent for agent auth" do
    machine = @network.ns_machines.first
    machine.ssh_auth_method = "agent"
    admin = ZtlpAdmin.new(@network)

    opts = admin.send(:build_ssh_options, machine)

    assert_nil opts[:forward_agent],
      "namespace administration must not forward the SSH agent (SEC-42 / CWE-863)"
    assert_nil opts[:keys]
    assert_nil opts[:password]
  end

  test "build_ssh_options for agent auth to a public IP does not forward the agent" do
    machine = @network.ns_machines.first
    machine.ssh_auth_method = "agent"
    machine.ip_address = "203.0.113.50" # TEST-NET-3 public range
    admin = ZtlpAdmin.new(@network)

    opts = admin.send(:build_ssh_options, machine)

    assert_nil opts[:forward_agent],
      "agent forwarding to a public destination must never be enabled (SEC-42)"
  end

  test "build_ssh_options for agent auth to a private IP does not forward the agent" do
    machine = @network.ns_machines.first
    machine.ssh_auth_method = "agent"
    machine.ip_address = "10.0.1.10"
    admin = ZtlpAdmin.new(@network)

    opts = admin.send(:build_ssh_options, machine)

    assert_nil opts[:forward_agent],
      "agent forwarding is removed entirely from namespace sync (SEC-42)"
  end

  test "key and password auth options are unchanged" do
    machine = @network.ns_machines.first

    machine.ssh_auth_method = "key"
    machine.ssh_private_key_ciphertext = "key-data"
    admin = ZtlpAdmin.new(@network)
    opts = admin.send(:build_ssh_options, machine)
    assert_equal ["key-data"], opts[:key_data]
    assert opts[:keys_only]
    assert_nil opts[:forward_agent]

    machine.ssh_auth_method = "password"
    machine.ssh_password_ciphertext = "secret123"
    opts = admin.send(:build_ssh_options, machine)
    assert_equal "secret123", opts[:password]
    assert_nil opts[:forward_agent]
  end

  test "namespace sync SSH session is established without agent forwarding" do
    machine = @network.ns_machines.first
    machine.ssh_auth_method = "agent"
    admin = ZtlpAdmin.new(@network)

    captured_opts = nil
    # Mocha parameter matchers DO receive the call arguments (blocks do
    # not in this mocha version) — capture the real Net::SSH.start opts.
    Net::SSH.stubs(:start).with { |_host, _user, opts| captured_opts = opts; true }.returns(nil)

    admin.list_users

    assert_not_nil captured_opts, "Net::SSH.start should have been invoked"
    assert_nil captured_opts[:forward_agent],
      "the actual Net::SSH.start call must not carry forward_agent (SEC-42)"
  end
end