# frozen_string_literal: true

require "test_helper"

# SEC-41: Missing secrets enable unsigned namespace writes.
# SshProvisioner#generate_config sets ZTLP_NS_REQUIRE_REGISTRATION_AUTH=false
# when the network enrollment secret is blank, allowing unauthenticated
# registration. Provisioning must fail closed instead.
class SshProvisionerRegistrationAuthTest < ActiveSupport::TestCase
  setup do
    @network = networks(:office)
    @machine = machines(:ns1)
    @provisioner = SshProvisioner.new(@machine)
  end

  test "generate_config requires registration auth when secret is present" do
    config = @provisioner.send(:generate_config, "ns")
    assert_includes config, "ZTLP_NS_REQUIRE_REGISTRATION_AUTH=true"
  end

  test "generate_config raises when the enrollment secret is missing (fail closed)" do
    secretless = Network.create!(name: "Secretless Net", zone: "secretless-ztlp.ztlp")
    machine = secretless.machines.create!(
      hostname: "secretless-ns", ip_address: "10.88.9.1", ssh_port: 22,
      ssh_user: "root", ssh_auth_method: "key", ssh_private_key_ciphertext: "k", roles: "ns"
    )
    provisioner = SshProvisioner.new(machine)

    error = assert_raises(SshProvisioner::ProvisionError) do
      provisioner.send(:generate_config, "ns")
    end

    assert_match(/enrollment secret/i, error.message)
    assert_match(/fail/i, error.message) || assert_match(/missing/i, error.message)
  end

  test "REQUIRE_REGISTRATION_AUTH is never false in generated config" do
    # Even for a secretless network, we must never emit =false
    secretless = Network.create!(name: "Secretless Net 2", zone: "secretless2-ztlp.ztlp")
    machine = secretless.machines.create!(
      hostname: "secretless-ns2", ip_address: "10.88.9.2", ssh_port: 22,
      ssh_user: "root", ssh_auth_method: "key", ssh_private_key_ciphertext: "k", roles: "ns"
    )
    provisioner = SshProvisioner.new(machine)

    assert_raises(SshProvisioner::ProvisionError) do
      provisioner.send(:generate_config, "ns")
    end
  end

  test "relay and gateway configs are unaffected by a missing NS secret" do
    secretless = Network.create!(name: "Secretless Relay Net", zone: "secretless-relay.ztlp")
    machine = secretless.machines.create!(
      hostname: "secretless-relay", ip_address: "10.88.9.3", ssh_port: 22,
      ssh_user: "root", ssh_auth_method: "key", ssh_private_key_ciphertext: "k", roles: "relay"
    )
    provisioner = SshProvisioner.new(machine)

    # Relay config does not depend on the NS enrollment secret
    config = provisioner.send(:generate_config, "relay")
    assert_includes config, "ZTLP_RELAY_PORT=23095"
  end
end