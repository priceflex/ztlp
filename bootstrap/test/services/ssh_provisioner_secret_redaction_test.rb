# frozen_string_literal: true

require "test_helper"

# SEC-40: Deployment history exposes network enrollment secrets.
# SshProvisioner stores the decrypted enrollment secret in
# Deployment.config_generated and in the deploy log (the config-upload
# heredoc includes it). The deployments show page renders both to any
# authenticated viewer, including read_only accounts.
class SshProvisionerSecretRedactionTest < ActiveSupport::TestCase
  setup do
    @network = networks(:office)
    @machine = machines(:ns1)
    @secret = @network.enrollment_secret_ciphertext # decrypted value
    @provisioner = SshProvisioner.new(@machine)
  end

  test "generate_config still contains the real secret for the remote upload" do
    config = @provisioner.send(:generate_config, "ns")
    assert_includes config, "ZTLP_ENROLLMENT_SECRET=#{@secret}"
  end

  test "redacted_config_snapshot replaces the enrollment secret with a placeholder" do
    config = @provisioner.send(:generate_config, "ns")
    snapshot = @provisioner.send(:redact_config_snapshot, config)

    assert_not_includes snapshot, @secret
    assert_includes snapshot, "ZTLP_ENROLLMENT_SECRET=[REDACTED]"
    # Non-secret lines must survive so operators can still debug configs
    assert_includes snapshot, "ZTLP_NS_ZONE=#{@network.zone}"
    assert_includes snapshot, "ZTLP_NS_PORT=23096"
  end

  test "redact_config_snapshot handles configs without a secret" do
    config = "ZTLP_RELAY_PORT=23095\nZTLP_RELAY_MESH_PORT=23096\n"
    assert_equal config, @provisioner.send(:redact_config_snapshot, config)
  end

  test "redact_secrets_in_text masks the enrollment secret anywhere in a string" do
    text = "tee /etc/ztlp/ns.env << 'ZTLP_CONFIG_EOF'\nZTLP_ENROLLMENT_SECRET=#{@secret}\nZTLP_CONFIG_EOF"
    redacted = @provisioner.send(:redact_secrets_in_text, text)

    assert_not_includes redacted, @secret
    assert_includes redacted, "[REDACTED]"
  end

  test "redact_secrets_in_text is a no-op when the network has no secret" do
    other = Network.create!(name: "NoSecretNet", zone: "nosecret-ztlp.ztlp")
    machine = other.machines.create!(
      hostname: "nosecret-ns", ip_address: "10.88.8.1", ssh_port: 22,
      ssh_user: "root", ssh_auth_method: "key", ssh_private_key_ciphertext: "k", roles: "ns"
    )
    provisioner = SshProvisioner.new(machine)

    assert_equal "plain text", provisioner.send(:redact_secrets_in_text, "plain text")
  end

  test "generate_and_upload_config persists a REDACTED snapshot in config_generated" do
    deployment = @machine.deployments.create!(
      component: "ns", status: "running", started_at: Time.current,
      docker_image: "priceflex/ztlp-ns:latest"
    )
    provisioner = SshProvisioner.new(@machine, deployment: deployment)

    # Stub the SSH interaction: capture what would be uploaded.
    # (Mocha blocks don't receive call args in this version; the
    # parameter matcher does. exec_remote is called 3x — mkdir, tee,
    # chmod — so keep the FIRST command, which carries the config.)
    commands = []
    provisioner.stubs(:exec_remote).with(anything) do |_ssh, command|
      commands << command
      true
    end.returns({ stdout: "", stderr: "", exit_status: 0 })

    provisioner.send(:generate_and_upload_config, stub("ssh"), "ns")

    deployment.reload
    assert deployment.config_generated.present?, "config snapshot should be persisted"
    assert_not_includes deployment.config_generated, @secret,
      "config_generated must never contain the plaintext enrollment secret (SEC-40)"
    assert_includes deployment.config_generated, "ZTLP_ENROLLMENT_SECRET=[REDACTED]"

    # The command actually sent to the remote host MUST still carry the
    # real secret — redaction applies to what we store/log, not the wire.
    upload = commands.find { |c| c.include?("tee") }
    assert upload.present?, "the config upload (tee) command should have been sent"
    assert_includes upload, @secret
  end

  test "deployment log never contains the plaintext enrollment secret" do
    deployment = @machine.deployments.create!(
      component: "ns", status: "running", started_at: Time.current,
      docker_image: "priceflex/ztlp-ns:latest"
    )
    provisioner = SshProvisioner.new(@machine, deployment: deployment)

    # Exercise the log path with a message containing the secret
    provisioner.send(:log, "Uploading config with ZTLP_ENROLLMENT_SECRET=#{@secret}")

    deployment.reload
    assert_not_includes deployment.log.to_s, @secret,
      "deploy logs must be redacted before persistence (SEC-40)"
  end

  test "redaction covers the SSH key material too" do
    key = @machine.ssh_private_key_ciphertext
    pem_marker = ["-----BEGIN OPENSSH ", "PRIVATE", " KEY-----"].join
    # PR201: include the actual key in the input so the assertion
    # genuinely proves SSH-key redaction works (previously the key was
    # never in `text`, so the test passed even if key redaction was
    # deleted).
    text = "writing key #{@secret} and key material #{pem_marker} #{key}"
    redacted = @provisioner.send(:redact_secrets_in_text, text)

    assert_not_includes redacted, @secret
    assert_not_includes redacted, key,
      "SSH key material must be redacted from stored text (SEC-40)"
  end
end