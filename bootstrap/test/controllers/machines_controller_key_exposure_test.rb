# frozen_string_literal: true

require "test_helper"

# SEC-43: Machine edit forms expose stored SSH private keys.
# The form binds the textarea to the decrypted attribute, so any
# authenticated viewer (including read_only) receives the plaintext key.
class MachinesControllerKeyExposureTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  test "machine edit form does not render the stored SSH private key" do
    sign_in_as(@admin)
    machine = machines(:ns1)
    secret = machine.ssh_private_key_ciphertext # decrypted value in memory

    get edit_network_machine_path(@network, machine)

    assert_response :success
    assert_not_includes response.body, secret,
      "the edit form must never render the decrypted SSH private key (SEC-43 / CWE-522)"
  end

  test "machine edit form renders an empty replacement-key field for persisted machines" do
    sign_in_as(@admin)
    machine = machines(:ns1)

    get edit_network_machine_path(@network, machine)

    assert_response :success
    # The textarea for the key must be present but empty
    assert_select "textarea[name='machine[ssh_private_key_ciphertext]']", text: ""
  end

  test "machine new form still accepts key input" do
    sign_in_as(@admin)

    get new_network_machine_path(@network)

    assert_response :success
    assert_select "textarea[name='machine[ssh_private_key_ciphertext]']"
  end

  test "read_only user can view the edit form but sees no key material" do
    sign_in_as(@readonly)
    machine = machines(:ns1)
    secret = machine.ssh_private_key_ciphertext

    get edit_network_machine_path(@network, machine)

    assert_response :success
    assert_not_includes response.body, secret
  end

  test "blank key submission on update preserves the stored credential" do
    sign_in_as(@admin)
    machine = machines(:ns1)
    original = machine.ssh_private_key_ciphertext

    patch network_machine_path(@network, machine), params: {
      machine: {
        hostname: machine.hostname,
        ip_address: machine.ip_address,
        ssh_port: 22,
        ssh_user: machine.ssh_user,
        ssh_auth_method: "key",
        ssh_private_key_ciphertext: "",
        roles: machine.roles
      }
    }

    assert_redirected_to network_machine_path(@network, machine)
    machine.reload
    assert_equal original, machine.ssh_private_key_ciphertext,
      "a blank key field must not wipe the stored credential (SEC-43)"
  end

  test "non-blank key submission on update replaces the stored credential" do
    sign_in_as(@admin)
    machine = machines(:ns1)

    patch network_machine_path(@network, machine), params: {
      machine: {
        hostname: machine.hostname,
        ip_address: machine.ip_address,
        ssh_port: 22,
        ssh_user: machine.ssh_user,
        ssh_auth_method: "key",
        ssh_private_key_ciphertext: "-----BEGIN NEW KEY-----",
        roles: machine.roles
      }
    }

    assert_redirected_to network_machine_path(@network, machine)
    machine.reload
    assert_equal "-----BEGIN NEW KEY-----", machine.ssh_private_key_ciphertext
  end

  test "machine show page does not render the SSH private key either" do
    sign_in_as(@readonly)
    machine = machines(:ns1)
    secret = machine.ssh_private_key_ciphertext

    get network_machine_path(@network, machine)

    assert_response :success
    assert_not_includes response.body, secret
  end
end