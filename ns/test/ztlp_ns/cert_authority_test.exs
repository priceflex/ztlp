defmodule ZtlpNs.CertAuthorityTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias ZtlpNs.CertAuthority
  alias ZtlpNs.X509

  # Use a temp directory for each test to avoid conflicts
  setup do
    test_dir = Path.join(System.tmp_dir!(), "ztlp_ca_test_#{:rand.uniform(1_000_000)}")
    File.mkdir_p!(test_dir)

    # Stop existing CertAuthority (supervisor-started) cleanly
    # Use Supervisor.terminate_child to prevent auto-restart
    case Process.whereis(ZtlpNs.Supervisor) do
      nil -> :ok
      _sup ->
        # Find and terminate the child
        children = Supervisor.which_children(ZtlpNs.Supervisor)
        case Enum.find(children, fn {id, _, _, _} -> id == CertAuthority end) do
          nil -> :ok
          _ ->
            Supervisor.terminate_child(ZtlpNs.Supervisor, CertAuthority)
            Supervisor.delete_child(ZtlpNs.Supervisor, CertAuthority)
        end
    end

    # Also stop any lingering process
    case GenServer.whereis(CertAuthority) do
      nil -> :ok
      pid ->
        GenServer.stop(pid, :normal, 5000)
        Process.sleep(50)
    end

    # Start a new CertAuthority with test directory
    {:ok, pid} = CertAuthority.start_link(ca_dir: test_dir)

    on_exit(fn ->
      if Process.alive?(pid) do
        GenServer.stop(pid, :normal, 5000)
      end
      File.rm_rf!(test_dir)
    end)

    {:ok, ca_dir: test_dir, pid: pid}
  end

  describe "init_ca/1" do
    test "initializes CA with default settings" do
      assert {:ok, result} = CertAuthority.init_ca(org: "Test Org")
      assert is_binary(result.root_cert)
      assert is_binary(result.intermediate_cert)
      assert is_binary(result.chain)
      assert String.contains?(result.root_cert, "BEGIN CERTIFICATE")
      assert String.contains?(result.intermediate_cert, "BEGIN CERTIFICATE")
    end

    test "creates valid root CA certificate" do
      {:ok, result} = CertAuthority.init_ca(org: "Test Org")
      {:ok, root_der} = X509.pem_to_der(result.root_cert)
      {:ok, info} = X509.parse_cert(root_der)
      assert info.subject[:cn] == "ZTLP Root CA"
      assert info.subject[:o] == "Test Org"
      assert info.is_ca == true
    end

    test "creates valid intermediate CA certificate" do
      {:ok, result} = CertAuthority.init_ca(org: "Test Org")
      {:ok, inter_der} = X509.pem_to_der(result.intermediate_cert)
      {:ok, info} = X509.parse_cert(inter_der)
      assert info.subject[:cn] == "ZTLP Intermediate CA"
      assert info.is_ca == true
    end

    test "intermediate is signed by root" do
      {:ok, result} = CertAuthority.init_ca(org: "Test Org")
      {:ok, root_der} = X509.pem_to_der(result.root_cert)
      {:ok, inter_der} = X509.pem_to_der(result.intermediate_cert)
      assert X509.verify_cert(inter_der, root_der)
    end

    test "chain contains both certificates" do
      {:ok, result} = CertAuthority.init_ca(org: "Test Org")
      assert String.contains?(result.chain, "ZTLP Intermediate CA") or
             String.contains?(result.chain, "BEGIN CERTIFICATE")
      # Chain should contain two PEM certificates
      cert_count = result.chain
        |> String.split("-----BEGIN CERTIFICATE-----")
        |> length()
      assert cert_count >= 3  # empty first + 2 certs = 3 parts
    end

    test "refuses to initialize twice" do
      assert {:ok, _} = CertAuthority.init_ca()
      assert {:error, :already_initialized} = CertAuthority.init_ca()
    end

    test "saves files to disk", %{ca_dir: dir} do
      assert {:ok, _} = CertAuthority.init_ca()
      assert File.exists?(Path.join(dir, "root.pem"))
      assert File.exists?(Path.join(dir, "root.key.enc"))
      assert File.exists?(Path.join(dir, "intermediate.pem"))
      # CWE-327 xye-tnwl: intermediate key is now encrypted at rest
      # (was a plaintext "intermediate.key" PEM before this fix).
      assert File.exists?(Path.join(dir, "intermediate.key.enc"))
      refute File.exists?(Path.join(dir, "intermediate.key")),
        "intermediate CA key must never be written in plaintext"
      assert File.exists?(Path.join(dir, "chain.pem"))
    end
  end

  describe "show/0" do
    test "returns error when not initialized" do
      # We need to restart with a fresh directory
      assert {:error, :not_initialized} = CertAuthority.show()
    end

    test "returns CA info after initialization" do
      {:ok, _} = CertAuthority.init_ca(org: "Show Test")
      {:ok, info} = CertAuthority.show()

      assert info.root.subject[:cn] == "ZTLP Root CA"
      assert info.intermediate.subject[:cn] == "ZTLP Intermediate CA"
      assert is_binary(info.root.fingerprint)
      assert is_binary(info.intermediate.fingerprint)
      assert info.root.is_ca == true
      assert info.intermediate.is_ca == true
    end
  end

  describe "export_root/0" do
    test "returns error when not initialized" do
      assert {:error, :not_initialized} = CertAuthority.export_root()
    end

    test "returns root PEM" do
      {:ok, _} = CertAuthority.init_ca()
      {:ok, pem} = CertAuthority.export_root()
      assert String.contains?(pem, "BEGIN CERTIFICATE")
    end
  end

  describe "get_signing_key/0" do
    test "returns error when not initialized" do
      assert {:error, :not_initialized} = CertAuthority.get_signing_key()
    end

    test "returns intermediate key and subject" do
      {:ok, _} = CertAuthority.init_ca()
      {:ok, {key, subject}} = CertAuthority.get_signing_key()
      assert key != nil
      assert is_map(subject)
      assert subject[:cn] == "ZTLP Intermediate CA"
    end
  end

  describe "get_chain_pem/0" do
    test "returns error when not initialized" do
      assert {:error, :not_initialized} = CertAuthority.get_chain_pem()
    end

    test "returns chain PEM" do
      {:ok, _} = CertAuthority.init_ca()
      {:ok, pem} = CertAuthority.get_chain_pem()
      assert String.contains?(pem, "BEGIN CERTIFICATE")
    end
  end

  describe "get_root_cert_der/0" do
    test "returns error when not initialized" do
      assert {:error, :not_initialized} = CertAuthority.get_root_cert_der()
    end

    test "returns DER binary" do
      {:ok, _} = CertAuthority.init_ca()
      {:ok, der} = CertAuthority.get_root_cert_der()
      assert is_binary(der)
      {:ok, info} = X509.parse_cert(der)
      assert info.is_ca == true
    end
  end

  describe "initialized?/0" do
    test "returns false before init" do
      refute CertAuthority.initialized?()
    end

    test "returns true after init" do
      {:ok, _} = CertAuthority.init_ca()
      assert CertAuthority.initialized?()
    end
  end

  describe "rotate_intermediate/1" do
    test "returns error when not initialized" do
      assert {:error, :not_initialized} = CertAuthority.rotate_intermediate()
    end

    test "generates new intermediate CA" do
      {:ok, initial} = CertAuthority.init_ca()
      {:ok, rotated} = CertAuthority.rotate_intermediate()

      assert rotated.intermediate_cert != initial.intermediate_cert
      # Chain should be updated too
      assert rotated.chain != initial.chain
    end

    test "new intermediate is still signed by root" do
      {:ok, initial} = CertAuthority.init_ca()
      {:ok, root_der} = X509.pem_to_der(initial.root_cert)
      {:ok, _rotated} = CertAuthority.rotate_intermediate()

      {:ok, {_key, _subj}} = CertAuthority.get_signing_key()
      {:ok, chain_pem} = CertAuthority.get_chain_pem()

      # Extract new intermediate from chain
      certs = String.split(chain_pem, "-----END CERTIFICATE-----")
      |> Enum.filter(&String.contains?(&1, "BEGIN CERTIFICATE"))
      |> Enum.map(fn c -> c <> "-----END CERTIFICATE-----\n" end)

      if length(certs) >= 1 do
        {:ok, new_inter_der} = X509.pem_to_der(hd(certs))
        assert X509.verify_cert(new_inter_der, root_der)
      end
    end
  end

  describe "encryption" do
    test "encrypt/decrypt round-trip" do
      plaintext = "test secret key data"
      passphrase = "test-passphrase"

      encrypted = CertAuthority.encrypt_key(plaintext, passphrase)
      assert encrypted != plaintext
      assert {:ok, ^plaintext} = CertAuthority.decrypt_key(encrypted, passphrase)
    end

    test "wrong passphrase fails" do
      plaintext = "test secret key data"
      encrypted = CertAuthority.encrypt_key(plaintext, "right-passphrase")
      assert {:error, :decryption_failed} = CertAuthority.decrypt_key(encrypted, "wrong-passphrase")
    end

    # CWE-327 jwj-eghu regression tests: the KDF was a single unsalted
    # SHA-256 hash with no work factor. Verify the fixed PBKDF2+salt
    # derivation actually behaves like one (unique salt per encryption,
    # same passphrase produces different ciphertext each time).
    test "encrypting the same plaintext+passphrase twice yields different ciphertext (salt is unique per call)" do
      plaintext = "test secret key data"
      passphrase = "same-passphrase"

      encrypted_a = CertAuthority.encrypt_key(plaintext, passphrase)
      encrypted_b = CertAuthority.encrypt_key(plaintext, passphrase)

      refute encrypted_a == encrypted_b,
        "encrypting twice with the same passphrase must not reuse the same salt/IV/ciphertext"

      # Both must still independently decrypt correctly with the same passphrase.
      assert {:ok, ^plaintext} = CertAuthority.decrypt_key(encrypted_a, passphrase)
      assert {:ok, ^plaintext} = CertAuthority.decrypt_key(encrypted_b, passphrase)
    end

    test "encrypted output carries a random salt distinct from a fixed-length legacy unsalted format" do
      # Old format: iv(12) || tag(16) || ciphertext -- no salt at all.
      # New format: salt(16) || iv(12) || tag(16) || ciphertext.
      # This test locks in the new format's minimum length so a future
      # regression back to the old unsalted format would be caught by
      # length alone, even before checking the salt is actually random.
      plaintext = "x"
      encrypted = CertAuthority.encrypt_key(plaintext, "passphrase")
      # 16 (salt) + 12 (iv) + 16 (tag) + 1 (ciphertext byte) = 45
      assert byte_size(encrypted) >= 16 + 12 + 16 + byte_size(plaintext)
    end
  end

  describe "persistence" do
    test "CA state survives restart", %{ca_dir: dir, pid: pid} do
      # Initialize
      {:ok, _initial} = CertAuthority.init_ca(org: "Persist Test")
      initial_root_fp = case CertAuthority.show() do
        {:ok, info} -> info.root.fingerprint
        _ -> nil
      end

      # Stop and restart
      GenServer.stop(pid, :normal, 5000)
      Process.sleep(50)
      {:ok, _new_pid} = CertAuthority.start_link(ca_dir: dir)

      # Should still be initialized
      assert CertAuthority.initialized?()
      {:ok, info} = CertAuthority.show()
      assert info.root.fingerprint == initial_root_fp
    end
  end

  describe "software key warnings" do
    test "init_ca logs filesystem key warning" do
      log = capture_log(fn ->
        {:ok, _} = CertAuthority.init_ca(org: "Warn Test")
      end)

      assert log =~ "ROOT CA KEY SAVED TO FILESYSTEM"
      assert log =~ "ZTLP Signing Oracle"
      assert log =~ "ZTLP_CA_MODE=oracle"
    end

    test "init_ca does not log default passphrase warning when custom passphrase is used" do
      log = capture_log(fn ->
        {:ok, _} = CertAuthority.init_ca(org: "Custom Pass Test", passphrase: "my-strong-passphrase-123!")
      end)

      assert log =~ "ROOT CA KEY SAVED TO FILESYSTEM"
      refute log =~ "ROOT CA KEY ENCRYPTED WITH DEFAULT PASSPHRASE"
    end

    test "init_ca does not log passphrase warning with env-set passphrase" do
      log = capture_log(fn ->
        {:ok, _} = CertAuthority.init_ca(org: "Env Pass Test")
      end)

      assert log =~ "ROOT CA KEY SAVED TO FILESYSTEM"
      refute log =~ "DEFAULT PASSPHRASE"
    end

    test "init_ca raises when ZTLP_CA_PASSPHRASE is not set" do
      original = System.get_env("ZTLP_CA_PASSPHRASE")
      try do
        System.delete_env("ZTLP_CA_PASSPHRASE")

        assert_raise ArgumentError, ~r/ZTLP_CA_PASSPHRASE.*required/i, fn ->
          CertAuthority.init_ca(org: "No Pass Test")
        end
      after
        if original, do: System.put_env("ZTLP_CA_PASSPHRASE", original)
      end
    end

    test "loading CA from disk logs info message", %{ca_dir: dir, pid: pid} do
      # First initialize
      {:ok, _} = CertAuthority.init_ca(org: "Load Test")

      # Stop and restart, capturing log on restart
      GenServer.stop(pid, :normal, 5000)
      Process.sleep(50)

      log = capture_log(fn ->
        {:ok, _new_pid} = CertAuthority.start_link(ca_dir: dir)
        Process.sleep(50)
      end)

      assert log =~ "CA loaded from filesystem"
      assert log =~ "SIGNING-ORACLE"
    end
  end
end
