defmodule ZtlpNs.CAKeyTypeTest do
  use ExUnit.Case, async: false

  alias ZtlpNs.{CertAuthority, X509, CertIssuer}

  # Use the same passphrase as test_helper.exs
  @passphrase "test-passphrase"

  setup do
    # Use a temp directory for each test to avoid conflicts
    test_dir = Path.join(System.tmp_dir!(), "ztlp_ca_keytype_test_#{:rand.uniform(1_000_000)}")
    File.mkdir_p!(test_dir)

    # Stop existing CertAuthority cleanly
    case Process.whereis(ZtlpNs.Supervisor) do
      nil -> :ok
      _sup ->
        children = Supervisor.which_children(ZtlpNs.Supervisor)
        case Enum.find(children, fn {id, _, _, _} -> id == CertAuthority end) do
          nil -> :ok
          _ ->
            Supervisor.terminate_child(ZtlpNs.Supervisor, CertAuthority)
            Supervisor.delete_child(ZtlpNs.Supervisor, CertAuthority)
        end
    end

    case GenServer.whereis(CertAuthority) do
      nil -> :ok
      pid ->
        GenServer.stop(pid, :normal, 5000)
        Process.sleep(50)
    end

    # Start fresh CertAuthority with test directory
    {:ok, pid} = CertAuthority.start_link(ca_dir: test_dir)

    on_exit(fn ->
      if Process.alive?(pid) do
        GenServer.stop(pid, :normal, 5000)
      end
      File.rm_rf!(test_dir)
    end)

    %{ca_dir: test_dir, pid: pid}
  end

  describe "fresh CA default key type" do
    test "produces ECDSA P-256 root + intermediate (no RSA key)", %{ca_dir: dir} do
      {:ok, result} = CertAuthority.init_ca(org: "ECDSA Default Test")

      # Verify certs were created
      assert is_binary(result.root_cert)
      assert is_binary(result.intermediate_cert)

      # Parse root cert
      {:ok, root_der} = X509.pem_to_der(result.root_cert)
      {:ok, root_info} = X509.parse_cert(root_der)
      assert root_info.is_ca == true
      assert root_info.subject[:cn] == "ZTLP Root CA"

      # Parse intermediate cert
      {:ok, inter_der} = X509.pem_to_der(result.intermediate_cert)
      {:ok, inter_info} = X509.parse_cert(inter_der)
      assert inter_info.is_ca == true

      # Load and check the root key is ECDSA
      {:ok, encrypted} = File.read(Path.join(dir, "root.key.enc"))
      {:ok, key_pem} = CertAuthority.decrypt_key(encrypted, @passphrase)
      {:ok, root_key} = X509.pem_to_private_key(key_pem)
      assert match?({:ECPrivateKey, _, _, _, _, _}, root_key),
             "Expected ECDSA P-256 private key, got: #{inspect(root_key)}"

      # Load and check the intermediate key is ECDSA
      {:ok, enc} = File.read(Path.join(dir, "intermediate.key.enc"))
      {:ok, inter_key_pem} = CertAuthority.decrypt_key(enc, @passphrase)
      {:ok, inter_key} = X509.pem_to_private_key(inter_key_pem)
      assert match?({:ECPrivateKey, _, _, _, _, _}, inter_key),
             "Expected ECDSA P-256 private key, got: #{inspect(inter_key)}"
    end
  end

  describe "explicit RSA key types" do
    test "RSA-4096 still generates RSA cleanly", %{ca_dir: _dir} do
      {:ok, result} = CertAuthority.init_ca(
        key_type: :rsa4096,
        org: "RSA 4096 Test"
      )

      assert is_binary(result.root_cert)

      {:ok, root_der} = X509.pem_to_der(result.root_cert)
      {:ok, info} = X509.parse_cert(root_der)
      assert info.is_ca == true
    end

    test "RSA-2048 still generates RSA cleanly", %{ca_dir: _dir} do
      {:ok, result} = CertAuthority.init_ca(
        key_type: :rsa2048,
        org: "RSA 2048 Test"
      )

      assert is_binary(result.root_cert)

      {:ok, root_der} = X509.pem_to_der(result.root_cert)
      {:ok, info} = X509.parse_cert(root_der)
      assert info.is_ca == true
    end
  end

  describe "unknown key_type raises ArgumentError" do
    test "raises on unknown key type (no silent fallback)", %{ca_dir: _dir} do
      # Try various unknown key types
      assert_raise ArgumentError, ~r/Unknown key_type/, fn ->
        CertAuthority.init_ca(key_type: :unknown, org: "Bad Key Test 1")
      end

      assert_raise ArgumentError, ~r/Unknown key_type/, fn ->
        CertAuthority.init_ca(key_type: :md5, org: "Bad Key Test 2")
      end

      # :ed25519 should NOT be silently accepted (it was never implemented)
      assert_raise ArgumentError, ~r/Unknown key_type/, fn ->
        CertAuthority.init_ca(key_type: :ed25519, org: "Bad Key Test 3")
      end
    end
  end

  describe "service cert issued by ECDSA P-256 CA" do
    test "cert is issued and forms a valid chain" do
      # Initialize CA with default ECDSA P-256
      {:ok, _result} = CertAuthority.init_ca(org: "Chain Validation Test")

      # Issue a service certificate
      {:ok, issued} = CertIssuer.issue_server_cert("example.ztlp")

      assert is_binary(issued.cert_pem)
      {:ok, cert_der} = X509.pem_to_der(issued.cert_pem)

      # Parse the cert to verify it's well-formed
      {:ok, cert_info} = X509.parse_cert(cert_der)
      assert cert_info.subject[:cn] == "example.ztlp"
      assert cert_info.is_ca == false

      # Get the chain and verify it contains multiple certs
      {:ok, chain_pem} = CertAuthority.get_chain_pem()
      {:ok, root_pem} = CertAuthority.export_root()

      # Count certs in chain (should be intermediate + root = 2 certs)
      # Each cert has "-----BEGIN CERTIFICATE-----" and "-----END CERTIFICATE-----"
      cert_count =
        chain_pem
        |> String.split("-----BEGIN CERTIFICATE-----")
        |> Enum.drop(1)  # Drop the first empty part before the first cert
        |> Enum.count()

      assert cert_count == 2, "Chain should contain exactly intermediate + root (got #{cert_count})"

      # Verify root is parseable
      {:ok, root_der} = X509.pem_to_der(root_pem)
      {:ok, root_info} = X509.parse_cert(root_der)
      assert root_info.is_ca == true

      # Verify cryptographic chain signatures:
      # 1. Extract intermediate cert (first PEM block in chain_pem)
      [inter_pem | _] =
        chain_pem
        |> String.split(~r/-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/s, include_captures: true, trim: true)
        |> Enum.reject(&(&1 == ""))
      {:ok, inter_der} = X509.pem_to_der(inter_pem)

      # 2. Verify leaf cert was signed by intermediate
      assert X509.verify_cert(cert_der, inter_der), "Leaf cert must be signed by intermediate CA"

      # 3. Verify intermediate cert was signed by root
      assert X509.verify_cert(inter_der, root_der), "Intermediate cert must be signed by root CA"
    end
  end

  describe "X509 ECDSA support" do
    test "generate_ecdsa_p256_keypair produces valid keypair" do
      {public_key, private_key} = X509.generate_ecdsa_p256_keypair()

      # Public key should be 65-byte uncompressed EC point
      assert is_binary(public_key)
      assert byte_size(public_key) == 65
      assert binary_part(public_key, 0, 1) == <<4>>

      # Private key should be ECPrivateKey
      assert match?({:ECPrivateKey, _, _, _, _, _}, private_key)
    end

    test "ECDSA key PEM encode/decode round-trip" do
      {_pub, priv} = X509.generate_ecdsa_p256_keypair()

      pem = X509.private_key_to_pem(priv)
      assert pem =~ "BEGIN EC PRIVATE KEY"

      {:ok, decoded} = X509.pem_to_private_key(pem)
      assert decoded == priv
    end

    test "ECDSA cert can be created and verified" do
      {_pub, priv} = X509.generate_ecdsa_p256_keypair()

      # Create self-signed root
      root_der = X509.create_root_ca(priv, %{cn: "ECDSA Test Root", o: "ZTL"})

      # Parse it
      {:ok, info} = X509.parse_cert(root_der)
      assert info.subject[:cn] == "ECDSA Test Root"
      assert info.is_ca == true

      # Verify it was signed by itself
      assert X509.verify_cert(root_der, root_der)
    end

    test "ECDSA root can sign RSA intermediate" do
      {_ec_pub, ec_priv} = X509.generate_ecdsa_p256_keypair()
      {rsa_pub, _rsa_priv} = X509.generate_rsa_keypair(2048)

      # Create ECDSA root
      root_der = X509.create_root_ca(ec_priv, %{cn: "ECDSA Root", o: "ZTL"})

      # Create intermediate with RSA key, signed by ECDSA root
      inter_der = X509.create_intermediate_ca(
        ec_priv,
        rsa_pub,
        %{cn: "ECDSA Root", o: "ZTL"},
        %{cn: "RSA Intermediate", o: "ZTL"}
      )

      # Verify intermediate is signed by root (issuer key type drives sig alg)
      assert X509.verify_cert(inter_der, root_der)
    end

    test "DER OID encoding produces standard bytes for prime256v1 and ecdsa-with-SHA256" do
      # Test the exact DER bytes for standard OIDs
      # prime256v1 (secp256r1): {1, 2, 840, 10045, 3, 1, 7}
      # Expected: <<6, 8, 42, 134, 72, 206, 61, 3, 1, 7>>
      #   6 = OID tag
      #   8 = length
      #   42 = 40*1 + 2 (first two arcs)
      #   134, 72 = 840 encoded as base-128 (0x86, 0x48)
      #   206, 61 = 10045 encoded as base-128 (0xCE, 0x3D)
      #   3, 1, 7 = remaining arcs

      # ecdsa-with-SHA256: {1, 2, 840, 10045, 4, 3, 2}
      # Expected: <<6, 8, 42, 134, 72, 206, 61, 4, 3, 2>>

      # Create an ECDSA cert to extract and verify the OIDs
      {_pub, priv} = X509.generate_ecdsa_p256_keypair()
      cert_der = X509.create_root_ca(priv, %{cn: "OID Test", o: "ZTL"})

      # Decode the cert using public_key to verify OIDs are correct
      cert = :public_key.pkix_decode_cert(cert_der, :otp)

      # Use tuple_to_list to safely navigate the structure
      cert_parts = Tuple.to_list(cert)
      
      # The TBS certificate is the second element (index 1)
      tbs_cert = Enum.at(cert_parts, 1)
      tbs_parts = Tuple.to_list(tbs_cert)
      
      # From TBS: {:OTPTBSCertificate, version, serial, sig_alg, issuer, validity, subject, spki, ...}
      # sig_alg is at index 3, spki is at index 7
      tbs_sig_alg = Enum.at(tbs_parts, 3)
      spki = Enum.at(tbs_parts, 7)
      
      # The outer signature algorithm is at index 2 of the cert
      sig_alg_outer = Enum.at(cert_parts, 2)

      # Verify the signature algorithm is ecdsa-with-SHA256
      assert {:SignatureAlgorithm, {1, 2, 840, 10045, 4, 3, 2}, :asn1_NOVALUE} = sig_alg_outer
      assert {:SignatureAlgorithm, {1, 2, 840, 10045, 4, 3, 2}, :asn1_NOVALUE} = tbs_sig_alg

      # Verify the public key algorithm is id-ecPublicKey with secp256r1 curve
      # Format: {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, alg_oid, {:namedCurve, curve_oid}}, pub_key}
      case spki do
        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, _alg_oid, {:namedCurve, curve_oid}}, _pub_key} ->
          assert curve_oid == {1, 2, 840, 10045, 3, 1, 7}
        other ->
          flunk("Expected EC public key with curve OID, got: #{inspect(other)}")
      end
    end
  end

  describe "CA info shows key type" do
    test "show/0 reports the key type used" do
      {:ok, _} = CertAuthority.init_ca(org: "Key Type Info Test")

      {:ok, info} = CertAuthority.show()
      assert info.key_type == :ecdsa_p256
    end
  end
end