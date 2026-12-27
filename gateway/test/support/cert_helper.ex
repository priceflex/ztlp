defmodule ZtlpGateway.AttestationTest.CertHelper do
  @moduledoc """
  Helper for generating real X.509 test certificates with YubiKey PIV OIDs.
  Uses the system `openssl` CLI to produce valid ECDSA P-256 certificate
  chains (Root CA -> Intermediate CA -> Leaf), avoiding fragile hand-rolled
  ASN.1 encoding via Erlang's :public_key.
  """

  require Bitwise

  @doc """
  Generate a test certificate chain: Root CA -> Intermediate CA -> Leaf (with Yubico OIDs).
  Returns %{root_der: binary, intermediate_der: binary, leaf_der: binary}
  """
  def generate_test_chain(opts \\ []) do
    valid_from = Keyword.get(opts, :valid_from, DateTime.add(DateTime.utc_now(), -86400, :second))
    valid_to = Keyword.get(opts, :valid_to, DateTime.add(DateTime.utc_now(), 86400 * 365, :second))

    # Use a temp directory for all OpenSSL operations
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      # Generate ECDSA P-256 key pairs
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")

      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)
      generate_ec_key(leaf_key)

      # Create CSR files
      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")

      # Create certificate files
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      # Create Root CA (self-signed)
      create_csr(root_key, root_csr, "Test Root CA")
      create_self_signed_cert(root_key, root_csr, root_cert, valid_from, valid_to)

      # Create Intermediate CA (signed by root)
      create_csr(intermediate_key, intermediate_csr, "Test Intermediate CA")
      create_ca_cert(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      # Create Leaf certificate with Yubico PIV extensions (signed by intermediate)
      create_csr(leaf_key, leaf_csr, "YubiKey PIV Attestation")
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to
      )

      # Read DER-encoded certificates (openssl outputs PEM, convert to DER)
      root_der = pem_to_der(File.read!(root_cert))
      intermediate_der = pem_to_der(File.read!(intermediate_cert))
      leaf_der = pem_to_der(File.read!(leaf_cert))

      %{
        root_der: root_der,
        intermediate_der: intermediate_der,
        leaf_der: leaf_der
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Generate a PEM bundle with the certificate chain (leaf first, then intermediate).
  """
  def generate_pem_bundle(chain) do
    [chain.leaf_der, chain.intermediate_der]
    |> Enum.map(&der_to_pem/1)
    |> Enum.join("\n")
  end

  @doc """
  Create an expired certificate chain.
  """
  def generate_expired_chain do
    generate_test_chain(
      valid_from: DateTime.add(DateTime.utc_now(), -86400 * 365 * 2, :second),
      valid_to: DateTime.add(DateTime.utc_now(), -86400, :second)
    )
  end

  @doc """
  Tamper with the leaf certificate signature by flipping bits.
  """
  def tamper_leaf_signature(leaf_der) do
    size = byte_size(leaf_der)
    if size > 50 do
      # Tamper with a byte near the end (signature area)
      tamper_pos = size - 30
      <<prefix::binary-size(tamper_pos), byte, suffix::binary>> = leaf_der
      tampered = Bitwise.bxor(byte, 0xFF)
      <<prefix::binary, tampered, suffix::binary>>
    else
      leaf_der
    end
  end

  @doc """
  Convert DER binary to PEM format.
  """
  def der_to_pem(der) do
    b64 = Base.encode64(der)
    # Split base64 into 64-character lines using chunks
    lines = Enum.chunk_every(String.to_charlist(b64), 64)
            |> Enum.map(&List.to_string/1)
    
    if lines == [] do
      "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"
    else
      "-----BEGIN CERTIFICATE-----\n" <> Enum.join(lines, "\n") <> "\n-----END CERTIFICATE-----\n"
    end
  end

  @doc """
  Convert PEM string to DER binary.
  """
  def pem_to_der(pem) do
    [b64] =
      Regex.run(~r/-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/s, pem,
        capture: :all_but_first
      )

    cleaned = String.replace(b64, ~r/\s+/, "")
    {:ok, der} = Base.decode64(cleaned)
    der
  end

  # Generate an ECDSA P-256 private key
  defp generate_ec_key(key_path) do
    {_output, 0} =
      System.cmd("openssl", ["ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", key_path])

    :ok
  end

  # Create a Certificate Signing Request
  defp create_csr(key_path, csr_path, common_name) do
    {_output, 0} =
      System.cmd("openssl", [
        "req",
        "-new",
        "-key",
        key_path,
        "-out",
        csr_path,
        "-subj",
        "/CN=#{common_name}",
        "-batch"
      ])

    :ok
  end

  # Create a self-signed Root CA certificate
  defp create_self_signed_cert(key_path, _csr_path, cert_path, valid_from, valid_to) do
    days = abs(days_between(valid_from, valid_to))

    # Write config file for extensions
    config_path = Path.join(Path.dirname(cert_path), "root.cnf")

    File.write!(config_path, """
    [req]
    distinguished_name=dn
    [dn]
    [ext]
    basicConstraints=critical,CA:TRUE
    """)

    {_output, 0} =
      System.cmd("openssl", [
        "req",
        "-x509",
        "-new",
        "-key",
        key_path,
        "-out",
        cert_path,
        "-days",
        "#{days}",
        "-set_serial",
        "1",
        "-config",
        config_path,
        "-extensions",
        "ext",
        "-subj",
        "/CN=Test Root CA",
        "-batch"
      ])

    File.rm(config_path)
    :ok
  end

  # Create a CA certificate signed by a parent CA
  defp create_ca_cert(_key_path, csr_path, parent_cert_path, parent_key_path, cert_path, valid_from, valid_to) do
    days = abs(days_between(valid_from, valid_to))

    # Write extensions file (plain format for -extfile)
    ext_path = Path.join(Path.dirname(csr_path), "intermediate.cnf")

    File.write!(ext_path, """
    basicConstraints=critical,CA:TRUE
    """)

    {_output, 0} =
      System.cmd("openssl", [
        "x509",
        "-req",
        "-in",
        csr_path,
        "-CA",
        parent_cert_path,
        "-CAkey",
        parent_key_path,
        "-CAcreateserial",
        "-out",
        cert_path,
        "-days",
        "#{days}",
        "-set_serial",
        "2",
        "-extfile",
        ext_path
      ])

    File.rm(ext_path)
    :ok
  end

  # Create a leaf certificate with Yubico PIV extensions
  defp create_leaf_cert_with_piv_extensions(
         _key_path,
         csr_path,
         parent_cert_path,
         parent_key_path,
         cert_path,
         valid_from,
         valid_to
       ) do
    days = abs(days_between(valid_from, valid_to))

    # Write extensions file (plain format for -extfile)
    ext_path = Path.join(Path.dirname(csr_path), "leaf.cnf")

    File.write!(ext_path, """
    basicConstraints=critical,CA:FALSE
    subjectKeyIdentifier=hash
    authorityKeyIdentifier=keyid,issuer
    1.3.6.1.4.1.41482.3.3=ASN1:PRINTABLESTRING:5.4.3
    1.3.6.1.4.1.41482.3.7=ASN1:PRINTABLESTRING:12345678
    1.3.6.1.4.1.41482.3.8=DER:020101020102
    1.3.6.1.4.1.41482.3.9=ASN1:INTEGER:1
    """)

    {_output, 0} =
      System.cmd("openssl", [
        "x509",
        "-req",
        "-in",
        csr_path,
        "-CA",
        parent_cert_path,
        "-CAkey",
        parent_key_path,
        "-out",
        cert_path,
        "-days",
        "#{days}",
        "-set_serial",
        "3",
        "-extfile",
        ext_path
      ])

    File.rm(ext_path)
    :ok
  end

  # Calculate number of days between two dates
  defp days_between(from, to) do
    from_sec = DateTime.to_unix(from)
    to_sec = DateTime.to_unix(to)
    div(to_sec - from_sec, 86400)
  end
end