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

  OpenSSL's `x509 -req`/`req -x509` only accept forward-looking `-days`, so a
  chain whose validity window lies entirely in the past cannot be produced with
  the CLI. This generates a normally-valid chain with `generate_test_chain/1`,
  decodes the leaf with `:public_key`, replaces its notBefore/notAfter with
  dates in the past, and re-encodes it. The re-encoded leaf has a stale
  signature (the TBS changed), but `verify/4` checks the leaf validity window
  before chain verification, so it returns `{:error, {:leaf_certificate_expired, _}}`.
  The returned map has the same shape as `generate_test_chain/1`.
  """
  def generate_expired_chain do
    chain = generate_test_chain()

    now = DateTime.utc_now()
    not_before = DateTime.add(now, -86_400 * 730, :second)
    not_after = DateTime.add(now, -86_400 * 365, :second)

    expired_leaf = rebuild_cert_with_past_validity(chain.leaf_der, not_before, not_after)

    %{chain | leaf_der: expired_leaf}
  end

  # Decode a DER certificate, replace its validity window with the given
  # datetimes, and re-encode. Returns the new DER. If decoding or re-encoding
  # fails for any reason, returns the original DER unchanged.
  defp rebuild_cert_with_past_validity(der, not_before, not_after) do
    try do
      cert = :public_key.pkix_decode_cert(der, :otp)

      # OTP certificate: {:OTPCertificate, tbs, sig_alg, sig_value}
      {:OTPCertificate, tbs, sig_alg, sig_value} = cert

      # TBS: {:OTPTBSCertificate, version, serial, sig_alg, issuer, validity,
      #       subject, spki, issuer_uid, subject_uid, extensions}
      {version, serial, tbs_sig_alg, issuer, _validity, subject, spki, issuer_uid, subject_uid, extensions} =
        case tbs do
          {:OTPTBSCertificate, v, sn, sa, iss, _val, subj, spk, iuid, suid, ext} ->
            {v, sn, sa, iss, nil, subj, spk, iuid, suid, ext}

          _ ->
            throw(:unexpected_tbs_shape)
        end

      nb = format_generalized_time(not_before)
      na = format_generalized_time(not_after)
      new_validity = {:Validity, {:generalTime, nb}, {:generalTime, na}}

      new_tbs =
        {:OTPTBSCertificate, version, serial, tbs_sig_alg, issuer, new_validity, subject, spki,
         issuer_uid, subject_uid, extensions}

      new_cert = {:OTPCertificate, new_tbs, sig_alg, sig_value}
      :public_key.pkix_encode(:OTPCertificate, new_cert, :otp)
    rescue
      _ -> der
    catch
      _, _ -> der
    end
  end

  # Format a DateTime as a GeneralizedTime string: YYYYMMDDHHMMSSZ
  defp format_generalized_time(%DateTime{} = dt) do
    :io_lib.format("~4..0B~2..0B~2..0B~2..0B~2..0B~2..0BZ", [
      dt.year,
      dt.month,
      dt.day,
      dt.hour,
      dt.minute,
      dt.second
    ])
    |> IO.iodata_to_binary()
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
  Generate a chain where the leaf and intermediate share the same serial
  number (but are different certificates from different issuers). Used to
  verify that chain de-duplication is by DER fingerprint, not serial.
  Returns %{root_der, intermediate_der, leaf_der, shared_serial}.
  """
  def generate_chain_with_repeated_serials do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")
      generate_ec_key(root_key)
      generate_ec_key(leaf_key)

      root_csr = Path.join(tmp_dir, "root.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      create_csr(root_key, root_csr, "Repeated Serial Root")
      create_self_signed_cert(
        root_key,
        root_csr,
        root_cert,
        DateTime.add(DateTime.utc_now(), -86400, :second),
        DateTime.add(DateTime.utc_now(), 86400 * 365, :second),
        serial: "42"
      )

      create_csr(leaf_key, leaf_csr, "Repeated Serial Leaf")
      # Sign the leaf with the SAME serial as the root (42), but it's a
      # different certificate (different subject, different key).
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        root_cert,
        root_key,
        leaf_cert,
        DateTime.add(DateTime.utc_now(), -86400, :second),
        DateTime.add(DateTime.utc_now(), 86400 * 365, :second),
        serial: "42"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(root_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert)),
        shared_serial: "42"
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Generate a chain whose ROOT CA carries a pathLenConstraint of 1, so it MAY
  issue exactly one intermediate CA. The chain (root -> intermediate -> leaf)
  is valid and must verify. Used to prove constrained chains are accepted
  when the constraint is satisfied.
  Returns %{root_der, intermediate_der, leaf_der}.
  """
  def generate_chain_with_valid_path_len do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")
      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)
      generate_ec_key(leaf_key)

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "PathLen1 Root CA")
      # Root with pathLenConstraint=1: it may issue exactly one CA below it.
      create_self_signed_cert_with_path_len(
        root_key,
        root_csr,
        root_cert,
        valid_from,
        valid_to,
        path_len: 1
      )

      create_csr(intermediate_key, intermediate_csr, "PathLen1 Intermediate CA")
      create_ca_cert(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_key, leaf_csr, "PathLen1 Leaf")
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to,
        serial: "3"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Generate a chain whose ROOT CA is an RSA-2048 key (like the bundled Yubico
  PIV Root CA), signing an ECDSA intermediate and leaf. Exercises the RSA
  signature-verification branch, which ECDSA-only fixtures never hit.
  Returns %{root_der, intermediate_der, leaf_der}.
  """
  def generate_chain_with_rsa_root do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")

      # RSA-2048 root key
      {_out, 0} = System.cmd("openssl", ["genrsa", "-out", root_key, "2048"])
      generate_ec_key(intermediate_key)
      generate_ec_key(leaf_key)

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "RSA Root CA")
      create_self_signed_cert(root_key, root_csr, root_cert, valid_from, valid_to, serial: "1")

      create_csr(intermediate_key, intermediate_csr, "RSA Intermediate CA")
      create_ca_cert(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_key, leaf_csr, "RSA Leaf")
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to,
        serial: "3"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Generate a chain whose ROOT CA carries a pathLenConstraint of 0, so it may
  not issue any further CA certificates. The chain places an intermediate CA
  below it, which violates the constraint and must be rejected.
  Returns %{root_der, intermediate_der, leaf_der}.
  """
  def generate_chain_with_path_len_violation do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")
      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)
      generate_ec_key(leaf_key)

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "PathLen Root CA")
      # Root with pathLenConstraint=0: it may not issue any CA certificates.
      # The intermediate below it is a CA, so this violates the constraint.
      create_self_signed_cert_with_path_len(
        root_key,
        root_csr,
        root_cert,
        valid_from,
        valid_to,
        path_len: 0
      )

      create_csr(intermediate_key, intermediate_csr, "PathLen Intermediate CA")
      create_ca_cert(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_key, leaf_csr, "PathLen Leaf")
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to,
        serial: "3"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Generate a chain whose intermediate CA has a KeyUsage extension that does
  NOT include keyCertSign, so it cannot legitimately issue certificates.
  """
  def generate_chain_with_key_usage_violation do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")
      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)
      generate_ec_key(leaf_key)

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "KeyUsage Root CA")
      create_self_signed_cert(root_key, root_csr, root_cert, valid_from, valid_to, serial: "1")

      create_csr(intermediate_key, intermediate_csr, "KeyUsage Intermediate CA")
      # Intermediate marked CA:TRUE but KeyUsage = digitalSignature only
      # (no keyCertSign). It must not be allowed to sign certificates.
      create_ca_cert_with_key_usage(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_key, leaf_csr, "KeyUsage Leaf")
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to,
        serial: "3"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Extract the raw EC public key point from a DER certificate, for use as a
  claimed_public_key in binding tests.
  """
  def extract_raw_public_key(der) do
    cert = :public_key.pkix_decode_cert(der, :otp)
    {:OTPCertificate, tbs, _sig_alg, _sig} = cert

    {:OTPTBSCertificate, _v, _sn, _sa, _iss, _val, _subj, spki, _iuid, _suid, _ext} = tbs
    {:OTPSubjectPublicKeyInfo, _alg, {:ECPoint, point}} = spki
    point
  end

  @doc """
  Extract the DER-encoded SubjectPublicKeyInfo from a DER certificate, for use
  as a DER SPKI claimed_public_key in binding tests.
  """
  def extract_spki_der(der) do
    tmp = Path.join(System.tmp_dir!(), "spki_extract_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp)

    try do
      # Write cert to temp file, extract pubkey via openssl, convert to DER
      cert_path = Path.join(tmp, "cert.pem")
      File.write!(cert_path, der_to_pem(der))

      {_out, 0} = System.cmd("openssl", ["x509", "-in", cert_path, "-pubkey", "-noout", "-out", Path.join(tmp, "pub.pem")])
      pub_pem = File.read!(Path.join(tmp, "pub.pem"))

      [b64] =
        Regex.run(~r/-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----/s, pub_pem,
          capture: :all_but_first
        )

      {:ok, spki_der} = Base.decode64(String.replace(b64, ~r/\s+/, ""))
      spki_der
    after
      File.rm_rf!(tmp)
    end
  end

  @doc """
  Generate a chain whose LEAF carries an unknown CRITICAL extension
  (OID 1.2.3.4.5.6.1), which the attestation validator must reject.
  Returns %{root_der, intermediate_der, leaf_der}.
  """
  def generate_test_chain_with_critical_extension do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")
      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)
      generate_ec_key(leaf_key)

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "CritExt Root CA")
      create_self_signed_cert(root_key, root_csr, root_cert, valid_from, valid_to, serial: "1")

      create_csr(intermediate_key, intermediate_csr, "CritExt Intermediate CA")
      create_ca_cert(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_key, leaf_csr, "CritExt Leaf")
      create_leaf_cert_with_critical_extension(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  # Create a leaf certificate with an unknown CRITICAL extension.
  defp create_leaf_cert_with_critical_extension(
         _key_path,
         csr_path,
         parent_cert_path,
         parent_key_path,
         cert_path,
         valid_from,
         valid_to
       ) do
    days = abs(days_between(valid_from, valid_to))

    ext_path = Path.join(Path.dirname(csr_path), "leaf_crit.cnf")

    # Unknown critical extension: OID 1.2.3.4.5.6.1 with a DER NULL value.
    File.write!(ext_path, """
    basicConstraints=critical,CA:FALSE
    1.2.3.4.5.6.1=critical,DER:0500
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
        "9",
        "-extfile",
        ext_path
      ])

    File.rm(ext_path)
    :ok
  end

  # Create a self-signed Root CA with an explicit pathLenConstraint.
  defp create_self_signed_cert_with_path_len(key_path, _csr_path, cert_path, valid_from, valid_to, opts) do
    days = abs(days_between(valid_from, valid_to))
    path_len = Keyword.get(opts, :path_len)
    serial = Keyword.get(opts, :serial, "1")
    common_name = Keyword.get(opts, :common_name, "Test Root CA")

    config_path = Path.join(Path.dirname(cert_path), "root.cnf")

    config =
      "[req]\ndistinguished_name=dn\n[dn]\n[ext]\nbasicConstraints=critical,CA:TRUE" <>
        if(path_len, do: ",pathlen:#{path_len}", else: "") <> "\n"

    File.write!(config_path, config)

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
        serial,
        "-config",
        config_path,
        "-extensions",
        "ext",
        "-subj",
        "/CN=#{common_name}",
        "-batch"
      ])

    File.rm(config_path)
    :ok
  end

  # Create a CA cert with a KeyUsage extension lacking keyCertSign.
  defp create_ca_cert_with_key_usage(_key_path, csr_path, parent_cert_path, parent_key_path, cert_path, valid_from, valid_to) do
    days = abs(days_between(valid_from, valid_to))

    ext_path = Path.join(Path.dirname(csr_path), "intermediate.cnf")

    File.write!(ext_path, "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\n")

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
  defp create_self_signed_cert(key_path, _csr_path, cert_path, valid_from, valid_to, opts \\ []) do
    days = abs(days_between(valid_from, valid_to))
    serial = Keyword.get(opts, :serial, "1")
    common_name = Keyword.get(opts, :common_name, "Test Root CA")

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
        serial,
        "-config",
        config_path,
        "-extensions",
        "ext",
        "-subj",
        "/CN=#{common_name}",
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
         valid_to,
         opts \\ []
       ) do
    days = abs(days_between(valid_from, valid_to))
    serial = Keyword.get(opts, :serial, "3")
    piv_serial_der = Keyword.get(opts, :piv_serial_der, "ASN1:PRINTABLESTRING:12345678")

    # Write extensions file (plain format for -extfile)
    ext_path = Path.join(Path.dirname(csr_path), "leaf.cnf")

    File.write!(ext_path, """
    basicConstraints=critical,CA:FALSE
    subjectKeyIdentifier=hash
    authorityKeyIdentifier=keyid,issuer
    1.3.6.1.4.1.41482.3.3=ASN1:PRINTABLESTRING:5.4.3
    1.3.6.1.4.1.41482.3.7=#{piv_serial_der}
    1.3.6.1.4.1.41482.3.8=DER:020101020102
    1.3.6.1.4.1.41482.3.9=DER:01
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
        serial,
        "-extfile",
        ext_path
      ])

    File.rm(ext_path)
    :ok
  end

  @doc """
  Generate a chain whose LEAF carries a native (unwrapped) serial extension
  whose first byte is 0x02 — the same byte as the DER INTEGER tag. Before the
  Greptile R7 fix, `decode_piv_value/2` matched the DER-wrapper clause first
  and decoded `<<2, 2, 0, 1>>` as "1" (or similar) instead of the correct
  4-byte big-endian value 33685505. The serial is emitted as raw DER:
  1.3.6.1.4.1.41482.3.7 = DER:020402020001 (OCTET STRING wrapping
  INTEGER 0x02020001).
  Returns %{root_der, intermediate_der, leaf_der}.
  """
  def generate_chain_with_native_serial_prefix_0x02 do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")
      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)
      generate_ec_key(leaf_key)

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "NativeSerial02 Root CA")
      create_self_signed_cert(root_key, root_csr, root_cert, valid_from, valid_to, serial: "1")

      create_csr(intermediate_key, intermediate_csr, "NativeSerial02 Intermediate CA")
      create_ca_cert(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_key, leaf_csr, "NativeSerial02 Leaf")
      # Serial extension value: DER OCTET STRING contents are the raw 4-byte
      # big-endian integer 0x02020001 (first byte = DER INTEGER tag 0x02).
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to,
        serial: "3",
        piv_serial_der: "DER:02020001"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Generate a chain whose LEAF carries an Ed25519 public key. Ed25519 is not an
  EC point or an RSA key, so the attestation verifier must reject the leaf with
  {:unsupported_public_key_type, :leaf_key} rather than deriving a shared
  key_id from the old <<0>> sentinel (CodeRabbit R7 fix #2).
  Returns %{root_der, intermediate_der, leaf_der}.
  """
  def generate_chain_with_ed25519_leaf do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)

      # Ed25519 leaf key pair.
      leaf_priv_pem = Path.join(tmp_dir, "leaf_ed25519.pem")
      {_out, 0} = System.cmd("openssl", ["genpkey", "-algorithm", "ed25519", "-out", leaf_priv_pem])

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "Ed25519 Leaf Root CA")
      create_self_signed_cert(root_key, root_csr, root_cert, valid_from, valid_to, serial: "1")

      create_csr(intermediate_key, intermediate_csr, "Ed25519 Leaf Intermediate CA")
      create_ca_cert(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_priv_pem, leaf_csr, "Ed25519 Leaf")
      create_leaf_cert_with_piv_extensions(
        leaf_priv_pem,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to,
        serial: "3"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Generate a chain whose LEAF carries an RSA-2048 key (root and intermediate are ECDSA).
  Exercises the RSA SPKI DER decoding path in plain_spki_key_material/1.
  Returns %{root_der, intermediate_der, leaf_der}.
  """
  def generate_chain_with_rsa_leaf do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")

      # ECDSA root and intermediate
      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)
      # RSA-2048 leaf
      {_out, 0} = System.cmd("openssl", ["genrsa", "-out", leaf_key, "2048"])

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "RSA Leaf Root CA")
      create_self_signed_cert(root_key, root_csr, root_cert, valid_from, valid_to, serial: "1")

      create_csr(intermediate_key, intermediate_csr, "RSA Leaf Intermediate CA")
      create_ca_cert(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_key, leaf_csr, "RSA Leaf")
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to,
        serial: "4"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  @doc """
  Generate a chain whose INTERMEDIATE lacks the BasicConstraints extension.
  Before the CodeRabbit R7 fix #3, a non-self-issued intermediate without
  BasicConstraints fell through to the KeyUsage check and passed when
  KeyUsage was also absent — a trusted signature alone authorized it as a CA.
  The verifier must now reject it with :issuer_missing_basic_constraints.
  Returns %{root_der, intermediate_der, leaf_der}.
  """
  def generate_chain_with_intermediate_missing_basic_constraints do
    tmp_dir = Path.join(System.tmp_dir!(), "cert_helper_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp_dir)

    try do
      root_key = Path.join(tmp_dir, "root.key")
      intermediate_key = Path.join(tmp_dir, "intermediate.key")
      leaf_key = Path.join(tmp_dir, "leaf.key")
      generate_ec_key(root_key)
      generate_ec_key(intermediate_key)
      generate_ec_key(leaf_key)

      root_csr = Path.join(tmp_dir, "root.csr")
      intermediate_csr = Path.join(tmp_dir, "intermediate.csr")
      leaf_csr = Path.join(tmp_dir, "leaf.csr")
      root_cert = Path.join(tmp_dir, "root.crt")
      intermediate_cert = Path.join(tmp_dir, "intermediate.crt")
      leaf_cert = Path.join(tmp_dir, "leaf.crt")

      valid_from = DateTime.add(DateTime.utc_now(), -86400, :second)
      valid_to = DateTime.add(DateTime.utc_now(), 86400 * 365, :second)

      create_csr(root_key, root_csr, "NoBC Root CA")
      create_self_signed_cert(root_key, root_csr, root_cert, valid_from, valid_to, serial: "1")

      create_csr(intermediate_key, intermediate_csr, "NoBC Intermediate CA")
      # Intermediate signed by root but WITHOUT BasicConstraints and without
      # KeyUsage — must be rejected as an issuer.
      create_cert_with_no_extensions(
        intermediate_key,
        intermediate_csr,
        root_cert,
        root_key,
        intermediate_cert,
        valid_from,
        valid_to
      )

      create_csr(leaf_key, leaf_csr, "NoBC Leaf")
      create_leaf_cert_with_piv_extensions(
        leaf_key,
        leaf_csr,
        intermediate_cert,
        intermediate_key,
        leaf_cert,
        valid_from,
        valid_to,
        serial: "3"
      )

      %{
        root_der: pem_to_der(File.read!(root_cert)),
        intermediate_der: pem_to_der(File.read!(intermediate_cert)),
        leaf_der: pem_to_der(File.read!(leaf_cert))
      }
    after
      File.rm_rf!(tmp_dir)
    end
  end

  # Create a certificate with NO extensions (no BasicConstraints, no KeyUsage).
  defp create_cert_with_no_extensions(_key_path, csr_path, parent_cert_path, parent_key_path, cert_path, valid_from, valid_to) do
    days = abs(days_between(valid_from, valid_to))

    ext_path = Path.join(Path.dirname(csr_path), "intermediate_empty.cnf")
    File.write!(ext_path, "")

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

  # Calculate number of days between two dates
  defp days_between(from, to) do
    from_sec = DateTime.to_unix(from)
    to_sec = DateTime.to_unix(to)
    div(to_sec - from_sec, 86400)
  end
end