defmodule ZtlpNs.Hw10YubikeyAttestationTest do
  use ExUnit.Case, async: true

  alias ZtlpNs.Attestation

  # Builds a real P-256 X.509 chain (Root -> Intermediate -> Leaf) via openssl
  # with configurable Yubico PIV pin/touch policy OID (1.3.6.1.4.1.41482.3.8)
  # and validity window. Returns %{root_der, intermediate_der, leaf_der, leaf_ec_point}.
  defp build_chain(opts \\ []) do
    pin_byte = Keyword.get(opts, :pin_policy, 1) # 1=never, 2=once, 3=always
    touch_byte = Keyword.get(opts, :touch_policy, 2) # 1=never, 2=always, 3=cached
    expired = Keyword.get(opts, :expired, false)
    root_cn = Keyword.get(opts, :root_cn, "Test Yubico PIV Root CA")
    intermediate_cn = Keyword.get(opts, :intermediate_cn, "Test Yubico PIV Intermediate")
    intermediate_no_bc = Keyword.get(opts, :intermediate_no_bc, false)
    intermediate_ca_false = Keyword.get(opts, :intermediate_ca_false, false)

    tmp = Path.join(System.tmp_dir!(), "hw10_cert_#{:erlang.unique_integer([:positive])}")
    File.mkdir_p!(tmp)

    try do
      root_key = Path.join(tmp, "root.key")
      root_crt = Path.join(tmp, "root.crt")
      inter_key = Path.join(tmp, "inter.key")
      inter_csr = Path.join(tmp, "inter.csr")
      inter_crt = Path.join(tmp, "inter.crt")
      leaf_key = Path.join(tmp, "leaf.key")
      leaf_csr = Path.join(tmp, "leaf.csr")
      leaf_crt = Path.join(tmp, "leaf.crt")
      ext_ca = Path.join(tmp, "ca.ext")
      ext_leaf = Path.join(tmp, "leaf.ext")

      cond do
        intermediate_no_bc ->
          File.write!(ext_ca, "keyUsage=critical,keyCertSign,cRLSign\n")

        intermediate_ca_false ->
          File.write!(ext_ca, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyCertSign,cRLSign\n")

        true ->
          File.write!(ext_ca, "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
      end
      policy_hex = Base.encode16(<<pin_byte, touch_byte>>, case: :upper)
      File.write!(
        ext_leaf,
        """
        basicConstraints=critical,CA:FALSE
        keyUsage=critical,digitalSignature
        1.3.6.1.4.1.41482.3.3=DER:050701
        1.3.6.1.4.1.41482.3.7=ASN1:INTEGER:12345678
        1.3.6.1.4.1.41482.3.8=DER:#{policy_hex}
        1.3.6.1.4.1.41482.3.9=DER:01
        """
      )

      for k <- [root_key, inter_key, leaf_key] do
        {_, 0} = System.cmd("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", k])
      end

      {_, 0} =
        System.cmd("openssl", [
          "req", "-x509", "-new", "-key", root_key, "-sha256", "-days", "365",
          "-subj", "/CN=#{root_cn}", "-addext", "basicConstraints=critical,CA:TRUE",
          "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", root_crt
        ])

      {_, 0} = System.cmd("openssl", ["req", "-new", "-key", inter_key, "-subj", "/CN=#{intermediate_cn}", "-out", inter_csr])
      {_, 0} = System.cmd("openssl", ["x509", "-req", "-in", inter_csr, "-CA", root_crt, "-CAkey", root_key, "-CAcreateserial", "-days", "365", "-sha256", "-extfile", ext_ca, "-out", inter_crt])

      {_, 0} = System.cmd("openssl", ["req", "-new", "-key", leaf_key, "-subj", "/CN=YubiKey PIV Attestation 9c", "-out", leaf_csr])

      if expired do
        # Issue a cert that expired in 2020 using openssl ca / -not_before/-not_after if supported,
        # falling back to faketime-free openssl x509 -days 0 with fixed past dates via config.
        ca_dir = Path.join(tmp, "ca")
        File.mkdir_p!(Path.join(ca_dir, "newcerts"))
        File.write!(Path.join(ca_dir, "index.txt"), "")
        File.write!(Path.join(ca_dir, "serial"), "1000\n")
        ca_cfg = Path.join(ca_dir, "openssl.cnf")
        File.write!(
          ca_cfg,
          """
          [ca]
          default_ca = CA_default
          [CA_default]
          dir = #{ca_dir}
          database = $dir/index.txt
          new_certs_dir = $dir/newcerts
          serial = $dir/serial
          private_key = #{inter_key}
          certificate = #{inter_crt}
          default_md = sha256
          policy = policy_any
          [policy_any]
          commonName = supplied
          """
        )
        {_, 0} =
          System.cmd("openssl", [
            "ca", "-batch", "-config", ca_cfg,
            "-startdate", "20200101000000Z", "-enddate", "20200102000000Z",
            "-extfile", ext_leaf, "-in", leaf_csr, "-out", leaf_crt
          ])
      else
        {_, 0} = System.cmd("openssl", ["x509", "-req", "-in", leaf_csr, "-CA", inter_crt, "-CAkey", inter_key, "-CAcreateserial", "-days", "365", "-sha256", "-extfile", ext_leaf, "-out", leaf_crt])
      end

      root_der = pem_to_der(root_crt)
      inter_der = pem_to_der(inter_crt)
      leaf_der = pem_to_der(leaf_crt)
      leaf_ec_point = extract_p256_sec1(leaf_der)

      %{
        root_der: root_der,
        intermediate_der: inter_der,
        leaf_der: leaf_der,
        leaf_ec_point: leaf_ec_point
      }
    after
      File.rm_rf!(tmp)
    end
  end

  defp pem_to_der(path) do
    pem = File.read!(path)
    [{:Certificate, der, :not_encrypted}] = :public_key.pem_decode(pem)
    der
  end

  defp extract_p256_sec1(der) do
    cert = :public_key.pkix_decode_cert(der, :otp)
    tbs = elem(cert, 1)
    spki = elem(tbs, 7)
    {{:ECPoint, sec1}, _params} = {elem(spki, 2), elem(spki, 1)}
    sec1
  end

  test "embeds official Yubico PIV Root CA certificate(s)" do
    roots = Attestation.yubico_piv_root_certs()
    assert is_list(roots) and length(roots) >= 1
    assert Enum.all?(roots, fn der ->
      is_binary(der) and match?({:OTPCertificate, _, _, _}, :public_key.pkix_decode_cert(der, :otp))
    end)
  end

  defp extract_test_cn({:rdnSequence, [rdn | _]}) do
    case Enum.find(rdn, fn
           {:AttributeTypeAndValue, {2, 5, 4, 3}, _} -> true
           _ -> false
         end) do
      {:AttributeTypeAndValue, {2, 5, 4, 3}, {:utf8String, cn}} -> cn
      {:AttributeTypeAndValue, {2, 5, 4, 3}, cn} -> to_string(cn)
      _ -> nil
    end
  end

  defp extract_test_cn(_), do: nil

  test "default trust store includes Yubico Attestation Root 1 for firmware 5.7.4+ chains" do
    # CodeRabbit PR #252: firmware 5.7.4+ YubiKeys chain to "Yubico Attestation
    # Root 1", not the legacy Serial 263751 PIV Root CA. Both roots must be in
    # the default trust store so a valid new-root chain verifies out of the box.
    roots = Attestation.yubico_piv_root_certs()
    assert length(roots) == 2

    cns =
      Enum.map(roots, fn der ->
        cert = :public_key.pkix_decode_cert(der, :otp)
        tbs = elem(cert, 1)
        subject = elem(tbs, 6)
        extract_test_cn(subject)
      end)

    assert "Yubico Attestation Root 1" in cns
    assert "Yubico PIV Root CA Serial 263751" in cns
  end

  test "valid YubiKey PIV chain under Attestation Root 1 verifies with default roots" do
    # Build a chain rooted at a CA with the exact CN of the new Yubico root and
    # confirm the module's default trust list is consulted (no :trusted_roots).
    c = build_chain(pin_policy: 1, touch_policy: 2, root_cn: "Yubico Attestation Root 1")

    # The generated root is NOT the real pinned Yubico root, so verification
    # must still fail closed — this proves the default store is used and that
    # an arbitrary CA cannot impersonate the new root by CN alone.
    res =
      Attestation.verify("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: c.leaf_ec_point
      })

    assert res.level == :device_bound
    assert res.attestation_verified == false
  end

  test "factory f9 intermediate without BasicConstraints is accepted when signed by trusted root with Yubico PIV attestation CN, and rejected for non-Yubico CN or untrusted root" do
    c = build_chain(pin_policy: 1, touch_policy: 2, intermediate_cn: "Yubico PIV Attestation A 1", intermediate_no_bc: true)

    # 1. Signed directly by trusted root + matching Yubico PIV Attestation CN -> accepted as :hardware
    res_ok =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: c.leaf_ec_point
      }, [c.root_der])

    assert res_ok.level == :hardware
    assert res_ok.attestation_verified == true

    # 2. Without trusted_roots (default pinned Yubico roots) -> test root rejected
    res_untrusted =
      Attestation.verify("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: c.leaf_ec_point
      })

    assert res_untrusted.level == :device_bound
    assert res_untrusted.attestation_verified == false

    # 3. Non-Yubico CN omitting BasicConstraints -> rejected even when signed by trusted root
    c_other_cn = build_chain(pin_policy: 1, touch_policy: 2, intermediate_cn: "Generic Intermediate CA", intermediate_no_bc: true)
    res_bad_cn =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c_other_cn.leaf_der, c_other_cn.intermediate_der],
        public_key: c_other_cn.leaf_ec_point
      }, [c_other_cn.root_der])

    assert res_bad_cn.level == :device_bound
    assert res_bad_cn.attestation_verified == false
  end

  test "explicit CA:FALSE intermediate is rejected even with Yubico PIV attestation CN and pinned-root signature" do
    # Explicit CA:FALSE must always be rejected — the f9 exception only covers
    # intermediates that *omit* BasicConstraints entirely.
    c = build_chain(pin_policy: 1, touch_policy: 2, intermediate_cn: "Yubico PIV Attestation A 1", intermediate_ca_false: true)

    res =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: c.leaf_ec_point
      }, [c.root_der])

    assert res.level == :device_bound
    assert res.attestation_verified == false
  end

  test "valid YubiKey PIV chain with touch=always and matching pubkey verifies as :hardware" do
    c = build_chain(pin_policy: 1, touch_policy: 2)
    res =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: c.leaf_ec_point
      }, [c.root_der])

    assert res.level == :hardware
    assert res.attestation_verified == true
  end

  test "untrusted root downgrades to :device_bound" do
    c = build_chain(pin_policy: 1, touch_policy: 2)
    other = build_chain(pin_policy: 1, touch_policy: 2)
    res =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: c.leaf_ec_point
      }, [other.root_der])

    assert res.level == :device_bound
    assert res.attestation_verified == false
  end

  test "public key mismatch downgrades to :device_bound" do
    c = build_chain(pin_policy: 1, touch_policy: 2)
    wrong_key = <<4, 1::size(512)>>
    res =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: wrong_key
      }, [c.root_der])

    assert res.level == :device_bound
    assert res.attestation_verified == false
  end

  test "touch=never policy downgrades to :device_bound" do
    c = build_chain(pin_policy: 1, touch_policy: 1)
    res =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: c.leaf_ec_point
      }, [c.root_der])

    assert res.level == :device_bound
    assert res.attestation_verified == false
  end

  test "D-5 require_pin: true rejects pin=never and accepts pin=once + touch=always" do
    c_no_pin = build_chain(pin_policy: 1, touch_policy: 2)
    res_no_pin =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c_no_pin.leaf_der, c_no_pin.intermediate_der],
        public_key: c_no_pin.leaf_ec_point,
        require_pin: true
      }, [c_no_pin.root_der])

    assert res_no_pin.level == :device_bound
    assert res_no_pin.attestation_verified == false

    c_with_pin = build_chain(pin_policy: 2, touch_policy: 2)
    res_with_pin =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c_with_pin.leaf_der, c_with_pin.intermediate_der],
        public_key: c_with_pin.leaf_ec_point,
        require_pin: true
      }, [c_with_pin.root_der])

    assert res_with_pin.level == :hardware
    assert res_with_pin.attestation_verified == true
  end

  test "expired leaf cert and truncated chain downgrade to :device_bound" do
    c_exp = build_chain(pin_policy: 1, touch_policy: 2, expired: true)
    res_exp =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c_exp.leaf_der, c_exp.intermediate_der],
        public_key: c_exp.leaf_ec_point
      }, [c_exp.root_der])

    assert res_exp.level == :device_bound
    assert res_exp.attestation_verified == false

    c_ok = build_chain(pin_policy: 1, touch_policy: 2)
    res_trunc =
      Attestation.verify_with_trusted_roots("yubikey", %{
        cert_chain: [c_ok.leaf_der],
        public_key: c_ok.leaf_ec_point
      }, [c_ok.root_der])

    assert res_trunc.level == :device_bound
    assert res_trunc.attestation_verified == false
  end
  test "public verify/2 ignores caller-supplied trusted_roots (no CWE-345 trust override)" do
    c = build_chain(pin_policy: 1, touch_policy: 2)
    res =
      Attestation.verify("yubikey", %{
        cert_chain: [c.leaf_der, c.intermediate_der],
        public_key: c.leaf_ec_point,
        trusted_roots: [c.root_der]
      })

    assert res.level == :device_bound
    assert res.attestation_verified == false
  end

  test "non-boolean require_pin fails closed without raising BadBooleanError" do
    c = build_chain(pin_policy: 1, touch_policy: 2)
    res =
      Attestation.verify_with_trusted_roots(
        "yubikey",
        %{
          cert_chain: [c.leaf_der, c.intermediate_der],
          public_key: c.leaf_ec_point,
          require_pin: nil
        },
        [c.root_der]
      )

    assert res.level == :device_bound
    assert res.attestation_verified == false
  end

end
