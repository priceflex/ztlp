defmodule ZtlpGateway.AttestationTest do
  use ExUnit.Case, async: true

  alias ZtlpGateway.Attestation
  alias ZtlpGateway.AttestationTest.CertHelper

  describe "generate_challenge/0" do
    test "returns 32-byte random nonce" do
      challenge = Attestation.generate_challenge()
      assert is_binary(challenge)
      assert byte_size(challenge) == 32
    end

    test "returns different values each call" do
      c1 = Attestation.generate_challenge()
      c2 = Attestation.generate_challenge()
      assert c1 != c2
    end
  end

  describe "minimum_trust_level/0" do
    test "defaults to :none" do
      System.delete_env("ZTLP_MIN_ATTESTATION_LEVEL")
      assert Attestation.minimum_trust_level() == :none
    end

    test "reads from env var" do
      for {env_val, expected} <- [
            {"hardware", :hardware},
            {"tee", :tee},
            {"software", :software}
          ] do
        System.put_env("ZTLP_MIN_ATTESTATION_LEVEL", env_val)
        assert Attestation.minimum_trust_level() == expected
      end

      System.delete_env("ZTLP_MIN_ATTESTATION_LEVEL")
    end
  end

  describe "meets_minimum?/1" do
    setup do
      System.delete_env("ZTLP_MIN_ATTESTATION_LEVEL")
      on_exit(fn -> System.delete_env("ZTLP_MIN_ATTESTATION_LEVEL") end)
    end

    test ":hardware meets all levels" do
      for level <- ["hardware", "tee", "software"] do
        System.put_env("ZTLP_MIN_ATTESTATION_LEVEL", level)
        assert Attestation.meets_minimum?(:hardware)
      end

      System.delete_env("ZTLP_MIN_ATTESTATION_LEVEL")
      assert Attestation.meets_minimum?(:hardware)
    end

    test ":tee meets :tee, :software, :none" do
      for level <- ["tee", "software"] do
        System.put_env("ZTLP_MIN_ATTESTATION_LEVEL", level)
        assert Attestation.meets_minimum?(:tee)
      end

      System.delete_env("ZTLP_MIN_ATTESTATION_LEVEL")
      assert Attestation.meets_minimum?(:tee)
    end

    test ":software meets :software and :none" do
      System.put_env("ZTLP_MIN_ATTESTATION_LEVEL", "software")
      assert Attestation.meets_minimum?(:software)

      System.delete_env("ZTLP_MIN_ATTESTATION_LEVEL")
      assert Attestation.meets_minimum?(:software)
    end

    test ":none only meets :none" do
      System.delete_env("ZTLP_MIN_ATTESTATION_LEVEL")
      assert Attestation.meets_minimum?(:none)
    end

    test ":none does not meet :software minimum" do
      System.put_env("ZTLP_MIN_ATTESTATION_LEVEL", "software")
      refute Attestation.meets_minimum?(:none)
    end
  end

  describe "software attestation" do
    test "succeeds with valid Ed25519 signature" do
      challenge = Attestation.generate_challenge()
      {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)
      signature = :crypto.sign(:eddsa, :none, challenge, [priv, :ed25519])

      attestation_data = pub <> signature
      assert {:ok, result} = Attestation.verify(:software, attestation_data, challenge)
      assert result.trust_level == :software
      assert result.device_type == "software"
      assert result.key_id == :crypto.hash(:sha256, pub)
      assert result.details == %{format: "ed25519-software"}
    end

    test "fails with invalid signature" do
      challenge = Attestation.generate_challenge()
      {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)
      # Sign a different message
      signature = :crypto.sign(:eddsa, :none, "wrong message", [priv, :ed25519])

      attestation_data = pub <> signature
      assert {:error, :invalid_signature} = Attestation.verify(:software, attestation_data, challenge)
    end

    test "fails with wrong format (not 96 bytes)" do
      challenge = Attestation.generate_challenge()
      assert {:error, :invalid_attestation_format} = Attestation.verify(:software, "too short", challenge)
      assert {:error, :invalid_attestation_format} = Attestation.verify(:software, <<>>, challenge)
    end
  end

  describe "YubiKey X.509 attestation verification" do
    test "validates correct certificate chain with Yubico PIV extensions" do
      chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()

      # Build PEM bundle with leaf + intermediate
      pem_bundle = CertHelper.generate_pem_bundle(chain)

      assert {:ok, result} = Attestation.verify(:yubikey, pem_bundle, challenge,
        trusted_roots: [chain.root_der]
      )

      assert result.trust_level == :hardware
      assert result.device_type == "yubikey"
      assert result.details.format == "yubikey-piv"
      assert result.details.serial == "12345678"
      assert result.details.firmware == "5.4.3"
    end

    test "rejects untrusted root CA" do
      chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()

      # Generate a different root CA
      other_chain = CertHelper.generate_test_chain()
      pem_bundle = CertHelper.generate_pem_bundle(chain)

      assert {:error, {:chain_verification_failed, _}} =
        Attestation.verify(:yubikey, pem_bundle, challenge,
          trusted_roots: [other_chain.root_der]
        )
    end

    test "rejects expired certificate" do
      # generate_expired_chain/0 builds a self-signed certificate whose
      # notBefore/notAfter lie entirely in the past, so the leaf is genuinely
      # expired. verify/4 checks the leaf validity window before chain
      # verification, so we assert the specific expiry error.
      expired_chain = CertHelper.generate_expired_chain()
      challenge = Attestation.generate_challenge()
      pem_bundle = CertHelper.generate_pem_bundle(expired_chain)

      assert {:error, {:leaf_certificate_expired, _}} =
               Attestation.verify(:yubikey, pem_bundle, challenge,
                 trusted_roots: [expired_chain.root_der]
               )
    end

    test "rejects tampered signature" do
      chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()

      # Tamper with leaf signature
      tampered_leaf = CertHelper.tamper_leaf_signature(chain.leaf_der)
      pem_with_tampered =
        CertHelper.der_to_pem(tampered_leaf) <> "\n" <> CertHelper.der_to_pem(chain.intermediate_der)

      assert {:error, {:chain_verification_failed, _}} =
        Attestation.verify(:yubikey, pem_with_tampered, challenge,
          trusted_roots: [chain.root_der]
        )
    end

    test "rejects public key mismatch when claimed_public_key provided" do
      chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()
      pem_bundle = CertHelper.generate_pem_bundle(chain)

      # Provide a different public key
      {_other_pub, _other_priv} = :crypto.generate_key(:ecdh, :secp256r1)

      assert {:error, :public_key_mismatch} =
        Attestation.verify(:yubikey, pem_bundle, challenge,
          trusted_roots: [chain.root_der],
          claimed_public_key: _other_pub
        )
    end

    test "rejects malformed DER" do
      challenge = Attestation.generate_challenge()

      assert {:error, {:malformed_certificate, _}} =
        Attestation.verify(:yubikey, <<1, 2, 3, 4, 5>>, challenge,
          trusted_roots: [<<>>]
        )
    end

    test "validates certificate chain with tuple format" do
      chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()

      # Use tuple format: {leaf_der, [intermediates]}
      attestation_data = {chain.leaf_der, [chain.intermediate_der]}

      assert {:ok, result} = Attestation.verify(:yubikey, attestation_data, challenge,
        trusted_roots: [chain.root_der]
      )

      assert result.trust_level == :hardware
      assert result.details.serial == "12345678"
    end
  end

  describe "platform attestation stubs" do
    test "Apple attestation returns :cbor_not_implemented" do
      assert {:error, :cbor_not_implemented} =
               Attestation.verify(:apple, "data", "challenge")
    end

    test "Android attestation returns :x509_not_implemented" do
      assert {:error, :x509_not_implemented} =
               Attestation.verify(:android, "data", "challenge")
    end
  end

  describe "unknown attestation type" do
    test "returns error tuple" do
      assert {:error, {:unknown_attestation_type, :foobar}} =
               Attestation.verify(:foobar, "data", "challenge")
    end
  end

  describe "trust level ordering" do
    test "hardware > tee > software > none" do
      trust_order = %{hardware: 3, tee: 2, software: 1, none: 0}
      assert trust_order[:hardware] > trust_order[:tee]
      assert trust_order[:tee] > trust_order[:software]
      assert trust_order[:software] > trust_order[:none]
    end
  end

  describe "verify/4 dispatch" do
    test "dispatches correctly to each type" do
      challenge = Attestation.generate_challenge()

      # Each type dispatches to its handler
      assert {:error, :cbor_not_implemented} = Attestation.verify(:apple, "data", challenge)
      assert {:error, :x509_not_implemented} = Attestation.verify(:android, "data", challenge)
      # YubiKey now has real X.509 verification - test malformed data
      assert {:error, {:malformed_certificate, _}} = Attestation.verify(:yubikey, <<1, 2, 3>>, challenge)

      # Software with bad format
      assert {:error, :invalid_attestation_format} =
               Attestation.verify(:software, "bad", challenge)

      # Unknown type
      assert {:error, {:unknown_attestation_type, :wat}} =
               Attestation.verify(:wat, "data", challenge)
    end
  end

  describe "chain verification hardening (Greptile R2)" do
    test "rejects a CA certificate presented as the leaf" do
      chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()

      # The intermediate is a CA; presenting it as the leaf must be rejected
      # by the leaf-shape check (a YubiKey PIV leaf is never a CA).
      pem = CertHelper.der_to_pem(chain.intermediate_der)

      assert {:error, :leaf_is_ca_certificate} =
               Attestation.verify(:yubikey, pem, challenge, trusted_roots: [chain.root_der])
    end

    test "rejects a chain that skips the intermediate" do
      chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()

      # Leaf without its intermediate: cannot reach the trusted root.
      pem = CertHelper.der_to_pem(chain.leaf_der)

      assert {:error, {:chain_verification_failed, _}} =
               Attestation.verify(:yubikey, pem, challenge, trusted_roots: [chain.root_der])
    end

    test "dedupes by DER fingerprint, not serial: distinct certs sharing a serial both verify" do
      chain = CertHelper.generate_chain_with_repeated_serials()
      challenge = Attestation.generate_challenge()

      # Root and leaf share serial "42" but are different certificates.
      # Fingerprint-based de-duplication must not collapse them.
      pem_bundle = CertHelper.generate_pem_bundle(chain)

      assert {:ok, _result} =
               Attestation.verify(:yubikey, pem_bundle, challenge, trusted_roots: [chain.root_der])
    end

    test "rejects a chain violating the issuer pathLenConstraint" do
      chain = CertHelper.generate_chain_with_path_len_violation()
      challenge = Attestation.generate_challenge()

      # Root has pathLen=0 but issued an intermediate CA below it.
      pem_bundle = CertHelper.generate_pem_bundle(chain)

      assert {:error, {:path_length_constraint_exceeded, 0, 2}} =
               Attestation.verify(:yubikey, pem_bundle, challenge, trusted_roots: [chain.root_der])
    end

    test "rejects an issuer CA whose KeyUsage lacks keyCertSign" do
      chain = CertHelper.generate_chain_with_key_usage_violation()
      challenge = Attestation.generate_challenge()

      # Intermediate is CA:TRUE but KeyUsage = digitalSignature only.
      pem_bundle = CertHelper.generate_pem_bundle(chain)

      assert {:error, :issuer_key_usage_denies_cert_sign} =
               Attestation.verify(:yubikey, pem_bundle, challenge, trusted_roots: [chain.root_der])
    end

    test "verifies a challenge binding against the raw public key point" do
      chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()

      # Extract the leaf's raw EC public key point and supply it as the
      # claimed public key; the binding must verify.
      raw_key = CertHelper.extract_raw_public_key(chain.leaf_der)
      pem_bundle = CertHelper.generate_pem_bundle(chain)

      assert {:ok, _result} =
               Attestation.verify(:yubikey, pem_bundle, challenge,
                 trusted_roots: [chain.root_der],
                 claimed_public_key: raw_key
               )
    end

    test "rejects a challenge binding with a mismatched public key" do
      chain = CertHelper.generate_test_chain()
      other_chain = CertHelper.generate_test_chain()
      challenge = Attestation.generate_challenge()

      # Claim the other chain's public key: binding must fail.
      wrong_key = CertHelper.extract_raw_public_key(other_chain.leaf_der)
      pem_bundle = CertHelper.generate_pem_bundle(chain)

      assert {:error, :public_key_mismatch} =
               Attestation.verify(:yubikey, pem_bundle, challenge,
                 trusted_roots: [chain.root_der],
                 claimed_public_key: wrong_key
               )
    end
  end
end