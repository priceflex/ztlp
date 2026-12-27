defmodule ZtlpGateway.AttestationReviewFixesTest do
  use ExUnit.Case, async: true

  alias ZtlpGateway.Attestation
  alias ZtlpGateway.AttestationTest.CertHelper

  # Greptile review fix #1: Native serial <<2, 2, 0, 1>> (first byte equals DER INTEGER tag)
  # must decode as the 4-byte big-endian integer "33685505", not as a DER-wrapped value "1".
  # The fix reorders decode_piv_value/2 to check the bare 4-byte pattern FIRST.
  test "native serial with DER-tag prefix byte decodes correctly (Greptile R7)" do
    # Build a chain whose leaf carries a native serial whose first byte is 0x02
    # (same as the DER INTEGER tag). Before the fix, this was misread as a
    # DER wrapper and decoded as "1" instead of the correct 4-byte value.
    chain = CertHelper.generate_chain_with_native_serial_prefix_0x02()
    challenge = Attestation.generate_challenge()
    pem_bundle = CertHelper.generate_pem_bundle(chain)

    assert {:ok, result} =
             Attestation.verify(:yubikey, pem_bundle, challenge, trusted_roots: [chain.root_der])

    # The serial <<2, 2, 0, 1>> as big-endian is 0x02020001 = 33685505.
    # Before the fix: decoded as DER INTEGER with len=2, value <<2, 0>> = 512.
    # After the fix: decoded as bare 4-byte big-endian = 33685505.
    assert result.details.serial == "33685505"
  end

  # CodeRabbit review fix #2: A leaf certificate with an unsupported key type
  # (Ed25519, DSA, etc.) must be rejected before deriving a key_id or comparing
  # a claimed public key. The fix changes public_key_material/1 to return an
  # error tuple instead of the shared sentinel <<0>>.
  test "rejects leaf with unsupported public key type (CodeRabbit R7)" do
    chain = CertHelper.generate_chain_with_ed25519_leaf()
    challenge = Attestation.generate_challenge()
    pem_bundle = CertHelper.generate_pem_bundle(chain)

    # The leaf has an Ed25519 key, which is not EC or RSA. Verification must
    # fail with :unsupported_public_key_type before any key_id is derived.
    assert {:error, {:unsupported_public_key_type, :leaf_key}} =
             Attestation.verify(:yubikey, pem_bundle, challenge, trusted_roots: [chain.root_der])
  end

  test "rejects leaf with unsupported key type even when claimed_public_key matches sentinel" do
    # This test proves the <<0>> sentinel vulnerability is fixed: an attacker
    # who knows the leaf has an unsupported key type can claim <<0>> as the
    # public key. Before the fix, public_key_material/1 returned <<0>> for
    # unsupported keys, so the binding check would accept <<0>> == <<0>>.
    # After the fix, public_key_material/1 returns an error, so verification
    # fails before the binding check even runs.
    chain = CertHelper.generate_chain_with_ed25519_leaf()
    challenge = Attestation.generate_challenge()
    pem_bundle = CertHelper.generate_pem_bundle(chain)

    # Claim <<0>> (the old sentinel) — must still fail with unsupported key type.
    assert {:error, {:unsupported_public_key_type, :leaf_key}} =
             Attestation.verify(:yubikey, pem_bundle, challenge,
               trusted_roots: [chain.root_der],
               claimed_public_key: <<0>>
             )
  end

  # CodeRabbit review fix #3: Every intermediate certificate must explicitly
  # declare CA:TRUE via BasicConstraints. Before the fix, an intermediate
  # without BasicConstraints could pass validation via the KeyUsage check
  # (which also defaults to :ok when absent). The fix removes the
  # self_issued?/1 exception and requires BasicConstraints on every issuer.
  test "rejects intermediate without BasicConstraints (CodeRabbit R7)" do
    chain = CertHelper.generate_chain_with_intermediate_missing_basic_constraints()
    challenge = Attestation.generate_challenge()
    pem_bundle = CertHelper.generate_pem_bundle(chain)

    # The intermediate has no BasicConstraints extension. Before the fix, it
    # would fall through to the KeyUsage check and (if KeyUsage was also absent)
    # pass validation. After the fix, it is rejected with
    # :issuer_missing_basic_constraints.
    assert {:error, :issuer_missing_basic_constraints} =
             Attestation.verify(:yubikey, pem_bundle, challenge, trusted_roots: [chain.root_der])
  end

  test "accepts intermediate with explicit CA:TRUE (CodeRabbit R7 regression)" do
    # Regression test: intermediates with explicit BasicConstraints CA:TRUE
    # must still be accepted. The standard test chain has an intermediate with
    # CA:TRUE, so this is already covered, but we assert it explicitly here to
    # prove the fix does not break valid chains.
    chain = CertHelper.generate_test_chain()
    challenge = Attestation.generate_challenge()
    pem_bundle = CertHelper.generate_pem_bundle(chain)

    assert {:ok, result} =
             Attestation.verify(:yubikey, pem_bundle, challenge, trusted_roots: [chain.root_der])

    assert result.trust_level == :hardware
    assert result.details.serial == "12345678"
  end

  # Greptile review fix #2 (R11): plain_spki_key_material/1 for RSA expected
  # {:RSAPublicKey, n, e} but :public_key.der_decode(:SubjectPublicKeyInfo, der)
  # leaves the inner RSA key as raw DER bytes. A matching RSA SPKI claim would
  # raise inside der_spki_match?/2 and return :public_key_mismatch.
  test "accepts a DER SubjectPublicKeyInfo claimed public key (RSA leaf) (Greptile R11)" do
    chain = CertHelper.generate_chain_with_rsa_leaf()
    challenge = Attestation.generate_challenge()

    # Supply the leaf's SPKI in DER form; the verifier must decode the inner
    # RSA key bytes and the binding must verify.
    spki_der = CertHelper.extract_spki_der(chain.leaf_der)
    pem_bundle = CertHelper.generate_pem_bundle(chain)

    assert {:ok, _result} =
             Attestation.verify(:yubikey, pem_bundle, challenge,
               trusted_roots: [chain.root_der],
               claimed_public_key: spki_der
             )
  end
end