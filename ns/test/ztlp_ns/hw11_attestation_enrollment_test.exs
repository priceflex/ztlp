defmodule ZtlpNs.HW11AttestationEnrollmentTest do
  use ExUnit.Case, async: false

  alias ZtlpNs.{Enrollment, AttestationUpload, RegistrationAuth, Store, Cbor}

  @test_zone "office.acme.ztlp"
  @test_ns_addr "127.0.0.1:23096"
  @test_relay "127.0.0.1:23095"

  setup do
    secret = :crypto.strong_rand_bytes(32)
    Enrollment.set_zone_secret(secret)
    Enrollment.init()
    Enrollment.reset()
    AttestationUpload.reset()
    AttestationUpload.init()

    pfx = Base.encode16(:crypto.strong_rand_bytes(4), case: :lower)
    {:ok, secret: secret, pfx: pfx}
  end

  # ── Token creation helpers (mirrors enrollment_test.exs) ─────────

  defp create_token(secret, opts \\ []) do
    zone = Keyword.get(opts, :zone, @test_zone)
    ns_addr = Keyword.get(opts, :ns_addr, @test_ns_addr)
    relay_addrs = Keyword.get(opts, :relay_addrs, [@test_relay])
    max_uses = Keyword.get(opts, :max_uses, 0)
    expires_at = Keyword.get(opts, :expires_at, System.system_time(:second) + 3600)
    nonce = :crypto.strong_rand_bytes(16)

    data =
      <<0x01, 0x00::8>> <>
        enc(zone) <> enc(ns_addr) <>
        <<length(relay_addrs)::8>> <>
        Enum.reduce(relay_addrs, <<>>, fn a, acc -> acc <> enc(a) end) <>
        <<max_uses::16, expires_at::64>> <> nonce

    data <> Enrollment.hmac_blake2s(secret, data)
  end

  defp enc(s), do: <<byte_size(s)::16, s::binary>>

  # HW-5 full format: presence key extension.
  defp enroll_req_full(token, pubkey, node_id, name, signing_pub, presence_pub, addr \\ "") do
    <<byte_size(token)::16, token::binary, pubkey::binary-size(32), node_id::binary-size(16),
      byte_size(name)::16, name::binary, byte_size(addr)::16, addr::binary,
      32::16, signing_pub::binary,
      byte_size("yubikey")::16, "yubikey",
      byte_size("yubikey")::16, "yubikey",
      65::16, presence_pub::binary>>
  end

  defp dev_name(pfx, label), do: "#{pfx}-#{label}.#{@test_zone}"

  # Valid uncompressed SEC1 P-256 point on the curve (generator point).
  # x = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F3A4DC4E48926C33
  # y = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
  @p256_gen_x <<0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63,
               0xA4, 0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF3, 0xA4,
               0xDC, 0x4E, 0x48, 0x92, 0x6C, 0x33>>
  @p256_gen_y <<0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C,
                0x0F, 0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6,
                0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5>>
  defp valid_presence_key, do: <<0x04, @p256_gen_x::binary, @p256_gen_y::binary>>

  describe "0xA7 ladder parsing in Enrollment.process_enroll/1" do
    test "upload-token variant stores attestation_pending and registers the token", %{
      secret: secret,
      pfx: pfx
    } do
      token = create_token(secret)
      pubkey = :crypto.strong_rand_bytes(32)
      node_id = :crypto.strong_rand_bytes(16)
      name = dev_name(pfx, "upload")
      signing_pub = :crypto.strong_rand_bytes(32)
      presence = valid_presence_key()
      upload_token = :crypto.strong_rand_bytes(16)

      body =
        enroll_req_full(token, pubkey, node_id, name, signing_pub, presence) <>
          <<0xA7, 0x00, 0x00, 0x00, 0x10, upload_token::binary-16>>

      assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(body)

      assert {:ok, record} = Store.lookup(name, :key)
      assert record.data["attestation_pending"] == true
      assert record.data["attestation_verified"] == false
    end

    test "inline variant with invalid CBOR still enrolls unattested", %{
      secret: secret,
      pfx: pfx
    } do
      token = create_token(secret)
      pubkey = :crypto.strong_rand_bytes(32)
      node_id = :crypto.strong_rand_bytes(16)
      name = dev_name(pfx, "inline-bad")
      signing_pub = :crypto.strong_rand_bytes(32)
      presence = valid_presence_key()

      # Garbage CBOR that decodes to a non-map or fails to decode.
      bad_cbor = <<0xFF, 0xFF, 0xFF>>

      body =
        enroll_req_full(token, pubkey, node_id, name, signing_pub, presence) <>
          <<0xA7, byte_size(bad_cbor)::16, bad_cbor::binary>>

      # Enrollment succeeds (attestation failure never fails enrollment).
      assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(body)

      assert {:ok, record} = Store.lookup(name, :key)
      # attestation_verified must NOT be true (verification failed).
      refute record.data["attestation_verified"] == true
    end

    test "inline variant with valid CBOR map but failing chain verification enrolls unattested",
         %{secret: secret, pfx: pfx} do
      token = create_token(secret)
      pubkey = :crypto.strong_rand_bytes(32)
      node_id = :crypto.strong_rand_bytes(16)
      name = dev_name(pfx, "inline-badchain")
      signing_pub = :crypto.strong_rand_bytes(32)
      presence = valid_presence_key()

      # Valid CBOR map, but the cert chain is bogus (mock DER won't verify).
      claim = %{
        "key_source" => "yubikey",
        "cert_chain" => [<<0x30, 0x01, 0x02>>, <<0x30, 0x01, 0x03>>],
        "public_key" => presence,
        "serial" => 12_345,
        "firmware" => "5.7.2"
      }

      cbor = Cbor.encode(claim)

      body =
        enroll_req_full(token, pubkey, node_id, name, signing_pub, presence) <>
          <<0xA7, byte_size(cbor)::16, cbor::binary>>

      assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(body)

      assert {:ok, record} = Store.lookup(name, :key)
      # Verification failed (bogus chain): record must stay unattested.
      refute record.data["attestation_verified"] == true
      # The bogus serial must NOT have been stored (no field leak on failure).
      refute Map.has_key?(record.data, "attestation_serial")
    end

    test "0xA7 with att_len == 0 is rejected as malformed (no clause matches)", %{
      secret: secret,
      pfx: pfx
    } do
      token = create_token(secret)
      pubkey = :crypto.strong_rand_bytes(32)
      node_id = :crypto.strong_rand_bytes(16)
      name = dev_name(pfx, "zerolen")
      signing_pub = :crypto.strong_rand_bytes(32)
      presence = valid_presence_key()

      # 0xA7 + att_len=0 + no body: neither the upload-token clause (needs 16 more bytes)
      # nor the inline clause (att_len > 0) matches. The HW-5 clause requires the body to
      # end exactly after the presence key, so trailing 0xA7 bytes cause no match →
      # catch-all rejects as malformed (0x06).
      body =
        enroll_req_full(token, pubkey, node_id, name, signing_pub, presence) <> <<0xA7, 0::16>>

      assert <<0x08, 0x06>> = Enrollment.process_enroll(body)
    end
  end

  describe "AttestationUpload token store" do
    test "decode_frame parses the Rust encode_attestation_upload_frame layout" do
      upload_token = :crypto.strong_rand_bytes(16)
      cbor = Cbor.encode(%{"k" => 1})

      frame = <<0x28, upload_token::binary-16, byte_size(cbor)::32, cbor::binary>>

      assert {:ok, ^upload_token, ^cbor} = AttestationUpload.decode_frame(frame)
    end

    test "decode_frame rejects malformed frames and oversized CBOR" do
      assert {:error, :malformed_frame} = AttestationUpload.decode_frame(<<0x27, 0::8>>)
      assert {:error, :malformed_frame} = AttestationUpload.decode_frame(<<0x28, 0::8>>)

      # cbor_len claims more bytes than present.
      token = :crypto.strong_rand_bytes(16)
      assert {:error, :malformed_frame} =
               AttestationUpload.decode_frame(<<0x28, token::binary-16, 999::32, 0x01>>)
    end

    test "decode_frame rejects declared CBOR length above 64 KiB cap" do
      token = :crypto.strong_rand_bytes(16)
      # Declared length above cap: the frame pattern still matches (size is in the
      # header), so decode_frame reports :cbor_too_large before any data check.
      big_frame = <<0x28, token::binary-16, 65_537::32>> <> :crypto.strong_rand_bytes(100)
      assert {:error, :cbor_too_large} = AttestationUpload.decode_frame(big_frame)
    end

    test "consume rejects second use of a single-use token (no oracle)", %{
      secret: _secret
    } do
      upload_token = :crypto.strong_rand_bytes(16)
      node_id = :crypto.strong_rand_bytes(16)
      fqsn = "second-use.#{@test_zone}"
      presence = valid_presence_key()

      :ok = AttestationUpload.register(upload_token, node_id, fqsn, presence)

      cbor = Cbor.encode(%{"key_source" => "yubikey", "cert_chain" => []})

      # First use consumes the token (verification fails on empty chain, but
      # the token is spent either way).
      _first = AttestationUpload.consume(upload_token, cbor)

      # Second use: identical error for unknown/expired/used — no oracle.
      assert {:error, :invalid_or_expired_token} =
               AttestationUpload.consume(upload_token, cbor)
    end

    test "consume rejects unknown tokens with the same error as expired ones" do
      cbor = Cbor.encode(%{"key_source" => "yubikey"})

      # Unknown token.
      unknown = :crypto.strong_rand_bytes(16)
      assert {:error, :invalid_or_expired_token} = AttestationUpload.consume(unknown, cbor)
    end

    test "consume rejects expired tokens (120s TTL)" do
      upload_token = :crypto.strong_rand_bytes(16)
      node_id = :crypto.strong_rand_bytes(16)
      fqsn = "expired.#{@test_zone}"
      presence = valid_presence_key()

      AttestationUpload.init()
      # Insert an already-expired entry directly (TTL simulated: expired 1s ago).
      :ets.insert(
        :ztlp_attestation_uploads,
        {upload_token, node_id, fqsn, presence, System.system_time(:second) - 1}
      )

      cbor = Cbor.encode(%{"key_source" => "yubikey"})
      assert {:error, :invalid_or_expired_token} = AttestationUpload.consume(upload_token, cbor)

      # The expired token is deleted, not left behind.
      refute :ets.member(:ztlp_attestation_uploads, upload_token)
    end

    test "consume enforces the 64 KiB cap before any lookup" do
      upload_token = :crypto.strong_rand_bytes(16)
      :ok = AttestationUpload.register(upload_token, :crypto.strong_rand_bytes(16), "cap.#{@test_zone}", valid_presence_key())

      huge = :crypto.strong_rand_bytes(65_537)
      assert {:error, :malformed_frame} = AttestationUpload.consume(upload_token, huge)

      # Token was NOT consumed (cap check happens before consumption).
      # Verify by attempting to consume with a valid-size CBOR payload.
      # The token should still be valid, so we should get past the token check
      # (we'll get a verification error, not an invalid-token error).
      cbor = Cbor.encode(%{"key_source" => "yubikey", "cert_chain" => [<<0x30>>]})
      result = AttestationUpload.consume(upload_token, cbor)
      
      # The result should NOT be :invalid_or_expired_token, proving the token survived.
      refute match?({:error, :invalid_or_expired_token}, result)
    end

    test "register + consume round trip with a valid token binding" do
      upload_token = :crypto.strong_rand_bytes(16)
      node_id = :crypto.strong_rand_bytes(16)
      fqsn = "roundtrip.#{@test_zone}"
      presence = valid_presence_key()

      :ok = AttestationUpload.register(upload_token, node_id, fqsn, presence)

      # Valid-size CBOR map; verification will fail (no real chain) but the
      # token machinery must run: consume returns a verification error, not
      # an invalid-token error.
      cbor = Cbor.encode(%{"key_source" => "yubikey", "cert_chain" => [<<0x30>>]})

      result = AttestationUpload.consume(upload_token, cbor)
      assert match?({:error, :attestation_verification_failed}, result) or
               match?({:ok, _}, result)
    end
  end

  describe "RegistrationAuth.scrub_enrollment_ref/4 attestation handling" do
    defp insert_key_record(name, data) do
      {_pub, priv} = ZtlpNs.Crypto.generate_keypair()

      record = %ZtlpNs.Record{
        name: name,
        type: :key,
        data: data,
        created_at: System.system_time(:second),
        ttl: 31_536_000,
        serial: 1,
        signature: nil,
        signer_public_key: nil
      }

      signed = ZtlpNs.Record.sign(record, priv)
      assert :ok = Store.insert_atomic([signed])
      signed
    end

    test "strips client-supplied attestation_* keys and preserves server-verified ones", %{
      pfx: pfx
    } do
      name = dev_name(pfx, "scrub")
      pubkey = :crypto.strong_rand_bytes(32)
      pubkey_hex = Base.encode16(pubkey, case: :lower)

      insert_key_record(name, %{
        "algorithm" => "Ed25519",
        "public_key" => pubkey_hex,
        "node_id" => Base.encode16(:crypto.strong_rand_bytes(16), case: :lower),
        "assurance" => "yubikey",
        "attestation_verified" => true,
        "attestation_pending" => false,
        "attestation_serial" => 54_321,
        "attestation_touch_policy" => 2,
        "attestation_pin_policy" => 1,
        "attestation_firmware" => "5.7.2",
        "attestation_slot" => 0x9C,
        "attestation_leaf" => <<0x30, 0x01>>,
        "attestation_intermediate" => <<0x30, 0x02>>
      })

      # Registrant tries to smuggle attestation fields.
      incoming = %{
        "public_key" => pubkey_hex,
        "attestation_verified" => false,
        "attestation_serial" => 99_999,
        "attestation_firmware" => "evil",
        "custom_field" => "should survive"
      }

      scrubbed =
        RegistrationAuth.scrub_enrollment_ref(name, :key, incoming, enrolled_refresh?: true)

      # Client-supplied values are gone; server-verified values carried forward.
      assert scrubbed["attestation_verified"] == true
      assert scrubbed["attestation_serial"] == 54_321
      assert scrubbed["attestation_firmware"] == "5.7.2"
      assert scrubbed["attestation_touch_policy"] == 2
      assert scrubbed["attestation_pin_policy"] == 1
      assert scrubbed["attestation_slot"] == 0x9C
      assert scrubbed["attestation_leaf"] == <<0x30, 0x01>>
      assert scrubbed["attestation_intermediate"] == <<0x30, 0x02>>
      assert scrubbed["custom_field"] == "should survive"
      refute scrubbed["attestation_verified"] == false
    end

    test "without enrolled_refresh?, client attestation_* keys are stripped and NOT preserved",
         %{pfx: pfx} do
      name = dev_name(pfx, "nosign")
      pubkey = :crypto.strong_rand_bytes(32)
      pubkey_hex = Base.encode16(pubkey, case: :lower)

      insert_key_record(name, %{
        "public_key" => pubkey_hex,
        "node_id" => Base.encode16(:crypto.strong_rand_bytes(16), case: :lower),
        "attestation_verified" => true,
        "attestation_serial" => 777
      })

      incoming = %{
        "public_key" => pubkey_hex,
        "attestation_verified" => false,
        "attestation_serial" => 1
      }

      scrubbed = RegistrationAuth.scrub_enrollment_ref(name, :key, incoming)

      # Client keys stripped; not an enrolled refresh, so nothing preserved.
      refute Map.has_key?(scrubbed, "attestation_verified")
      refute Map.has_key?(scrubbed, "attestation_serial")
    end

    test "signed check-in refresh preserves all nine attestation fields", %{pfx: pfx} do
      name = dev_name(pfx, "refresh")
      pubkey = :crypto.strong_rand_bytes(32)
      signing_pub = :crypto.strong_rand_bytes(32)
      pubkey_hex = Base.encode16(pubkey, case: :lower)

      insert_key_record(name, %{
        "algorithm" => "Ed25519",
        "public_key" => pubkey_hex,
        "signing_public_key" => Base.encode16(signing_pub, case: :lower),
        "node_id" => Base.encode16(:crypto.strong_rand_bytes(16), case: :lower),
        "assurance" => "yubikey",
        "key_source" => "yubikey",
        "attestation_verified" => true,
        "attestation_pending" => false,
        "attestation_serial" => 999,
        "attestation_touch_policy" => 2,
        "attestation_pin_policy" => 2,
        "attestation_firmware" => "5.7.4",
        "attestation_slot" => 0x9C,
        "attestation_leaf" => <<0xDE, 0xAD>>,
        "attestation_intermediate" => <<0xBE, 0xEF>>
      })

      refresh_data = %{
        "public_key" => pubkey_hex,
        "signing_public_key" => Base.encode16(signing_pub, case: :lower),
        "node_id" => "irrelevant"
      }

      scrubbed =
        RegistrationAuth.scrub_enrollment_ref(name, :key, refresh_data, enrolled_refresh?: true)

      assert scrubbed["attestation_verified"] == true
      assert scrubbed["attestation_pending"] == false
      assert scrubbed["attestation_serial"] == 999
      assert scrubbed["attestation_touch_policy"] == 2
      assert scrubbed["attestation_pin_policy"] == 2
      assert scrubbed["attestation_firmware"] == "5.7.4"
      assert scrubbed["attestation_slot"] == 0x9C
      assert scrubbed["attestation_leaf"] == <<0xDE, 0xAD>>
      assert scrubbed["attestation_intermediate"] == <<0xBE, 0xEF>>
    end
  end
end