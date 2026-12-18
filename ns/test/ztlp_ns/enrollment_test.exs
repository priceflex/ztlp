defmodule ZtlpNs.EnrollmentTest do
  use ExUnit.Case, async: false

  alias ZtlpNs.{Enrollment, Store}

  @test_zone "office.acme.ztlp"
  @test_ns_addr "127.0.0.1:23096"
  @test_relay "127.0.0.1:23095"

  setup do
    secret = :crypto.strong_rand_bytes(32)
    Enrollment.set_zone_secret(secret)
    Enrollment.init()
    Enrollment.reset()

    # Unique prefix per test to avoid name collisions
    pfx = Base.encode16(:crypto.strong_rand_bytes(4), case: :lower)

    {:ok, secret: secret, pfx: pfx}
  end

  # ── Token creation helpers ─────────────────────────────────────────

  defp create_token(secret, opts \\ []) do
    zone = Keyword.get(opts, :zone, @test_zone)
    ns_addr = Keyword.get(opts, :ns_addr, @test_ns_addr)
    relay_addrs = Keyword.get(opts, :relay_addrs, [@test_relay])
    gateway_addr = Keyword.get(opts, :gateway_addr, nil)
    callback_url = Keyword.get(opts, :callback_url, nil)
    relay_secret = Keyword.get(opts, :relay_secret, nil)
    ns_key = Keyword.get(opts, :ns_key, nil)
    max_uses = Keyword.get(opts, :max_uses, 0)
    expires_at = Keyword.get(opts, :expires_at, System.system_time(:second) + 3600)
    # Raw flag bits OR'ed in before the MAC is computed (unknown-flag tests).
    extra_flags = Keyword.get(opts, :extra_flags, 0x00)

    nonce = :crypto.strong_rand_bytes(16)

    # Mirrors proto/src/enrollment.rs: FLAG_HAS_GATEWAY = 0x01,
    # FLAG_HAS_CALLBACK = 0x02 (callback is MAC-covered, crf-mpxh CWE-918),
    # FLAG_HAS_RELAY_SECRET = 0x08 (relay registration secret, ZT-01).
    flags =
      Bitwise.bor(
        Bitwise.bor(
          if(gateway_addr, do: 0x01, else: 0x00),
          if(callback_url, do: 0x02, else: 0x00)
        ),
        Bitwise.bor(
          if(relay_secret, do: 0x08, else: 0x00),
          if(ns_key, do: 0x10, else: 0x00)
        )
      )
      |> Bitwise.bor(extra_flags)

    data =
      <<0x01, flags::8>> <>
        enc(zone) <> enc(ns_addr) <>
        <<length(relay_addrs)::8>> <>
        Enum.reduce(relay_addrs, <<>>, fn a, acc -> acc <> enc(a) end) <>
        if(gateway_addr, do: enc(gateway_addr), else: <<>>) <>
        if(callback_url, do: enc(callback_url), else: <<>>) <>
        if(relay_secret, do: enc(relay_secret), else: <<>>) <>
        if(ns_key, do: ns_key, else: <<>>) <>
        <<max_uses::16, expires_at::64>> <> nonce

    mac = Enrollment.hmac_blake2s(secret, data)
    data <> mac
  end

  defp enc(s), do: <<byte_size(s)::16, s::binary>>

  defp enroll_req(token, pubkey, node_id, name, addr \\ "") do
    <<byte_size(token)::16, token::binary, pubkey::binary-size(32),
      node_id::binary-size(16), byte_size(name)::16, name::binary,
      byte_size(addr)::16, addr::binary>>
  end

  defp dev_name(pfx, label), do: "#{pfx}-#{label}.#{@test_zone}"

  # Gateway install token (FLAG_BOUND_NAME = 0x20): valid only for `bound`.
  defp create_gateway_token(secret, bound_name, opts) do
    zone = Keyword.get(opts, :zone, @test_zone)
    ns_addr = Keyword.get(opts, :ns_addr, @test_ns_addr)
    relay_addrs = Keyword.get(opts, :relay_addrs, [@test_relay])
    max_uses = Keyword.get(opts, :max_uses, 1)
    expires_at = Keyword.get(opts, :expires_at, System.system_time(:second) + 3600)
    nonce = :crypto.strong_rand_bytes(16)

    data =
      <<0x01, 0x20::8>> <>
        enc(zone) <> enc(ns_addr) <>
        <<length(relay_addrs)::8>> <>
        Enum.reduce(relay_addrs, <<>>, fn a, acc -> acc <> enc(a) end) <>
        enc(bound_name) <>
        <<max_uses::16, expires_at::64>> <> nonce

    data <> Enrollment.hmac_blake2s(secret, data)
  end

  # Extract the parsed fields the test needs (nonce) by round-tripping through
  # the NS's own token pipeline: process_enroll with a name whose KEY record
  # carries enrollment_ref is too indirect — instead read the nonce directly
  # from the token tail (nonce sits 32 bytes before the end, after mac split).
  defp parse_via_process(token_bin, max_uses \\ 1) do
    nonce = token_nonce(token_bin)
    {:ok, %{nonce: nonce, max_uses: max_uses, expires_at: System.system_time(:second) + 3600}}
  end

  # v0.35.19 ENROLL extension: the client appends its Ed25519 signing pubkey
  # (sk_len::16, sk::binary-size(32)) after the address so the NS can later
  # accept that device's own signed hourly check-in (refresh).
  defp enroll_req_signed(token, pubkey, node_id, name, signing_pub, addr \\ "") do
    enroll_req(token, pubkey, node_id, name, addr) <>
      <<byte_size(signing_pub)::16, signing_pub::binary>>
  end

  # ── Tests ──────────────────────────────────────────────────────────

  # ── FLAG_HAS_NS_KEY (0x10, NS-anchored gateway trust) ──────────────

  test "a token carrying the home NS key (0x10) enrolls", %{secret: s, pfx: p} do
    token = create_token(s, ns_key: :binary.copy(<<0x42>>, 32))
    assert <<0x01, 0x10, _::binary>> = token

    assert <<0x08, 0x00, _::binary>> =
             Enrollment.process_enroll(
               enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16),
                 dev_name(p, "nskey"))
             )
  end

  test "0x10 together with gateway, callback and relay secret enrolls", %{secret: s, pfx: p} do
    token =
      create_token(s,
        gateway_addr: "127.0.0.1:23097",
        callback_url: "https://example.invalid/cb",
        relay_secret: String.duplicate("cd", 32),
        ns_key: :binary.copy(<<0x42>>, 32)
      )

    assert <<0x01, 0x1B, _::binary>> = token

    assert <<0x08, 0x00, _::binary>> =
             Enrollment.process_enroll(
               enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16),
                 dev_name(p, "allflags"))
             )
  end

  test "an unknown flag (0x40) is still refused", %{secret: s, pfx: p} do
    # The reserved bit is set BEFORE the MAC is computed, so the MAC is valid
    # and only the parser's unknown-flag check can refuse it: without that
    # check this token would enroll (0x08 0x00), not fail the MAC (0x03).
    token = create_token(s, extra_flags: 0x40)
    assert <<0x01, 0x40, _::binary>> = token
    name = dev_name(p, "unknown")

    assert <<0x08, 0x06>> =
             Enrollment.process_enroll(
               enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
             )

    assert :not_found = Store.lookup(name, :key)
  end

  test "the Rust-minted all-flags token vector enrolls (cross-language parser check)",
       %{pfx: p} do
    hex =
      Path.expand("../../../proto/tests/fixtures/enrollment_token_all_flags.hex", __DIR__)
      |> File.read!()
      |> String.trim()

    token = Base.decode16!(hex, case: :lower)
    Enrollment.set_zone_secret(:binary.copy(<<7>>, 32))

    assert <<0x08, 0x00, _::binary>> =
             Enrollment.process_enroll(
               enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16),
                 "#{p}-rust.trs.ztlp")
             )
  end

  test "the ENROLL reply carries the zone's NS-signed NSSET when one exists",
       %{secret: s, pfx: p} do
    priv = Application.get_env(:ztlp_ns, :registration_private_key)
    cfg = %{zones: [@test_zone], self_addr: "127.0.0.1:23096", peers: [], ttl: 3600}
    {:ok, [nsset]} = ZtlpNs.NssetSeeder.build(cfg, priv)
    :ok = Store.insert(nsset)

    on_exit(fn ->
      :mnesia.dirty_delete(:ztlp_ns_records, {ZtlpNs.NameValidator.canonicalize(@test_zone), :operator})
    end)

    reply =
      Enrollment.process_enroll(
        enroll_req(create_token(s), :crypto.strong_rand_bytes(32),
          :crypto.strong_rand_bytes(16), dev_name(p, "nsset"))
      )

    # 1 relay, 0 gateways, then the NSSET trailer.
    relay = @test_relay

    assert <<0x08, 0x00, 1::8, rl::16, ^relay::binary-size(rl), 0::8, len::16,
             enc::binary-size(len)>> = reply

    assert {:ok, rec} = ZtlpNs.Record.decode(enc)
    assert rec.type == :operator
    assert ZtlpNs.Record.verify(rec)
    assert rec.signer_public_key == ZtlpNs.Crypto.public_key_from_private(priv)
  end

  test "successful enrollment creates KEY record", %{secret: s, pfx: p} do
    token = create_token(s)
    pk = :crypto.strong_rand_bytes(32)
    nid = :crypto.strong_rand_bytes(16)
    name = dev_name(p, "key")

    result = Enrollment.process_enroll(enroll_req(token, pk, nid, name))
    assert <<0x08, 0x00, _::binary>> = result

    {:ok, record} = Store.lookup(name, :key)
    assert record.data["public_key"] == Base.encode16(pk, case: :lower)
    assert record.data["node_id"] == Base.encode16(nid, case: :lower)
  end

  describe "enrolled device lifetime (sliding one-year window)" do
    test "enrolled KEY record gets the one-year enrolled-device TTL", %{secret: s, pfx: p} do
      name = dev_name(p, "ttl")

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req(create_token(s), :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16), name)
               )

      {:ok, record} = Store.lookup(name, :key)
      assert record.ttl == ZtlpNs.RecordDefaults.enrolled_device_ttl()
      assert record.ttl == 31_536_000
    end

    test "enrollment with the signing-key extension stores signing_public_key",
         %{secret: s, pfx: p} do
      name = dev_name(p, "sk")
      pk = :crypto.strong_rand_bytes(32)
      {spub, _spriv} = ZtlpNs.Crypto.generate_keypair()

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req_signed(create_token(s), pk, :crypto.strong_rand_bytes(16), name, spub)
               )

      {:ok, record} = Store.lookup(name, :key)
      assert record.data["public_key"] == Base.encode16(pk, case: :lower)
      assert record.data["signing_public_key"] == Base.encode16(spub, case: :lower)
      assert record.ttl == 31_536_000
    end

    test "legacy enrollment (no extension) stores no signing_public_key", %{secret: s, pfx: p} do
      name = dev_name(p, "legacy")

      Enrollment.process_enroll(
        enroll_req(create_token(s), :crypto.strong_rand_bytes(32),
          :crypto.strong_rand_bytes(16), name)
      )

      {:ok, record} = Store.lookup(name, :key)
      refute Map.has_key?(record.data, "signing_public_key")
    end

    test "a malformed extension (not 32 bytes) is rejected without burning the token",
         %{secret: s, pfx: p} do
      token = create_token(s, max_uses: 1)
      name = dev_name(p, "badext")
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)

      assert <<0x08, 0x06>> =
               Enrollment.process_enroll(enroll_req_signed(token, pk, nid, name, <<1, 2, 3>>))

      assert :not_found = Store.lookup(name, :key)
      # Token still has its single use left.
      assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(enroll_req(token, pk, nid, name))
    end

    test "SVC records written at enrollment keep the short default TTL", %{secret: s, pfx: p} do
      name = dev_name(p, "svcttl")

      Enrollment.process_enroll(
        enroll_req(create_token(s), :crypto.strong_rand_bytes(32),
          :crypto.strong_rand_bytes(16), name, "10.0.0.50:23095")
      )

      {:ok, svc} = Store.lookup(name, :svc)
      assert svc.ttl == ZtlpNs.RecordDefaults.default_ttl(:svc)
    end
  end

  test "successful enrollment creates SVC record when address provided", %{secret: s, pfx: p} do
    token = create_token(s)
    name = dev_name(p, "svc")
    addr = "10.0.0.50:23095"

    result = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name, addr)
    )
    assert <<0x08, 0x00, _::binary>> = result

    {:ok, record} = Store.lookup(name, :svc)
    assert record.data["address"] == addr
  end

  test "enrollment returns relay and gateway config", %{secret: s, pfx: p} do
    gw = "10.0.0.5:23097"
    token = create_token(s, gateway_addr: gw)
    name = dev_name(p, "cfg")

    <<0x08, 0x00, config::binary>> = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
    )

    <<relay_count::8, rest::binary>> = config
    assert relay_count == 1
    <<rlen::16, relay::binary-size(rlen), rest2::binary>> = rest
    assert relay == @test_relay

    <<gw_count::8, rest3::binary>> = rest2
    assert gw_count == 1
    <<glen::16, gw_addr::binary-size(glen), _::binary>> = rest3
    assert gw_addr == gw
  end

  # ── FLAG_HAS_CALLBACK (0x02) wire-format regression tests ──────────
  # Before the parser fix, any token carrying a callback URL (which the
  # Rust CLI / macOS app always mint since crf-mpxh) misparsed max_uses/
  # expires_at/nonce/mac at the wrong offset and was rejected with
  # :invalid_format (0x08 0x06). These pin the fix.

  test "token with callback URL (flag 0x02) enrolls successfully", %{secret: s, pfx: p} do
    token = create_token(s, callback_url: "http://203.0.113.5:8765/api/enrollment/confirm")
    name = dev_name(p, "cb")

    result = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
    )
    assert <<0x08, 0x00, _::binary>> = result
    assert {:ok, _} = Store.lookup(name, :key)
  end

  test "token with gateway AND callback (flags 0x03) parses and returns gateway", %{secret: s, pfx: p} do
    gw = "10.0.0.5:23097"
    token = create_token(s, gateway_addr: gw, callback_url: "https://launch.example/confirm")
    name = dev_name(p, "gwcb")

    <<0x08, 0x00, config::binary>> = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
    )

    <<1::8, rlen::16, _relay::binary-size(rlen), gw_count::8, glen::16, gw_addr::binary-size(glen), _::binary>> = config
    assert gw_count == 1
    assert gw_addr == gw
  end

  test "callback token: MAC still covers the callback bytes (tamper is rejected)", %{secret: s, pfx: p} do
    token = create_token(s, callback_url: "http://good.example/confirm")
    # Flip one byte inside the callback URL, leave the MAC untouched.
    # Offsets: version(1) flags(1) zone(2+len) ns(2+len) relay_count(1) relay(2+len) cb_len(2) ...
    cb_off = 2 + 2 + byte_size(@test_zone) + 2 + byte_size(@test_ns_addr) + 1 + 2 + byte_size(@test_relay) + 2
    <<head::binary-size(cb_off), b, tail::binary>> = token
    tampered = <<head::binary, Bitwise.bxor(b, 0x01), tail::binary>>
    name = dev_name(p, "cbtamper")

    result = Enrollment.process_enroll(
      enroll_req(tampered, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
    )
    assert <<0x08, code, _::binary>> = result
    assert code != 0x00
    assert Store.lookup(name, :key) == :not_found
  end

  # ── ZT-01: token carries the relay secret (flag 0x08) ───────────────
  #
  # The Rust CLI now embeds the relay registration secret in the signed token
  # so a device that only enrolls gets a working relay path. If the NS did not
  # skip the new field, every such token would misparse max_uses/expires_at/
  # nonce/mac as garbage and be rejected (the same failure the callback flag
  # caused before it was handled). These pin that it enrolls.

  @relay_secret "Qk7mP2xV9nL4wT8cR3hB6yZ1dF5gJ0sA9eU2iO7pK4tN3vX8"

  test "token with a relay secret (flag 0x08) enrolls successfully", %{secret: s, pfx: p} do
    token = create_token(s, relay_secret: @relay_secret)
    name = dev_name(p, "rs")
    pk = :crypto.strong_rand_bytes(32)

    result = Enrollment.process_enroll(enroll_req(token, pk, :crypto.strong_rand_bytes(16), name))
    assert <<0x08, 0x00, _::binary>> = result
    {:ok, record} = Store.lookup(name, :key)
    assert record.data["public_key"] == Base.encode16(pk, case: :lower)
  end

  test "relay secret does not displace gateway and callback (flags 0x0B)", %{secret: s, pfx: p} do
    gw = "10.0.0.5:23097"

    token =
      create_token(s,
        gateway_addr: gw,
        callback_url: "https://launch.example/confirm",
        relay_secret: @relay_secret
      )

    name = dev_name(p, "rsall")

    <<0x08, 0x00, config::binary>> =
      Enrollment.process_enroll(
        enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
      )

    <<1::8, rlen::16, _relay::binary-size(rlen), gw_count::8, glen::16, gw_addr::binary-size(glen),
      _::binary>> = config

    assert gw_count == 1
    assert gw_addr == gw
  end

  test "relay secret token: MAC still covers the secret (tamper is rejected)", %{secret: s, pfx: p} do
    token = create_token(s, relay_secret: @relay_secret)
    # version(1) flags(1) zone(2+len) ns(2+len) relay_count(1) relay(2+len) rs_len(2) ...
    rs_off =
      2 + 2 + byte_size(@test_zone) + 2 + byte_size(@test_ns_addr) + 1 + 2 + byte_size(@test_relay) + 2

    <<head::binary-size(rs_off), b, tail::binary>> = token
    tampered = <<head::binary, Bitwise.bxor(b, 0x01), tail::binary>>
    name = dev_name(p, "rstamper")

    result =
      Enrollment.process_enroll(
        enroll_req(tampered, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
      )

    assert <<0x08, code, _::binary>> = result
    assert code != 0x00
    assert Store.lookup(name, :key) == :not_found
  end

  test "token with an unknown flag bit is rejected, not misparsed", %{secret: s, pfx: p} do
    token = create_token(s)
    # set reserved bit 0x80 in the flags byte; MAC is now wrong too, but the
    # point is the NS must answer with an error, never crash or enroll.
    <<ver, flags, rest::binary>> = token
    bad = <<ver, Bitwise.bor(flags, 0x80), rest::binary>>
    name = dev_name(p, "badflag")

    result =
      Enrollment.process_enroll(
        enroll_req(bad, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
      )

    assert <<0x08, code, _::binary>> = result
    assert code != 0x00
    assert Store.lookup(name, :key) == :not_found
  end

  test "expired token is rejected", %{secret: s, pfx: p} do
    token = create_token(s, expires_at: 1)
    name = dev_name(p, "exp")

    result = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
    )
    assert result == <<0x08, 0x01>>
  end

  test "invalid MAC is rejected", %{secret: s, pfx: p} do
    token = create_token(s)
    # Tamper with a byte
    <<head::binary-size(5), _byte::8, tail::binary>> = token
    tampered = <<head::binary, 0xFF, tail::binary>>

    result = Enrollment.process_enroll(
      enroll_req(tampered, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), dev_name(p, "mac"))
    )
    assert result == <<0x08, 0x03>>
  end

  test "wrong secret is rejected", %{secret: _s, pfx: p} do
    wrong = :crypto.strong_rand_bytes(32)
    token = create_token(wrong)

    result = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), dev_name(p, "wrong"))
    )
    assert result == <<0x08, 0x03>>
  end

  test "max_uses token tracks usage and exhausts", %{secret: s, pfx: p} do
    token = create_token(s, max_uses: 2)

    # Use 1
    assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), dev_name(p, "u1"))
    )

    # Use 2
    assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), dev_name(p, "u2"))
    )

    # Use 3 — exhausted
    assert <<0x08, 0x02>> = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), dev_name(p, "u3"))
    )
  end

  test "unlimited uses token (max_uses=0) never exhausts", %{secret: s, pfx: p} do
    token = create_token(s, max_uses: 0)

    for i <- 1..5 do
      assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(
        enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), dev_name(p, "inf#{i}"))
      )
    end
  end

  test "name outside zone is rejected", %{secret: s, pfx: _p} do
    token = create_token(s)

    result = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), "rogue.evil.ztlp")
    )
    assert result == <<0x08, 0x04>>
  end

  test "same device can re-enroll (same pubkey)", %{secret: s, pfx: p} do
    pk = :crypto.strong_rand_bytes(32)
    nid = :crypto.strong_rand_bytes(16)
    name = dev_name(p, "reenroll")

    token1 = create_token(s)
    assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(enroll_req(token1, pk, nid, name))

    token2 = create_token(s)
    assert <<0x08, 0x05>> = Enrollment.process_enroll(enroll_req(token2, pk, nid, name))
  end

  # T-2: ENROLL for an already-claimed name must be refused even when the
  # public tunnel key matches (an attacker who copied the key cannot take over).
  describe "T-2: ENROLL refuses to rewrite claimed names (even with copied public key)" do
    test "device ENROLL targeting a gateway reservation with TTL-0 is refused",
         %{secret: s, pfx: p} do
      gw_name = dev_name(p, "gw")
      gw_pub = :crypto.strong_rand_bytes(32)
      gw_nid = :crypto.strong_rand_bytes(16)

      # First: create a gateway reservation (TTL-0) using a gateway token
      gw_token = create_gateway_token(s, gw_name, max_uses: 1)
      gw_signing = :crypto.strong_rand_bytes(32)

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req_signed(gw_token, gw_pub, gw_nid, gw_name, gw_signing)
               )

      # Verify TTL-0 reservation exists
      {:ok, gw_rec} = Store.lookup(gw_name, :key)
      assert gw_rec.ttl == 0
      assert gw_rec.data["registered_by"] == "gateway-token"

      # Now: device ENROLL with the same public key tries to claim the name
      # (this should be REFUSED, not downgrade to a finite-TTL device record).
      # The gateway record stores its SIGNING key as the record's public_key,
      # so the copied-key attempt must present gw_signing (same-key check is
      # against the record's public_key), not the discarded gw_pub.
      dev_token = create_token(s, max_uses: 1)
      dev_node_id = :crypto.strong_rand_bytes(16)

      assert <<0x08, 0x05>> =
               Enrollment.process_enroll(enroll_req(dev_token, gw_signing, dev_node_id, gw_name))

      # Verify the record is UNCHANGED: still TTL-0, still gateway-token
      {:ok, rec} = Store.lookup(gw_name, :key)
      assert rec.ttl == 0
      assert rec.data["registered_by"] == "gateway-token"
      # node_id did not change
      assert rec.data["node_id"] == Base.encode16(gw_nid, case: :lower)
    end

    test "device ENROLL targeting an already-enrolled device is refused (even with same pubkey)",
         %{secret: s, pfx: p} do
      name = dev_name(p, "taken")
      pk = :crypto.strong_rand_bytes(32)
      nid1 = :crypto.strong_rand_bytes(16)

      # First enrollment succeeds
      token1 = create_token(s, max_uses: 1)
      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token1, pk, nid1, name))

      {:ok, rec1} = Store.lookup(name, :key)
      assert rec1.data["node_id"] == Base.encode16(nid1, case: :lower)

      # Second enrollment: same pubkey, different token — must be refused
      token2 = create_token(s, max_uses: 1)
      nid2 = :crypto.strong_rand_bytes(16)

      assert <<0x08, 0x05>> =
               Enrollment.process_enroll(enroll_req(token2, pk, nid2, name))

      # Record is unchanged: node_id still the first device's
      {:ok, rec2} = Store.lookup(name, :key)
      assert rec2.data["node_id"] == Base.encode16(nid1, case: :lower)
    end

    test "device ENROLL refusal does not burn a single-use token", %{secret: s, pfx: p} do
      # Create an already-taken name
      taken_name = dev_name(p, "taken2")
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req(create_token(s), pk, nid, taken_name)
               )

      # Now: single-use token targeting the taken name (should fail but NOT spend the token)
      token = create_token(s, max_uses: 1)

      assert <<0x08, 0x05>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, taken_name))

      # Token should still have its use left: enroll a fresh name with it
      fresh_name = dev_name(p, "after")
      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, fresh_name))

      assert {:ok, _} = Store.lookup(fresh_name, :key)
    end

    test "device ENROLL with copied pubkey cannot rewrite SVC record", %{secret: s, pfx: p} do
      name = dev_name(p, "svc-taken")
      pk = :crypto.strong_rand_bytes(32)
      nid1 = :crypto.strong_rand_bytes(16)
      addr1 = "10.0.0.100:23095"

      # First enrollment with an SVC record
      token1 = create_token(s, max_uses: 1)
      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token1, pk, nid1, name, addr1))

      {:ok, svc1} = Store.lookup(name, :svc)
      assert svc1.data["address"] == addr1
      assert svc1.data["node_id"] == Base.encode16(nid1, case: :lower)

      # Second enrollment with same pubkey but different SVC address
      token2 = create_token(s, max_uses: 1)
      nid2 = :crypto.strong_rand_bytes(16)
      addr2 = "10.0.0.200:23095"

      assert <<0x08, 0x05>> =
               Enrollment.process_enroll(enroll_req(token2, pk, nid2, name, addr2))

      # SVC record unchanged
      {:ok, svc2} = Store.lookup(name, :svc)
      assert svc2.data["address"] == addr1
      assert svc2.data["node_id"] == Base.encode16(nid1, case: :lower)
    end

    test "fresh unclaimed name still works after fix", %{secret: s, pfx: p} do
      name = dev_name(p, "fresh")
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      token = create_token(s, max_uses: 1)

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name))

      {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["public_key"] == Base.encode16(pk, case: :lower)
      assert rec.data["node_id"] == Base.encode16(nid, case: :lower)
    end

    test "gateway ENROLL (flag 0x20) for a fresh name still works after fix",
         %{secret: s, pfx: p} do
      gw_name = dev_name(p, "gw2")
      gw_token = create_gateway_token(s, gw_name, max_uses: 1)
      gw_pub = :crypto.strong_rand_bytes(32)
      gw_nid = :crypto.strong_rand_bytes(16)
      gw_signing = :crypto.strong_rand_bytes(32)

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req_signed(gw_token, gw_pub, gw_nid, gw_name, gw_signing)
               )

      {:ok, rec} = Store.lookup(gw_name, :key)
      assert rec.ttl == 0
      assert rec.data["registered_by"] == "gateway-token"
    end
  end

  # The ENROLL request carries no proof of the existing owner's keys (the
  # tunnel public key is public), so a second ENROLL for a claimed name must
  # not move the owner fields to the new token or a new signing key.
  # Token layout ends ... nonce(16) <> mac(32).
  defp token_nonce(token), do: binary_part(token, byte_size(token) - 48, 16)

  describe "ENROLL for an already-enrolled name (owner fields)" do
    test "first enrollment of an unclaimed name sets enrollment_ref and the signing key",
         %{secret: s, pfx: p} do
      name = dev_name(p, "first")
      token = create_token(s)
      {spub, _} = ZtlpNs.Crypto.generate_keypair()

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req_signed(token, :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16), name, spub)
               )

      {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["enrollment_ref"] == Enrollment.enrollment_ref(token_nonce(token))
      assert rec.data["signing_public_key"] == Base.encode16(spub, case: :lower)
    end

    test "a copied tunnel key with another token and signing key cannot take over the owner fields",
         %{secret: s, pfx: p} do
      name = dev_name(p, "victim")
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      victim_token = create_token(s)
      {victim_spub, _} = ZtlpNs.Crypto.generate_keypair()

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req_signed(victim_token, pk, nid, name, victim_spub))

      victim_ref = Enrollment.enrollment_ref(token_nonce(victim_token))
      victim_sk = Base.encode16(victim_spub, case: :lower)

      attacker_token = create_token(s)
      {attacker_spub, _} = ZtlpNs.Crypto.generate_keypair()

      Enrollment.process_enroll(enroll_req_signed(attacker_token, pk, nid, name, attacker_spub))

      {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["enrollment_ref"] == victim_ref
      assert rec.data["signing_public_key"] == victim_sk
    end

    test "a re-enroll of a name enrolled without a signing key does not add one or a ref",
         %{secret: s, pfx: p} do
      name = dev_name(p, "legacy")
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      # Legacy record: no signing key, no enrollment_ref (zero-nonce token path).
      priv = ZtlpNs.Crypto.generate_keypair() |> elem(1)

      legacy =
        ZtlpNs.Record.sign(
          %ZtlpNs.Record{
            name: name,
            type: :key,
            data: %{"algorithm" => "Ed25519", "node_id" => Base.encode16(nid, case: :lower),
              "public_key" => Base.encode16(pk, case: :lower)},
            created_at: System.system_time(:second),
            ttl: 86_400,
            serial: System.system_time(:second) - 10,
            signature: nil,
            signer_public_key: nil
          },
          priv
        )

      :ok = Store.insert(legacy)
      {attacker_spub, _} = ZtlpNs.Crypto.generate_keypair()

      Enrollment.process_enroll(enroll_req_signed(create_token(s), pk, nid, name, attacker_spub))

      {:ok, rec} = Store.lookup(name, :key)
      refute Map.has_key?(rec.data, "enrollment_ref")
      refute Map.has_key?(rec.data, "signing_public_key")
    end
  end

  test "different device with taken name is rejected", %{secret: s, pfx: p} do
    name = dev_name(p, "taken")

    token1 = create_token(s)
    assert <<0x08, 0x00, _::binary>> = Enrollment.process_enroll(
      enroll_req(token1, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
    )

    token2 = create_token(s)
    assert <<0x08, 0x05>> = Enrollment.process_enroll(
      enroll_req(token2, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
    )
  end

  test "malformed request returns error", %{secret: _s, pfx: _p} do
    assert Enrollment.process_enroll(<<>>) == <<0x08, 0x06>>
    assert Enrollment.process_enroll(<<0x00, 0x01>>) == <<0x08, 0x06>>
    assert Enrollment.process_enroll("garbage") == <<0x08, 0x06>>
  end

  test "enrollment without zone secret returns error", %{secret: _s, pfx: p} do
    Application.delete_env(:ztlp_ns, :enrollment_secret)

    result = Enrollment.process_enroll(
      enroll_req(:crypto.strong_rand_bytes(100), :crypto.strong_rand_bytes(32),
        :crypto.strong_rand_bytes(16), dev_name(p, "nosec"))
    )
    assert result == <<0x08, 0x06>>
  end

  test "hmac_blake2s is deterministic" do
    key = :crypto.strong_rand_bytes(32)
    data = "hello world"
    assert Enrollment.hmac_blake2s(key, data) == Enrollment.hmac_blake2s(key, data)
  end

  test "hmac_blake2s different keys produce different MACs" do
    k1 = :crypto.strong_rand_bytes(32)
    k2 = :crypto.strong_rand_bytes(32)
    assert Enrollment.hmac_blake2s(k1, "x") != Enrollment.hmac_blake2s(k2, "x")
  end

  test "multiple relay addresses in config response", %{secret: s, pfx: p} do
    relays = ["10.0.0.1:23095", "10.0.0.2:23095", "10.0.0.3:23095"]
    token = create_token(s, relay_addrs: relays)
    name = dev_name(p, "multi")

    <<0x08, 0x00, config::binary>> = Enrollment.process_enroll(
      enroll_req(token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), name)
    )

    <<relay_count::8, rest::binary>> = config
    assert relay_count == 3
    {parsed, _} = parse_addrs(rest, 3)
    assert parsed == relays
  end

  test "end-to-end enrollment via UDP server", %{secret: s, pfx: p} do
    port = ZtlpNs.Server.port()
    token = create_token(s)
    pk = :crypto.strong_rand_bytes(32)
    nid = :crypto.strong_rand_bytes(16)
    name = dev_name(p, "e2e")
    addr = "10.0.0.99:23095"

    body = enroll_req(token, pk, nid, name, addr)
    packet = <<0x07, body::binary>>

    {:ok, sock} = :gen_udp.open(0, [:binary, {:active, false}])
    :gen_udp.send(sock, {127, 0, 0, 1}, port, packet)
    {:ok, {_, _, response}} = :gen_udp.recv(sock, 0, 5_000)
    :gen_udp.close(sock)

    assert <<0x08, 0x00, _::binary>> = response

    # Verify via standard NS lookup
    {:ok, sock2} = :gen_udp.open(0, [:binary, {:active, false}])
    query = <<0x01, byte_size(name)::16, name::binary, 0x01>>
    :gen_udp.send(sock2, {127, 0, 0, 1}, port, query)
    {:ok, {_, _, key_resp}} = :gen_udp.recv(sock2, 0, 5_000)
    assert <<0x02, _::binary>> = key_resp

    svc_q = <<0x01, byte_size(name)::16, name::binary, 0x02>>
    :gen_udp.send(sock2, {127, 0, 0, 1}, port, svc_q)
    {:ok, {_, _, svc_resp}} = :gen_udp.recv(sock2, 0, 5_000)
    assert <<0x02, _::binary>> = svc_resp
    :gen_udp.close(sock2)
  end

  # ── MAC skip when require_registration_auth=false ───────────────────

  test "zeroed MAC accepted when require_registration_auth=false", %{secret: s, pfx: p} do
    # Create a valid token, then zero out the MAC to simulate Bootstrap query-param tokens
    token = create_token(s)
    mac_start = byte_size(token) - 32
    <<data::binary-size(mac_start), _mac::binary-size(32)>> = token
    zeroed_token = <<data::binary, 0::256>>

    # With auth required, zeroed MAC should be rejected
    Application.put_env(:ztlp_ns, :require_registration_auth, true)
    result = Enrollment.process_enroll(
      enroll_req(zeroed_token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), dev_name(p, "mac-skip1"))
    )
    assert result == <<0x08, 0x03>>

    # With auth disabled, zeroed MAC should be accepted
    Application.put_env(:ztlp_ns, :require_registration_auth, false)
    result = Enrollment.process_enroll(
      enroll_req(zeroed_token, :crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(16), dev_name(p, "mac-skip2"))
    )
    assert <<0x08, 0x00, _::binary>> = result

    # Restore default
    Application.put_env(:ztlp_ns, :require_registration_auth, true)
  end

  # ── Helpers ────────────────────────────────────────────────────────

  defp parse_addrs(bin, 0), do: {[], bin}
  defp parse_addrs(<<len::16, a::binary-size(len), rest::binary>>, n) do
    {addrs, rem} = parse_addrs(rest, n - 1)
    {[a | addrs], rem}
  end

  # ── v0.30.10 golden vector — cross-language MAC parity ────────────
  #
  # This vector pins HMAC-BLAKE2s byte-compatibility between the NS
  # (Elixir) and Launch (Python). It is generated by running
  # `python3 -c "..."` (see `ztlp.net/tests/test_launch_app.py
  # ::EnrollmentHmacSigningTest`) against the same canonical input. If
  # this test fails, either Launch's `_serialize_enrollment_token_for_signing`
  # or NS's `hmac_blake2s` has drifted. DO NOT regenerate the vector
  # blindly — investigate the drift first.
  #
  # Input parameters:
  #   secret_hex   = "aa" * 32      (32 bytes of 0xaa)
  #   zone         = "golden.example.ztlp"
  #   ns_addr      = "192.0.2.10:23096"
  #   relay_addrs  = ["192.0.2.20:23095"]
  #   gateway_addr = "192.0.2.30:23097"     (flag=0x01)
  #   max_uses     = 1
  #   expires_at   = 1893456000              (2030-01-01 UTC)
  #   nonce_hex    = "00112233445566778899aabbccddeeff"
  #
  # Canonical bytes (104 total), big-endian length prefixes:
  #   01                                                 # version
  #   01                                                 # flags (gw present)
  #   0013 + "golden.example.ztlp"                       # zone (19 bytes)
  #   0010 + "192.0.2.10:23096"                          # ns_addr (16 bytes)
  #   01                                                 # relay_count
  #   0010 + "192.0.2.20:23095"                          # relay (16 bytes)
  #   0010 + "192.0.2.30:23097"                          # gateway (16 bytes)
  #   0001                                               # max_uses
  #   0000000070dbd880                                   # expires (BE u64)
  #   00112233445566778899aabbccddeeff                   # nonce
  test "v0.30.10 golden vector: NS HMAC-BLAKE2s matches Launch canonical bytes" do
    secret = :binary.copy(<<0xAA>>, 32)

    # Canonical serialization (must match Launch's
    # _serialize_enrollment_token_for_signing byte-for-byte).
    canonical =
      <<0x01, 0x01>> <>
        <<19::16>> <> "golden.example.ztlp" <>
        <<16::16>> <> "192.0.2.10:23096" <>
        <<1>> <>
        <<16::16>> <> "192.0.2.20:23095" <>
        <<16::16>> <> "192.0.2.30:23097" <>
        <<1::16>> <>
        <<1_893_456_000::64>> <>
        <<0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
          0xEE, 0xFF>>

    assert byte_size(canonical) == 104, "canonical bytes drift — Launch and NS disagree"

    expected_mac_hex =
      "f320ecd5c86cd29835b106e9b82d371b3c09650baf13bcb1e0f61b5b0af907a1"

    actual_mac = Enrollment.hmac_blake2s(secret, canonical)
    assert Base.encode16(actual_mac, case: :lower) == expected_mac_hex
  end

  # ── M1: Token usage persistence across NS restart ──────────────────

  describe "token usage persistence across restart (M1)" do
    test "consumed single-use token remains exhausted after ETS table loss and init reload",
         %{secret: s, pfx: p} do
      token = create_token(s, max_uses: 1)

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req(
                   token,
                   :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16),
                   dev_name(p, "m1-first")
                 )
               )

      # Simulate NS restart: in-memory ETS table is wiped and Enrollment.init/0 runs on boot.
      :ets.delete(:ztlp_enrollment_tokens)
      :ok = Enrollment.init()

      replay_name = dev_name(p, "m1-replay")

      assert <<0x08, 0x02>> =
               Enrollment.process_enroll(
                 enroll_req(
                   token,
                   :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16),
                   replay_name
                 )
               )

      assert :not_found = Store.lookup(replay_name, :key)
    end

    test "partially-used multi-use token preserves remaining count across restart",
         %{secret: s, pfx: p} do
      token = create_token(s, max_uses: 2)

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req(
                   token,
                   :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16),
                   dev_name(p, "m1-multi-1")
                 )
               )

      # Simulate NS restart
      :ets.delete(:ztlp_enrollment_tokens)
      :ok = Enrollment.init()

      # Second use still succeeds
      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req(
                   token,
                   :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16),
                   dev_name(p, "m1-multi-2")
                 )
               )

      # Third use is exhausted
      assert <<0x08, 0x02>> =
               Enrollment.process_enroll(
                 enroll_req(
                   token,
                   :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16),
                   dev_name(p, "m1-multi-3")
                 )
               )
    end

    test "expired token nonces are pruned on load while live nonces are restored",
         %{secret: s, pfx: p} do
      now = System.system_time(:second)
      short_exp = now + 1
      short_token = create_token(s, max_uses: 1, expires_at: short_exp)
      live_token = create_token(s, max_uses: 1, expires_at: now + 3600)

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req(
                   short_token,
                   :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16),
                   dev_name(p, "m1-exp")
                 )
               )

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req(
                   live_token,
                   :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16),
                   dev_name(p, "m1-live")
                 )
               )

      # Wait until short_token is strictly expired (now > short_exp)
      wait_until_past(short_exp)

      # Simulate NS restart
      :ets.delete(:ztlp_enrollment_tokens)
      :ok = Enrollment.init()

      short_nonce = token_nonce(short_token)
      live_nonce = token_nonce(live_token)

      # Live nonce was restored; expired nonce was pruned on load
      assert [{^live_nonce, 0}] = :ets.lookup(:ztlp_enrollment_tokens, live_nonce)
      assert [] = :ets.lookup(:ztlp_enrollment_tokens, short_nonce)
    end
  end

  # ── M2: register_device validation, lock, and insert failure ───────

  describe "register_device validation, lock, and store failure handling (M2)" do
    test "zone mismatch does not spend a single-use token", %{secret: s, pfx: p} do
      token = create_token(s, max_uses: 1)
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)

      assert <<0x08, 0x04>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, "rogue.evil.ztlp"))

      valid_name = dev_name(p, "m2-after-zone")

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, valid_name))

      assert {:ok, _} = Store.lookup(valid_name, :key)
    end

    test "taken name does not spend a single-use token", %{secret: s, pfx: p} do
      taken_name = dev_name(p, "m2-taken")

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(
                 enroll_req(
                   create_token(s),
                   :crypto.strong_rand_bytes(32),
                   :crypto.strong_rand_bytes(16),
                   taken_name
                 )
               )

      token = create_token(s, max_uses: 1)
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)

      assert <<0x08, 0x05>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, taken_name))

      fresh_name = dev_name(p, "m2-after-taken")

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, fresh_name))

      assert {:ok, _} = Store.lookup(fresh_name, :key)
    end

    test "Store.insert failure (:store_full) returns 0x08 0x07 and releases token use",
         %{secret: s, pfx: p} do
      original_max = System.get_env("ZTLP_NS_MAX_RECORDS")

      on_exit(fn ->
        restore_env("ZTLP_NS_MAX_RECORDS", original_max)
      end)

      token = create_token(s, max_uses: 1)
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      name = dev_name(p, "m2-full")

      System.put_env("ZTLP_NS_MAX_RECORDS", "0")

      assert <<0x08, 0x07>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name, "10.0.0.50:23095"))

      assert :not_found = Store.lookup(name, :key)
      assert :not_found = Store.lookup(name, :svc)

      # Capacity restored: remove override for retry without discarding original_max
      System.delete_env("ZTLP_NS_MAX_RECORDS")

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name, "10.0.0.50:23095"))

      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["public_key"] == Base.encode16(pk, case: :lower)
      assert {:ok, _} = Store.lookup(name, :svc)
    end

    test "concurrent register_device with different keys for one name: exactly one wins",
         %{secret: s, pfx: p} do
      name = dev_name(p, "m2-race")

      attempts =
        for _ <- 1..32 do
          pk = :crypto.strong_rand_bytes(32)
          nid = :crypto.strong_rand_bytes(16)
          {create_token(s, max_uses: 1), pk, nid}
        end

      replies =
        attempts
        |> Enum.map(fn {token, pk, nid} ->
          Task.async(fn -> {pk, Enrollment.process_enroll(enroll_req(token, pk, nid, name))} end)
        end)
        |> Task.await_many(10_000)

      winners = for {pk, <<0x08, 0x00, _::binary>>} <- replies, do: pk
      assert [winner] = winners
      assert Enum.count(replies, &match?({_, <<0x08, 0x05>>}, &1)) == 31

      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["public_key"] == Base.encode16(winner, case: :lower)

      # Only the winner's token was spent.
      spent =
        for {token, _, _} <- attempts,
            :ets.lookup(:ztlp_enrollment_tokens, token_nonce(token)) == [{token_nonce(token), 0}],
            do: token

      assert length(spent) == 1
    end

    test "reserve_usage rejects an unambiguously expired token (CWE-367)" do
      now = System.system_time(:second)
      expired_token = %{nonce: :crypto.strong_rand_bytes(16), max_uses: 1, expires_at: now - 10}
      assert {:error, :expired} = Enrollment.reserve_usage(expired_token)
      assert [] = :mnesia.dirty_read(:ztlp_enrollment_token_usage, expired_token.nonce)
    end

    test "exhausted durable Mnesia count rejects enrollment with 0x02 and syncs stale ETS to 0 (CWE-863)",
         %{secret: s, pfx: p} do
      # Simulate a replica whose ETS cache holds a stale positive count while
      # the durable Mnesia row says the token is spent (remaining = 0).
      token_bin = create_token(s, max_uses: 5)
      {:ok, parsed} = parse_via_process(token_bin, 5)
      nonce = parsed.nonce
      now = System.system_time(:second)

      Enrollment.init()
      :ets.insert(:ztlp_enrollment_tokens, {nonce, 4})
      :mnesia.dirty_write({:ztlp_enrollment_token_usage, nonce, 0, now + 3600})

      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      name = dev_name(p, "cr5-exhaust")

      # reserve_usage/1 passes on the stale ETS count — the durable tx must
      # still reject: 0x08 0x02, no record written, Mnesia row NOT rewritten.
      assert <<0x08, 0x02>> = Enrollment.process_enroll(enroll_req(token_bin, pk, nid, name))
      assert :not_found = Store.lookup(name, :key)

      assert [{:ztlp_enrollment_token_usage, ^nonce, 0, _}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)

      # ETS synced to 0 — a second attempt is refused even before the tx.
      assert [{^nonce, 0}] = :ets.lookup(:ztlp_enrollment_tokens, nonce)
      assert {:error, :exhausted} = Enrollment.reserve_usage(parsed)
    end

    test "exhausted durable Mnesia count rejects GATEWAY token with 0x02 (CWE-863)",
         %{secret: s} do
      gw_name = "gw#{Base.encode16(:crypto.strong_rand_bytes(4), case: :lower)}.#{@test_zone}"
      token_bin = create_gateway_token(s, gw_name, max_uses: 5)
      {:ok, parsed} = parse_via_process(token_bin, 5)
      nonce = parsed.nonce
      now = System.system_time(:second)

      # Stale positive ETS cache; durable row exhausted.
      Enrollment.init()
      :ets.insert(:ztlp_enrollment_tokens, {nonce, 4})
      :mnesia.dirty_write({:ztlp_enrollment_token_usage, nonce, 0, now + 3600})

      signing = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)

      assert <<0x08, 0x02>> =
               Enrollment.process_enroll(enroll_req_signed(token_bin, <<0::256>>, nid, gw_name, signing))

      assert :not_found = Store.lookup(gw_name, :key)

      assert [{:ztlp_enrollment_token_usage, ^nonce, 0, _}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)
    end

    test "expiry crossing while blocked on the durable nonce lock aborts the debit (CWE-367)",
         %{secret: s, pfx: p} do
      # Token expires 1s from now. While the enrollment waits for the write
      # lock held by another transaction, the clock crosses expires_at; the
      # post-lock recheck inside usage_commit_tx must abort with :token_expired.
      expires_at = System.system_time(:second) + 1
      token_bin = create_token(s, max_uses: 1, expires_at: expires_at)
      {:ok, parsed} = parse_via_process(token_bin)
      nonce = parsed.nonce

      parent = self()

      holder =
        spawn_link(fn ->
          :mnesia.transaction(fn ->
            :mnesia.read(:ztlp_enrollment_token_usage, nonce, :write)
            send(parent, :lock_acquired)

            receive do
              :release -> :ok
            after
              5_000 -> :ok
            end
          end)
        end)

      # Synchronize deterministically on the holder actually owning the nonce write lock.
      assert_receive :lock_acquired, 2_000

      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      name = dev_name(p, "cr4-toctou")

      # Start enrollment while token is still live; it will block waiting for `holder`'s lock.
      enroll_task = Task.async(fn -> Enrollment.process_enroll(enroll_req(token_bin, pk, nid, name)) end)

      # Wait until wall clock is strictly past `expires_at` (expires_at is inclusive).
      Stream.repeatedly(fn -> System.system_time(:second) > expires_at end)
      |> Enum.find(fn past? ->
        if past?, do: true, else: (Process.sleep(50); false)
      end)

      send(holder, :release)

      reply = Task.await(enroll_task, 5_000)

      # The lock was released only after expiry passed → the recheck rejects.
      assert <<0x08, 0x01>> = reply
      assert :not_found = Store.lookup(name, :key)
      # No debit persisted for the expired token.
      assert [] = :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)
    end

    test "expired_ts?/2 inclusive boundary is deterministic (fixed clock, CWE-367)" do
      # Pure check with an explicit current time — no wall-clock race: the
      # old test captured `now` and then called reserve_usage/1, so a clock
      # tick between the two made the correct result :expired and flaked.
      ts = 1_765_000_000
      # expires_at == now → NOT expired (inclusive acceptance at boundary)
      refute Enrollment.expired_ts?(ts, ts)
      # one second past expiry → expired
      assert Enrollment.expired_ts?(ts, ts + 1)
      # still before expiry → not expired
      refute Enrollment.expired_ts?(ts, ts - 1)
      # expires_at == 0 means "never expires"
      refute Enrollment.expired_ts?(0, ts)
    end

    test "failed or aborted registration does not persist a spent debit in Mnesia",
         %{secret: s, pfx: p} do
      original_max = System.get_env("ZTLP_NS_MAX_RECORDS")
      on_exit(fn -> restore_env("ZTLP_NS_MAX_RECORDS", original_max) end)

      # 1. Aborted/interrupted reservation before commit leaves Mnesia untouched
      aborted_token = %{
        nonce: :crypto.strong_rand_bytes(16),
        max_uses: 1,
        expires_at: System.system_time(:second) + 3600
      }

      assert :ok = Enrollment.reserve_usage(aborted_token)
      assert [] = :mnesia.dirty_read(:ztlp_enrollment_token_usage, aborted_token.nonce)

      # 2. Failed device enrollment (:store_full) does not persist debit in Mnesia
      token = create_token(s, max_uses: 1)
      nonce = token_nonce(token)
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      name = dev_name(p, "cr4-fail")

      System.put_env("ZTLP_NS_MAX_RECORDS", "0")

      assert <<0x08, 0x07>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name, "10.0.0.50:23095"))

      assert [] = :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)

      # Simulate restart: token must still be usable once capacity returns
      :ets.delete(:ztlp_enrollment_tokens)
      :ok = Enrollment.init()
      System.delete_env("ZTLP_NS_MAX_RECORDS")

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name, "10.0.0.50:23095"))

      assert [{:ztlp_enrollment_token_usage, ^nonce, 0, _}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)
    end

    test "malformed device name (lab..OFFICE.acme.ztlp) is rejected without spending token",
         %{secret: s} do
      zone = "office.acme.ztlp"
      token = create_token(s, zone: zone, max_uses: 1)
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)

      bad_name = "lab..OFFICE.acme.ztlp"

      assert <<0x08, 0x06>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, bad_name))

      assert :not_found = Store.lookup(bad_name, :key)
      assert [] = :mnesia.dirty_read(:ztlp_enrollment_token_usage, token_nonce(token))

      # Valid mixed-case name in the same zone still succeeds using the unspent token
      good_name = "Lab.OFFICE.acme.ztlp"

      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, good_name))

      assert {:ok, _} = Store.lookup(good_name, :key)
    end

    test "1-slot store rejects KEY+SVC enrollment atomically without leaving KEY behind",
         %{secret: s, pfx: p} do
      original_max = System.get_env("ZTLP_NS_MAX_RECORDS")
      on_exit(fn -> restore_env("ZTLP_NS_MAX_RECORDS", original_max) end)

      Store.clear()
      System.put_env("ZTLP_NS_MAX_RECORDS", "1")

      token = create_token(s, max_uses: 1)
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      name = dev_name(p, "cr6-atomic")

      # KEY+SVC needs 2 slots; with 1 slot free, neither record is written
      assert <<0x08, 0x07>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name, "10.0.0.50:23095"))

      assert :not_found = Store.lookup(name, :key)
      assert :not_found = Store.lookup(name, :svc)
      assert Store.count() == 0
      assert [] = :mnesia.dirty_read(:ztlp_enrollment_token_usage, token_nonce(token))

      # KEY-only needs 1 slot and succeeds with the unspent token
      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name))

      assert {:ok, _} = Store.lookup(name, :key)
      assert :not_found = Store.lookup(name, :svc)
    end

    test "same-second re-enrollment of a claimed name is refused (T-2)",
         %{secret: s, pfx: p} do
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      name = dev_name(p, "cr7-same-sec")
      addr = "10.0.0.77:23095"
      token = create_token(s, max_uses: 3)

      # First enrollment succeeds
      assert <<0x08, 0x00, _::binary>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name, addr))

      assert {:ok, svc1} = Store.lookup(name, :svc)

      # Second enrollment with the same key: refused (T-2 fix — cannot rewrite claimed name)
      assert <<0x08, 0x05>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name, addr))

      # SVC record unchanged (still the first one)
      assert {:ok, svc2} = Store.lookup(name, :svc)
      assert svc2.serial == svc1.serial

      # Third attempt also refused
      assert <<0x08, 0x05>> =
               Enrollment.process_enroll(enroll_req(token, pk, nid, name, addr))

      assert {:ok, svc3} = Store.lookup(name, :svc)
      assert svc3.serial == svc1.serial
    end

    test "restore_env preserves a preset ZTLP_NS_MAX_RECORDS value" do
      original_max = System.get_env("ZTLP_NS_MAX_RECORDS")
      on_exit(fn -> restore_env("ZTLP_NS_MAX_RECORDS", original_max) end)

      System.put_env("ZTLP_NS_MAX_RECORDS", "4242")
      captured = System.get_env("ZTLP_NS_MAX_RECORDS")
      System.put_env("ZTLP_NS_MAX_RECORDS", "0")
      System.delete_env("ZTLP_NS_MAX_RECORDS")
      restore_env("ZTLP_NS_MAX_RECORDS", captured)
      assert System.get_env("ZTLP_NS_MAX_RECORDS") == "4242"
    end
  end

  defp restore_env(var, nil), do: System.delete_env(var)
  defp restore_env(var, val), do: System.put_env(var, val)

  defp wait_until_past(unix_ts) do
    if System.system_time(:second) <= unix_ts do
      Process.sleep(100)
      wait_until_past(unix_ts)
    end
  end
end
