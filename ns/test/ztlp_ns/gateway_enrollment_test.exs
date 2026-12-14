defmodule ZtlpNs.GatewayEnrollmentTest do
  @moduledoc """
  Gateway install tokens (token flag 0x20, bound name).

  A gateway install token is bound to exactly one name. Presented over the
  0x07 ENROLL message together with the gateway's Ed25519 signing key, it makes
  the NS write the same permanent (TTL 0) KEY reservation `ztlp-bootstrap
  --allow-gateway` writes today, so the gateway's own signed KEY/SVC publishes
  then pass self-registration under closed registration.
  """
  use ExUnit.Case, async: false

  alias ZtlpNs.{Crypto, Enrollment, Record, RegistrationAuth, Store}

  @zone "office.acme.ztlp"
  @ns_addr "127.0.0.1:23096"
  @relay "127.0.0.1:23095"
  @tokens_table :ztlp_enrollment_tokens
  @records_table :ztlp_ns_records
  @revoked_table :ztlp_ns_revoked

  setup do
    secret = :crypto.strong_rand_bytes(32)
    Enrollment.set_zone_secret(secret)
    Enrollment.init()
    Enrollment.reset()
    pfx = Base.encode16(:crypto.strong_rand_bytes(4), case: :lower)
    {:ok, secret: secret, pfx: pfx}
  end

  # ── Helpers ────────────────────────────────────────────────────────

  # Mirrors proto/src/enrollment.rs serialize: FLAG_BOUND_NAME = 0x20 puts
  # [len::16 name] after the 0x10 NS key, before max_uses.
  defp create_token(secret, opts) do
    zone = Keyword.get(opts, :zone, @zone)
    bound_name = Keyword.get(opts, :bound_name)
    max_uses = Keyword.get(opts, :max_uses, 1)
    expires_at = Keyword.get(opts, :expires_at, System.system_time(:second) + 3600)
    ns_key = Keyword.get(opts, :ns_key)
    nonce = Keyword.get(opts, :nonce, :crypto.strong_rand_bytes(16))

    flags =
      Bitwise.bor(if(ns_key, do: 0x10, else: 0), if(bound_name, do: 0x20, else: 0))

    data =
      <<0x01, flags::8>> <>
        enc(zone) <>
        enc(@ns_addr) <>
        <<1::8>> <>
        enc(@relay) <>
        if(ns_key, do: ns_key, else: <<>>) <>
        if(bound_name, do: enc(bound_name), else: <<>>) <>
        <<max_uses::16, expires_at::64>> <> nonce

    data <> Enrollment.hmac_blake2s(secret, data)
  end

  defp enc(s), do: <<byte_size(s)::16, s::binary>>

  defp enroll_req(token, pubkey, node_id, name, signing_pub, addr) do
    base =
      <<byte_size(token)::16, token::binary, pubkey::binary-size(32), node_id::binary-size(16),
        byte_size(name)::16, name::binary, byte_size(addr)::16, addr::binary>>

    if signing_pub, do: base <> <<byte_size(signing_pub)::16, signing_pub::binary>>, else: base
  end

  defp gw_name(pfx), do: "#{pfx}-svc.#{@zone}"
  defp hex(b), do: Base.encode16(b, case: :lower)
  defp nonce_of(token), do: binary_part(token, byte_size(token) - 48, 16)
  defp uses_left(token), do: :ets.lookup(@tokens_table, nonce_of(token))

  defp gw_enroll(token, name, spub, opts \\ []) do
    pk = Keyword.get(opts, :pubkey, :crypto.strong_rand_bytes(32))
    nid = Keyword.get(opts, :node_id, :crypto.strong_rand_bytes(16))
    addr = Keyword.get(opts, :addr, "")
    Enrollment.process_enroll(enroll_req(token, pk, nid, name, spub, addr))
  end

  defp revoke!(name) do
    {_pub, priv} = Crypto.generate_keypair()

    revoke =
      Record.new_revoke("revoke-#{name}", [], "test", "2026-01-01T00:00:00Z",
        created_at: System.system_time(:second),
        ttl: 0,
        serial: 1
      )

    revoke = %{revoke | data: Map.put(revoke.data, :revoked_ids, [name])} |> Record.sign(priv)
    :ok = Store.insert(revoke)
    on_exit(fn -> :mnesia.dirty_delete(@revoked_table, name) end)
  end

  # ── Token parsing ──────────────────────────────────────────────────

  describe "token flag 0x20" do
    test "an unknown flag (0x40) is still refused", %{secret: s, pfx: p} do
      <<v, _flags, rest::binary>> = create_token(s, [])
      token = <<v, 0x40, rest::binary>>
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x06>> = gw_enroll(token, gw_name(p), spub)
      assert :not_found = Store.lookup(gw_name(p), :key)
    end

    test "an empty bound name is invalid format", %{secret: s, pfx: p} do
      token = create_token(s, bound_name: "")
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x06>> = gw_enroll(token, gw_name(p), spub)
    end

    test "a bound name over 253 bytes is invalid format", %{secret: s} do
      long = String.duplicate("a", 254)
      token = create_token(s, bound_name: long)
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x06>> = gw_enroll(token, long, spub)
    end

    test "a non-UTF-8 bound name is invalid format", %{secret: s} do
      bad = <<0xFF, 0xFE, ".", @zone::binary>>
      token = create_token(s, bound_name: bad)
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x06>> = gw_enroll(token, bad, spub)
    end

    test "a bound-name token together with the NS key (0x30) enrolls", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name, ns_key: :binary.copy(<<0x42>>, 32))
      assert <<0x01, 0x30, _::binary>> = token
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub)
    end
  end

  # ── Gateway reservation ────────────────────────────────────────────

  describe "gateway enrollment" do
    test "writes exactly the permanent reservation KEY record", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name)
      {spub, _} = Crypto.generate_keypair()
      nid = :crypto.strong_rand_bytes(16)
      before = System.system_time(:second)

      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub, node_id: nid)

      {:ok, rec} = Store.lookup(name, :key)
      assert rec.ttl == 0

      assert rec.data == %{
               "algorithm" => "Ed25519",
               "public_key" => hex(spub),
               "node_id" => hex(nid),
               "registered_by" => "gateway-token",
               "enrollment_ref" => Enrollment.enrollment_ref(nonce_of(token))
             }

      refute Map.has_key?(rec.data, "signing_public_key")
      assert rec.created_at >= before
      assert rec.serial >= before
      assert Record.verify(rec)
      ns_priv = Application.get_env(:ztlp_ns, :registration_private_key)
      assert rec.signer_public_key == Crypto.public_key_from_private(ns_priv)

      # The single use is now spent.
      assert [{_, 0}] = uses_left(token)
    end

    test "writes no SVC record, even when the request carries an address", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name)
      {spub, _} = Crypto.generate_keypair()

      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub, addr: "10.0.0.9:23095")
      assert {:ok, _} = Store.lookup(name, :key)
      assert :not_found = Store.lookup(name, :svc)
    end

    test "the reply carries the same relay/gateway config as a device enrollment",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name)
      {spub, _} = Crypto.generate_keypair()
      relay = @relay

      assert <<0x08, 0x00, 1::8, rl::16, ^relay::binary-size(rl), 0::8>> =
               gw_enroll(token, name, spub)
    end

    test "the requested name is matched case-insensitively", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name)
      {spub, _} = Crypto.generate_keypair()

      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, String.upcase(name), spub)
      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["public_key"] == hex(spub)
    end

    test "re-running with the same key succeeds, writes nothing, keeps the token use",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, _} = Crypto.generate_keypair()

      # The name is already reserved for this key (e.g. by an earlier run or by
      # ztlp-bootstrap --allow-gateway).
      first = create_token(s, bound_name: name)
      assert <<0x08, 0x00, _::binary>> = gw_enroll(first, name, spub)
      {:ok, rec1} = Store.lookup(name, :key)

      token = create_token(s, bound_name: name, max_uses: 1)
      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub)
      assert {:ok, ^rec1} = Store.lookup(name, :key)
      # Not consumed: no counter entry was ever created for this nonce.
      assert [] = uses_left(token)
      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub)
      assert [] = uses_left(token)
    end

    # A same-key record with a finite TTL (e.g. the gateway self-registered
    # under open registration before installing) is not a reservation: it
    # would expire. The ENROLL rewrites it as the permanent NS-signed one.
    test "a same-key record with a finite TTL is promoted to the permanent reservation",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, spriv} = Crypto.generate_keypair()
      now = System.system_time(:second)

      finite =
        Record.sign(
          %Record{
            name: name,
            type: :key,
            data: %{"algorithm" => "Ed25519", "public_key" => hex(spub), "node_id" => hex(<<1::128>>)},
            created_at: now,
            ttl: 86_400,
            # A serial ahead of the clock must not block the rewrite.
            serial: now + 1_000,
            signature: nil,
            signer_public_key: nil
          },
          spriv
        )

      :ok = Store.insert(finite)

      token = create_token(s, bound_name: name, max_uses: 1)
      nid = :crypto.strong_rand_bytes(16)
      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub, node_id: nid)

      {:ok, rec} = Store.lookup(name, :key)
      assert rec.ttl == 0
      assert rec.serial > finite.serial

      assert rec.data == %{
               "algorithm" => "Ed25519",
               "public_key" => hex(spub),
               "node_id" => hex(nid),
               "registered_by" => "gateway-token",
               "enrollment_ref" => Enrollment.enrollment_ref(nonce_of(token))
             }

      assert Record.verify(rec)
      ns_priv = Application.get_env(:ztlp_ns, :registration_private_key)
      assert rec.signer_public_key == Crypto.public_key_from_private(ns_priv)
      assert [{_, 0}] = uses_left(token)

      # Now permanent: a retry is a no-op again.
      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub)
      assert {:ok, ^rec} = Store.lookup(name, :key)
    end

    test "promoting a finite same-key record with a spent token -> 0x02, record unchanged",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, spriv} = Crypto.generate_keypair()
      now = System.system_time(:second)

      finite =
        Record.sign(
          %Record{
            name: name,
            type: :key,
            data: %{"algorithm" => "Ed25519", "public_key" => hex(spub), "node_id" => hex(<<1::128>>)},
            created_at: now,
            ttl: 86_400,
            serial: now,
            signature: nil,
            signer_public_key: nil
          },
          spriv
        )

      :ok = Store.insert(finite)
      token = create_token(s, bound_name: name, max_uses: 1)
      :ets.insert(@tokens_table, {nonce_of(token), 0})

      assert <<0x08, 0x02>> = gw_enroll(token, name, spub)
      assert {:ok, ^finite} = Store.lookup(name, :key)
    end

    test "a different key gets 0x05, nothing written, token not consumed",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      {owner, _} = Crypto.generate_keypair()
      {other, _} = Crypto.generate_keypair()

      assert <<0x08, 0x00, _::binary>> = gw_enroll(create_token(s, bound_name: name), name, owner)
      {:ok, rec1} = Store.lookup(name, :key)

      token = create_token(s, bound_name: name, max_uses: 1)
      assert <<0x08, 0x05>> = gw_enroll(token, name, other)
      assert {:ok, ^rec1} = Store.lookup(name, :key)
      assert [] = uses_left(token)
    end

    test "a refused attempt does not burn the single use", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name, max_uses: 1)
      {spub, _} = Crypto.generate_keypair()

      assert <<0x08, 0x04>> = gw_enroll(token, "#{p}-other.#{@zone}", spub)
      assert <<0x08, 0x06>> = gw_enroll(token, name, nil)
      assert [] = uses_left(token)
      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub)
      assert [{_, 0}] = uses_left(token)
    end

    test "a spent single-use token is exhausted for a fresh name binding", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name, max_uses: 1)
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub)

      # The record is gone (e.g. removed by an operator); the token cannot be reused.
      :mnesia.dirty_delete(@records_table, {name, :key})
      {spub2, _} = Crypto.generate_keypair()
      assert <<0x08, 0x02>> = gw_enroll(token, name, spub2)
      assert :not_found = Store.lookup(name, :key)
    end

    test "name different from the bound name -> 0x04", %{secret: s, pfx: p} do
      token = create_token(s, bound_name: gw_name(p))
      {spub, _} = Crypto.generate_keypair()
      other = "#{p}-admin.#{@zone}"
      assert <<0x08, 0x04>> = gw_enroll(token, other, spub)
      assert :not_found = Store.lookup(other, :key)
    end

    test "bound name outside the token's zone -> 0x04", %{secret: s, pfx: p} do
      name = "#{p}-svc.evil.ztlp"
      token = create_token(s, bound_name: name)
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x04>> = gw_enroll(token, name, spub)
      assert :not_found = Store.lookup(name, :key)
    end

    test "the zone apex itself cannot be bound", %{secret: s} do
      token = create_token(s, bound_name: @zone)
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x04>> = gw_enroll(token, @zone, spub)
    end

    test "missing signing key -> 0x06", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name)
      assert <<0x08, 0x06>> = gw_enroll(token, name, nil)
      assert :not_found = Store.lookup(name, :key)
    end

    test "revoked name -> 0x05", %{secret: s, pfx: p} do
      name = gw_name(p)
      revoke!(name)
      token = create_token(s, bound_name: name)
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x05>> = gw_enroll(token, name, spub)
      assert [] = uses_left(token)
      assert [] = :mnesia.dirty_read(@records_table, {name, :key})
    end

    test "expired token -> 0x01", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name, expires_at: 1)
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x01>> = gw_enroll(token, name, spub)
      assert :not_found = Store.lookup(name, :key)
    end

    test "bad MAC -> 0x03", %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name)
      # Flip the last nonce byte (MAC-covered), leave the MAC untouched.
      off = byte_size(token) - 32 - 1
      <<head::binary-size(off), b, tail::binary>> = token
      tampered = <<head::binary, Bitwise.bxor(b, 0x01), tail::binary>>
      {spub, _} = Crypto.generate_keypair()
      assert <<0x08, 0x03>> = gw_enroll(tampered, name, spub)
      # A token minted with another zone's secret.
      assert <<0x08, 0x03>> = gw_enroll(create_token(:crypto.strong_rand_bytes(32), bound_name: name), name, spub)
      assert :not_found = Store.lookup(name, :key)
    end

    test "the enrollment log marks gateways with kind: :gateway", %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, _} = Crypto.generate_keypair()
      nid = :crypto.strong_rand_bytes(16)
      assert <<0x08, 0x00, _::binary>> = gw_enroll(create_token(s, bound_name: name), name, spub, node_id: nid)

      assert [entry] = Enum.filter(Enrollment.enrollment_log(), &(&1.name == name))
      assert entry.kind == :gateway
      assert entry.zone == @zone
      assert entry.node_id == hex(nid)
      assert entry.pubkey == hex(spub)
      assert is_integer(entry.enrolled_at)
    end

    test "device enrollments are logged with kind: :device", %{secret: s, pfx: p} do
      name = "#{p}-laptop.#{@zone}"
      assert <<0x08, 0x00, _::binary>> =
               gw_enroll(create_token(s, max_uses: 0), name, nil)

      assert [entry] = Enum.filter(Enrollment.enrollment_log(), &(&1.name == name))
      assert entry.kind == :device
    end

    test "a device token (no 0x20) still lets the client pick the name and writes a device record",
         %{secret: s, pfx: p} do
      name = "#{p}-anything.#{@zone}"
      {spub, _} = Crypto.generate_keypair()
      pk = :crypto.strong_rand_bytes(32)
      assert <<0x08, 0x00, _::binary>> = gw_enroll(create_token(s, []), name, spub, pubkey: pk, addr: "10.0.0.1:1")
      {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["public_key"] == hex(pk)
      assert rec.data["signing_public_key"] == hex(spub)
      assert rec.ttl == ZtlpNs.RecordDefaults.enrolled_device_ttl()
      refute Map.has_key?(rec.data, "registered_by")
      assert {:ok, _} = Store.lookup(name, :svc)
    end
  end

  # ── Shared cross-language vector ───────────────────────────────────

  describe "Rust-minted gateway token vector" do
    setup do
      name = "whoami.trs.ztlp"
      :mnesia.dirty_delete(@records_table, {name, :key})
      on_exit(fn -> :mnesia.dirty_delete(@records_table, {name, :key}) end)
      :ok
    end

    test "enrolls whoami.trs.ztlp and writes the reservation" do
      hex_vec =
        Path.expand("../../../proto/tests/fixtures/enrollment_token_gateway_bound_name.hex", __DIR__)
        |> File.read!()
        |> String.trim()

      token = Base.decode16!(hex_vec, case: :lower)
      assert <<0x01, 0x3B, _::binary>> = token
      Enrollment.set_zone_secret(:binary.copy(<<7>>, 32))
      {spub, _} = Crypto.generate_keypair()
      nid = :crypto.strong_rand_bytes(16)

      # Bound to whoami.trs.ztlp only.
      assert <<0x08, 0x04>> = gw_enroll(token, "admin.trs.ztlp", spub)

      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, "whoami.trs.ztlp", spub, node_id: nid)
      {:ok, rec} = Store.lookup("whoami.trs.ztlp", :key)
      assert rec.ttl == 0

      assert rec.data == %{
               "algorithm" => "Ed25519",
               "public_key" => hex(spub),
               "node_id" => hex(nid),
               "registered_by" => "gateway-token",
               "enrollment_ref" => Enrollment.enrollment_ref(:binary.copy(<<0x5A>>, 16))
             }

      # max_uses 1: spent.
      assert [{_, 0}] = :ets.lookup(@tokens_table, :binary.copy(<<0x5A>>, 16))
    end
  end

  # ── Store failure and concurrency ──────────────────────────────────

  describe "reservation commit" do
    setup do
      on_exit(fn -> System.delete_env("ZTLP_NS_MAX_RECORDS") end)
      :ok
    end

    test "a failed write is not reported as success and does not spend the use",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      token = create_token(s, bound_name: name, max_uses: 1)
      {spub, _} = Crypto.generate_keypair()

      # Store at capacity: Store.insert returns {:error, :store_full}.
      System.put_env("ZTLP_NS_MAX_RECORDS", "0")
      assert <<0x08, 0x07>> = gw_enroll(token, name, spub)
      assert :not_found = Store.lookup(name, :key)
      assert [{_, 1}] = uses_left(token)

      # Capacity restored: the same install script now reserves the name.
      System.delete_env("ZTLP_NS_MAX_RECORDS")
      assert <<0x08, 0x00, _::binary>> = gw_enroll(token, name, spub)
      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["public_key"] == hex(spub)
      assert [{_, 0}] = uses_left(token)
    end

    test "concurrent ENROLLs with different keys for one name: exactly one wins",
         %{secret: s, pfx: p} do
      name = gw_name(p)

      attempts =
        for _ <- 1..32 do
          {spub, _} = Crypto.generate_keypair()
          {create_token(s, bound_name: name, max_uses: 1), spub}
        end

      replies =
        attempts
        |> Enum.map(fn {token, spub} -> Task.async(fn -> {spub, gw_enroll(token, name, spub)} end) end)
        |> Task.await_many(10_000)

      winners = for {spub, <<0x08, 0x00, _::binary>>} <- replies, do: spub
      assert [winner] = winners
      assert Enum.count(replies, &match?({_, <<0x08, 0x05>>}, &1)) == 31

      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["public_key"] == hex(winner)

      # Only the winner's token was spent.
      spent = for {token, _} <- attempts, uses_left(token) == [{nonce_of(token), 0}], do: token
      assert length(spent) == 1
    end

    test "concurrent ENROLLs with the same key all succeed, one reservation",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, _} = Crypto.generate_keypair()

      replies =
        for(_ <- 1..8, do: create_token(s, bound_name: name, max_uses: 1))
        |> Enum.map(fn token -> Task.async(fn -> gw_enroll(token, name, spub) end) end)
        |> Task.await_many(10_000)

      assert Enum.all?(replies, &match?(<<0x08, 0x00, _::binary>>, &1))
      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.data["public_key"] == hex(spub)
    end
  end

  # ── Follow-on: the gateway's own publishes under closed registration ─

  describe "after the reservation, under closed registration" do
    setup do
      {auth_pub, _} = Crypto.generate_keypair()
      System.put_env("ZTLP_NS_CLOSED_REGISTRATION", "true")
      System.put_env("ZTLP_NS_ZONE_AUTHORITY", "#{@zone}=#{hex(auth_pub)}")

      on_exit(fn ->
        System.delete_env("ZTLP_NS_CLOSED_REGISTRATION")
        System.delete_env("ZTLP_NS_ZONE_AUTHORITY")
      end)

      :ok
    end

    test "the gateway key self-registers its KEY and SVC; TTL stays 0", %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, _} = Crypto.generate_keypair()
      data = %{"public_key" => hex(spub)}

      # Sanity: before the reservation a new name in the governed zone is refused.
      assert {:error, :unauthorized} = RegistrationAuth.authorize(spub, name, :key, data)

      assert <<0x08, 0x00, _::binary>> = gw_enroll(create_token(s, bound_name: name), name, spub)

      assert :ok = RegistrationAuth.authorize(spub, name, :key, data)
      assert :ok = RegistrationAuth.authorize(spub, name, :svc, %{"address" => "1.2.3.4:23095"})
      assert RegistrationAuth.refresh_ttl(name, :key, 86_400) == 0
      refute RegistrationAuth.enrolled_refresh?(spub, name, :key, data)
    end

    test "a different key cannot self-register the reserved name", %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, _} = Crypto.generate_keypair()
      {other, _} = Crypto.generate_keypair()
      assert <<0x08, 0x00, _::binary>> = gw_enroll(create_token(s, bound_name: name), name, spub)

      assert {:error, :unauthorized} =
               RegistrationAuth.authorize(other, name, :key, %{"public_key" => hex(other)})
    end
  end

  # ── KEY refresh vs. the TTL 0 promotion ────────────────────────────

  describe "gateway KEY refresh racing the promotion" do
    setup do
      ZtlpNs.RateLimiter.reset()
      :ok
    end

    # Steps from the review: a heartbeat reads the finite TTL, ENROLL promotes
    # the record to TTL 0, the heartbeat then writes (serial retry) its stale
    # finite TTL. The refresh must take the same per-name lock as ENROLL, so
    # while a promotion holds it the refresh waits and then sees TTL 0.
    test "a heartbeat during an in-flight promotion waits and keeps TTL 0",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, spriv} = Crypto.generate_keypair()
      data = %{"algorithm" => "Ed25519", "public_key" => hex(spub)}

      # The gateway self-registered earlier: same key, finite TTL. Written
      # directly so the heartbeat below is not inside the rate-limit window.
      now = System.system_time(:second)

      assert :ok =
               %Record{name: name, type: :key, data: data, created_at: now, ttl: 86_400,
                       serial: now - 10, signature: nil, signer_public_key: nil}
               |> Record.sign(spriv)
               |> Store.insert()

      heartbeat =
        Enrollment.with_reservation_lock(name, fn ->
          heartbeat = Task.async(fn -> send_key_registration(name, data, spub, spriv) end)

          # Not finished while the promotion holds the lock.
          assert Task.yield(heartbeat, 500) == nil,
                 "KEY refresh must not run while ENROLL holds the per-name lock"

          # The promotion (nested in the same requester's lock).
          assert <<0x08, 0x00, _::binary>> =
                   gw_enroll(create_token(s, bound_name: name), name, spub)

          assert {:ok, %{ttl: 0}} = Store.lookup(name, :key)
          heartbeat
        end)

      assert Task.await(heartbeat, 10_000) == <<0x06>>
      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.ttl == 0, "the refresh downgraded the reservation to a finite TTL"
      assert rec.data["public_key"] == hex(spub)
    end

    # TOCTOU: another key's registration for the vacant name passes the
    # (unlocked) ownership check, then ENROLL reserves the name before the
    # registration takes the lock. The write must re-check ownership under the
    # lock and refuse, never replacing the gateway's TTL 0 reservation.
    test "a registration authorized before ENROLL reserved the name is refused under the lock",
         %{secret: s, pfx: p} do
      name = gw_name(p)
      {spub, _} = Crypto.generate_keypair()
      {other_pub, other_priv} = Crypto.generate_keypair()
      other_data = %{"algorithm" => "Ed25519", "public_key" => hex(other_pub)}

      assert Store.lookup(name, :key) == :not_found
      assert :ok = RegistrationAuth.authorize(other_pub, name, :key, other_data)

      registration =
        Enrollment.with_reservation_lock(name, fn ->
          registration =
            Task.async(fn -> send_key_registration(name, other_data, other_pub, other_priv) end)

          # Passed the outer checks (vacant name, self-signed) and now waits on the lock.
          assert Task.yield(registration, 500) == nil

          assert <<0x08, 0x00, _::binary>> =
                   gw_enroll(create_token(s, bound_name: name), name, spub)

          registration
        end)

      reply = Task.await(registration, 10_000)
      assert reply != <<0x06>>, "the registration replaced the gateway reservation"

      assert reply ==
               ZtlpNs.RegistrationError.encode(
                 ZtlpNs.RegistrationError.from_internal(:unauthorized)
               )

      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.ttl == 0
      assert rec.data["public_key"] == hex(spub)
      assert rec.data["registered_by"] == "gateway-token"
    end

    # A promotion in second t can leave the stored serial ahead of the clock
    # (t+2). The same-key heartbeat in that second must pick a serial above the
    # stored one instead of failing with a storage error.
    test "a heartbeat succeeds when the stored serial is ahead of the clock", %{pfx: p} do
      name = gw_name(p)
      {spub, spriv} = Crypto.generate_keypair()
      data = %{"algorithm" => "Ed25519", "public_key" => hex(spub)}
      now = System.system_time(:second)

      assert :ok =
               %Record{name: name, type: :key, data: data, created_at: now, ttl: 0,
                       serial: now + 5, signature: nil, signer_public_key: nil}
               |> Record.sign(spriv)
               |> Store.insert()

      assert send_key_registration(name, data, spub, spriv) == <<0x06>>
      assert {:ok, rec} = Store.lookup(name, :key)
      assert rec.ttl == 0
      assert rec.serial > now + 5
      assert rec.data["public_key"] == hex(spub)
    end
  end

  defp send_key_registration(name, data, signer_pub, signer_priv) do
    data_bin = ZtlpNs.Cbor.encode(data)
    sig = Crypto.sign(RegistrationAuth.build_canonical(name, :key, data_bin), signer_priv)

    packet =
      <<0x09, byte_size(name)::16, name::binary, 1::8, byte_size(data_bin)::16,
        data_bin::binary, byte_size(sig)::16, sig::binary, byte_size(signer_pub)::16,
        signer_pub::binary>>

    {:ok, sock} = :gen_udp.open(0, [:binary, {:active, false}])
    :ok = :gen_udp.send(sock, {127, 0, 0, 1}, ZtlpNs.Server.port(), packet)
    {:ok, {_ip, _port, reply}} = :gen_udp.recv(sock, 0, 10_000)
    :gen_udp.close(sock)
    reply
  end
end
