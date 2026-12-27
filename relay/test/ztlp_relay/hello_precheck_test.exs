defmodule ZtlpRelay.HelloPrecheckTest do
  @moduledoc """
  ADM-143 — relay-side sender/zone pre-check for fresh HELLO admission.

  Covers:

    * Unit tests of `ZtlpRelay.HelloPrecheck.check/2` decision rules
      (allowlist / blocklist / sender blocklist / require-known-zone /
      default passthrough).
    * Wire-level tests against the live `ZtlpRelay.UdpListener`:
      allowed sender + allowed zone → HELLO forwarded to the gateway;
      disallowed zone → dropped before forwarding + counter incremented;
      blocked sender → dropped before forwarding;
      default (unconfigured) mode → existing relay behavior preserved.

  All tests isolate env vars and restore them on exit.
  """
  use ExUnit.Case, async: false

  alias ZtlpRelay.{GatewayForwarder, HelloPrecheck, HmacSecrets, Stats, UdpListener}

  @zone_a "zone-a.example.ztlp"
  @zone_b "zone-b.example.ztlp"

  # Env vars touched by the ADM-143 pre-check config.
  @adm143_env_keys [
    "ZTLP_RELAY_STRICT_ZONE_PRECHECK",
    "ZTLP_RELAY_ALLOWED_ZONES",
    "ZTLP_RELAY_BLOCKED_ZONES",
    "ZTLP_RELAY_BLOCKED_SENDERS",
    "ZTLP_RELAY_REQUIRE_KNOWN_ZONE"
  ]

  setup do
    Stats.reset()

    saved_adm =
      Map.new(@adm143_env_keys, fn k -> {k, System.get_env(k)} end)

    zone_a_slug = HmacSecrets.slugify_zone(@zone_a)
    zone_b_slug = HmacSecrets.slugify_zone(@zone_b)
    env_a = "ZTLP_HMAC_SECRET_#{zone_a_slug}"
    env_b = "ZTLP_HMAC_SECRET_#{zone_b_slug}"

    saved_hmac = %{
      mode: System.get_env("ZTLP_RELAY_HMAC_MODE"),
      secret_a: System.get_env(env_a),
      secret_b: System.get_env(env_b),
      legacy: System.get_env("ZTLP_RELAY_REGISTRATION_SECRET")
    }

    on_exit(fn ->
      for {name, val} <- saved_adm do
        case val do
          nil -> System.delete_env(name)
          v -> System.put_env(name, v)
        end
      end

      for {name, val} <- [
            {"ZTLP_RELAY_HMAC_MODE", saved_hmac.mode},
            {env_a, saved_hmac.secret_a},
            {env_b, saved_hmac.secret_b},
            {"ZTLP_RELAY_REGISTRATION_SECRET", saved_hmac.legacy}
          ] do
        case val do
          nil -> System.delete_env(name)
          v -> System.put_env(name, v)
        end
      end
    end)

    # prod mode + distinct per-zone secrets; no legacy fallback.
    System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
    System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

    secret_a = :crypto.strong_rand_bytes(32)
    secret_b = :crypto.strong_rand_bytes(32)

    System.put_env("ZTLP_HMAC_SECRET_#{zone_a_slug}", Base.encode16(secret_a))
    System.put_env("ZTLP_HMAC_SECRET_#{zone_b_slug}", Base.encode16(secret_b))

    # Strict mode OFF by default for every test unless the test turns it on.
    System.delete_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK")
    System.delete_env("ZTLP_RELAY_ALLOWED_ZONES")
    System.delete_env("ZTLP_RELAY_BLOCKED_ZONES")
    System.delete_env("ZTLP_RELAY_BLOCKED_SENDERS")
    System.delete_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE")

    ensure_forwarder()
    GatewayForwarder.clear_all()

    for tab <- [:ztlp_forwarded_quic_tuples] do
      if :ets.info(tab, :name) != :undefined, do: :ets.delete_all_objects(tab)
    end

    %{secret_a: secret_a, secret_b: secret_b}
  end

  defp ensure_forwarder do
    case GenServer.whereis(GatewayForwarder) do
      nil -> {:ok, _pid} = GatewayForwarder.start_link()
      _pid -> :ok
    end
  end

  # ─────────────────────────────────────────────────────────────────────
  # Wire-frame builders (mirror the documented V2 layouts exactly).
  # ─────────────────────────────────────────────────────────────────────

  defp pad16(svc) do
    truncated = binary_part(svc, 0, min(byte_size(svc), 16))
    truncated <> String.duplicate(<<0>>, 16 - byte_size(truncated))
  end

  defp sign_gateway_register_v2(zone_id, node_id, service_raw, ttl, ts, secret) do
    zone_len = byte_size(zone_id)

    signed =
      <<0x0E, zone_len::8, zone_id::binary, node_id::binary, service_raw::binary, ttl::32,
        ts::64>>

    :crypto.mac(:hmac, :sha256, secret, signed)
  end

  defp build_gateway_register_v2(zone_id, node_id, service_raw, ttl, ts, hmac) do
    zone_len = byte_size(zone_id)

    <<0x5A, 0x37, 0x0E, zone_len::8, zone_id::binary, node_id::binary, service_raw::binary,
      ttl::32, ts::64, hmac::binary>>
  end

  # ─────────────────────────────────────────────────────────────────────
  # Fixture helpers.
  # ─────────────────────────────────────────────────────────────────────

  defp register_zone_gateway(zone, secret) do
    {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(sock)
    addr = {127, 0, 0, 1}

    node_id = :crypto.strong_rand_bytes(16)
    service_raw = pad16("gw-#{zone}")
    ttl = 60
    ts = System.system_time(:second)
    hmac = sign_gateway_register_v2(zone, node_id, service_raw, ttl, ts, secret)
    packet = build_gateway_register_v2(zone, node_id, service_raw, ttl, ts, hmac)

    :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet)

    wait_for_registration({addr, port}, node_id)

    %{sock: sock, addr: addr, port: port, node_id: node_id}
  end

  defp wait_for_registration(addr, node_id, timeout_ms \\ 2000) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_for_registration(addr, node_id, deadline)
  end

  defp do_wait_for_registration(addr, node_id, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      :timeout
    else
      gateways = GatewayForwarder.dynamic_gateways()

      if Enum.any?(gateways, fn gw -> gw.address == addr and gw.node_id == node_id end) do
        :ok
      else
        Process.sleep(10)
        do_wait_for_registration(addr, node_id, deadline)
      end
    end
  end

  # Install a zone-scoped client_map route + zone claim for `sender`
  # pointing at the zone-A gateway, bypassing the wire (the claim is
  # normally installed by do_install_client_route/5).
  defp plant_zone_claim(sender, zone) do
    ensure_quic_tuple_table()

    :ets.insert(
      :ztlp_forwarded_quic_tuples,
      {{:client_zone, sender}, {zone, System.monotonic_time(:millisecond)}}
    )

    :ok
  end

  defp ensure_quic_tuple_table do
    if :ets.info(:ztlp_forwarded_quic_tuples, :name) == :undefined do
      :ets.new(:ztlp_forwarded_quic_tuples, [
        :named_table,
        :public,
        :set,
        read_concurrency: true,
        write_concurrency: true
      ])
    end

    :ok
  end

  # Build a fresh (no existing session) HELLO packet.
  defp fresh_hello do
    session_id = :crypto.strong_rand_bytes(12)

    ZtlpRelay.Packet.build_handshake(:hello, session_id, dst_svc_id: <<0::128>>)
    |> ZtlpRelay.Packet.serialize()
  end

  # ─────────────────────────────────────────────────────────────────────
  # Unit tests: HelloPrecheck.check/2 decision rules.
  # ─────────────────────────────────────────────────────────────────────

  describe "HelloPrecheck.check/2 unit rules" do
    test "default (strict off) always allows, even with lists configured" do
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      System.put_env("ZTLP_RELAY_BLOCKED_ZONES", @zone_b)
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "192.0.2.10")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      # Strict mode NOT set → passthrough.
      assert HelloPrecheck.check(@zone_b, {{192, 0, 2, 10}, 1234}) == :allow
      assert HelloPrecheck.check(nil, {{198, 51, 100, 1}, 4321}) == :allow
    end

    test "strict on + allowlist: zone in allowlist is allowed" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", "#{@zone_a},#{@zone_b}")

      assert HelloPrecheck.check(@zone_a, {{127, 0, 0, 1}, 5000}) == :allow
      assert HelloPrecheck.check(@zone_b, {{127, 0, 0, 1}, 5001}) == :allow
    end

    test "strict on + allowlist: zone NOT in allowlist is denied :zone_not_allowed" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)

      assert {:deny, :zone_not_allowed} =
               HelloPrecheck.check(@zone_b, {{127, 0, 0, 1}, 5000})
    end

    test "strict on + blocklist: blocked zone is denied :zone_blocked" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_BLOCKED_ZONES", @zone_b)

      assert {:deny, :zone_blocked} =
               HelloPrecheck.check(@zone_b, {{127, 0, 0, 1}, 5000})

      # A different zone is not blocked.
      assert HelloPrecheck.check(@zone_a, {{127, 0, 0, 1}, 5001}) == :allow
    end

    test "strict on + blocklist wins over allowlist" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", "#{@zone_a},#{@zone_b}")
      System.put_env("ZTLP_RELAY_BLOCKED_ZONES", @zone_b)

      assert {:deny, :zone_blocked} =
               HelloPrecheck.check(@zone_b, {{127, 0, 0, 1}, 5000})
    end

    test "strict on + sender blocklist: blocked IP denied :sender_blocked regardless of zone" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      # Even though zone_a is allowed, the sender IP is blocked.
      assert {:deny, :sender_blocked} =
               HelloPrecheck.check(@zone_a, {{127, 0, 0, 1}, 5000})
    end

    test "strict on + require_known_zone: nil zone claim denied :no_zone_claim" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      assert {:deny, :no_zone_claim} = HelloPrecheck.check(nil, {{127, 0, 0, 1}, 5000})
      # A real zone claim is fine.
      assert HelloPrecheck.check(@zone_a, {{127, 0, 0, 1}, 5001}) == :allow
    end

    test "strict on + allowlist configured + nil claim + require_known_zone off → allowed (backward-compat)" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      # require_known_zone NOT set (defaults false)

      assert HelloPrecheck.check(nil, {{127, 0, 0, 1}, 5000}) == :allow
    end

    test "strict on + require_known_zone + nil claim but allowlist contains zone → still denied (no claim to match)" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      # nil claim cannot be in the allowlist → denied.
      assert {:deny, :zone_not_allowed} = HelloPrecheck.check(nil, {{127, 0, 0, 1}, 5000})
    end
  end

  describe "HelloPrecheck.check_and_log/2 counter" do
    test "deny increments hello_precheck_rejected_total" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_BLOCKED_ZONES", @zone_b)

      assert Stats.get_stats().hello_precheck_rejected_total == 0

      assert {:deny, :zone_blocked} =
               HelloPrecheck.check_and_log(@zone_b, {{127, 0, 0, 1}, 5000})

      assert Stats.get_stats().hello_precheck_rejected_total == 1
    end

    test "allow does not increment the counter" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)

      assert HelloPrecheck.check_and_log(@zone_a, {{127, 0, 0, 1}, 5000}) == :allow
      assert Stats.get_stats().hello_precheck_rejected_total == 0
    end
  end

  # ─────────────────────────────────────────────────────────────────────
  # Wire-level tests against the live UdpListener.
  # ─────────────────────────────────────────────────────────────────────

  describe "wire: allowed sender + allowed zone → HELLO forwarded" do
    test "zone-A client with zone-A claim and zone-A in allowlist is forwarded to gateway", %{
      secret_a: secret_a
    } do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # Plant the zone claim (normally installed by CLIENT_ROUTE admission).
      plant_zone_claim(sender, @zone_a)

      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The gateway socket must receive the forwarded HELLO.
      assert {:ok, {_relay_ip, _relay_port, received}} =
               :gen_udp.recv(gw_a.sock, 0, 2_000),
             "allowed-zone HELLO must be forwarded to the gateway"

      assert received == hello

      assert Stats.get_stats().hello_precheck_rejected_total == 0

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
    end
  end

  describe "wire: disallowed zone → dropped before forwarding + counter" do
    test "zone-B client with zone-B claim but zone-B NOT in allowlist is dropped", %{
      secret_b: secret_b
    } do
      gw_b = register_zone_gateway(@zone_b, secret_b)

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a) # only zone-a allowed

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # Plant the zone-B claim.
      plant_zone_claim(sender, @zone_b)

      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The gateway socket must receive NOTHING — the HELLO was dropped
      # before forwarding.
      assert {:error, :timeout} = :gen_udp.recv(gw_b.sock, 0, 300),
             "disallowed-zone HELLO must NOT reach the gateway"

      # The rejection was counted.
      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      :gen_udp.close(client)
      :gen_udp.close(gw_b.sock)
    end
  end

  describe "wire: revoked/blocked sender → dropped before forwarding" do
    test "sender IP in blocklist is dropped even with allowed zone", %{secret_a: secret_a} do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      plant_zone_claim(sender, @zone_a)

      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      assert {:error, :timeout} = :gen_udp.recv(gw_a.sock, 0, 300),
             "blocked-sender HELLO must NOT reach the gateway"

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
    end
  end

  describe "wire: default (unconfigured) mode preserves existing behavior" do
    test "strict mode off: HELLO forwarded to gateway even with allowlist/blocklist set", %{
      secret_a: secret_a
    } do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      # Configure lists but leave strict mode OFF.
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_b) # zone-a NOT in allowlist
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      plant_zone_claim(sender, @zone_a)

      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # Strict mode off → passthrough → HELLO forwarded despite the lists.
      assert {:ok, {_relay_ip, _relay_port, received}} =
               :gen_udp.recv(gw_a.sock, 0, 2_000),
             "default mode must preserve forwarding even when lists are configured"

      assert received == hello
      assert Stats.get_stats().hello_precheck_rejected_total == 0

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
    end

    test "strict mode off: unscoped HELLO (no zone claim) still forwarded", %{secret_a: secret_a} do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      # No zone claim planted, no strict mode.
      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      assert {:ok, {_relay_ip, _relay_port, received}} =
               :gen_udp.recv(gw_a.sock, 0, 2_000),
             "default mode must forward unscoped HELLO"

      assert received == hello
      assert Stats.get_stats().hello_precheck_rejected_total == 0

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
    end
  end
end