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
    * PR #225 review-fix coverage (Greptile #1/#2, CodeRabbit #3/#4):
      the pre-check gate runs BEFORE the fast-forward paths (peer-table
      forward, QUIC client_map bypass installed by a real CLIENT_ROUTE)
      and BEFORE the transit role's session creation; zone claims expire
      with the client_route TTL sweeper and expired claims no longer
      satisfy `require_known_zone`.

  All tests isolate env vars and restore them on exit.
  """
  use ExUnit.Case, async: false

  alias ZtlpRelay.{
    AdmissionToken,
    GatewayForwarder,
    HelloPrecheck,
    HmacSecrets,
    Packet,
    Session,
    SessionRegistry,
    Stats,
    UdpListener
  }

  @zone_a "a.ex.ztlp"
  @zone_b "b.ex.ztlp"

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

    # Expose the setup secrets to the r34 describe blocks below, whose
    # tests are defined after the helper functions and cannot take the
    # %{secret_a: ...} context argument inline.
    Process.put(:adm143_secret_a, secret_a)
    Process.put(:adm143_secret_b, secret_b)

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
  # normally installed by do_install_client_route/6).
  defp plant_zone_claim(sender, zone) do
    ensure_quic_tuple_table()

    :ets.insert(
      :ztlp_forwarded_quic_tuples,
      {{:client_zone, sender}, {zone, System.monotonic_time(:millisecond)}}
    )

    :ok
  end

  # ─────────────────────────────────────────────────────────────────────
  # CLIENT_ROUTE_V2 wire builders (CodeRabbit re-review #1/#2 coverage).
  # ─────────────────────────────────────────────────────────────────────

  defp sign_client_route_v2(zone_id, node_id, service_name, ts, secret) do
    zone_len = byte_size(zone_id)
    svc_len = byte_size(service_name)

    signed =
      <<0x0F, zone_len::8, zone_id::binary, node_id::binary, svc_len::8, service_name::binary,
        ts::64-signed>>

    :crypto.mac(:hmac, :sha256, secret, signed)
  end

  defp build_client_route_v2(zone_id, node_id, service_name, ts, hmac) do
    zone_len = byte_size(zone_id)
    svc_len = byte_size(service_name)

    <<0x5A, 0x37, 0x0F, zone_len::8, zone_id::binary, node_id::binary, svc_len::8,
      service_name::binary, ts::64-signed, hmac::binary>>
  end

  # Send a real CLIENT_ROUTE_V2 frame from a fresh UDP socket and return
  # {sender, node_id, sock}. `secret` nil → unsigned frame (garbage HMAC),
  # which only dev/staging modes accept.
  defp send_client_route_v2(zone_id, service_name, secret) do
    node_id = :crypto.strong_rand_bytes(16)
    ts = System.system_time(:second)

    hmac =
      case secret do
        nil -> :crypto.strong_rand_bytes(32)
        s -> sign_client_route_v2(zone_id, node_id, service_name, ts, s)
      end

    packet = build_client_route_v2(zone_id, node_id, service_name, ts, hmac)

    {:ok, sock} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
    {:ok, client_port} = :inet.port(sock)
    sender = {{127, 0, 0, 1}, client_port}
    :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet)
    Process.sleep(60)
    {sender, node_id, sock}
  end

  # Install a zone-scoped client_map route for `sender` pointing at the
  # given gateway address, WITH the accompanying zone claim — exactly the
  # ETS state a real accepted CLIENT_ROUTE leaves behind. This is the
  # state the QUIC fast-path bypass fires on, so tests that need to
  # exercise the bypass (PR #225 Greptile #1 / CodeRabbit #4) must use
  # this rather than plant_zone_claim/2, which installs no client_map.
  defp plant_client_route(sender, zone, gw_addr) do
    ensure_quic_tuple_table()

    inserted_at = System.monotonic_time(:millisecond)

    :ets.insert(
      :ztlp_forwarded_quic_tuples,
      {{:client_map, sender}, {gw_addr, inserted_at}}
    )

    :ets.insert(
      :ztlp_forwarded_quic_tuples,
      {{:client_zone, sender}, {zone, inserted_at}}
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

  # ─────────────────────────────────────────────────────────────────────
  # PR #225 review fixes.
  #
  # Greptile #1 / CodeRabbit #4: the pre-check must run BEFORE the
  # fast-forward paths (the peer-table forward and the QUIC client_map
  # bypass installed by an accepted CLIENT_ROUTE) and BEFORE the transit
  # role's session creation — not only in the non-transit slow path.
  #
  # Greptile #2 / CodeRabbit #3: zone claims must expire with the
  # client_route TTL sweeper (the sweep pattern used the literal "$2"
  # instead of the match variable :"$2"), and an expired claim must not
  # satisfy `require_known_zone` on a later HELLO.
  # ─────────────────────────────────────────────────────────────────────

  describe "review fix: routed HELLO cannot bypass the pre-check (Greptile #1 / CodeRabbit #4)" do
    test "accepted CLIENT_ROUTE (client_map installed) + blocked sender: fresh HELLO dropped before fast-forward",
         %{secret_a: secret_a} do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # Install the FULL route state an accepted CLIENT_ROUTE leaves behind:
      # client_map (what the QUIC fast path fires on) + zone claim.
      # plant_zone_claim/2 alone installs no client_map and misses this path.
      plant_client_route(sender, @zone_a, {gw_a.addr, gw_a.port})

      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The QUIC fast path would normally forward this straight to the
      # gateway. The top-of-handle_info gate must drop it instead.
      assert {:error, :timeout} = :gen_udp.recv(gw_a.sock, 0, 300),
             "blocked-sender HELLO with an installed client_map must NOT be fast-forwarded"

      # The rejection is counted — the counter the reviewer noted stayed
      # unchanged on the bypass path.
      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
    end

    test "accepted CLIENT_ROUTE + allowed zone: fresh HELLO still forwarded through the fast path",
         %{secret_a: secret_a} do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      plant_client_route(sender, @zone_a, {gw_a.addr, gw_a.port})

      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # Allowed sender + allowed zone: the gate passes and the normal
      # (gateway-forwarded) path completes.
      assert {:ok, {_relay_ip, _relay_port, received}} =
               :gen_udp.recv(gw_a.sock, 0, 2_000),
             "allowed routed sender's HELLO must still be forwarded"

      assert received == hello
      assert Stats.get_stats().hello_precheck_rejected_total == 0

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
    end

    test "real wire CLIENT_ROUTE admission installs the bypass state; blocked sender HELLO then dropped" do
      # Register a gateway under a PLAIN service name (V1-style) so a V1
      # CLIENT_ROUTE's service-name lookup resolves to it. The route is
      # signed with the legacy secret (dev/staging fallback is not used —
      # we sign with an explicit key under a known zone).
      {:ok, gw_sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, gw_port} = :inet.port(gw_sock)
      gw_addr = {127, 0, 0, 1}
      gw_node_id = :crypto.strong_rand_bytes(16)
      service_name = "adm143-route-test"

      ZtlpRelay.GatewayForwarder.register_dynamic_gateway(
        {gw_addr, gw_port},
        gw_node_id,
        service_name,
        60
      )

      Process.sleep(50)

      {:ok, route_client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, route_port} = :inet.port(route_client)
      sender = {{127, 0, 0, 1}, route_port}

      # Sign a REAL V1 CLIENT_ROUTE with a dedicated test secret under the
      # "adm143-route-test" service zone so do_install_client_route/6
      # accepts it and installs client_map + client_zone like production.
      route_secret = :crypto.strong_rand_bytes(32)
      zone_slug = HmacSecrets.slugify_zone(service_name)
      env_key = "ZTLP_HMAC_SECRET_#{zone_slug}"
      prev_route_secret = System.get_env(env_key)
      System.put_env(env_key, Base.encode16(route_secret))

      ts = System.system_time(:second)

      # V1 CLIENT_ROUTE wire layout (after 0x5A 0x37 0x0B):
      #   [16 node_id][1 svc_len][svc_len service_name][8 ts][32 hmac]
      signed =
        <<0x0B, gw_node_id::binary, byte_size(service_name)::8, service_name::binary,
          ts::64-signed>>

      hmac = :crypto.mac(:hmac, :sha256, route_secret, signed)

      frame =
        <<0x5A, 0x37, 0x0B, gw_node_id::binary, byte_size(service_name)::8,
          service_name::binary, ts::64-signed, hmac::binary>>

      :gen_udp.send(route_client, {127, 0, 0, 1}, UdpListener.get_port(), frame)

      # Wait for the route to be installed (the handler runs synchronously
      # in the listener process, but poll to be scheduler-safe).
      assert wait_for_route_installed(sender, 2_000) == :ok,
             "real CLIENT_ROUTE must install the client_map + zone claim"

      # Sanity: the bypass state exists — this is the ETS state the
      # QUIC fast path forwards on.
      assert [{{:client_map, ^sender}, {{^gw_addr, ^gw_port}, _}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender})

      # Now block the sender and send a fresh HELLO from the SAME
      # (routed) sender. Before the fix this HELLO was fast-forwarded
      # straight to the gateway without ever reaching the pre-check.
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      hello = fresh_hello()
      :gen_udp.send(route_client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      assert {:error, :timeout} = :gen_udp.recv(gw_sock, 0, 300),
             "routed blocked sender's HELLO must NOT be fast-forwarded"

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      # Restore env + close sockets.
      if prev_route_secret,
        do: System.put_env(env_key, prev_route_secret),
        else: System.delete_env(env_key)

      :gen_udp.close(route_client)
      :gen_udp.close(gw_sock)
    end
  end

  describe "review fix: transit role cannot bypass strict admission (CodeRabbit #4)" do
    setup do
      prev_role = System.get_env("ZTLP_RELAY_ROLE")
      prev_rat = System.get_env("ZTLP_RELAY_RAT_SECRET")

      on_exit(fn ->
        for {k, v} <- [{"ZTLP_RELAY_ROLE", prev_role}, {"ZTLP_RELAY_RAT_SECRET", prev_rat}] do
          if v, do: System.put_env(k, v), else: System.delete_env(k)
        end
      end)

      :ok
    end

    test "strict on + blocked sender: transit HELLO with valid RAT is dropped, no session created" do
      System.put_env("ZTLP_RELAY_ROLE", "transit")

      rat_secret = :crypto.strong_rand_bytes(32)
      System.put_env("ZTLP_RELAY_RAT_SECRET", Base.encode16(rat_secret, case: :lower))

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      session_id = :crypto.strong_rand_bytes(12)
      node_id = :crypto.strong_rand_bytes(16)

      # A perfectly valid RAT — the point is that RAT validation alone
      # does NOT enforce the sender blocklist.
      rat =
        AdmissionToken.issue(node_id, session_id,
          secret_key: rat_secret,
          issuer_id: :crypto.strong_rand_bytes(16)
        )

      {ext_len, ext_payload} = build_ext_payload(rat)

      hello =
        Packet.build_handshake(:hello, session_id,
          src_node_id: node_id,
          ext_len: ext_len,
          payload: ext_payload
        )
        |> Packet.serialize()

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)
      Process.sleep(150)

      # The pre-check must have rejected BEFORE Transit.accept_packet?
      # could create the half-open session.
      refute SessionRegistry.session_exists?(session_id),
             "transit must NOT create a session for a pre-check-denied HELLO"

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      :gen_udp.close(client)
    end

    test "strict on + allowed sender: transit HELLO with valid RAT still establishes session" do
      System.put_env("ZTLP_RELAY_ROLE", "transit")

      rat_secret = :crypto.strong_rand_bytes(32)
      System.put_env("ZTLP_RELAY_RAT_SECRET", Base.encode16(rat_secret, case: :lower))

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)

      session_id = :crypto.strong_rand_bytes(12)
      node_id = :crypto.strong_rand_bytes(16)

      rat =
        AdmissionToken.issue(node_id, session_id,
          secret_key: rat_secret,
          issuer_id: :crypto.strong_rand_bytes(16)
        )

      {ext_len, ext_payload} = build_ext_payload(rat)

      hello =
        Packet.build_handshake(:hello, session_id,
          src_node_id: node_id,
          ext_len: ext_len,
          payload: ext_payload
        )
        |> Packet.serialize()

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # Poll for the transit session to be established (RAT valid,
      # pre-check passes, role=transit → Transit.accept_packet? path).
      assert wait_for_session(session_id, 2_000) == :ok,
             "allowed transit HELLO with valid RAT must still establish a session"

      assert Stats.get_stats().hello_precheck_rejected_total == 0

      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(client)
    end
  end

  describe "review fix: zone claims expire (Greptile #2 / CodeRabbit #3)" do
    test "sweeper deletes stale client_zone entries (match-variable pattern)" do
      ensure_quic_tuple_table()
      :ets.delete_all_objects(:ztlp_forwarded_quic_tuples)

      stale_sender = {{127, 0, 0, 1}, 61_001}
      fresh_sender = {{127, 0, 0, 1}, 61_002}
      stale_key = {:client_zone, stale_sender}
      fresh_key = {:client_zone, fresh_sender}

      old = System.monotonic_time(:millisecond) - 10 * 60 * 1_000
      fresh = System.monotonic_time(:millisecond)

      :ets.insert(:ztlp_forwarded_quic_tuples, {stale_key, {@zone_a, old}})
      :ets.insert(:ztlp_forwarded_quic_tuples, {fresh_key, {@zone_a, fresh}})

      send(UdpListener, :sweep_client_routes)

      assert wait_for_table_empty(stale_key, 2_000) == :gone,
             "stale client_zone claim must be swept (sweep pattern must use :\"$2\", not \"$2\")"

      assert [{^fresh_key, {@zone_a, ^fresh}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, fresh_key),
             "fresh client_zone claim must survive the sweep"
    end

    test "expired zone claim does not satisfy require_known_zone on a later HELLO", %{
      secret_a: secret_a
    } do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # Plant an EXPIRED claim: inserted 10 minutes ago, far beyond the
      # 5-minute client_route TTL. hello_precheck_zone/1 must treat it as
      # no claim at all.
      stale = System.monotonic_time(:millisecond) - 10 * 60 * 1_000

      :ets.insert(:ztlp_forwarded_quic_tuples, {{:client_zone, sender}, {@zone_a, stale}})

      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The expired claim yields a nil zone → :no_zone_claim denial.
      # Before the fix, hello_precheck_zone/1 returned the stale zone and
      # the HELLO was forwarded.
      assert {:error, :timeout} = :gen_udp.recv(gw_a.sock, 0, 300),
             "HELLO with an expired zone claim must NOT satisfy require_known_zone"

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
    end

    test "fresh zone claim still satisfies require_known_zone (resolved through the listener)", %{
      secret_a: secret_a
    } do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      # Exercise the FULL listener resolution path instead of calling
      # HelloPrecheck.check/2 with @zone_a directly (CodeRabbit re-review
      # #3): a real authenticated CLIENT_ROUTE_V2 installs the
      # {:client_zone, sender} claim via do_install_client_route/6, then a
      # fresh HELLO from the same sender must be resolved through
      # hello_precheck_zone/1 and forwarded to the gateway.
      service_name = "gw-#{@zone_a}"
      {route_sender, _node_id, route_sock} =
        send_client_route_v2(@zone_a, service_name, secret_a)

      # The authenticated route installed the zone claim.
      assert [{_, {@zone_a, _ts}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, route_sender})

      hello = fresh_hello()
      :gen_udp.send(route_sock, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The gateway receives the forwarded HELLO: the fresh claim resolved
      # through the listener satisfied require_known_zone.
      assert {:ok, {_relay_ip, _relay_port, received}} =
               :gen_udp.recv(gw_a.sock, 0, 2_000),
             "fresh authenticated zone claim must satisfy require_known_zone"

      assert received == hello
      assert Stats.get_stats().hello_precheck_rejected_total == 0

      :gen_udp.close(route_sock)
      :gen_udp.close(gw_a.sock)
    end
  end

  # ─────────────────────────────────────────────────────────────────────
  # CodeRabbit re-review #1: unauthenticated CLIENT_ROUTE_V2 zones must
  # NOT satisfy the HELLO allowlist or require_known_zone in dev/staging.
  # ─────────────────────────────────────────────────────────────────────

  describe "unauthenticated V2 route cannot plant a HELLO zone claim (CodeRabbit #1)" do
    test "dev mode: unsigned V2 route + fresh HELLO is denied under strict + require_known_zone",
         %{secret_a: secret_a} do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      # Register a gateway for the unconfigured zone so the route can resolve.
      # The zone has NO secret, so the V2 route is :unverified_dev.
      unconfigured_zone = "unconfigured-zone.example.ztlp"
      unconfigured_gw = register_zone_gateway(unconfigured_zone, :crypto.strong_rand_bytes(32))

      # Unsigned V2 route for the unconfigured zone → dev mode admits it as
      # :unverified_dev, but it must NOT store a zone claim.
      service_name = "gw-#{unconfigured_zone}"
      {route_sender, _node_id, route_sock} =
        send_client_route_v2(unconfigured_zone, service_name, nil)

      # The route was admitted (client_map installed) but NO zone claim was
      # stored — the unauthenticated zone_id never reached the claim store.
      assert [{_, {_gw_addr, _ts}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, route_sender})

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, route_sender}) == [],
             "unauthenticated V2 route must NOT store a HELLO zone claim"

      # Fresh HELLO from the same sender: no authenticated zone claim →
      # denied under require_known_zone even though the route is installed.
      hello = fresh_hello()
      :gen_udp.send(route_sock, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The route maps to unconfigured_gw (the gateway for the unconfigured zone),
      # so check THAT socket — not gw_a. A regression that forwards the denied HELLO
      # to the mapped gateway would pass a gw_a.sock assertion.
      assert {:error, :timeout} = :gen_udp.recv(unconfigured_gw.sock, 0, 300),
             "HELLO after an unauthenticated V2 route must be denied (no zone claim)"

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      :gen_udp.close(route_sock)
      :gen_udp.close(unconfigured_gw.sock)
      :gen_udp.close(gw_a.sock)
    end

    test "staging mode: unsigned V2 route + fresh HELLO is denied under strict + require_known_zone",
         %{secret_a: secret_a} do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_HMAC_MODE", "staging")
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      # Register a gateway for the unconfigured zone so the route resolves.
      unconfigured_zone = "unconfigured-zone.example.ztlp"
      unconfigured_gw = register_zone_gateway(unconfigured_zone, :crypto.strong_rand_bytes(32))

      # Unsigned V2 route for an UNCONFIGURED zone → :unverified_staging.
      service_name = "gw-#{unconfigured_zone}"
      {route_sender, _node_id, route_sock} =
        send_client_route_v2(unconfigured_zone, service_name, nil)

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, route_sender}) == [],
             "unauthenticated V2 route must NOT store a HELLO zone claim (staging)"

      hello = fresh_hello()
      :gen_udp.send(route_sock, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The route maps to unconfigured_gw (the gateway for the unconfigured zone),
      # so check THAT socket — not gw_a.
      assert {:error, :timeout} = :gen_udp.recv(unconfigured_gw.sock, 0, 300),
             "HELLO after an unauthenticated V2 route must be denied (staging)"

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      :gen_udp.close(route_sock)
      :gen_udp.close(unconfigured_gw.sock)
      :gen_udp.close(gw_a.sock)
    end

    test "authenticated V2 route still admits the HELLO (control case)", %{
      secret_a: secret_a
    } do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      # Signed V2 route with the real zone-A secret → authenticated claim
      # (class :primary, since secret_a is configured for zone_a).
      service_name = "gw-#{@zone_a}"
      {route_sender, _node_id, route_sock} =
        send_client_route_v2(@zone_a, service_name, secret_a)

      assert [{_, {@zone_a, _ts}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, route_sender})

      hello = fresh_hello()
      :gen_udp.send(route_sock, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      assert {:ok, {_relay_ip, _relay_port, received}} =
               :gen_udp.recv(gw_a.sock, 0, 2_000),
             "authenticated V2 route must still admit the HELLO"

      assert received == hello
      assert Stats.get_stats().hello_precheck_rejected_total == 0

      :gen_udp.close(route_sock)
      :gen_udp.close(gw_a.sock)
    end

    # Greptile PR #225: the V2 zone-keyed pick's service/NodeID FALLBACK
    # must pre-check on `lookup_zone` (the wire zone_id), NOT `claim_zone`.
    # An unverified V2 frame has nil `claim_zone`, so passing it to the
    # fallback let `ZonePrecheck.check(nil, _)` allow the route — and a
    # NodeID pin onto another tenant's `gw:<zone_b>` registration would
    # reinstall the cross-tenant routing leak ADM-143 closes. The route
    # must be DENIED and the denial counted, even though the frame is
    # unverified (dev/staging) and carries no HELLO claim.
    test "dev mode: unsigned V2 route whose NodeID fallback hits a zone-B gateway is denied (Greptile #1)",
         %{secret_b: secret_b} do
      # ONLY a zone-B gateway exists, registered under gw:<zone_b>. The
      # unverified V2 frame carries an UNCONFIGURED wire zone (so dev mode
      # admits it as :unverified_dev with lookup_zone = that zone) but pins
      # the zone-B gateway's NodeID. The authoritative gw:<unconfigured>
      # lookup misses and the NodeID fallback resolves onto the zone-B
      # registration — the pre-check must then evaluate the wire zone
      # (lookup_zone) against gw:<zone_b> and DENY.
      gw_b = register_zone_gateway(@zone_b, secret_b)

      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # A zone with NO configured per-zone secret: dev mode returns
      # :unverified_dev (lookup_zone = this zone, claim_zone = nil). The
      # garbage HMAC never reaches the fallback because verify/3 returns
      # :no_secret (not :bad_hmac) for an unconfigured zone.
      unconfigured_zone = "unconfigured-zone.example.ztlp"

      ts = System.system_time(:second)
      packet =
        build_client_route_v2(
          unconfigured_zone,
          gw_b.node_id,
          "ssh",
          ts,
          :crypto.strong_rand_bytes(32)
        )

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet)
      Process.sleep(80)

      # The fallback pre-check must evaluate the wire zone (lookup_zone)
      # against the selected gw:<zone_b> registration and DENY — no route
      # planted, no HELLO claim stored.
      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "unverified V2 route must NOT fall back onto a cross-zone gateway"

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, sender}) == [],
             "denied route must NOT store a HELLO zone claim"

      assert Stats.get_stats().zone_precheck_denials >= 1,
             "cross-zone fallback denial must be counted"

      :gen_udp.close(client)
      :gen_udp.close(gw_b.sock)
    end
  end

  describe "unscoped replacement clears the zone claim (CodeRabbit #2)" do
    test "scoped→unscoped V1 replacement: fresh HELLO rejected with :no_zone_claim", %{
      secret_a: secret_a
    } do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # Step 1: authenticated V1 route (signed with zone-A's key) installs
      # the zone claim.
      route_secret = :crypto.strong_rand_bytes(32)
      zone_slug = HmacSecrets.slugify_zone(@zone_a)
      env_key = "ZTLP_HMAC_SECRET_#{zone_slug}"
      prev_secret = System.get_env(env_key)
      System.put_env(env_key, Base.encode16(route_secret))

      service_name = "gw-#{@zone_a}"
      ts = System.system_time(:second)

      signed =
        <<0x0B, gw_a.node_id::binary, byte_size(service_name)::8, service_name::binary,
          ts::64-signed>>

      hmac = :crypto.mac(:hmac, :sha256, route_secret, signed)

      v1_frame =
        <<0x5A, 0x37, 0x0B, gw_a.node_id::binary, byte_size(service_name)::8,
          service_name::binary, ts::64-signed, hmac::binary>>

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), v1_frame)

      assert wait_for_route_installed(sender, 2_000) == :ok

      assert [{_, {@zone_a, _ts}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, sender})

      # Step 2: unscoped replacement. The QUIC fast-path bypass intercepts
      # frames from senders with an installed {:client_map, sender} entry,
      # so delete the client_map first (simulating the route having expired
      # or been swept while the zone claim lingered — the exact scenario
      # CodeRabbit re-review #2 describes). The replacement then reaches
      # handle_client_route and do_install_client_route/6.
      :ets.delete(:ztlp_forwarded_quic_tuples, {:client_map, sender})

      plain_service = "adm143-unscoped-replace"

      {:ok, plain_gw} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, plain_port} = :inet.port(plain_gw)

      GatewayForwarder.register_dynamic_gateway(
        {{127, 0, 0, 1}, plain_port},
        :crypto.strong_rand_bytes(16),
        plain_service,
        60
      )

      Process.sleep(50)

      ts2 = System.system_time(:second)
      plain_node_id = :crypto.strong_rand_bytes(16)

      # Unsigned V1 replacement (dev mode admits it; nil claim).
      v1_replacement =
        <<0x5A, 0x37, 0x0B, plain_node_id::binary, byte_size(plain_service)::8,
          plain_service::binary, ts2::64-signed, 0::256>>

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), v1_replacement)
      Process.sleep(150)

      # The earlier zone claim must be GONE — the unscoped replacement
      # cleared it (CodeRabbit re-review #2).
      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, sender}) == [],
             "unscoped replacement must delete the earlier zone claim"

      # Step 3: fresh HELLO from the same sender → no zone claim →
      # denied with :no_zone_claim under require_known_zone.
      hello = fresh_hello()
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The replacement route maps to plain_gw (the gateway for the plain service),
      # so check THAT socket — not gw_a. A regression that forwards the denied HELLO
      # to the mapped gateway would pass a gw_a.sock assertion.
      assert {:error, :timeout} = :gen_udp.recv(plain_gw, 0, 300),
             "HELLO after an unscoped replacement must be rejected (:no_zone_claim)"

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      # Restore env + close sockets.
      if prev_secret,
        do: System.put_env(env_key, prev_secret),
        else: System.delete_env(env_key)

      :gen_udp.close(client)
      :gen_udp.close(plain_gw)
      :gen_udp.close(gw_a.sock)
    end
  end

  # ─────────────────────────────────────────────────────────────────────
  # Greptile PR #225 re-review fixes: CLIENT_ROUTE replay cache semantics.
  #
  # Greptile #1 (parallel connections time out): the signed material
  # carries no per-request unique field, so the replay cache must NOT be
  # keyed in a way that lets a captured frame re-enter the next window,
  # and legitimate parallel connections must not time out. The second
  # same-second connection is covered by the installed client_map route
  # (the QUIC fast path), not by a second CLIENT_ROUTE admission —
  # asserted below.
  #
  # Greptile #2 (route frames become reusable): entries must be retained
  # until the packet's ENTIRE accepted timestamp window has ended
  # (timestamp + 300s), not 300s after receipt — otherwise a
  # clock-ahead client's accepted frame falls out of the cache while
  # still acceptable and can re-install a route/zone claim.
  # ─────────────────────────────────────────────────────────────────────

  describe "replay cache: replayed identical frame rejected (Greptile #1)" do
    setup do
      replay_table = :ztlp_relay_client_route_replays

      on_exit(fn ->
        if :ets.info(replay_table, :name) != :undefined do
          :ets.delete_all_objects(replay_table)
        end
      end)

      if :ets.info(replay_table, :name) == :undefined do
        :ets.new(replay_table, [:set, :public, :named_table])
      end

      :ets.delete_all_objects(replay_table)
      :ok
    end

    test "same signed frame replayed from a second socket within its window is rejected",
         %{secret_a: secret_a} do
      # A captured CLIENT_ROUTE replayed from a different UDP endpoint
      # within its acceptance window must be rejected as a replay.
      gw_a = register_zone_gateway(@zone_a, secret_a)

      service_name = "gw-#{@zone_a}"
      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)

      signed =
        <<0x0F, byte_size(@zone_a)::8, @zone_a::binary, node_id::binary,
          byte_size(service_name)::8, service_name::binary, ts::64-signed>>

      hmac = :crypto.mac(:hmac, :sha256, secret_a, signed)
      frame = build_client_route_v2(@zone_a, node_id, service_name, ts, hmac)

      # First delivery: admitted, installs the route.
      {:ok, sock1} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      :gen_udp.send(sock1, {127, 0, 0, 1}, UdpListener.get_port(), frame)
      Process.sleep(80)

      {:ok, port1} = :inet.port(sock1)
      sender1 = {{127, 0, 0, 1}, port1}

      assert [{_, {@zone_a, _}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, sender1})

      # Second delivery: the IDENTICAL frame from a fresh socket
      # (attacker replay). The replay cache must reject it — no second
      # route installed for sender2.
      {:ok, sock2} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      :gen_udp.send(sock2, {127, 0, 0, 1}, UdpListener.get_port(), frame)
      Process.sleep(80)

      {:ok, port2} = :inet.port(sock2)
      sender2 = {{127, 0, 0, 1}, port2}

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender2}) == [],
             "replayed CLIENT_ROUTE frame must NOT install a route for the replay sender"

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, sender2}) == [],
             "replayed CLIENT_ROUTE frame must NOT plant a zone claim for the replay sender"

      :gen_udp.close(sock1)
      :gen_udp.close(sock2)
      :gen_udp.close(gw_a.sock)
    end

    test "parallel same-second connections: first route survives, replay rejection does not break the installed route",
         %{secret_a: secret_a} do
      # Greptile #1: both `ztlp connect` and the agent sign
      # 0x0B || node_id || svc_len || service || timestamp — two
      # legitimate connections started in the same second (same secret,
      # same service, same NodeID) produce IDENTICAL frames. The replay
      # cache rejects the second admission, but the FIRST connection's
      # installed {:client_map, sender} route keeps the second
      # connection's subsequent packets flowing (QUIC fast path), so
      # neither connection times out. This test pins that the second
      # same-second frame's rejection leaves the first route intact.
      gw_a = register_zone_gateway(@zone_a, secret_a)

      service_name = "gw-#{@zone_a}"
      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)

      signed =
        <<0x0F, byte_size(@zone_a)::8, @zone_a::binary, node_id::binary,
          byte_size(service_name)::8, service_name::binary, ts::64-signed>>

      hmac = :crypto.mac(:hmac, :sha256, secret_a, signed)
      frame = build_client_route_v2(@zone_a, node_id, service_name, ts, hmac)

      # Connection 1: admitted.
      {:ok, sock1} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      :gen_udp.send(sock1, {127, 0, 0, 1}, UdpListener.get_port(), frame)
      Process.sleep(80)

      {:ok, port1} = :inet.port(sock1)
      sender1 = {{127, 0, 0, 1}, port1}

      assert [{_, {gw_addr, _}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender1})

      # Connection 2: identical frame, same second → replay-rejected,
      # but the first route must remain installed and intact.
      {:ok, sock2} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      :gen_udp.send(sock2, {127, 0, 0, 1}, UdpListener.get_port(), frame)
      Process.sleep(80)

      {:ok, port2} = :inet.port(sock2)
      sender2 = {{127, 0, 0, 1}, port2}

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender2}) == [],
             "the replayed duplicate must not install a second route"

      # The FIRST route is untouched — connection 1 keeps working.
      assert [{_, {^gw_addr, _}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender1}),
             "the first connection's route must survive the replay rejection"

      # Connection 2's subsequent packets ride connection 1's installed
      # route ONLY if it shares the 5-tuple; with a distinct 5-tuple the
      # frame is genuinely a replay and is dropped. What must NEVER
      # happen is the first route being clobbered or the rejection
      # taking down the listener.
      assert Process.alive?(Process.whereis(UdpListener))

      :gen_udp.close(sock1)
      :gen_udp.close(sock2)
      :gen_udp.close(gw_a.sock)
    end
  end

  describe "replay cache: future-timestamped frame stays cached for its full window (Greptile #2)" do
    setup do
      replay_table = :ztlp_relay_client_route_replays

      on_exit(fn ->
        if :ets.info(replay_table, :name) != :undefined do
          :ets.delete_all_objects(replay_table)
        end
      end)

      if :ets.info(replay_table, :name) == :undefined do
        :ets.new(replay_table, [:set, :public, :named_table])
      end

      :ets.delete_all_objects(replay_table)
      :ok
    end

    test "entry retention is timestamp + 300s, not receipt + 300s", %{secret_a: secret_a} do
      # Greptile #2: a client whose clock runs ahead (timestamp up to
      # +300s) is accepted while abs(now - ts) <= 300. The replay cache
      # must keep the entry until ts + 300 — the end of the frame's
      # ENTIRE acceptance window — not 300s after receipt.
      #
      # Drive the lazy sweep with real admissions (the sweep fires 1 in
      # 20 checks) while two probe entries sit in the cache: one past
      # its full window (must be swept) and one future-timestamped with
      # its window still open (must survive).
      replay_table = :ztlp_relay_client_route_replays
      future_ts = System.system_time(:second) + 200
      expired_ts = System.system_time(:second) - 400

      :ets.insert(replay_table, {:fake_hmac_future, future_ts})
      :ets.insert(replay_table, {:fake_hmac_expired, expired_ts})

      # Force many sweep opportunities with real ADMISSIONS: the sweep
      # fires inside check_client_route_replay, which only runs for
      # VERIFIED frames (the unverified dev/staging branches skip the
      # replay check). Sign V1 frames with zone-A's configured secret
      # (secret_a from setup, already in ZTLP_HMAC_SECRET_<zone_a slug>)
      # and use the EXACT service name "gw-<zone_a>" so
      # derive_zone_from_service resolves to zone_a and
      # verify_with_policy finds the per-zone key → :primary.
      # (A per-iteration random suffix would derive a DIFFERENT zone per
      # frame → :no_secret_configured_prod → the replay check would
      # never run.) Route installation may fail (no gateway for the
      # service) but the replay check + lazy sweep still run.
      # 400 frames at p=1/20 → ~20 expected sweeps.
      svc = "gw-#{@zone_a}"

      for _ <- 1..400 do
        ts = System.system_time(:second)
        probe_node_id = :crypto.strong_rand_bytes(16)

        # V1 layout: 0x5A 0x37 0x0B | node_id(16) | svc_len | svc | ts | hmac
        signed =
          <<0x0B, probe_node_id::binary, byte_size(svc)::8, svc::binary, ts::64-signed>>

        hmac = :crypto.mac(:hmac, :sha256, secret_a, signed)

        frame =
          <<0x5A, 0x37, 0x0B, probe_node_id::binary, byte_size(svc)::8, svc::binary,
            ts::64-signed, hmac::binary>>

        {:ok, s} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
        :gen_udp.send(s, {127, 0, 0, 1}, UdpListener.get_port(), frame)
        :gen_udp.close(s)
      end

      Process.sleep(200)

      # The expired entry (window ended) must be swept...
      assert :ets.lookup(replay_table, :fake_hmac_expired) == [],
             "entries past their full acceptance window must be swept"

      # ...while the future-timestamped entry (window STILL OPEN) must
      # survive. This is the Greptile #2 regression: receipt-time expiry
      # would have deleted it 300s after planting even though its
      # timestamp is still +200s in the future and frames carrying it
      # remain acceptable.
      assert [{:fake_hmac_future, ^future_ts}] =
               :ets.lookup(replay_table, :fake_hmac_future),
             "future-timestamped entry must survive until timestamp + 300s"

      # Restore env + clean up probe routes so later tests are
      # unaffected.
      if :ets.info(:ztlp_forwarded_quic_tuples, :name) != :undefined do
        :ets.delete_all_objects(:ztlp_forwarded_quic_tuples)
      end
    end
  end

  # ─────────────────────────────────────────────────────────────────────
  # CodeRabbit security review (#r26): second-peer admission on a
  # half-open session.
  #
  # A registered SessionID previously skipped the strict gate entirely
  # when the session had no peer_b: an unknown sender that learned an
  # active half-open SessionID could reach the HELLO/HELLO_ACK
  # second-peer branch (or `forward_classic/6` via a bare DATA packet)
  # and be recorded as peer_b WITHOUT the strict IP/zone policy running
  # — the relay would then forward their packets to peer_a.
  #
  # The fix runs `admit_fresh_hello?/1` before `Session.set_peer_b/2`
  # in ALL three second-peer join branches (HELLO, HELLO_ACK, and the
  # non-HELLO data path in `forward_classic/6`), dropping rejected
  # packets before any mutation or forwarding. Known-peer branches are
  # untouched so legitimate retransmits keep working.
  # ─────────────────────────────────────────────────────────────────────

  describe "review fix: second-peer join on half-open session passes strict admission (CodeRabbit r26)" do
    setup do
      prev_role = System.get_env("ZTLP_RELAY_ROLE")

      on_exit(fn ->
        if prev_role,
          do: System.put_env("ZTLP_RELAY_ROLE", prev_role),
          else: System.delete_env("ZTLP_RELAY_ROLE")
      end)

      :ok
    end

    # Build a serialized DATA packet (same wire helpers the forwarding
    # tests use).
    defp data_packet(session_id, seq) do
      Packet.build_data(session_id, seq, payload: <<0xBE, 0xEF>>)
      |> Packet.serialize_data()
    end

    test "strict on + blocked sender: HELLO second-peer join is dropped, session stays half-open" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_001}

      # Register a half-open session directly (peer_a, no peer_b, live
      # Session process) — the exact state the reviewer describes.
      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      # Attacker socket sends a HELLO on the known SessionID.
      {:ok, attacker} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      hello =
        Packet.build_handshake(:hello, session_id, dst_svc_id: <<0::128>>)
        |> Packet.serialize()

      :gen_udp.send(attacker, {127, 0, 0, 1}, UdpListener.get_port(), hello)
      Process.sleep(150)

      # The session must STILL be half-open with peer_b == nil — the
      # denied sender was dropped before `Session.set_peer_b/2`.
      assert {:ok, {^peer_a, nil, ^pid}} = SessionRegistry.lookup_session(session_id)
      assert Session.get_state(pid).status == :half_open

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(attacker)
    end

    test "strict on + blocked sender: HELLO_ACK second-peer join is dropped, session stays half-open" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_002}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      {:ok, attacker} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      hello_ack =
        Packet.build_handshake(:hello_ack, session_id)
        |> Packet.serialize()

      :gen_udp.send(attacker, {127, 0, 0, 1}, UdpListener.get_port(), hello_ack)
      Process.sleep(150)

      assert {:ok, {^peer_a, nil, ^pid}} = SessionRegistry.lookup_session(session_id)
      assert Session.get_state(pid).status == :half_open

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(attacker)
    end

    test "strict on + blocked sender: bare DATA second-peer join (forward_classic) is dropped" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_003}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      {:ok, attacker} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      :gen_udp.send(
        attacker,
        {127, 0, 0, 1},
        UdpListener.get_port(),
        data_packet(session_id, 1)
      )

      Process.sleep(150)

      # The non-HELLO second-peer path must be gated too: no peer_b
      # recorded, session still half-open, nothing forwarded to peer_a.
      assert {:ok, {^peer_a, nil, ^pid}} = SessionRegistry.lookup_session(session_id)
      assert Session.get_state(pid).status == :half_open

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(attacker)
    end

    test "strict on + allowed sender: HELLO second-peer join still establishes the session" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_004}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      {:ok, peer_b_sock} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, peer_b_port} = :inet.port(peer_b_sock)
      peer_b = {{127, 0, 0, 1}, peer_b_port}

      hello =
        Packet.build_handshake(:hello, session_id, dst_svc_id: <<0::128>>)
        |> Packet.serialize()

      :gen_udp.send(peer_b_sock, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # Allowed sender: the gate passes, peer_b is recorded, session is
      # ESTABLISHED.
      assert wait_for_established(session_id, peer_b, 2_000) == :ok,
             "allowed second-peer HELLO must still establish the session"

      assert Stats.get_stats().hello_precheck_rejected_total == 0

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(peer_b_sock)
    end

    test "strict on + require_known_zone: registered gateway second-peer join is admitted via its registration zone (CodeRabbit r30)", %{
      secret_a: secret_a
    } do
      # The reviewer's scenario: a client HELLO arrives before any gateway
      # is available, leaving the session half-open with peer_b == nil. A
      # registered gateway then replies. Gateways install no client-zone
      # claim, so without the gateway-registry fallback the strict
      # pre-check would deny the reply with :no_zone_claim under
      # require_known_zone and the client would have to wait out a full
      # HELLO retransmit interval.
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_006}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      # Register a zone-A gateway via a real, HMAC-signed GATEWAY_REGISTER_V2
      # frame so the fallback only ever sees authenticated registrations.
      gw = register_zone_gateway(@zone_a, secret_a)
      gw_addr = {gw.addr, gw.port}

      # The gateway sends HELLO_ACK as the second peer.
      hello_ack =
        Packet.build_handshake(:hello_ack, session_id)
        |> Packet.serialize()

      :gen_udp.send(gw.sock, {127, 0, 0, 1}, UdpListener.get_port(), hello_ack)

      # The gateway must be admitted: peer_b recorded, session ESTABLISHED,
      # no pre-check rejections.
      assert wait_for_established(session_id, gw_addr, 2_000) == :ok,
             "registered gateway second-peer join must be admitted under require_known_zone"

      assert Stats.get_stats().hello_precheck_rejected_total == 0

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(gw.sock)
    end

    test "strict on + require_known_zone: unregistered sender still denied :no_zone_claim (fail-closed, CodeRabbit r30)" do
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_007}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      # No GATEWAY_REGISTER and no client-zone claim — fail closed.
      {:ok, attacker} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      hello_ack =
        Packet.build_handshake(:hello_ack, session_id)
        |> Packet.serialize()

      :gen_udp.send(attacker, {127, 0, 0, 1}, UdpListener.get_port(), hello_ack)
      Process.sleep(150)

      assert {:ok, {^peer_a, nil, ^pid}} = SessionRegistry.lookup_session(session_id)
      assert Session.get_state(pid).status == :half_open

      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(attacker)
    end

    test "strict on + transit role: blocked sender cannot learn peer_b via Transit.accept_packet?" do
      # The transit branch of handle_admitted_packet calls
      # Transit.accept_packet?/2, whose own second-peer path also runs
      # `Session.set_peer_b/2`. With strict mode ON the top-of-handle_info
      # gate must never let a denied sender reach it: for an UNREGISTERED
      # session the gate runs the pre-check first (covered by the CodeRabbit
      # #4 tests above). This test pins the residual contract: a denied
      # sender on an EXISTING half-open session never becomes peer_b,
      # even when the relay role is :transit.
      System.put_env("ZTLP_RELAY_ROLE", "transit")
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_BLOCKED_SENDERS", "127.0.0.1")

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_005}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      {:ok, attacker} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      hello =
        Packet.build_handshake(:hello, session_id, dst_svc_id: <<0::128>>)
        |> Packet.serialize()

      :gen_udp.send(attacker, {127, 0, 0, 1}, UdpListener.get_port(), hello)
      Process.sleep(150)

      assert {:ok, {^peer_a, nil, ^pid}} = SessionRegistry.lookup_session(session_id)
      assert Session.get_state(pid).status == :half_open

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(attacker)
    end
  end

  defp wait_for_established(session_id, expected_peer_b, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_for_established(session_id, expected_peer_b, deadline)
  end

  defp do_wait_for_established(session_id, expected_peer_b, deadline) do
    cond do
      System.monotonic_time(:millisecond) > deadline ->
        :timeout

      match?({:ok, {_, ^expected_peer_b, _}}, SessionRegistry.lookup_session(session_id)) ->
        :ok

      true ->
        Process.sleep(10)
        do_wait_for_established(session_id, expected_peer_b, deadline)
    end
  end

  # ── Review-fix test helpers ─────────────────────────────────────────

  # Build extension payload with RAT + padding (mirrors transit_test.exs).
  defp build_ext_payload(rat) do
    ext_len = div(byte_size(rat) + 3, 4)
    total_bytes = ext_len * 4
    padding_bytes = total_bytes - byte_size(rat)
    padding = :binary.copy(<<0>>, padding_bytes)
    {ext_len, <<rat::binary, padding::binary>>}
  end

  defp wait_for_route_installed(sender, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_for_route_installed(sender, deadline)
  end

  defp do_wait_for_route_installed(sender, deadline) do
    cond do
      System.monotonic_time(:millisecond) > deadline ->
        :timeout

      match?(
        [{{:client_map, ^sender}, {_gw, _ts}}],
        :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender})
      ) ->
        :ok

      true ->
        Process.sleep(10)
        do_wait_for_route_installed(sender, deadline)
    end
  end

  defp wait_for_session(session_id, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_for_session(session_id, deadline)
  end

  defp do_wait_for_session(session_id, deadline) do
    cond do
      System.monotonic_time(:millisecond) > deadline ->
        :timeout

      SessionRegistry.session_exists?(session_id) ->
        :ok

      true ->
        Process.sleep(10)
        do_wait_for_session(session_id, deadline)
    end
  end

  defp wait_for_table_empty(key, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_for_table_empty(key, deadline)
  end

  defp do_wait_for_table_empty(key, deadline) do
    cond do
      System.monotonic_time(:millisecond) > deadline ->
        :timeout

      :ets.lookup(:ztlp_forwarded_quic_tuples, key) == [] ->
        :gone

      true ->
        Process.sleep(20)
        do_wait_for_table_empty(key, deadline)
    end
  end

  # ─────────────────────────────────────────────────────────────────────
  # ADM-143 CodeRabbit r34 fixes.
  #
  # #1 (gateway_forwarder.ex lookup_by_sender): do not choose a sender's
  #    admission zone by registration refresh order — an endpoint holding
  #    authenticated gw:zoneA and gw:zoneB registrations must resolve
  #    BOTH zones; the second-peer gate admits when ANY is allowed.
  #
  # #2 (udp_listener.ex GATEWAY_REGISTER_ADDR): preserve the verification
  #    class — :unverified_dev/:unverified_staging must NOT be marked
  #    authenticated, so an unsigned gw: registration can never supply a
  #    zone to the second-peer fallback / require_known_zone.
  #
  # #3 (udp_listener.ex GATEWAY_REGISTER V1/V2): require sender-bound,
  #    replay-resistant admission before a registration can be used as
  #    second-peer identity — a captured valid registration replayed
  #    from another endpoint must not store the replay sender as an
  #    authenticated gateway.
  # ─────────────────────────────────────────────────────────────────────

  describe "lookup_by_sender: authenticated zone set, not refresh order (CodeRabbit r34 #1)" do
    test "endpoint with gw:zoneA + gw:zoneB authenticated registrations resolves both zones regardless of refresh order" do
      # The reviewer's scenario: registrations with different service
      # names coexist at one endpoint and each refreshed entry is
      # PREPENDED, so a first-match lookup returns whichever was
      # refreshed last. With an allowlist containing only zoneA, the old
      # behavior alternated between admission and rejection as the
      # entries refreshed; the fixed lookup must resolve BOTH zones so
      # the gate can admit when ANY is allowed.
      #
      # NOTE: both registrations must be AUTHENTICATED for the any-allowed
      # rule to admit; the unauthenticated case is covered separately
      # below (fail closed).
      addr = {{127, 0, 0, 1}, 47_111}
      node_a = :crypto.strong_rand_bytes(16)
      node_b = :crypto.strong_rand_bytes(16)

      GatewayForwarder.register_dynamic_gateway(addr, node_a, "gw:#{@zone_a}", 60, true)
      GatewayForwarder.register_dynamic_gateway(addr, node_b, "gw:#{@zone_b}", 60, true)
      Process.sleep(30)

      assert {:ok, %{zones: zones}} = GatewayForwarder.lookup_by_sender(addr)
      assert Enum.sort(zones) == Enum.sort([@zone_a, @zone_b]),
             "both authenticated zones must resolve, got: #{inspect(zones)}"

      # Re-refresh zoneB (prepends it) — the resolved zone set must be
      # UNCHANGED (both zones), not flip to whichever was refreshed last.
      GatewayForwarder.register_dynamic_gateway(addr, node_b, "gw:#{@zone_b}", 60, true)
      Process.sleep(30)

      assert {:ok, %{zones: zones2}} = GatewayForwarder.lookup_by_sender(addr)
      assert Enum.sort(zones2) == Enum.sort([@zone_a, @zone_b])
    end

    test "unauthenticated shadowing an authenticated entry still yields the authenticated zone" do
      # An unverified entry can hide an authenticated entry: the old
      # first-match lookup returned the (unauthenticated, newest) entry
      # and yielded no zone, wrongly denying the join under
      # require_known_zone. The fixed lookup collects zones from EVERY
      # authenticated registration.
      addr = {{127, 0, 0, 1}, 47_112}
      node_auth = :crypto.strong_rand_bytes(16)
      node_unauth = :crypto.strong_rand_bytes(16)

      GatewayForwarder.register_dynamic_gateway(addr, node_auth, "gw:#{@zone_a}", 60, true)
      # Unauthenticated entry registered LAST (prepended) — shadows the
      # authenticated one for a first-match lookup.
      GatewayForwarder.register_dynamic_gateway(addr, node_unauth, "gw-shadow", 60, false)
      Process.sleep(30)

      assert {:ok, %{zones: zones}} = GatewayForwarder.lookup_by_sender(addr)
      assert zones == [@zone_a],
             "unauthenticated shadow must not hide the authenticated zone, got: #{inspect(zones)}"
    end

    test "all-unauthenticated registrations at an address yield no zone (fail closed)" do
      addr = {{127, 0, 0, 1}, 47_113}
      node1 = :crypto.strong_rand_bytes(16)
      node2 = :crypto.strong_rand_bytes(16)

      GatewayForwarder.register_dynamic_gateway(addr, node1, "gw:#{@zone_a}", 60, false)
      GatewayForwarder.register_dynamic_gateway(addr, node2, "gw-shadow", 60, false)
      Process.sleep(30)

      assert {:ok, %{zones: []}} = GatewayForwarder.lookup_by_sender(addr)
    end
  end

  describe "second-peer join with multi-zone gateway registrations (CodeRabbit r34 #1)" do
    test "allowlist containing only zoneA admits a gateway holding authenticated zoneA + zoneB, in BOTH refresh orders" do
      # End-to-end over the wire: the gateway registers gw:zoneA and
      # gw:zoneB from ONE socket (both authenticated via real HMAC), then
      # joins a half-open session as peer_b. With ZTLP_RELAY_ALLOWED_ZONES
      # = zoneA only, the join must be ADMITTED (any authenticated zone
      # allowed) — in both refresh orders, because the zone set no longer
      # depends on which registration was refreshed last.
      for order <- [:a_then_b, :b_then_a] do
        GatewayForwarder.clear_all()
        clear_gateway_replay_cache()

        System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
        trunc_a = zone_from_service(v1_service(@zone_a))
        trunc_b = zone_from_service(v1_service(@zone_b))
        System.put_env("ZTLP_RELAY_ALLOWED_ZONES", trunc_a)
        System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

        {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
        {:ok, port} = :inet.port(sock)
        addr = {127, 0, 0, 1}

        zones =
          case order do
            :a_then_b -> [@zone_a, @zone_b]
            :b_then_a -> [@zone_b, @zone_a]
          end

        node_ids =
          for zone <- zones do
            # V1 GATEWAY_REGISTER (0x0A) signed with each zone's secret so
            # both registrations are AUTHENTICATED (:primary class).
            node_id = :crypto.strong_rand_bytes(16)
            service_raw = v1_service(zone)
            ttl = 60
            ts = System.system_time(:second)

            signed = <<0x0A, node_id::binary, service_raw::binary, ttl::32, ts::64>>
            secret = if zone == @zone_a, do: secret_a_for(order), else: secret_b_for(order)
            hmac = :crypto.mac(:hmac, :sha256, secret, signed)

            packet =
              <<0x5A, 0x37, 0x0A, node_id::binary, service_raw::binary, ttl::32, ts::64,
                hmac::binary>>

            :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet)
            node_id
          end

        # Wait for both authenticated registrations.
        deadline = System.monotonic_time(:millisecond) + 2_000
        do_wait_until_authenticated(node_ids, {addr, port}, deadline)

        # Sanity: both zones resolve from the lookup. V1 frames carry the
        # "gw:" + 13-char truncated zone id in the 16-byte service field,
        # so the resolved zones are the truncated ids.
        assert {:ok, %{zones: resolved}} = GatewayForwarder.lookup_by_sender({addr, port})
        assert Enum.sort(resolved) == Enum.sort([trunc_a, trunc_b])

        # Half-open session; the gateway socket sends HELLO_ACK as peer_b.
        session_id = :crypto.strong_rand_bytes(12)
        peer_a = {{127, 0, 0, 1}, 41_020 + order_hash(order)}

        {:ok, pid} =
          Session.start_link(
            session_id: session_id,
            peer_a: peer_a,
            peer_b: nil,
            timeout_ms: 30_000,
            half_open_timeout_ms: 30_000
          )

        SessionRegistry.register_session(session_id, peer_a, nil, pid)

        hello_ack =
          Packet.build_handshake(:hello_ack, session_id)
          |> Packet.serialize()

        :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), hello_ack)

        assert wait_for_established(session_id, {addr, port}, 2_000) == :ok,
               "multi-zone gateway join must be admitted when ANY authenticated zone is allowed (order=#{order})"

        assert Stats.get_stats().hello_precheck_rejected_total == 0

        Session.close(pid)
        SessionRegistry.unregister_session(session_id)
        :gen_udp.close(sock)
      end
    end

    test "gateway whose only authenticated zone is NOT in the allowlist is still denied" do
      # The any-allowed rule must not become allow-everything: a gateway
      # holding only zoneB (not in the allowlist) is denied.
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", zone_from_service(v1_service(@zone_a)))
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(sock)
      addr = {127, 0, 0, 1}

      node_id = :crypto.strong_rand_bytes(16)
      service_raw = v1_service(@zone_b)
      ttl = 60
      ts = System.system_time(:second)
      signed = <<0x0A, node_id::binary, service_raw::binary, ttl::32, ts::64>>
      hmac = :crypto.mac(:hmac, :sha256, secret_b_for(:deny), signed)
      packet = <<0x5A, 0x37, 0x0A, node_id::binary, service_raw::binary, ttl::32, ts::64, hmac::binary>>
      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet)

      assert wait_for_registration({addr, port}, node_id, 2_000) == :ok

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_030}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      hello_ack =
        Packet.build_handshake(:hello_ack, session_id)
        |> Packet.serialize()

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), hello_ack)
      Process.sleep(150)

      assert {:ok, {^peer_a, nil, ^pid}} = SessionRegistry.lookup_session(session_id)
      assert Session.get_state(pid).status == :half_open
      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(sock)
    end
  end

  describe "GATEWAY_REGISTER_ADDR preserves the verification class (CodeRabbit r34 #2)" do
    test "dev mode: unsigned ADDR registration is registered but NOT authenticated — second-peer join denied" do
      # The reviewer's scenario: verify_with_policy/3 can return
      # {:ok, :unverified_dev}; marking it authenticated let an unsigned
      # gw: registration supply a zone to the second-peer fallback and
      # pass require_known_zone. The class must be preserved.
      # The dev-mode test denies via :no_zone_claim (no allowlist needed);
      # the allowlist matters only for the truncated-zone join tests.
      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")
      System.delete_env("ZTLP_HMAC_SECRET_#{HmacSecrets.slugify_zone(@zone_a)}")
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(sock)
      addr = {127, 0, 0, 1}

      node_id = :crypto.strong_rand_bytes(16)
      # V1/ADDR frames derive the zone from the service field; the
      # "gw:<zone>" form carries the FULL zone id.
      service_raw = v1_service(@zone_a)
      # ":port" = "the source IP you observed me from, but this port"
      # (the relay's own documented NAT-friendly form; the declared
      # address must parse as "ip:port" or ":port").
      addr_str = ":#{port}"
      ttl = 60
      ts = System.system_time(:second)

      # Unsigned (garbage HMAC) — dev mode admits it as :unverified_dev.
      hmac = :crypto.strong_rand_bytes(32)
      packet = <<0x5A, 0x37, 0x0D, byte_size(addr_str)::8, addr_str::binary, node_id::binary,
                 service_raw::binary, ttl::32, ts::64, hmac::binary>>

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet)

      assert wait_for_registration({addr, port}, node_id, 2_000) == :ok,
             "dev mode must still accept the unverified ADDR registration for routing"

      gw =
        GatewayForwarder.dynamic_gateways()
        |> Enum.find(&(&1.node_id == node_id))

      refute gw.authenticated,
             "unverified_dev ADDR registration must NOT be marked authenticated"

      # Second-peer join with a half-open session: no authenticated zone
      # claim → denied under require_known_zone (fail closed).
      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_040}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      hello_ack =
        Packet.build_handshake(:hello_ack, session_id)
        |> Packet.serialize()

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), hello_ack)
      Process.sleep(150)

      assert {:ok, {^peer_a, nil, ^pid}} = SessionRegistry.lookup_session(session_id)
      assert Session.get_state(pid).status == :half_open
      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(sock)
    end

    test "staging mode: unsigned ADDR registration is registered but NOT authenticated" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "staging")
      System.delete_env("ZTLP_HMAC_SECRET_#{HmacSecrets.slugify_zone(@zone_a)}")

      {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(sock)
      addr = {127, 0, 0, 1}

      node_id = :crypto.strong_rand_bytes(16)
      service_raw = v1_service(@zone_a)
      # ":port" = "the source IP you observed me from, but this port"
      # (the relay's own documented NAT-friendly form; the declared
      # address must parse as "ip:port" or ":port").
      addr_str = ":#{port}"
      ttl = 60
      ts = System.system_time(:second)

      hmac = :crypto.strong_rand_bytes(32)
      packet = <<0x5A, 0x37, 0x0D, byte_size(addr_str)::8, addr_str::binary, node_id::binary,
                 service_raw::binary, ttl::32, ts::64, hmac::binary>>

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet)

      assert wait_for_registration({addr, port}, node_id, 2_000) == :ok

      gw =
        GatewayForwarder.dynamic_gateways()
        |> Enum.find(&(&1.node_id == node_id))

      refute gw.authenticated,
             "unverified_staging ADDR registration must NOT be marked authenticated"

      # And the lookup must not yield a zone from it.
      assert {:ok, %{zones: []}} = GatewayForwarder.lookup_by_sender({addr, port})

      :gen_udp.close(sock)
    end

    test "prod mode: signed ADDR registration IS authenticated and admits the second-peer join (control)" do
      # Control case: with a real per-zone secret the ADDR registration is
      # :primary → authenticated → its (truncated) zone satisfies
      # require_known_zone when the allowlist contains it.
      {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(sock)
      addr = {127, 0, 0, 1}

      node_id = :crypto.strong_rand_bytes(16)
      service_raw = v1_service(@zone_a)

      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      # The allowlist matters only for the truncated-zone join tests.
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      secret_a = :crypto.strong_rand_bytes(32)
      secret_b = :crypto.strong_rand_bytes(32)
      System.put_env("ZTLP_HMAC_SECRET_#{HmacSecrets.slugify_zone(@zone_a)}", Base.encode16(secret_a))
      System.put_env("ZTLP_HMAC_SECRET_#{HmacSecrets.slugify_zone(@zone_b)}", Base.encode16(secret_b))
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", zone_from_service(v1_service(@zone_a)))
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      addr_str = ":#{port}"
      ttl = 60
      ts = System.system_time(:second)

      signed =
        <<0x0D, byte_size(addr_str)::8, addr_str::binary, node_id::binary, service_raw::binary,
          ttl::32, ts::64>>

      hmac = :crypto.mac(:hmac, :sha256, secret_a, signed)
      packet = <<0x5A, 0x37, 0x0D, byte_size(addr_str)::8, addr_str::binary, node_id::binary,
                 service_raw::binary, ttl::32, ts::64, hmac::binary>>

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet)

      assert wait_for_registration({addr, port}, node_id, 2_000) == :ok

      gw =
        GatewayForwarder.dynamic_gateways()
        |> Enum.find(&(&1.node_id == node_id))

      assert gw.authenticated, "prod-signed ADDR registration must be authenticated"

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_041}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      hello_ack =
        Packet.build_handshake(:hello_ack, session_id)
        |> Packet.serialize()

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), hello_ack)

      assert wait_for_established(session_id, {addr, port}, 2_000) == :ok,
             "prod-signed ADDR gateway must still be admitted (control)"

      assert Stats.get_stats().hello_precheck_rejected_total == 0

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(sock)
    end
  end

  describe "GATEWAY_REGISTER replay resistance (CodeRabbit r34 #3)" do
    test "captured V2 registration replayed from a second socket does NOT authenticate the replay sender" do
      # The reviewer's attack: V1/V2 registration signatures do not bind
      # the UDP sender. Replaying a captured valid registration from
      # another endpoint used to store the replay sender as an
      # authenticated gateway, and the second-peer fallback then supplied
      # its zone to strict admission. The replay cache must reject the
      # identical frame from the second endpoint.
      clear_gateway_replay_cache()

      {:ok, sock1} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port1} = :inet.port(sock1)
      {:ok, sock2} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port2} = :inet.port(sock2)

      node_id = :crypto.strong_rand_bytes(16)
      # V2 registration frames carry the zone id explicitly; the service
      # field is a routing label only.
      service_raw = pad16("gw-#{@zone_a}")
      ttl = 60
      ts = System.system_time(:second)

      signed = <<0x0E, byte_size(@zone_a)::8, @zone_a::binary, node_id::binary, service_raw::binary, ttl::32, ts::64>>
      hmac = :crypto.mac(:hmac, :sha256, secret_a_for(:replay_v2), signed)

      zone_len = byte_size(@zone_a)

      frame =
        <<0x5A, 0x37, 0x0E, zone_len::8, @zone_a::binary, node_id::binary, service_raw::binary,
          ttl::32, ts::64, hmac::binary>>

      # First delivery: admitted, registers the gateway as authenticated.
      :gen_udp.send(sock1, {127, 0, 0, 1}, UdpListener.get_port(), frame)
      assert wait_for_registration({127, 0, 0, 1, port1}, node_id, 2_000) == :ok

      gw =
        GatewayForwarder.dynamic_gateways()
        |> Enum.find(&(&1.node_id == node_id))

      assert gw.authenticated

      # Second delivery: the IDENTICAL frame from a FRESH socket
      # (attacker replay). Must be rejected as a replay — no second
      # registration for the replay sender's address.
      :gen_udp.send(sock2, {127, 0, 0, 1}, UdpListener.get_port(), frame)
      Process.sleep(150)

      replay_gw =
        GatewayForwarder.dynamic_gateways()
        |> Enum.filter(&(&1.address == {127, 0, 0, 1} and &1.node_id == node_id))

      assert length(replay_gw) == 1,
             "replayed registration must NOT create a second authenticated entry for the replay sender"

      assert Enum.all?(replay_gw, fn gw -> gw.address == {127, 0, 0, 1} and gw.port == port1 end)

      # And the replay sender has no authenticated zone: its second-peer
      # join must fail closed under require_known_zone.
      assert {:ok, %{zones: []}} =
               GatewayForwarder.lookup_by_sender({127, 0, 0, 1, port2})

      # V2 frames carry the FULL zone id explicitly (no 16-byte service
      # truncation), so the allowlist uses the full @zone_a here.
      System.put_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK", "true")
      System.put_env("ZTLP_RELAY_ALLOWED_ZONES", @zone_a)
      System.put_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE", "true")

      session_id = :crypto.strong_rand_bytes(12)
      peer_a = {{127, 0, 0, 1}, 41_042}

      {:ok, pid} =
        Session.start_link(
          session_id: session_id,
          peer_a: peer_a,
          peer_b: nil,
          timeout_ms: 30_000,
          half_open_timeout_ms: 30_000
        )

      SessionRegistry.register_session(session_id, peer_a, nil, pid)

      hello_ack =
        Packet.build_handshake(:hello_ack, session_id)
        |> Packet.serialize()

      :gen_udp.send(sock2, {127, 0, 0, 1}, UdpListener.get_port(), hello_ack)
      Process.sleep(150)

      assert {:ok, {^peer_a, nil, ^pid}} = SessionRegistry.lookup_session(session_id)
      assert Session.get_state(pid).status == :half_open
      assert Stats.get_stats().hello_precheck_rejected_total >= 1

      Session.close(pid)
      SessionRegistry.unregister_session(session_id)
      :gen_udp.close(sock1)
      :gen_udp.close(sock2)
    end

    test "captured V1 registration replayed from a second socket does NOT authenticate the replay sender" do
      clear_gateway_replay_cache()

      {:ok, sock1} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port1} = :inet.port(sock1)
      {:ok, sock2} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port2} = :inet.port(sock2)

      node_id = :crypto.strong_rand_bytes(16)
      service_raw = v1_service(@zone_a)
      ttl = 60
      ts = System.system_time(:second)

      signed = <<0x0A, node_id::binary, service_raw::binary, ttl::32, ts::64>>
      hmac = :crypto.mac(:hmac, :sha256, secret_a_for(:replay_v1), signed)

      frame = <<0x5A, 0x37, 0x0A, node_id::binary, service_raw::binary, ttl::32, ts::64, hmac::binary>>

      :gen_udp.send(sock1, {127, 0, 0, 1}, UdpListener.get_port(), frame)
      assert wait_for_registration({127, 0, 0, 1, port1}, node_id, 2_000) == :ok

      :gen_udp.send(sock2, {127, 0, 0, 1}, UdpListener.get_port(), frame)
      Process.sleep(150)

      entries =
        GatewayForwarder.dynamic_gateways()
        |> Enum.filter(&(&1.node_id == node_id))

      assert length(entries) == 1,
             "replayed V1 registration must NOT create a second entry for the replay sender"

      assert hd(entries).address == {127, 0, 0, 1} and elem(hd(entries).address, 1) == port1

      assert {:ok, %{zones: []}} =
               GatewayForwarder.lookup_by_sender({127, 0, 0, 1, port2})

      :gen_udp.close(sock1)
      :gen_udp.close(sock2)
    end

    test "legitimate registration heartbeats (fresh timestamps) keep working" do
      # The replay cache must not break the 10 s registration heartbeat:
      # each heartbeat carries a fresh timestamp → a new cache key.
      clear_gateway_replay_cache()

      {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(sock)
      node_id = :crypto.strong_rand_bytes(16)
      service_raw = pad16("gw-#{@zone_a}")

      for _ <- 1..5 do
        ttl = 60
        ts = System.system_time(:second)
        signed = <<0x0E, byte_size(@zone_a)::8, @zone_a::binary, node_id::binary, service_raw::binary, ttl::32, ts::64>>
        hmac = :crypto.mac(:hmac, :sha256, secret_a_for(:heartbeat), signed)
        zone_len = byte_size(@zone_a)

        frame =
          <<0x5A, 0x37, 0x0E, zone_len::8, @zone_a::binary, node_id::binary, service_raw::binary,
            ttl::32, ts::64, hmac::binary>>

        :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), frame)
        Process.sleep(30)
      end

      # Same node_id re-registered 5 times with distinct timestamps: the
      # store keeps ONE entry per (node_id, service_name) — the latest.
      entries =
        GatewayForwarder.dynamic_gateways()
        |> Enum.filter(&(&1.node_id == node_id))

      assert length(entries) == 1
      assert hd(entries).authenticated

      # The last heartbeat's timestamp is what the entry carries. V2 frames
      # carry the zone id explicitly (the service field is a routing label
      # only), so the resolved zone is the full zone id.
      assert {:ok, %{zones: [@zone_a]}} = GatewayForwarder.lookup_by_sender({127, 0, 0, 1, port})

      :gen_udp.close(sock)
    end
  end

  # Helpers for the r34 tests. Each returns the per-zone secret configured
  # in setup (prod mode + distinct per-zone secrets). The argument only
  # disambiguates call sites; the secret itself comes from the test context
  # captured at setup time via the process dictionary below.
  defp secret_a_for(_tag), do: Process.get(:adm143_secret_a) || raise("secret_a not set")
  defp secret_b_for(_tag), do: Process.get(:adm143_secret_b) || raise("secret_b not set")

  # The wire service field is exactly 16 bytes (pad16). V1 frames derive
  # the zone from the "gw:<zone>" service name: the relay strips the
  # "gw:" prefix and uses the remainder verbatim. Zone ids here are short
  # enough that "gw:" + zone fits in 16 bytes without truncation.
  defp v1_service(zone) do
    pad16("gw:" <> zone)
  end

  # Extract the zone name from a v1_service frame for use in allowlists
  defp zone_from_service(service) do
    service
    |> String.replace_prefix("gw:", "")
    |> String.split(<<0>>, parts: 2)
    |> hd()
  end

  defp order_hash(:a_then_b), do: 1
  defp order_hash(:b_then_a), do: 2
  defp order_hash(_), do: 0

  defp do_wait_until_authenticated(node_ids, addr, deadline) do
    cond do
      System.monotonic_time(:millisecond) > deadline ->
        flunk("registrations never became authenticated")

      Enum.all?(node_ids, fn nid ->
        GatewayForwarder.dynamic_gateways()
        |> Enum.any?(fn gw ->
          gw.address == addr and gw.node_id == nid and gw.authenticated
        end)
      end) ->
        :ok

      true ->
        Process.sleep(10)
        do_wait_until_authenticated(node_ids, addr, deadline)
    end
  end

  defp clear_gateway_replay_cache do
    if :ets.info(:ztlp_relay_gateway_replays, :name) != :undefined do
      :ets.delete_all_objects(:ztlp_relay_gateway_replays)
    end
  end
end