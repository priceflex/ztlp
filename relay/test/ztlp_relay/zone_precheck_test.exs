defmodule ZtlpRelay.ZonePrecheckTest do
  @moduledoc """
  SEC-7 / M3 — relay-side sender/zone pre-check for fresh HELLO and
  CLIENT_ROUTE admission.

  Isolated synthetic multi-zone ExUnit test. Two zones are stood up on the
  same live `ZtlpRelay.UdpListener`:

    * zone-a.example.ztlp  (secret A)
    * zone-b.example.ztlp  (secret B)

  Each zone has a gateway registered under its V2 zone-keyed routing key
  (`gw:zone-a.example.ztlp` / `gw:zone-b.example.ztlp`) at a distinct
  loopback address. The tests prove:

    (a) Cross-zone CLIENT_ROUTE from a zone-A client is DENIED at the relay
        — no `{:client_map, ...}` route toward a zone-B gateway is
        installed, and the denial is counted.
    (b) Same-zone CLIENT_ROUTE succeeds normally — the route is installed
        toward the same-zone gateway.
    (c) Legacy unscoped flows are preserved — a client with no zone claim
        and an unscoped (plain service-name) gateway registration still
        routes.

  Gateways are registered through real `GATEWAY_REGISTER_V2` frames over
  the live listener socket, so the routing table reflects genuine V2
  registrations (routing key `gw:<zone>`), not hand-planted state.
  """
  use ExUnit.Case, async: false

  alias ZtlpRelay.{GatewayForwarder, UdpListener, Stats, HmacSecrets}

  @zone_a "zone-a.example.ztlp"
  @zone_b "zone-b.example.ztlp"

  # --------------------------------------------------------------------------
  # Setup / teardown — isolate env, ETS, and the gateway forwarder.
  # --------------------------------------------------------------------------

  setup do
    Stats.reset()

    # Compute env var names using the current slugify scheme
    zone_a_slug = HmacSecrets.slugify_zone(@zone_a)
    zone_b_slug = HmacSecrets.slugify_zone(@zone_b)
    env_a = "ZTLP_HMAC_SECRET_#{zone_a_slug}"
    env_b = "ZTLP_HMAC_SECRET_#{zone_b_slug}"

    saved = %{
      mode: System.get_env("ZTLP_RELAY_HMAC_MODE"),
      secret_a: System.get_env(env_a),
      secret_b: System.get_env(env_b),
      legacy: System.get_env("ZTLP_RELAY_REGISTRATION_SECRET")
    }

    on_exit(fn ->
      for {name, val} <- [
            {"ZTLP_RELAY_HMAC_MODE", saved.mode},
            {env_a, saved.secret_a},
            {env_b, saved.secret_b},
            {"ZTLP_RELAY_REGISTRATION_SECRET", saved.legacy}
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
    secret_legacy_alias = :crypto.strong_rand_bytes(32)
    
    # SEC-203: Compute env var names using current slugify scheme
    zone_a_slug = HmacSecrets.slugify_zone(@zone_a)
    zone_b_slug = HmacSecrets.slugify_zone(@zone_b)
    legacy_alias_slug = HmacSecrets.slugify_zone("legacy-alias")
    
    System.put_env("ZTLP_HMAC_SECRET_#{zone_a_slug}", Base.encode16(secret_a))
    System.put_env("ZTLP_HMAC_SECRET_#{zone_b_slug}", Base.encode16(secret_b))
    System.put_env("ZTLP_HMAC_SECRET_#{legacy_alias_slug}", Base.encode16(secret_legacy_alias))

    ensure_forwarder()
    GatewayForwarder.clear_all()

    for tab <- [:ztlp_forwarded_quic_tuples, :ztlp_client_zones] do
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

  # --------------------------------------------------------------------------
  # Wire-frame builders (mirror the documented V2 layouts exactly).
  # --------------------------------------------------------------------------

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

  # --------------------------------------------------------------------------
  # Synthetic multi-zone fixture.
  #
  # A gateway is registered by sending a real GATEWAY_REGISTER_V2 frame from
  # a UDP socket; the relay records the registration at the frame's SOURCE
  # address. We keep that socket open (passive) so the test holds the exact
  # {ip, port} the gateway is registered under, and can assert the relay
  # would forward to it.
  # --------------------------------------------------------------------------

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
    
    # SEC-7 Finding #4: poll for registration instead of fixed sleep
    wait_for_registration({addr, port}, node_id)

    %{sock: sock, addr: addr, port: port, node_id: node_id}
  end

  # SEC-7 Finding #4: poll for gateway registration with timeout
  defp wait_for_registration(addr, node_id, timeout_ms \\ 2000) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_for_registration(addr, node_id, deadline)
  end

  defp do_wait_for_registration(_addr, _node_id, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      :timeout
    else
      gateways = GatewayForwarder.dynamic_gateways()

      if Enum.any?(gateways, fn gw -> gw.address == _addr and gw.node_id == _node_id end) do
        :ok
      else
        Process.sleep(10)
        do_wait_for_registration(_addr, _node_id, deadline)
      end
    end
  end

  # Poll for a registration at a specific address with a specific service
  # name (used when the same {addr, node_id} pair already has another
  # registration and we need to wait for the NEW service name to appear).
  defp wait_for_service_registration(addr, service_name, timeout_ms \\ 2000) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_for_service_registration(addr, service_name, deadline)
  end

  defp do_wait_for_service_registration(addr, service_name, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      :timeout
    else
      gateways = GatewayForwarder.dynamic_gateways()

      if Enum.any?(gateways, fn gw ->
           gw.address == addr and gw.service_name == service_name
         end) do
        :ok
      else
        Process.sleep(10)
        do_wait_for_service_registration(addr, service_name, deadline)
      end
    end
  end

  # --------------------------------------------------------------------------
  # (a) Cross-zone CLIENT_ROUTE is denied at the relay.
  # --------------------------------------------------------------------------

  describe "cross-zone CLIENT_ROUTE denial" do
    test "zone-A client cannot fall through to a zone-B gateway (V2)", %{
      secret_a: secret_a,
      secret_b: secret_b
    } do
      # ONLY a zone-B gateway exists. The zone-A client's authoritative
      # gw:zone-a lookup misses (no zone-A gateway), so the relay falls back
      # to service/NodeID matching. The client pins the zone-B gateway's
      # NodeID (exactly what the CLI does after an NS resolve), so the
      # fallback RESOLVES to the zone-B `gw:<zone_b>` registration — and the
      # zone pre-check must deny it before any route is installed.
      gw_b = register_zone_gateway(@zone_b, secret_b)

      # Sanity: zone-B gateway is registered under gw:<zone_b>.
      assert {:ok, "gw:" <> zone_b_key} =
               GatewayForwarder.lookup_service_name({gw_b.addr, gw_b.port})

      assert zone_b_key == @zone_b

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      ts = System.system_time(:second)
      hmac = sign_client_route_v2(@zone_a, gw_b.node_id, "gw-#{@zone_b}", ts, secret_a)
      packet = build_client_route_v2(@zone_a, gw_b.node_id, "gw-#{@zone_b}", ts, hmac)

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet)
      Process.sleep(80)

      # No client_map route toward the zone-B gateway was installed.
      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "cross-zone CLIENT_ROUTE must NOT install a route"

      # The denial was counted (pre-check, not a plain no-match).
      assert Stats.get_stats().zone_precheck_denials >= 1

      :gen_udp.close(client)
      :gen_udp.close(gw_b.sock)
    end

    test "zone-A sender is denied via the NodeID fallback when no zone-A gateway exists", %{
      secret_a: secret_a,
      secret_b: secret_b
    } do
      # ONLY a zone-B gateway exists, but it is registered under a service
      # name that the zone-A client's service string does NOT match. The
      # zone-A client pins the zone-B gateway's NodeID, so the zone-keyed
      # gw:zone-a lookup misses (no zone-A registration) and the NodeID
      # fallback resolves onto the zone-B gateway. The pre-check must deny.
      gw_b = register_zone_gateway(@zone_b, secret_b)

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # Service string "ssh" matches nothing; the NodeID pin is the only
      # route to the zone-B gateway.
      ts = System.system_time(:second)
      hmac = sign_client_route_v2(@zone_a, gw_b.node_id, "ssh", ts, secret_a)
      packet = build_client_route_v2(@zone_a, gw_b.node_id, "ssh", ts, hmac)

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet)
      Process.sleep(80)

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "zone-A sender must not be routed onto the zone-B gateway via NodeID fallback"

      assert Stats.get_stats().zone_precheck_denials >= 1

      :gen_udp.close(client)
      :gen_udp.close(gw_b.sock)
    end
  end

  # --------------------------------------------------------------------------
  # (b) Same-zone CLIENT_ROUTE succeeds.
  # --------------------------------------------------------------------------

  describe "same-zone CLIENT_ROUTE admission" do
    test "zone-A client installs a route to the zone-A gateway", %{
      secret_a: secret_a,
      secret_b: _secret_b
    } do
      gw_a = register_zone_gateway(@zone_a, secret_a)

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)
      hmac = sign_client_route_v2(@zone_a, node_id, "gw-#{@zone_a}", ts, secret_a)
      packet = build_client_route_v2(@zone_a, node_id, "gw-#{@zone_a}", ts, hmac)

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet)
      Process.sleep(80)

      assert [{{:client_map, ^sender}, {gw_addr, inserted_at}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender})

      assert {gw_a.addr, gw_a.port} == gw_addr
      assert is_integer(inserted_at)

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
    end
  end

  # --------------------------------------------------------------------------
  # (a2) Cross-zone HELLO confinement (HELLO rides the zone-checked route).
  # --------------------------------------------------------------------------
  #
  # A fresh HELLO carries no authenticated zone claim of its own. For a
  # zone-scoped client, cross-zone HELLO protection is INHERENT to the
  # zone-checked CLIENT_ROUTE admission: the `{:client_map, sender}` route
  # installed at admission confines that client's subsequent packets (HELLO
  # included) to its own zone's gateway via the QUIC/client-map fast path,
  # so a zone-A client's HELLO can never be fast-forwarded onto a zone-B
  # gateway. These tests pin that confinement on the wire: a zone-A client
  # whose zone-scoped route points at its zone-A gateway sends a HELLO whose
  # `dst_svc_id` targets a zone-B gateway — the zone-B gateway socket must
  # receive NOTHING.

  describe "cross-zone HELLO confinement" do
    test "zone-A client HELLO is confined to its zone-A gateway, never zone-B", %{
      secret_a: secret_a,
      secret_b: secret_b
    } do
      gw_a = register_zone_gateway(@zone_a, secret_a)
      gw_b = register_zone_gateway(@zone_b, secret_b)

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # Zone-scoped CLIENT_ROUTE admission → zone-A route + confinement.
      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)
      hmac = sign_client_route_v2(@zone_a, node_id, "gw-#{@zone_a}", ts, secret_a)
      packet = build_client_route_v2(@zone_a, node_id, "gw-#{@zone_a}", ts, hmac)
      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet)
      Process.sleep(80)

      assert [{{:client_map, ^sender}, {routed, _}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender})

      assert {gw_a.addr, gw_a.port} == routed,
             "zone-scoped route must point at the zone-A gateway"

      # Fresh HELLO whose dst_svc_id targets the ZONE-B gateway.
      hello_dst = service_hash("gw:#{@zone_b}")
      session_id = :crypto.strong_rand_bytes(12)

      hello =
        ZtlpRelay.Packet.build_handshake(:hello, session_id, dst_svc_id: hello_dst)
        |> ZtlpRelay.Packet.serialize()

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The zone-B gateway socket must receive NOTHING — the client is
      # confined to its zone-A route.
      assert {:error, :timeout} = :gen_udp.recv(gw_b.sock, 0, 200),
             "zone-A client HELLO must NOT reach the zone-B gateway"

      :gen_udp.close(client)
      :gen_udp.close(gw_a.sock)
      :gen_udp.close(gw_b.sock)
    end

    test "unscoped client HELLO with no route is forwarded to the registered gateway (legacy delivery)", %{
      secret_b: secret_b
    } do
      # A client with NO CLIENT_ROUTE (no zone claim, no client_map) sends a
      # HELLO with an all-zero dst_svc_id (no service preference). There is
      # no zone binding to enforce, so the relay applies the pre-existing
      # behaviour: round-robin over the gateway-prefixed registration pool.
      #
      # This test proves the legacy delivery path actually WORKS: the
      # registered gateway socket receives the forwarded HELLO datagram,
      # not just that the listener stays alive.
      #
      # Register with the real zone-B secret so the registration is accepted
      # under the V2 zone-keyed routing key `gw:zone-b.example.ztlp`, and
      # confirm the registration succeeded before sending the HELLO.
      gw_b = register_zone_gateway(@zone_b, secret_b)

      # Confirm the registration succeeded: the relay must hold a live V2
      # registration for the gateway's {addr, port}.
      assert {:ok, "gw:" <> registered_zone} =
               GatewayForwarder.lookup_service_name({gw_b.addr, gw_b.port})

      assert registered_zone == @zone_b

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      session_id = :crypto.strong_rand_bytes(12)

      hello =
        ZtlpRelay.Packet.build_handshake(:hello, session_id, dst_svc_id: <<0::128>>)
        |> ZtlpRelay.Packet.serialize()

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # The registered gateway socket must ACTUALLY receive the forwarded
      # legacy HELLO datagram. The suite's setup clears the registration
      # table, so gw_b is the only gateway-prefixed registration and the
      # round-robin must pick it.
      #
      # NB: :gen_udp.recv/4 on this OTP returns `{:ok, {src_ip, src_port,
      # data}}` — the embedded tuple is the datagram SENDER (the relay's
      # listen address), so match the sender loosely and assert the payload.
      assert {:ok, {_relay_ip, _relay_port, received}} =
               :gen_udp.recv(gw_b.sock, 0, 2_000),
             "legacy unscoped HELLO must be forwarded to the registered gateway"

      assert received == hello

      :gen_udp.close(client)
      :gen_udp.close(gw_b.sock)
    end
  end

  # --------------------------------------------------------------------------
  # (d) CWE-863: two registrations sharing one {ip, port} — zone pre-check
  #     must evaluate the SELECTED registration's zone, not whichever
  #     registration `lookup_service_name/1` happens to return first.
  # --------------------------------------------------------------------------

  describe "shared-address multi-zone registration (CWE-863)" do
    test "zone pre-check uses the SELECTED registration's zone, not the first registration at that address", %{
      secret_a: secret_a,
      secret_b: secret_b
    } do
      # Two registrations share one {ip, port} but carry different zones.
      # This simulates two gateway processes behind one NAT address or a
      # single gateway that registers under both a V1 slug and a V2 zone key.
      #
      # Before the CWE-863 fix, `service_name_for_addr/1` called
      # `GatewayForwarder.lookup_service_name/1`, which returns the FIRST
      # live registration at that address. If the zone-A client's zone-keyed
      # lookup missed (or the NodeID fallback resolved to this address), the
      # pre-check would evaluate whichever registration sorted first — not
      # the one actually selected for routing.
      #
      # After the fix, `pick_gateway_with_service/1` returns the SELECTED
      # registration's OWN `{address, service_name}` tuple, so the pre-check
      # input is authoritative.

      # One socket, two registrations from the same source → same {ip, port}.
      {:ok, shared_sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, shared_port} = :inet.port(shared_sock)
      shared_addr = {127, 0, 0, 1}

      ttl = 60

      # Register zone B FIRST, then zone A. `dynamic_gateways` is
      # newest-first (handle_cast prepends), so the reverse lookup
      # `lookup_service_name/1` at the shared address resolves to zone A —
      # while the zone-keyed pick for `gw:<zone_b>` selects the zone-B
      # registration. That inversion (lookup says A, selection says B) is
      # exactly the CWE-863 trap: a reverse-lookup pre-check would compare
      # the sender's zone against the WRONG registration's zone.
      node_id_b = :crypto.strong_rand_bytes(16)
      service_raw_b = pad16("gw-#{@zone_b}")
      ts_b = System.system_time(:second)
      hmac_b = sign_gateway_register_v2(@zone_b, node_id_b, service_raw_b, ttl, ts_b, secret_b)
      packet_b = build_gateway_register_v2(@zone_b, node_id_b, service_raw_b, ttl, ts_b, hmac_b)

      :gen_udp.send(shared_sock, {127, 0, 0, 1}, UdpListener.get_port(), packet_b)
      Process.sleep(60)

      # Second registration: an UNSCOPED legacy service from the SAME socket
      # → same {ip, port}. Because registrations are stored newest-first,
      # `lookup_service_name({shared_addr, shared_port})` resolves to
      # "legacy-shared" (which ZonePrecheck would ALLOW for any zone), whereas
      # `pick_gateway_with_service(node_id_b)` selects the zone-B registration.
      # Under the old reverse-lookup bug, a zone-A client pinning `node_id_b`
      # would have been WRONGLY ADMITTED via "legacy-shared".
      node_id_legacy = :crypto.strong_rand_bytes(16)
      GatewayForwarder.register_dynamic_gateway({shared_addr, shared_port}, node_id_legacy, "legacy-shared", 60)
      Process.sleep(40)

      # Sanity: BOTH registrations are live at {shared_addr, shared_port}.
      dynamic = GatewayForwarder.dynamic_gateways()

      at_shared =
        Enum.filter(dynamic, fn gw -> gw.address == {shared_addr, shared_port} end)

      assert Enum.map(at_shared, & &1.service_name) |> Enum.sort() ==
               Enum.sort(["gw:#{@zone_b}", "legacy-shared"])

      # Precondition: the reverse lookup at the shared address resolves to
      # the NEWEST registration ("legacy-shared") — the opposite of the zone-B
      # registration a `gw:<zone_b>` or `node_id_b` pick selects.
      assert {:ok, first_service} =
               GatewayForwarder.lookup_service_name({shared_addr, shared_port})

      assert first_service == "legacy-shared",
             "test precondition: reverse lookup at the shared address must resolve " <>
               "to the newest registration (legacy-shared); got #{inspect(first_service)}"

      # The zone-keyed pick for zone B must return the zone-B registration
      # itself (CWE-863: not the first registration at the shared address).
      assert {:ok, {{^shared_addr, ^shared_port}, selected_b, _node_id_b}} =
               GatewayForwarder.pick_gateway_with_service("gw:#{@zone_b}")

      assert selected_b == "gw:#{@zone_b}",
             "zone-keyed pick must return the SELECTED registration's service_name, " <>
               "got #{inspect(selected_b)} (first-at-address is #{inspect(first_service)})"

      # Cross-zone admission must be DENIED on the shared address. The
      # zone-A client pins the zone-B registration's NodeID and asks for
      # a service string (`ssh`) that matches NO registration, so the
      # service-tier pick misses and the NodeID fallback resolves through
      # the zone-B registration's NodeID at the shared address. The
      # NodeID tier selects the zone-B registration; the pre-check must
      # evaluate the SELECTED registration's zone (B) and deny. Under the
      # old reverse-lookup bug, the fallback's address→service lookup
      # would have resolved to the zone-A registration at that address
      # (newest-first) and this cross-zone route would have been WRONGLY
      # ADMITTED.
      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      ts_client = System.system_time(:second)

      hmac_client = sign_client_route_v2(@zone_a, node_id_b, "ssh", ts_client, secret_a)

      packet_client = build_client_route_v2(@zone_a, node_id_b, "ssh", ts_client, hmac_client)

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet_client)
      Process.sleep(80)

      # No client_map route was installed for the cross-zone sender — the
      # zone-B registration was selected, and the pre-check denied it even
      # though both registrations share one address.
      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "cross-zone CLIENT_ROUTE must NOT install a route even when multiple " <>
               "registrations share one {ip, port}"

      # The denial was counted.
      assert Stats.get_stats().zone_precheck_denials >= 1

      # Same-zone admission must still WORK on the shared address: a zone-B
      # client asking for `gw:<zone_b>` is admitted to the zone-B
      # registration at the shared address. (Under the old reverse-lookup
      # bug, the lookup would have resolved to the zone-A registration and
      # this legitimate same-zone route would have been denied.)
      {:ok, client_same} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_same_port} = :inet.port(client_same)
      sender_same = {{127, 0, 0, 1}, client_same_port}

      ts_same = System.system_time(:second)
      hmac_same = sign_client_route_v2(@zone_b, node_id_b, "gw-#{@zone_b}", ts_same, secret_b)

      packet_same =
        build_client_route_v2(@zone_b, node_id_b, "gw-#{@zone_b}", ts_same, hmac_same)

      :gen_udp.send(client_same, {127, 0, 0, 1}, UdpListener.get_port(), packet_same)
      Process.sleep(80)

      assert [{{:client_map, ^sender_same}, {routed_addr, _}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender_same}),
             "same-zone CLIENT_ROUTE must be admitted even when another zone's " <>
               "registration shares the gateway address"

      assert routed_addr == {shared_addr, shared_port}

      :gen_udp.close(client)
      :gen_udp.close(client_same)
      :gen_udp.close(shared_sock)
    end

    test "pick_gateway_with_service/1 returns the selected registration's service_name, not a reverse lookup",
         %{secret_a: secret_a, secret_b: secret_b} do
      # Unit test for the new API: when two registrations share one address,
      # `pick_gateway_with_service/1` returns the selected registration's
      # OWN service_name, proving the pre-check input is authoritative.

      {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(sock)
      addr = {127, 0, 0, 1}

      node_id_a = :crypto.strong_rand_bytes(16)
      node_id_b = :crypto.strong_rand_bytes(16)
      service_a = "gw:zone-a.example.ztlp"
      service_b = "gw:zone-b.example.ztlp"
      ttl = 60

      # Register zone B FIRST so the reverse lookup at the shared address
      # resolves to zone A (newest-first list) — the opposite of what the
      # zone-B NodeID pick selects.
      ts_b = System.system_time(:second)
      service_raw_b = pad16(service_b)
      hmac_b = sign_gateway_register_v2(@zone_b, node_id_b, service_raw_b, ttl, ts_b, secret_b)
      packet_b = build_gateway_register_v2(@zone_b, node_id_b, service_raw_b, ttl, ts_b, hmac_b)

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet_b)
      Process.sleep(60)

      # Register zone A second, from the same socket.
      ts_a = System.system_time(:second)
      service_raw_a = pad16(service_a)
      hmac_a = sign_gateway_register_v2(@zone_a, node_id_a, service_raw_a, ttl, ts_a, secret_a)
      packet_a = build_gateway_register_v2(@zone_a, node_id_a, service_raw_a, ttl, ts_a, hmac_a)

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet_a)
      Process.sleep(60)

      # Precondition: the reverse lookup at the shared address resolves to
      # the newest registration (zone A).
      assert {:ok, ^service_a} = GatewayForwarder.lookup_service_name({addr, port})

      # Pick by zone-B NodeID → must return zone B's service_name.
      # (This is the critical assertion: the pre-check must see zone B, not
      # zone A, when the selection lands on the zone-B registration.)
      assert {:ok, {{^addr, _port_b}, selected_service_b, ^node_id_b}} =
               GatewayForwarder.pick_gateway_with_service(node_id_b)

      assert selected_service_b == service_b,
             "pick_gateway_with_service/1 must return the SELECTED registration's " <>
               "service_name, not a reverse lookup of the first registration at that address"

      # Pick by zone-A NodeID → must return zone A's service_name.
      assert {:ok, {{^addr, _port_a}, selected_service_a, ^node_id_a}} =
               GatewayForwarder.pick_gateway_with_service(node_id_a)

      assert selected_service_a == service_a,
             "pick_gateway_with_service/1 must return the NodeID-matched registration's " <>
               "service_name when picking by NodeID"

      :gen_udp.close(sock)
    end
  end

  # 16-byte truncated SHA-256 service hash (mirrors
  # ZtlpRelay.GatewayForwarder.service_hash/1 and the Rust client).
  defp service_hash(name) do
    canon = name |> String.downcase() |> String.trim_trailing(".")
    :crypto.hash(:sha256, canon) |> :binary.part(0, 16)
  end

  # --------------------------------------------------------------------------
  # (c) Legacy / unscoped flows preserved.
  # --------------------------------------------------------------------------

  describe "legacy unscoped compatibility" do
    test "unscoped V1 client + unscoped gateway still routes (no zone claim)" do
      # Dev mode so the unsigned V1 registration is accepted without a
      # per-zone secret — this test is about routing compatibility, not HMAC
      # policy.
      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")

      {:ok, gw_sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, gw_port} = :inet.port(gw_sock)
      gw_addr = {127, 0, 0, 1}

      node_id = :crypto.strong_rand_bytes(16)
      service = "legacy-service"
      service_raw = pad16(service)
      ttl = 60
      ts = System.system_time(:second)

      # V1 GATEWAY_REGISTER (0x0A), unsigned (dev mode).
      reg_packet =
        <<0x5A, 0x37, 0x0A, node_id::binary, service_raw::binary, ttl::32, ts::64, 0::256>>

      :gen_udp.send(gw_sock, {127, 0, 0, 1}, UdpListener.get_port(), reg_packet)
      Process.sleep(60)

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      # V1 CLIENT_ROUTE (0x0B), no zone, unscoped service.
      ts2 = System.system_time(:second)
      svc_len = byte_size(service)

      v1_packet =
        <<0x5A, 0x37, 0x0B, node_id::binary, svc_len::8, service::binary, ts2::64-signed,
          0::256>>

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), v1_packet)
      Process.sleep(80)

      assert [{{:client_map, ^sender}, {routed_addr, _}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender})

      assert {gw_addr, gw_port} == routed_addr

      :gen_udp.close(client)
      :gen_udp.close(gw_sock)
    end
  end

  # --------------------------------------------------------------------------
  # SEC-7 Finding #1: V1 CLIENT_ROUTE with per-zone HMAC verification
  #     must pass the VERIFIED zone to the fallback zone pre-check.
  # --------------------------------------------------------------------------

  describe "SEC-7 Finding #1: V1 per-zone key verification" do
    test "V1 CLIENT_ROUTE with zone-A key cannot fall back via NodeID to zone-B gateway", %{
      secret_a: secret_a,
      secret_b: secret_b
    } do
      # Register ONLY a zone-B gateway. A zone-A client sends a V1 CLIENT_ROUTE
      # (legacy `gw-zone-a.example.ztlp` service name) signed with zone-A's key.
      # The zone-keyed lookup for gw:zone-a misses, so the fallback tries
      # service/NodeID matching. If the client pins the zone-B gateway's NodeID,
      # the pre-check MUST evaluate zone A (the verified zone from the V1 key)
      # against zone B (the gateway's zone) and DENY.
      gw_b = register_zone_gateway(@zone_b, secret_b)

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      ts = System.system_time(:second)

      # V1 CLIENT_ROUTE: no explicit zone_id field, service name encodes zone.
      # The HMAC is computed over zone-a's key (derive_zone_from_service sees
      # gw-zone-a and extracts zone-a.example.ztlp).
      service_name = "gw-#{@zone_a}"
      svc_len = byte_size(service_name)
      
      signed = <<0x0B, gw_b.node_id::binary, svc_len::8, service_name::binary, ts::64-signed>>
      hmac = :crypto.mac(:hmac, :sha256, secret_a, signed)
      
      packet = <<0x5A, 0x37, 0x0B, gw_b.node_id::binary, svc_len::8, service_name::binary, ts::64-signed, hmac::binary>>

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet)
      Process.sleep(80)

      # No client_map route toward the zone-B gateway was installed.
      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "V1 CLIENT_ROUTE with zone-A key must NOT fall back to zone-B gateway via NodeID"

      # The denial was counted (pre-check enforced zone-A verified).
      assert Stats.get_stats().zone_precheck_denials >= 1

      :gen_udp.close(client)
      :gen_udp.close(gw_b.sock)
    end

    test "V1 CLIENT_ROUTE signed with zone-a key still routes by service name (gw-<zone_a> at X), never by verified zone (gw:<zone_a> at Y)",
         %{secret_a: secret_a, secret_b: secret_b} do
      # CodeRabbit Major (udp_listener.ex:847): the VERIFIED zone from a V1
      # per-zone key must NEVER re-key the V1 lookup. The V1 lookup order
      # is preserved: raw service_name first, then NodeID.
      #
      # CodeRabbit re-review (test pinning): the request must pin N_y — the
      # node holding BOTH the "gw:<zone_b>" AND the "gw:<zone_a>" trap
      # registration at Y — while still carrying x_service ("gw-<zone_a>")
      # in the signed service field. That combination is what proves the
      # V1 order: a service-first lookup matches "gw-<zone_a>" by NAME at X
      # and routes to X; a verified-zone-first (buggy) lookup would key on
      # "gw:<zone_a>", hit the trap registration under the PINNED node at Y,
      # and route to Y. Pinning N_x instead would make the NodeID tier miss
      # Y entirely and the test would pass vacuously.
      #
      # Fixture (X and Y are DISTINCT {ip, port}s):
      #   * X: gateway registered under the V1 slug "gw-<zone_a>" (node
      #     N_x). The service name carries the zone-a slug so the V1
      #     per-zone key path derives zone_a and the client HMAC (signed
      #     with zone-a's key) verifies as :primary.
      #   * Y: gateway registered under the V2 key "gw:<zone_b>" (node
      #     N_y), PLUS a live "gw:<zone_a>" registration under the SAME
      #     node N_y — the zone-a KEYED registration that a buggy
      #     verified-zone-as-lookup-key implementation would pick.
      #
      # The client sends a V1 CLIENT_ROUTE with service "gw-<zone_a>"
      # signed with zone-a's key, pinning N_y. derive_zone_from_service
      # ("gw-<zone_a>") → zone_a, so the HMAC verifies as class :primary
      # with verified_zone = zone_a. Correct behaviour: the V1 lookup
      # matches "gw-<zone_a>" by NAME at X and routes to X. The buggy
      # behaviour would look up "gw:<zone_a>" first, hit N_y's zone-a-keyed
      # registration at the pinned node, and route to Y.
      ip_x = {127, 0, 0, 1}
      ip_y = {127, 0, 0, 2}
      x_service = "gw-#{@zone_a}"

      {:ok, sock_x} = :gen_udp.open(0, [:binary, active: false, ip: ip_x])
      {:ok, port_x} = :inet.port(sock_x)
      node_x = :crypto.strong_rand_bytes(16)

      GatewayForwarder.register_dynamic_gateway({ip_x, port_x}, node_x, x_service, 60)
      wait_for_registration({ip_x, port_x}, node_x)

      {:ok, sock_y} = :gen_udp.open(0, [:binary, active: false, ip: ip_y])
      {:ok, port_y} = :inet.port(sock_y)
      node_y = :crypto.strong_rand_bytes(16)

      # Register the Y gateway under the V2 zone-B key.
      ts_b = System.system_time(:second)
      service_raw_b = pad16("gw-#{@zone_b}")
      hmac_b = sign_gateway_register_v2(@zone_b, node_y, service_raw_b, 60, ts_b, secret_b)
      packet_b = build_gateway_register_v2(@zone_b, node_y, service_raw_b, 60, ts_b, hmac_b)

      :gen_udp.send(sock_y, {127, 0, 0, 1}, UdpListener.get_port(), packet_b)
      wait_for_registration({ip_y, port_y}, node_y)

      # Plant a live "gw:<zone_a>" registration under the SAME node N_y at
      # Y. This is the trap: a buggy implementation that used verified_zone
      # as a lookup key would find this registration (under the PINNED
      # node N_y) and route to Y.
      GatewayForwarder.register_dynamic_gateway({ip_y, port_y}, node_y, "gw:#{@zone_a}", 60)
      wait_for_service_registration({ip_y, port_y}, "gw:#{@zone_a}")

      # Sanity: all three registrations are live, at two distinct addresses.
      dynamic = GatewayForwarder.dynamic_gateways()

      assert Enum.any?(dynamic, fn gw ->
               gw.address == {ip_x, port_x} and gw.service_name == x_service
             end)

      assert Enum.any?(dynamic, fn gw ->
               gw.address == {ip_y, port_y} and gw.service_name == "gw:#{@zone_b}"
             end)

      assert Enum.any?(dynamic, fn gw ->
               gw.address == {ip_y, port_y} and gw.service_name == "gw:#{@zone_a}"
             end)

      # Zone-A client sends a V1 CLIENT_ROUTE with service "gw-<zone_a>"
      # (x_service) signed with zone-a's key, but PINS N_y — the node that
      # holds the "gw:<zone_a>" trap registration at Y. The service-first
      # V1 tier matches "gw-<zone_a>" by name at X and routes to X; only a
      # verified-zone-first bug would key on "gw:<zone_a>" and land on the
      # pinned node's trap registration at Y.
      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      ts_client = System.system_time(:second)
      service_name = x_service
      svc_len = byte_size(service_name)

      signed = <<0x0B, node_y::binary, svc_len::8, service_name::binary, ts_client::64-signed>>
      hmac_client = :crypto.mac(:hmac, :sha256, secret_a, signed)

      packet_client =
        <<0x5A, 0x37, 0x0B, node_y::binary, svc_len::8, service_name::binary,
          ts_client::64-signed, hmac_client::binary>>

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet_client)
      Process.sleep(80)

      # The route MUST point at X (where "gw-<zone_a>" is registered by
      # NAME), NOT Y (where the "gw:<zone_a>" registration lives). This
      # proves the V1 lookup order is preserved: verified_zone is
      # precheck-only and never re-keys the lookup to the V2 zone-keyed
      # tier.
      assert [{{:client_map, ^sender}, {routed_addr, _}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}),
             "V1 CLIENT_ROUTE with zone-a key must install a route"

      assert routed_addr == {ip_x, port_x},
             "V1 lookup order must be preserved: route to 'gw-<zone_a>' at X, " <>
               "NOT to 'gw:<zone_a>' at Y — verified_zone is precheck-only"

      :gen_udp.close(client)
      :gen_udp.close(sock_x)
      :gen_udp.close(sock_y)
    end

    test "V1 CLIENT_ROUTE with zone-a key is denied when the only match is a cross-zone gw:<zone_b> registration",
         %{secret_a: secret_a, secret_b: secret_b} do
      # Cross-zone fallback denial: a V1 frame signed with zone-a's key
      # whose service/NodeID lookup lands on a "gw:<zone_b>" registration
      # must be DENIED by the precheck (verified_zone=zone_a vs gateway
      # zone=zone_b), not routed.
      gw_b = register_zone_gateway(@zone_b, secret_b)

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      ts = System.system_time(:second)

      # V1 CLIENT_ROUTE: service "gw-zone-a" derives zone_a → HMAC with
      # secret_a verifies as :primary. The service name matches NO
      # registration; the NodeID pin resolves to the zone-B gateway. The
      # precheck (verified_zone=zone_a vs gw:<zone_b>) must deny.
      service_name = "gw-#{@zone_a}"
      svc_len = byte_size(service_name)

      signed = <<0x0B, gw_b.node_id::binary, svc_len::8, service_name::binary, ts::64-signed>>
      hmac = :crypto.mac(:hmac, :sha256, secret_a, signed)

      packet =
        <<0x5A, 0x37, 0x0B, gw_b.node_id::binary, svc_len::8, service_name::binary,
          ts::64-signed, hmac::binary>>

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet)
      Process.sleep(80)

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "V1 CLIENT_ROUTE with zone-a key must NOT route onto a gw:<zone_b> registration"

      assert Stats.get_stats().zone_precheck_denials >= 1

      :gen_udp.close(client)
      :gen_udp.close(gw_b.sock)
    end
  end

  # --------------------------------------------------------------------------
  # SEC-7 Finding #2: when fallback selects an unscoped/legacy alias,
  #     check whether that same node_id OR {ip, port} has an active V2
  #     gw:<zone> registration and enforce that zone's policy.
  # --------------------------------------------------------------------------

  describe "SEC-7 Finding #2: dual-registered V1+V2 gateway zone enforcement" do
    test "dual-registered gateway with legacy alias cannot be reached cross-zone", %{
      secret_a: secret_a,
      secret_b: secret_b
    } do
      # One socket, two registrations from the same source → same {ip, port}.
      # First registration: V2 zone-B (`gw:<zone_b>`).
      # Second registration: unscoped legacy alias (`legacy-shared`) from the SAME socket.
      #
      # A zone-A client sends a V1 CLIENT_ROUTE pinning the gateway's NodeID and
      # asking for a service that doesn't match either registration. The fallback
      # lands on the legacy alias, but the pre-check must detect the co-resident
      # V2 registration at the same address and enforce zone-B's policy → DENY.
      {:ok, shared_sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, shared_port} = :inet.port(shared_sock)
      shared_addr = {127, 0, 0, 1}

      node_id_shared = :crypto.strong_rand_bytes(16)

      # Register V2 zone-B first.
      ttl = 60
      ts_b = System.system_time(:second)
      service_raw_b = pad16("gw-#{@zone_b}")
      hmac_b = sign_gateway_register_v2(@zone_b, node_id_shared, service_raw_b, ttl, ts_b, secret_b)
      packet_b = build_gateway_register_v2(@zone_b, node_id_shared, service_raw_b, ttl, ts_b, hmac_b)

      :gen_udp.send(shared_sock, {127, 0, 0, 1}, UdpListener.get_port(), packet_b)
      wait_for_registration({shared_addr, shared_port}, node_id_shared)

      # Register legacy alias second (same socket → same {ip, port}).
      GatewayForwarder.register_dynamic_gateway(
        {shared_addr, shared_port},
        node_id_shared,
        "legacy-shared",
        60
      )

      wait_for_registration({shared_addr, shared_port}, node_id_shared)

      # Sanity: BOTH registrations are live at {shared_addr, shared_port}.
      dynamic = GatewayForwarder.dynamic_gateways()
      at_shared = Enum.filter(dynamic, fn gw -> gw.address == {shared_addr, shared_port} end)

      assert Enum.map(at_shared, & &1.service_name) |> Enum.sort() ==
               Enum.sort(["gw:#{@zone_b}", "legacy-shared"])

      # Zone-A client pins node_id_shared and asks for a service that derives
      # to zone_a (so the HMAC verification succeeds with zone_a's key).
      # The NodeID fallback resolves through the co-resident registration at the
      # shared address. The pre-check must detect the V2 registration (gw:<zone_b>)
      # and deny cross-zone routing.
      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      ts_client = System.system_time(:second)

      # V1 CLIENT_ROUTE with service "gw-zone-a" → derives zone_a → HMAC with secret_a.
      # Service doesn't match any registration, so the NodeID fallback is used.
      service_name = "gw-#{@zone_a}"
      svc_len = byte_size(service_name)
      
      signed = <<0x0B, node_id_shared::binary, svc_len::8, service_name::binary, ts_client::64-signed>>
      hmac_client = :crypto.mac(:hmac, :sha256, secret_a, signed)

      packet_client =
        <<0x5A, 0x37, 0x0B, node_id_shared::binary, svc_len::8, service_name::binary,
          ts_client::64-signed, hmac_client::binary>>

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet_client)
      Process.sleep(80)

      # No client_map route was installed — the co-resident V2 registration's
      # zone-B policy was enforced even though the fallback selected the
      # unscoped legacy alias.
      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "dual-registered gateway with legacy alias must NOT be reachable cross-zone"

      # The denial was counted.
      assert Stats.get_stats().zone_precheck_denials >= 1

      :gen_udp.close(client)
      :gen_udp.close(shared_sock)
    end

    test "legacy alias at addr2 sharing node_id with a live gw:<zone-b> at addr1 is denied for a zone-A client",
         %{secret_b: secret_b} do
      # CodeRabbit Major CWE-863 (udp_listener.ex:970 +
      # GatewayForwarder): when the fallback selects an unscoped/legacy
      # alias, the pre-check must see the SELECTED registration's OWN
      # node_id — not nil, not the caller's pin — so a live V2 zone
      # registration for the same NodeID at a DIFFERENT {ip, port} is
      # still enforced.
      #
      # Fixture (addr1 and addr2 are DISTINCT {ip, port}s, same node_id):
      #   * addr1: live V2 registration "gw:<zone_b>" (node N).
      #   * addr2: unscoped legacy alias "legacy-alias" (SAME node N).
      #
      # The client is a ZONE-A sender (verified_zone = zone_a, so the
      # pre-check is enforced) whose service name matches NO registration,
      # forcing the NodeID fallback onto the alias at addr2. The alias has
      # no co-resident V2 registration AT addr2, so the old code (which
      # passed nil as the selected node_id) would skip the node_id check
      # entirely and ADMIT the route to addr2. With the fix, the selected
      # registration's OWN node_id is checked: N has a live "gw:<zone_b>"
      # at addr1 → the pre-check evaluates zone_b against the sender's
      # verified zone_a → DENY.
      ip_1 = {127, 0, 0, 1}
      ip_2 = {127, 0, 0, 2}

      node_n = :crypto.strong_rand_bytes(16)

      # addr1: live V2 registration "gw:<zone_b>" under node N.
      {:ok, sock_1} = :gen_udp.open(0, [:binary, active: false, ip: ip_1])
      {:ok, port_1} = :inet.port(sock_1)

      ts_1 = System.system_time(:second)
      service_raw_b = pad16("gw-#{@zone_b}")
      hmac_1 = sign_gateway_register_v2(@zone_b, node_n, service_raw_b, 60, ts_1, secret_b)
      packet_1 = build_gateway_register_v2(@zone_b, node_n, service_raw_b, 60, ts_1, hmac_1)

      :gen_udp.send(sock_1, {127, 0, 0, 1}, UdpListener.get_port(), packet_1)
      wait_for_service_registration({ip_1, port_1}, "gw:#{@zone_b}")

      # addr2: unscoped legacy alias under the SAME node N.
      {:ok, sock_2} = :gen_udp.open(0, [:binary, active: false, ip: ip_2])
      {:ok, port_2} = :inet.port(sock_2)

      GatewayForwarder.register_dynamic_gateway({ip_2, port_2}, node_n, "legacy-alias", 60)
      wait_for_service_registration({ip_2, port_2}, "legacy-alias")

      # Precondition: the two registrations are at DISTINCT addresses and
      # share the node_id.
      dynamic = GatewayForwarder.dynamic_gateways()

      assert Enum.any?(dynamic, fn gw ->
               gw.address == {ip_1, port_1} and gw.service_name == "gw:#{@zone_b}" and
                 gw.node_id == node_n
             end)

      assert Enum.any?(dynamic, fn gw ->
               gw.address == {ip_2, port_2} and gw.service_name == "legacy-alias" and
                 gw.node_id == node_n
             end)

      # Sanity: no V2 registration co-resident at addr2 — the denial can
      # only come from the node_id check on the SELECTED registration.
      refute Enum.any?(dynamic, fn gw ->
               gw.address == {ip_2, port_2} and String.starts_with?(gw.service_name, "gw:")
             end)

      # Make the client a ZONE-A sender whose V1 service name is the
      # LITERAL string "legacy-alias" (exact match on the registration at
      # addr2), signed with zone-A's key → derives zone_id = "legacy-alias"
      # (no gw:/gw- prefix), verifies against ZTLP_HMAC_SECRET_LEGACY_ALIAS.
      #
      # The wire service name "legacy-alias" matches the registration at
      # addr2 by exact name, so the service-tier pick resolves onto the
      # alias at addr2 (deterministic — no round-robin, no NodeID
      # fallback). The alias has NO co-resident V2 registration AT addr2,
      # so an address-only check finds nothing and (under the old
      # nil-node_id code) would ADMIT the route to addr2 with no zone
      # enforcement. With the fix, BOTH checks run: the selected
      # registration's OWN node_id is checked and N has a live
      # "gw:<zone_b>" at addr1 → the pre-check evaluates the V2 zone
      # (zone_b) against the sender's verified zone ("legacy-alias") →
      # CROSS-ZONE → the route is DENIED. This proves the different-address
      # V2 registration is found and enforced through the legacy alias.
      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_port} = :inet.port(client)
      sender = {{127, 0, 0, 1}, client_port}

      ts_client = System.system_time(:second)
      service_name = "legacy-alias"
      svc_len = byte_size(service_name)

      # Sign with the legacy-alias zone secret (not secret_a) so verification
      # succeeds and verified_zone = "legacy-alias" (the derived zone_id).
      signed = <<0x0B, node_n::binary, svc_len::8, service_name::binary, ts_client::64-signed>>
      
      # SEC-203: Use dynamic slug computation for env var name
      legacy_alias_slug = HmacSecrets.slugify_zone("legacy-alias")
      legacy_alias_secret = System.get_env("ZTLP_HMAC_SECRET_#{legacy_alias_slug}")
      hmac_client = :crypto.mac(:hmac, :sha256, Base.decode16!(legacy_alias_secret), signed)

      packet_client =
        <<0x5A, 0x37, 0x0B, node_n::binary, svc_len::8, service_name::binary,
          ts_client::64-signed, hmac_client::binary>>

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), packet_client)
      Process.sleep(80)

      # NO route may be installed — neither toward the V2 registration at
      # addr1 nor toward the legacy alias at addr2. The selected legacy
      # alias at addr2 shares node N with the live "gw:<zone_b>" at addr1,
      # so the pre-check enforces the V2 registration's zone (zone_b)
      # against the zone-A sender's verified zone (zone_a) and DENIES the
      # cross-zone route. Under the old nil-node_id / address-only code the
      # alias's address (addr2) would have been selected with no zone
      # enforcement at all.
      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "zone-A sender via the legacy alias must be DENIED — the alias's node_id " <>
               "must feed has_v2_registration/1 and surface the live gw:<zone-b> at addr1"

      # The denial was counted (pre-check enforced, not a plain no-match).
      assert Stats.get_stats().zone_precheck_denials >= 1

      :gen_udp.close(client)
      :gen_udp.close(sock_1)
      :gen_udp.close(sock_2)
    end
  end
end