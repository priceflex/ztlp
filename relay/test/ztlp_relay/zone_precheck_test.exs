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

  alias ZtlpRelay.{GatewayForwarder, UdpListener, Stats}

  @zone_a "zone-a.example.ztlp"
  @zone_b "zone-b.example.ztlp"

  # --------------------------------------------------------------------------
  # Setup / teardown — isolate env, ETS, and the gateway forwarder.
  # --------------------------------------------------------------------------

  setup do
    Stats.reset()

    saved = %{
      mode: System.get_env("ZTLP_RELAY_HMAC_MODE"),
      secret_a: System.get_env("ZTLP_HMAC_SECRET_ZONE_A_EXAMPLE_ZTLP"),
      secret_b: System.get_env("ZTLP_HMAC_SECRET_ZONE_B_EXAMPLE_ZTLP"),
      legacy: System.get_env("ZTLP_RELAY_REGISTRATION_SECRET")
    }

    on_exit(fn ->
      for {name, val} <- [
            {"ZTLP_RELAY_HMAC_MODE", saved.mode},
            {"ZTLP_HMAC_SECRET_ZONE_A_EXAMPLE_ZTLP", saved.secret_a},
            {"ZTLP_HMAC_SECRET_ZONE_B_EXAMPLE_ZTLP", saved.secret_b},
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
    System.put_env("ZTLP_HMAC_SECRET_ZONE_A_EXAMPLE_ZTLP", Base.encode16(secret_a))
    System.put_env("ZTLP_HMAC_SECRET_ZONE_B_EXAMPLE_ZTLP", Base.encode16(secret_b))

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
    Process.sleep(60)

    %{sock: sock, addr: addr, port: port, node_id: node_id}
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

    test "unscoped client HELLO with no route is not zone-restricted (legacy)", %{
      secret_a: _secret_a,
      secret_b: _secret_b
    } do
      # A client with NO CLIENT_ROUTE (no zone claim, no client_map) sends a
      # HELLO. There is no zone binding to enforce, so the relay applies the
      # pre-existing behaviour: forward to a resolved gateway. This test only
      # asserts the relay does not crash / drop the legacy path — the point
      # is that zone enforcement is opt-in via zone-scoped admission.
      gw_b = register_zone_gateway(@zone_b, :crypto.strong_rand_bytes(32))

      {:ok, client} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      session_id = :crypto.strong_rand_bytes(12)

      hello =
        ZtlpRelay.Packet.build_handshake(:hello, session_id, dst_svc_id: <<0::128>>)
        |> ZtlpRelay.Packet.serialize()

      :gen_udp.send(client, {127, 0, 0, 1}, UdpListener.get_port(), hello)

      # Legacy round-robin may or may not pick gw_b; we only require the
      # listener stays alive and the packet is processed (no crash).
      Process.sleep(100)
      assert is_pid(GenServer.whereis(ZtlpRelay.UdpListener))

      :gen_udp.close(client)
      :gen_udp.close(gw_b.sock)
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
end