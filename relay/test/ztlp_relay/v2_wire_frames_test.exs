defmodule ZtlpRelay.V2WireFramesTest do
  @moduledoc """
  Wire-format + integration tests for the V2 registration frames added in
  Task #2 Phase 1.5:

  - `GATEWAY_REGISTER_V2` (type byte `0x0E`)
  - `CLIENT_ROUTE_V2`     (type byte `0x0F`)

  These frames carry an explicit `zone_id` field so per-zone HMAC verification
  no longer relies on the V1 `gw-<zone>` service-name convention.

  The full byte layout is documented in `docs/per_zone_hmac_design.md` §
  "Wire format" and at the top of the `handle_gateway_register_v2/2` and
  `handle_client_route_v2/3` handlers in
  `relay/lib/ztlp_relay/udp_listener.ex`.

  The unit tests below pin down:

  1. The encoding rule for `signed_material` (what HMAC-SHA256 is computed
     over) — independent of any UDP listener state.
  2. The integration boundary against a live `ZtlpRelay.UdpListener` socket
     — proving the new dispatch arms hand off to `HmacSecrets` correctly
     and that GATEWAY_REGISTER_V2 + CLIENT_ROUTE_V2 install the expected
     state (registered gateway, client_map ETS entry) on success and
     install nothing on rejection.

  The cross-tenant hijack test is the headline security assertion: a
  registration signed with zone B's secret but claiming zone A in the V2
  `zone_id` field MUST be rejected even when zone A has no secret of its
  own configured — i.e., zone B's leaked secret cannot be used to register
  ANY other zone.
  """
  use ExUnit.Case, async: false

  alias ZtlpRelay.{GatewayForwarder, UdpListener, HmacSecrets}
  # Dynamic env var name helpers (SEC-203: slugify_zone changed)
  defp env_for(zone), do: "ZTLP_HMAC_SECRET_" <> HmacSecrets.slugify_zone(zone)


  # ---------------------------------------------------------------------------
  # Wire-format unit tests (no UDP, no env vars)
  # ---------------------------------------------------------------------------
  #
  # These tests don't talk to a listener — they just lock down the byte
  # layout and the signed-material encoding rule for V2 frames. Useful for
  # catching accidental wire changes (e.g., somebody adding a field to V2
  # without bumping to V3).

  describe "V2 wire encoding (offline)" do
    test "GATEWAY_REGISTER_V2 byte layout: 3 + 1 + zone_len + 16 + 16 + 4 + 8 + 32" do
      zone_id = "acme.ztlp"
      zone_len = byte_size(zone_id)
      node_id = :crypto.strong_rand_bytes(16)
      service_raw = pad16("gw-acme")
      ttl = 60
      timestamp = 1_700_000_000
      hmac = :crypto.strong_rand_bytes(32)

      packet = build_gateway_register_v2(zone_id, node_id, service_raw, ttl, timestamp, hmac)

      # 3 (magic+type) + 1 (zone_len) + zone_len + 16 + 16 + 4 + 8 + 32
      assert byte_size(packet) == 3 + 1 + zone_len + 16 + 16 + 4 + 8 + 32

      assert <<0x5A, 0x37, 0x0E, ^zone_len::8, ^zone_id::binary-size(zone_len), rest::binary>> =
               packet

      assert byte_size(rest) == 16 + 16 + 4 + 8 + 32
    end

    test "CLIENT_ROUTE_V2 byte layout: 3 + 1 + zone_len + 16 + 1 + svc_len + 8 + 32" do
      zone_id = "tenant1.ztlp"
      svc = "gw-tenant1"
      node_id = :crypto.strong_rand_bytes(16)
      timestamp = 1_700_000_000
      hmac = :crypto.strong_rand_bytes(32)

      packet = build_client_route_v2(zone_id, node_id, svc, timestamp, hmac)

      expected_size = 3 + 1 + byte_size(zone_id) + 16 + 1 + byte_size(svc) + 8 + 32
      assert byte_size(packet) == expected_size
    end

    test "signed material for GATEWAY_REGISTER_V2 excludes wire magic and hmac field" do
      zone_id = "acme"
      node_id = :crypto.strong_rand_bytes(16)
      service_raw = pad16("gw-acme")
      ttl = 60
      timestamp = 1_700_000_000

      expected =
        <<0x0E, byte_size(zone_id)::8, zone_id::binary, node_id::binary, service_raw::binary,
          ttl::32, timestamp::64>>

      assert byte_size(expected) == 1 + 1 + byte_size(zone_id) + 16 + 16 + 4 + 8
      # First byte is the type (0x0E), NOT the wire magic (0x5A 0x37).
      assert <<0x0E, _::binary>> = expected
    end

    test "signed material for CLIENT_ROUTE_V2 excludes wire magic and hmac field" do
      zone_id = "acme"
      node_id = :crypto.strong_rand_bytes(16)
      svc = "gw-acme"
      timestamp = 1_700_000_000

      expected =
        <<0x0F, byte_size(zone_id)::8, zone_id::binary, node_id::binary, byte_size(svc)::8,
          svc::binary, timestamp::64-signed>>

      assert byte_size(expected) ==
               1 + 1 + byte_size(zone_id) + 16 + 1 + byte_size(svc) + 8

      assert <<0x0F, _::binary>> = expected
    end

    test "V1 (0x0A/0x0B) and V2 (0x0E/0x0F) type bytes are disjoint" do
      assert 0x0A != 0x0E
      assert 0x0B != 0x0F
      # Also disjoint from the proto control-frame types (0x07 ENROLL, etc.)
      # and from FRAME_ACK_V2 (0x10) used on the data plane:
      for v1_v2 <- [0x0A, 0x0B, 0x0E, 0x0F],
          other <- [0x00, 0x01, 0x06, 0x07, 0x08, 0x10, 0x11, 0x12] do
        assert v1_v2 != other
      end
    end
  end

  # ---------------------------------------------------------------------------
  # Integration tests against a live UdpListener (real :gen_udp sockets)
  # ---------------------------------------------------------------------------

  describe "GATEWAY_REGISTER_V2 over the wire" do
    setup [:reset_env, :ensure_forwarder]

    test "prod mode + matching per-zone secret accepts and registers the gateway" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      zone_id = "acme.ztlp"
      acme_secret = :crypto.strong_rand_bytes(32)
      System.put_env(env_for("acme.ztlp"), Base.encode16(acme_secret))
      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      node_id = send_gateway_register_v2(zone_id, "gw-acme", acme_secret)

      dynamic = GatewayForwarder.dynamic_gateways()
      assert Enum.find(dynamic, fn gw -> gw.node_id == node_id end) != nil
    end

    test "V2 registration is routable under gw:<zone_id> (collision-safe routing key)" do
      # This locks down the C-prime / v0.30.5 routing-key change. A V2
      # register MUST land in the routing table under "gw:<zone_id>" so
      # clients asking for the new collision-safe slug can reach it
      # — REGARDLESS of what V1 service_name field the gateway also sent
      # on the wire (which is determined by the operator's
      # --service-name flag and may collide across tenants).
      #
      # See docs/plans/2026-05-24-zone-keyed-gateway-register-IMPL.md
      # §"Step 4 — Switch relay routing key to gw:<zone_id> for V2".
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      zone_id = "techrockstars.ztlp"
      secret = :crypto.strong_rand_bytes(32)
      System.put_env(env_for("techrockstars.ztlp"), Base.encode16(secret))
      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      # Gateway sends V1 service_name = "gw-tech-rockst" (the legacy
      # truncated org slug) but zone_id = full canonical zone. After
      # acceptance the dynamic-gateway entry's service_name should be
      # the V2 routing key "gw:techrockstars.ztlp", NOT "gw-tech-rockst".
      node_id = send_gateway_register_v2(zone_id, "gw-tech-rockst", secret)

      dynamic = GatewayForwarder.dynamic_gateways()
      gw = Enum.find(dynamic, fn entry -> entry.node_id == node_id end)
      assert gw != nil, "V2 register should produce a dynamic_gateways entry"

      assert gw.service_name == "gw:techrockstars.ztlp",
             "V2 routing key must be 'gw:<zone>'; got: #{inspect(gw.service_name)}"
    end

    test "two tenants colliding under V1 truncation are independently routable under V2" do
      # Regression for the headline production bug this PR fixes:
      # `Tech Rockstars` and `Tech Rockstars Test` both slugify to
      # `gw-tech-rockst` under V1. Under V2 they live at distinct
      # routing keys and the relay can route to either independently.
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      tr_secret = :crypto.strong_rand_bytes(32)
      tr_test_secret = :crypto.strong_rand_bytes(32)
      System.put_env(env_for("techrockstars.ztlp"), Base.encode16(tr_secret))
      System.put_env(env_for("test.ztlp"), Base.encode16(tr_test_secret))
      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      # Both tenants — same V1 truncated service_name, different zones.
      node_tr = send_gateway_register_v2("techrockstars.ztlp", "gw-tech-rockst", tr_secret)
      node_tr_test = send_gateway_register_v2("test.ztlp", "gw-tech-rockst", tr_test_secret)

      dynamic = GatewayForwarder.dynamic_gateways()
      gw_tr = Enum.find(dynamic, fn entry -> entry.node_id == node_tr end)
      gw_tr_test = Enum.find(dynamic, fn entry -> entry.node_id == node_tr_test end)

      assert gw_tr != nil, "techrockstars.ztlp gateway should be registered"
      assert gw_tr_test != nil, "test.ztlp gateway should be registered"

      assert gw_tr.service_name == "gw:techrockstars.ztlp"
      assert gw_tr_test.service_name == "gw:test.ztlp"
      refute gw_tr.service_name == gw_tr_test.service_name,
             "Two zones MUST have distinct V2 routing keys"
    end

    test "prod mode + secret for zone A signing for zone B REJECTS (cross-tenant hijack)" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      acme_secret = :crypto.strong_rand_bytes(32)
      evil_secret = :crypto.strong_rand_bytes(32)
      System.put_env(env_for("acme.ztlp"), Base.encode16(acme_secret))
      System.put_env(env_for("evil.ztlp"), Base.encode16(evil_secret))
      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      # Sign with EVIL's secret but claim the zone_id field is "acme.ztlp".
      # The V2 frame's explicit zone_id forces the verifier to look up
      # acme.ztlp's key, NOT evil.ztlp's. So this must reject regardless
      # of which gateway name the attacker chose.
      node_id = send_gateway_register_v2("acme.ztlp", "gw-acme", evil_secret)

      dynamic = GatewayForwarder.dynamic_gateways()
      assert Enum.find(dynamic, fn gw -> gw.node_id == node_id end) == nil
    end

    test "prod mode + no secret configured for the claimed zone REJECTS" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      System.delete_env(env_for("acme.ztlp"))
      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      # Sign with anything — the verifier rejects pre-HMAC because the
      # claimed zone has no key configured at all.
      node_id = send_gateway_register_v2("acme.ztlp", "gw-acme", :crypto.strong_rand_bytes(32))

      dynamic = GatewayForwarder.dynamic_gateways()
      assert Enum.find(dynamic, fn gw -> gw.node_id == node_id end) == nil
    end

    test "rotation: signing with a grace key is accepted" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      primary = :crypto.strong_rand_bytes(32)
      grace = :crypto.strong_rand_bytes(32)

      System.put_env(
        env_for("acme.ztlp"),
        Base.encode16(primary) <> "," <> Base.encode16(grace)
      )

      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      # The relay accepts both primary and grace keys for VERIFICATION;
      # signing with the grace key (e.g., a still-rotating gateway) must
      # be honored during the overlap window.
      node_id = send_gateway_register_v2("acme.ztlp", "gw-acme", grace)

      dynamic = GatewayForwarder.dynamic_gateways()
      assert Enum.find(dynamic, fn gw -> gw.node_id == node_id end) != nil
    end

    test "dev mode accepts any HMAC (backward-compat with V1 dev mode)" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")
      System.delete_env(env_for("acme.ztlp"))
      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      node_id = send_gateway_register_v2("acme.ztlp", "gw-acme", :crypto.strong_rand_bytes(32))

      dynamic = GatewayForwarder.dynamic_gateways()
      assert Enum.find(dynamic, fn gw -> gw.node_id == node_id end) != nil
    end

    test "malformed V2 frame (zone_len=0) is silently dropped without crashing the listener" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")
      port = UdpListener.get_port()

      # zone_len = 0 violates the 1..=63 range guard
      bad = <<0x5A, 0x37, 0x0E, 0::8, 0::128, 0::128, 0::32, 0::64, 0::256>>

      {:ok, sock} = :gen_udp.open(0, [:binary])
      :gen_udp.send(sock, {127, 0, 0, 1}, port, bad)
      :gen_udp.close(sock)
      Process.sleep(50)

      # Listener must still be alive and accepting packets afterwards.
      assert is_pid(GenServer.whereis(ZtlpRelay.UdpListener))
    end

    test "invalid UTF-8 zone bytes in V2 frame do not crash the listener (Greptile P1)" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")
      port = UdpListener.get_port()

      # The V2 parser only length-checks the zone field — raw invalid
      # UTF-8 bytes reach HmacSecrets.slugify_zone/1 (via secret lookup).
      # String.to_charlist/1 inside slugify_zone would raise
      # UnicodeConversionError and take down the shared UdpListener.
      original_pid = Process.whereis(UdpListener)
      invalid_zone = <<255, 254, 253, 65, 0xC0, 0x80>>
      zone_len = byte_size(invalid_zone)

      node_id = :crypto.strong_rand_bytes(16)
      service_raw = pad16("gw-acme")
      ttl = 60
      timestamp = System.system_time(:second)
      hmac = :crypto.mac(:hmac, :sha256, :crypto.strong_rand_bytes(32), <<>>)

      frame =
        <<0x5A, 0x37, 0x0E, zone_len::8, invalid_zone::binary-size(zone_len),
          node_id::binary-size(16), service_raw::binary-size(16), ttl::32, timestamp::64,
          hmac::binary-size(32)>>

      {:ok, sock} = :gen_udp.open(0, [:binary])
      :gen_udp.send(sock, {127, 0, 0, 1}, port, frame)
      :gen_udp.close(sock)
      Process.sleep(100)

      # Listener PID must survive (not merely be alive — a supervised
      # restart would produce a new PID).
      assert Process.whereis(UdpListener) == original_pid,
             "Listener PID should survive invalid UTF-8 zone bytes"
      assert Process.alive?(Process.whereis(UdpListener))

      # Secret lookup for the garbage zone must MISS (fail-closed): the
      # _BAD_ slug can never match an operator-configured env var, so no
      # per-zone secret is ever resolved for invalid UTF-8 zones. (In dev
      # mode the frame may still register as unverified — that is the
      # documented dev-mode behavior, not a security hole.)
      assert [] == HmacSecrets.verifying_secrets(invalid_zone)
      assert {:error, :not_configured} = HmacSecrets.primary_secret(invalid_zone)

      # And a follow-up valid frame still processes normally.
      node_id2 = send_gateway_register_v2("acme.ztlp", "gw-acme", :crypto.strong_rand_bytes(32))
      assert is_pid(GenServer.whereis(ZtlpRelay.UdpListener))
      assert Process.alive?(Process.whereis(ZtlpRelay.UdpListener))
      _ = node_id2
    end
  end

  describe "CLIENT_ROUTE_V2 over the wire" do
    setup [:reset_env, :ensure_forwarder, :clean_ets]

    test "prod mode + matching per-zone secret installs the client_map entry" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      acme_secret = :crypto.strong_rand_bytes(32)
      System.put_env(env_for("acme.ztlp"), Base.encode16(acme_secret))
      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      # Register a fake backend gateway for the target service first so
      # `pick_gateway_for_service/1` resolves.
      gw_addr = {{10, 0, 0, 99}, 23097}
      service_name = "gw-acme"

      GatewayForwarder.register_dynamic_gateway(
        gw_addr,
        :crypto.strong_rand_bytes(16),
        service_name,
        60
      )

      Process.sleep(20)

      {sender, _node_id} = send_client_route_v2("acme.ztlp", service_name, acme_secret)

      assert [{{:client_map, ^sender}, {^gw_addr, _inserted_at}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender})
    end

    test "prod mode + cross-tenant hijack on CLIENT_ROUTE_V2 REJECTS" do
      System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
      acme_secret = :crypto.strong_rand_bytes(32)
      evil_secret = :crypto.strong_rand_bytes(32)
      System.put_env(env_for("acme.ztlp"), Base.encode16(acme_secret))
      System.put_env(env_for("evil.ztlp"), Base.encode16(evil_secret))
      System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

      gw_addr = {{10, 0, 0, 99}, 23097}
      service_name = "gw-acme"

      GatewayForwarder.register_dynamic_gateway(
        gw_addr,
        :crypto.strong_rand_bytes(16),
        service_name,
        60
      )

      Process.sleep(20)

      # Sign with EVIL's secret but claim zone_id = "acme.ztlp" — reject.
      {sender, _node_id} = send_client_route_v2("acme.ztlp", service_name, evil_secret)

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == []
    end
  end

  # ---------------------------------------------------------------------------
  # Helpers
  # ---------------------------------------------------------------------------

  defp reset_env(_ctx) do
    acme_slug = HmacSecrets.slugify_zone("acme.ztlp")
    evil_slug = HmacSecrets.slugify_zone("evil.ztlp")
    env_acme = "ZTLP_HMAC_SECRET_#{acme_slug}"
    env_evil = "ZTLP_HMAC_SECRET_#{evil_slug}"

    saved = %{
      mode: System.get_env("ZTLP_RELAY_HMAC_MODE"),
      acme: System.get_env(env_acme),
      evil: System.get_env(env_evil),
      legacy: System.get_env("ZTLP_RELAY_REGISTRATION_SECRET")
    }

    on_exit(fn ->
      for {name, val} <- [
            {"ZTLP_RELAY_HMAC_MODE", saved.mode},
            {env_acme, saved.acme},
            {env_evil, saved.evil},
            {"ZTLP_RELAY_REGISTRATION_SECRET", saved.legacy}
          ] do
        case val do
          nil -> System.delete_env(name)
          v -> System.put_env(name, v)
        end
      end
    end)

    :ok
  end

  defp ensure_forwarder(_ctx) do
    case GenServer.whereis(GatewayForwarder) do
      nil ->
        {:ok, _pid} = GatewayForwarder.start_link()

      _pid ->
        :ok
    end

    GatewayForwarder.clear_all()
    :ok
  end

  defp clean_ets(_ctx) do
    if :ets.info(:ztlp_forwarded_quic_tuples, :name) != :undefined do
      :ets.delete_all_objects(:ztlp_forwarded_quic_tuples)
    end

    :ok
  end

  defp pad16(svc) do
    svc <> String.duplicate(<<0>>, 16 - byte_size(svc))
  end

  defp build_gateway_register_v2(zone_id, node_id, service_raw, ttl, timestamp, hmac) do
    zone_len = byte_size(zone_id)

    <<0x5A, 0x37, 0x0E, zone_len::8, zone_id::binary, node_id::binary, service_raw::binary,
      ttl::32, timestamp::64, hmac::binary>>
  end

  defp build_client_route_v2(zone_id, node_id, service_name, timestamp, hmac) do
    zone_len = byte_size(zone_id)
    svc_len = byte_size(service_name)

    <<0x5A, 0x37, 0x0F, zone_len::8, zone_id::binary, node_id::binary, svc_len::8,
      service_name::binary, timestamp::64-signed, hmac::binary>>
  end

  defp send_gateway_register_v2(zone_id, service, secret) do
    port = UdpListener.get_port()
    node_id = :crypto.strong_rand_bytes(16)
    service_raw = pad16(service)
    ttl = 60
    timestamp = System.system_time(:second)
    zone_len = byte_size(zone_id)

    signed =
      <<0x0E, zone_len::8, zone_id::binary, node_id::binary, service_raw::binary, ttl::32,
        timestamp::64>>

    hmac = :crypto.mac(:hmac, :sha256, secret, signed)
    packet = build_gateway_register_v2(zone_id, node_id, service_raw, ttl, timestamp, hmac)

    {:ok, sock} = :gen_udp.open(0, [:binary])
    :gen_udp.send(sock, {127, 0, 0, 1}, port, packet)
    :gen_udp.close(sock)
    Process.sleep(50)
    node_id
  end

  defp send_client_route_v2(zone_id, service_name, secret) do
    port = UdpListener.get_port()
    node_id = :crypto.strong_rand_bytes(16)
    timestamp = System.system_time(:second)
    zone_len = byte_size(zone_id)
    svc_len = byte_size(service_name)

    signed =
      <<0x0F, zone_len::8, zone_id::binary, node_id::binary, svc_len::8, service_name::binary,
        timestamp::64-signed>>

    hmac = :crypto.mac(:hmac, :sha256, secret, signed)

    packet = build_client_route_v2(zone_id, node_id, service_name, timestamp, hmac)

    {:ok, sock} = :gen_udp.open(0, [:binary])
    {:ok, client_port} = :inet.port(sock)
    sender = {{127, 0, 0, 1}, client_port}
    :gen_udp.send(sock, {127, 0, 0, 1}, port, packet)
    Process.sleep(50)
    :gen_udp.close(sock)
    {sender, node_id}
  end
end
