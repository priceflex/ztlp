defmodule ZtlpRelay.Rel2ClientRouteNonceTest do
  @moduledoc """
  REL-2 (PR #253) — CodeRabbit/Greptile review coverage: nonce-bearing
  CLIENT_ROUTE frames (V1 0x0B and V2 0x0F) submitted as REAL wire frames
  through `ZtlpRelay.UdpListener`.

  Proves:

    1. Multiple distinct same-second nonce-bearing V1 frames (and V2
       frames) are ALL accepted and install their client routes — the
       per-request nonce makes each signed material (and therefore each
       HMAC) unique, so 0 false replay collisions occur.
    2. Replaying an exact already-accepted nonce-bearing V1 frame (and
       V2 frame) is REJECTED as a replay by the UdpListener.
    3. A nonce-bearing frame with a tampered nonce byte (same HMAC,
       modified nonce) is REJECTED — proving the nonce is covered by
       HMAC verification.

  The pre-REL-2 V1 wire format signed
  `0x0B || node_id || svc_len || service || timestamp` with no per-request
  unique field, so two legitimate same-second connections produced
  identical frames and the replay cache could not tell them apart. The
  REL-2 nonce (8 bytes between timestamp and HMAC) is included in the
  signed material, making distinct requests distinguishable while
  exact replays remain detectable.
  """
  use ExUnit.Case, async: false

  alias ZtlpRelay.{GatewayForwarder, HmacSecrets, UdpListener}

  @zone_a "a.ex.ztlp"
  @zone_a_env "ZTLP_HMAC_SECRET_#{HmacSecrets.slugify_zone(@zone_a)}"

  # V1 routes by RAW service name first (derive_zone_from_service only
  # maps "gw-<zone>"/"gw:<zone>" prefixes to a zone), so V1 frames use a
  # plain service name. The per-zone secret env key for that service is
  # ZTLP_HMAC_SECRET_<slugified-service>.
  @v1_service "rel2-v1-test"
  @v1_service_env "ZTLP_HMAC_SECRET_#{HmacSecrets.slugify_zone(@v1_service)}"
  # V2 routes by "gw:<zone>", so V2 frames register a gateway under the
  # zone key and are signed with the zone secret.
  @v2_service "rel2-v2-svc"

  setup do
    replay_table = :ztlp_relay_client_route_replays
    quic_table = :ztlp_forwarded_quic_tuples

    secret = :crypto.strong_rand_bytes(32)

    saved = %{
      zone_a: System.get_env(@zone_a_env),
      v1: System.get_env(@v1_service_env),
      replays: replay_table_exists?(replay_table),
      quic: quic_table_exists?(quic_table)
    }

    System.put_env(@zone_a_env, Base.encode16(secret))
    System.put_env(@v1_service_env, Base.encode16(secret))
    ensure_table(replay_table)
    ensure_table(quic_table)
    :ets.delete_all_objects(replay_table)
    :ets.delete_all_objects(quic_table)

    # GatewayForwarder must be running for route installation.
    case GenServer.whereis(GatewayForwarder) do
      nil -> GatewayForwarder.start_link()
      _pid -> :ok
    end

    GatewayForwarder.clear_all()

    on_exit(fn ->
      restore_env(@zone_a_env, saved.zone_a)
      restore_env(@v1_service_env, saved.v1)
      restore_table(replay_table, saved.replays)
      restore_table(quic_table, saved.quic)
      GatewayForwarder.clear_all()
    end)

    %{secret: secret}
  end

  # ─────────────────────────────────────────────────────────────────────
  # Wire builders. The 8-byte nonce sits between the timestamp and the
  # HMAC and IS part of the signed material (mirrors the Rust client's
  # build_client_route_packet_with_nonce).
  # ─────────────────────────────────────────────────────────────────────

  # V1 CLIENT_ROUTE (0x0B) with nonce:
  #   0x5A 0x37 0x0B | node_id(16) | svc_len(1) | service | ts(8) | nonce(8) | hmac(32)
  defp v1_signed_material(node_id, service, ts, nonce) do
    <<0x0B, node_id::binary, byte_size(service)::8, service::binary, ts::64-signed,
      nonce::binary-size(8)>>
  end

  defp build_v1_nonce_frame(node_id, service, ts, nonce, secret) do
    signed = v1_signed_material(node_id, service, ts, nonce)
    hmac = :crypto.mac(:hmac, :sha256, secret, signed)

    <<0x5A, 0x37, 0x0B, node_id::binary, byte_size(service)::8, service::binary, ts::64-signed,
      nonce::binary-size(8), hmac::binary>>
  end

  # V2 CLIENT_ROUTE_V2 (0x0F) with nonce:
  #   0x5A 0x37 0x0F | zone_len(1) | zone | node_id(16) | svc_len(1)
  #   | service | ts(8) | nonce(8) | hmac(32)
  defp build_v2_nonce_frame(zone_id, node_id, service, ts, nonce, secret) do
    signed =
      <<0x0F, byte_size(zone_id)::8, zone_id::binary, node_id::binary, byte_size(service)::8,
        service::binary, ts::64-signed, nonce::binary-size(8)>>

    hmac = :crypto.mac(:hmac, :sha256, secret, signed)

    <<0x5A, 0x37, 0x0F, byte_size(zone_id)::8, zone_id::binary, node_id::binary,
      byte_size(service)::8, service::binary, ts::64-signed, nonce::binary-size(8),
      hmac::binary>>
  end

  # V2 GATEWAY_REGISTER (0x0E) so a zone-keyed "gw:<zone>" registration
  # exists for V2 route resolution.
  defp build_gw_register_v2(zone_id, node_id, service, ttl, ts, secret) do
    signed =
      <<0x0E, byte_size(zone_id)::8, zone_id::binary, node_id::binary, pad16(service)::binary,
        ttl::32, ts::64>>

    hmac = :crypto.mac(:hmac, :sha256, secret, signed)

    <<0x5A, 0x37, 0x0E, byte_size(zone_id)::8, zone_id::binary, node_id::binary,
      pad16(service)::binary, ttl::32, ts::64, hmac::binary>>
  end

  defp pad16(svc) do
    truncated = binary_part(svc, 0, min(byte_size(svc), 16))
    truncated <> :binary.copy(<<0>>, 16 - byte_size(truncated))
  end

  # ─────────────────────────────────────────────────────────────────────
  # Registration / polling helpers.
  # ─────────────────────────────────────────────────────────────────────

  # Register a plain-service gateway directly (no wire frame) so V1
  # CLIENT_ROUTE frames' raw-service-name lookup resolves.
  defp register_plain_gateway(service_name) do
    {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(sock)
    node_id = :crypto.strong_rand_bytes(16)

    GatewayForwarder.register_dynamic_gateway({{127, 0, 0, 1}, port}, node_id, service_name, 300)

    %{sock: sock, node_id: node_id}
  end

  # Send a real signed V2 GATEWAY_REGISTER so the "gw:<zone>" key exists
  # and is AUTHENTICATED (needed for the V2 zone pre-check to allow).
  defp register_zone_gateway_v2(secret) do
    {:ok, sock} = :gen_udp.open(0, [:binary, active: false, ip: {127, 0, 0, 1}])
    _port = :inet.port(sock)
    node_id = :crypto.strong_rand_bytes(16)
    ts = System.system_time(:second)

    packet =
      build_gw_register_v2(@zone_a, node_id, @v2_service, 300, ts, secret)

    :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), packet)

    deadline = System.monotonic_time(:millisecond) + 2000
    :ok = do_wait_registration(node_id, deadline)

    %{sock: sock, node_id: node_id}
  end

  defp do_wait_registration(node_id, deadline) do
    cond do
      System.monotonic_time(:millisecond) > deadline ->
        :timeout

      Enum.any?(GatewayForwarder.dynamic_gateways(), &(&1.node_id == node_id)) ->
        :ok

      true ->
        Process.sleep(10)
        do_wait_registration(node_id, deadline)
    end
  end

  defp send_and_wait_route(frame, timeout_ms) do
    {:ok, sock} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(sock)
    sender = {127, 0, 0, 1} |> then(&{&1, port})

    :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), frame)

    result = wait_for_route(sender, timeout_ms)
    {result, sender, sock}
  end

  defp wait_for_route(sender, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_for_route(sender, deadline)
  end

  defp do_wait_for_route(sender, deadline) do
    cond do
      System.monotonic_time(:millisecond) > deadline ->
        :timeout

      match?([{{:client_map, ^sender}, {_gw, _ts}}],
             :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender})) ->
        :ok

      true ->
        Process.sleep(10)
        do_wait_for_route(sender, deadline)
    end
  end

  defp replay_table_exists?(table), do: :ets.info(table, :name) != :undefined

  defp quic_table_exists?(table), do: :ets.info(table, :name) != :undefined

  defp ensure_table(table) do
    unless replay_table_exists?(table) do
      :ets.new(table, [:set, :public, :named_table])
    end
  end

  defp restore_table(table, existed?) do
    cond do
      not existed? and replay_table_exists?(table) -> :ets.delete(table)
      true -> :ok
    end
  end

  defp restore_env(key, nil), do: System.delete_env(key)
  defp restore_env(key, val), do: System.put_env(key, val)

  # ─────────────────────────────────────────────────────────────────────
  # 1. Multiple distinct same-second nonce-bearing frames ALL accepted.
  # ─────────────────────────────────────────────────────────────────────

  describe "distinct same-second nonce-bearing frames are all accepted (0 false collisions)" do
    test "V1: 5 distinct nonce-bearing frames in the same second all install routes", %{
      secret: secret
    } do
      _gw = register_plain_gateway(@v1_service)

      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)

      # All five frames share node_id + service + timestamp — the ONLY
      # difference is the nonce. Pre-REL-2 these would be byte-identical
      # and the replay cache would false-collide the 2nd..5th.
      frames =
        for i <- 1..5 do
          build_v1_nonce_frame(node_id, @v1_service, ts, <<i::64>>, secret)
        end

      # Sanity: distinct nonces → distinct HMACs (all unique signed
      # material), so the replay cache cannot collide them.
      hmacs = for f <- frames, do: binary_part(f, byte_size(f) - 32, 32)
      assert length(Enum.uniq(hmacs)) == 5

      senders =
        for frame <- frames do
          {result, sender, sock} = send_and_wait_route(frame, 1000)
          {result, sender, sock}
        end

      results = Enum.map(senders, &elem(&1, 0))
      assert results == [:ok, :ok, :ok, :ok, :ok],
             "all 5 distinct nonce-bearing V1 frames must be accepted, got: #{inspect(results)}"

      # Every sender's route is installed.
      for {_result, sender, sock} <- senders do
        assert [{_, {{_gw_ip, _gw_port}, _ts}}] =
                 :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}),
               "route must be installed for #{inspect(sender)}"

        :gen_udp.close(sock)
      end

      # All 5 HMACs recorded in the replay cache (none rejected).
      assert :ets.info(:ztlp_relay_client_route_replays, :size) >= 5
    end

    test "V2: 5 distinct nonce-bearing frames in the same second all install routes", %{
      secret: secret
    } do
      _gw = register_zone_gateway_v2(secret)

      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)

      frames =
        for i <- 1..5 do
          build_v2_nonce_frame(@zone_a, node_id, @v2_service, ts, <<i::64>>, secret)
        end

      hmacs = for f <- frames, do: binary_part(f, byte_size(f) - 32, 32)
      assert length(Enum.uniq(hmacs)) == 5

      senders =
        for frame <- frames do
          {result, sender, sock} = send_and_wait_route(frame, 1000)
          {result, sender, sock}
        end

      results = Enum.map(senders, &elem(&1, 0))
      assert results == [:ok, :ok, :ok, :ok, :ok],
             "all 5 distinct nonce-bearing V2 frames must be accepted, got: #{inspect(results)}"

      for {_result, sender, sock} <- senders do
        assert [{_, {{_gw_ip, _gw_port}, _ts}}] =
                 :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}),
               "route must be installed for #{inspect(sender)}"

        :gen_udp.close(sock)
      end

      assert :ets.info(:ztlp_relay_client_route_replays, :size) >= 5
    end
  end

  # ─────────────────────────────────────────────────────────────────────
  # 2. Exact replay of an accepted frame is REJECTED.
  # ─────────────────────────────────────────────────────────────────────

  describe "exact replay of an accepted frame is rejected" do
    test "V1: replaying an identical accepted frame from a second socket installs no route", %{
      secret: secret
    } do
      _gw = register_plain_gateway(@v1_service)

      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)
      nonce = <<42::64>>

      frame = build_v1_nonce_frame(node_id, @v1_service, ts, nonce, secret)

      # First delivery: accepted, route installed.
      {result1, sender1, sock1} = send_and_wait_route(frame, 1000)
      assert result1 == :ok

      # Second delivery: the EXACT same frame from a fresh socket
      # (captured-and-replayed). Same signed material → same HMAC → the
      # replay cache must reject it; no route for sender2.
      {:ok, sock2} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, port2} = :inet.port(sock2)
      sender2 = {{127, 0, 0, 1}, port2}

      # Deterministic barrier: send a valid probe frame, wait for its route
      :gen_udp.send(sock2, {127, 0, 0, 1}, UdpListener.get_port(), frame)

      # Poll for sender2's route NOT being installed
      deadline = System.monotonic_time(:millisecond) + 500
      Enum.reduce_while(1..50, :not_found, fn _, :not_found ->
        case :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender2}) do
          [] ->
            if System.monotonic_time(:millisecond) > deadline do
              {:halt, :timeout}
            else
              Process.sleep(10)
              {:cont, :not_found}
            end
          _ ->
            {:halt, :found}
        end
      end)

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender2}) == [],
             "replayed V1 frame must NOT install a route for the replay sender"

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, sender2}) == [],
             "replayed V1 frame must NOT plant a zone claim for the replay sender"

      # The original route survives untouched.
      assert [{_, {_gw, _ts}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender1}),
             "the first connection's V1 route must survive the replay rejection"

      :gen_udp.close(sock1)
      :gen_udp.close(sock2)
    end

    test "V2: replaying an identical accepted frame from a second socket installs no route", %{
      secret: secret
    } do
      _gw = register_zone_gateway_v2(secret)

      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)
      nonce = <<99::64>>

      frame = build_v2_nonce_frame(@zone_a, node_id, @v2_service, ts, nonce, secret)

      {result1, sender1, sock1} = send_and_wait_route(frame, 1000)
      assert result1 == :ok

      {:ok, sock2} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, port2} = :inet.port(sock2)
      sender2 = {{127, 0, 0, 1}, port2}

      # Deterministic barrier: send a valid probe frame, wait for its route
      :gen_udp.send(sock2, {127, 0, 0, 1}, UdpListener.get_port(), frame)

      # Poll for sender2's route NOT being installed
      deadline = System.monotonic_time(:millisecond) + 500
      Enum.reduce_while(1..50, :not_found, fn _, :not_found ->
        case :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender2}) do
          [] ->
            if System.monotonic_time(:millisecond) > deadline do
              {:halt, :timeout}
            else
              Process.sleep(10)
              {:cont, :not_found}
            end
          _ ->
            {:halt, :found}
        end
      end)

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender2}) == [],
             "replayed V2 frame must NOT install a route for the replay sender"

      assert [{_, {_gw, _ts}}] =
               :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender1}),
             "the first connection's V2 route must survive the replay rejection"

      :gen_udp.close(sock1)
      :gen_udp.close(sock2)
    end
  end

  # ─────────────────────────────────────────────────────────────────────
  # 3. Tampered nonce is REJECTED — the nonce is covered by the HMAC.
  # ─────────────────────────────────────────────────────────────────────

  describe "tampered nonce is rejected (nonce is covered by HMAC verification)" do
    test "V1: same HMAC with one modified nonce byte is rejected", %{secret: secret} do
      _gw = register_plain_gateway(@v1_service)

      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)
      nonce = <<1, 2, 3, 4, 5, 6, 7, 8>>

      frame = build_v1_nonce_frame(node_id, @v1_service, ts, nonce, secret)

      # Locate the nonce inside the wire frame: after magic(2) + type(1)
      # + node_id(16) + svc_len(1) + service + ts(8). Flip the first
      # nonce byte while keeping the SAME HMAC — if the nonce were not
      # part of the signed material this would be accepted.
      <<_magic::binary-size(2), _type::binary-size(1), _node_id::binary-size(16), svc_len::8,
        _service::binary-size(svc_len), _ts::binary-size(8), tampered_first,
        _nonce_rest::binary-size(7), _hmac::binary-size(32)>> = frame

      tampered_first_byte = Bitwise.bxor(tampered_first, 0xFF)
      # Guard: the tamper must actually change the byte.
      refute tampered_first_byte == tampered_first

      # Nonce starts at: magic(2) + type(1) + node_id(16) + svc_len(1) +
      # service(svc_len) + ts(8).
      nonce_offset = 2 + 1 + 16 + 1 + svc_len + 8

      # Rebuild the tampered frame byte-exactly (same bytes except the
      # one flipped nonce byte), keeping the original HMAC.
      tampered_frame =
        <<binary_part(frame, 0, nonce_offset)::binary, <<tampered_first_byte::8>>,
          binary_part(frame, nonce_offset + 1, 7)::binary,
          binary_part(frame, byte_size(frame) - 32, 32)::binary>>

      {:ok, sock} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(sock)
      sender = {{127, 0, 0, 1}, port}

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), tampered_frame)

      # Poll for sender's route NOT being installed
      deadline = System.monotonic_time(:millisecond) + 500
      Enum.reduce_while(1..50, :not_found, fn _, :not_found ->
        case :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) do
          [] ->
            if System.monotonic_time(:millisecond) > deadline do
              {:halt, :timeout}
            else
              Process.sleep(10)
              {:cont, :not_found}
            end
          _ ->
            {:halt, :found}
        end
      end)

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "V1 frame with tampered nonce byte must be rejected — the nonce must be HMAC-covered"

      :gen_udp.close(sock)
    end

    test "V2: same HMAC with one modified nonce byte is rejected", %{secret: secret} do
      _gw = register_zone_gateway_v2(secret)

      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)
      nonce = <<1, 2, 3, 4, 5, 6, 7, 8>>

      frame = build_v2_nonce_frame(@zone_a, node_id, @v2_service, ts, nonce, secret)

      # Locate the nonce: magic(2) + type(1) + zone_len(1) + zone +
      # node_id(16) + svc_len(1) + service + ts(8). Flip the first
      # nonce byte, keep the SAME HMAC.
      <<_magic::binary-size(2), _type::binary-size(1), zone_len::8,
        _zone::binary-size(zone_len), _node_id::binary-size(16), svc_len::8,
        _service::binary-size(svc_len), _ts::binary-size(8), tampered_first,
        _nonce_rest::binary-size(7), _hmac::binary-size(32)>> = frame

      tampered_first_byte = Bitwise.bxor(tampered_first, 0xFF)
      refute tampered_first_byte == tampered_first

      # Nonce starts at: magic(2) + type(1) + zone_len(1) + zone(zone_len)
      # + node_id(16) + svc_len(1) + service(svc_len) + ts(8).
      nonce_offset = 2 + 1 + 1 + zone_len + 16 + 1 + svc_len + 8

      tampered_frame =
        <<binary_part(frame, 0, nonce_offset)::binary, <<tampered_first_byte::8>>,
          binary_part(frame, nonce_offset + 1, 7)::binary,
          binary_part(frame, byte_size(frame) - 32, 32)::binary>>

      {:ok, sock} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(sock)
      sender = {{127, 0, 0, 1}, port}

      :gen_udp.send(sock, {127, 0, 0, 1}, UdpListener.get_port(), tampered_frame)

      # Poll for sender's route NOT being installed
      deadline = System.monotonic_time(:millisecond) + 500
      Enum.reduce_while(1..50, :not_found, fn _, :not_found ->
        case :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) do
          [] ->
            if System.monotonic_time(:millisecond) > deadline do
              {:halt, :timeout}
            else
              Process.sleep(10)
              {:cont, :not_found}
            end
          _ ->
            {:halt, :found}
        end
      end)

      assert :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) == [],
             "V2 frame with tampered nonce byte must be rejected — the nonce must be HMAC-covered"

      :gen_udp.close(sock)
    end

    test "tampered-nonce rejection does not poison the original frame's HMAC", %{
      secret: secret
    } do
      # The tampered frame's HMAC (unchanged) must NOT enter the replay
      # cache: a legitimate re-send of the ORIGINAL frame afterwards
      # must still be accepted (the tampered attempt never recorded it).
      _gw = register_plain_gateway(@v1_service)

      ts = System.system_time(:second)
      node_id = :crypto.strong_rand_bytes(16)
      nonce = <<7, 7, 7, 7, 7, 7, 7, 7>>

      frame = build_v1_nonce_frame(node_id, @v1_service, ts, nonce, secret)

      <<_magic::binary-size(2), _type::binary-size(1), _node_id::binary-size(16), svc_len::8,
        _service::binary-size(svc_len), _ts::binary-size(8), tampered_first,
        _nonce_rest::binary-size(7), _hmac::binary-size(32)>> = frame

      tampered_first_byte = Bitwise.bxor(tampered_first, 0xFF)
      refute tampered_first_byte == tampered_first

      nonce_offset = 2 + 1 + 16 + 1 + svc_len + 8

      tampered_frame =
        <<binary_part(frame, 0, nonce_offset)::binary, <<tampered_first_byte::8>>,
          binary_part(frame, nonce_offset + 1, 7)::binary,
          binary_part(frame, byte_size(frame) - 32, 32)::binary>>

      {:ok, attacker} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      :gen_udp.send(attacker, {127, 0, 0, 1}, UdpListener.get_port(), tampered_frame)

      # Deterministic barrier: wait for attacker's route NOT to be installed
      {:ok, attacker_port} = :inet.port(attacker)
      attacker_sender = {{127, 0, 0, 1}, attacker_port}
      deadline = System.monotonic_time(:millisecond) + 500
      Enum.reduce_while(1..50, :not_found, fn _, :not_found ->
        case :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, attacker_sender}) do
          [] ->
            if System.monotonic_time(:millisecond) > deadline do
              {:halt, :timeout}
            else
              Process.sleep(10)
              {:cont, :not_found}
            end
          _ ->
            {:halt, :found}
        end
      end)

      # Now the LEGITIMATE original frame — must still be accepted.
      {result, _sender, sock} = send_and_wait_route(frame, 1000)
      assert result == :ok,
             "the original frame must still be accepted after a tampered-nonce attempt"

      :gen_udp.close(attacker)
      :gen_udp.close(sock)
    end
  end
end