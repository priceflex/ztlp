defmodule ZtlpGateway.SessionInjectorHardeningTest do
  @moduledoc """
  Regression tests for CR #151 Elixir findings #7, #8, and #9 in ZtlpGateway.Session:
  - #7: Queue and flush :stream_close on both buffered and connected mux injection failures.
  - #8: Check Backend.send_data/2 return values in connect-buffer flush and live forwarding;
        do not mark :connected or advance injector on write failure; enqueue :stream_close.
  - #9: Reset legacy_http_injector when reconnecting to a replacement backend socket after
        backend EOF or parse failure.
  """
  use ExUnit.Case

  alias ZtlpGateway.{Backend, Crypto, Handshake, Packet, PolicyEngine, Session, SniRouter}

  setup do
    case GenServer.whereis(SniRouter) do
      nil ->
        {:ok, pid} = SniRouter.start_link(routes: [])
        on_exit(fn -> if Process.alive?(pid), do: GenServer.stop(pid, :normal, 5_000) end)

      _pid ->
        :ok
    end

    SniRouter.put_route("default", "127.0.0.1:8080", auth_mode: :identity)
    prev_ns_timeout = Application.get_env(:ztlp_gateway, :ns_query_timeout_ms)
    Application.put_env(:ztlp_gateway, :ns_query_timeout_ms, 50)

    on_exit(fn ->
      if :ets.info(:ztlp_sni_routes) != :undefined do
        try do
          SniRouter.delete_route("default")
        rescue
          ArgumentError -> :ok
        end
      end

      if prev_ns_timeout do
        Application.put_env(:ztlp_gateway, :ns_query_timeout_ms, prev_ns_timeout)
      else
        Application.delete_env(:ztlp_gateway, :ns_query_timeout_ms)
      end
    end)

    :ok
  end

  defp setup_session do
    {gw_pub, gw_priv} = Crypto.generate_keypair()
    {client_pub, client_priv} = Crypto.generate_keypair()

    {:ok, client_sock} = :gen_udp.open(0, [:binary, {:active, false}])
    {:ok, client_port} = :inet.port(client_sock)
    client_addr = {{127, 0, 0, 1}, client_port}

    {:ok, gw_sock} = :gen_udp.open(0, [:binary, {:active, false}])
    {:ok, listen_sock} = :gen_tcp.listen(0, [:binary, {:active, false}, {:reuseaddr, true}])
    {:ok, backend_port} = :inet.port(listen_sock)

    Application.put_env(:ztlp_gateway, :backends, [
      %{name: "default", host: ~c"127.0.0.1", port: backend_port}
    ])

    PolicyEngine.put_rule("default", :all)

    session_id = :crypto.strong_rand_bytes(12)

    {:ok, session_pid} =
      Session.start_link(%{
        session_id: session_id,
        client_addr: client_addr,
        udp_socket: gw_sock,
        static_pub: gw_pub,
        static_priv: gw_priv,
        service: "default"
      })

    initiator = Handshake.init_initiator(client_pub, client_priv)
    {initiator, msg1_payload} = Handshake.create_msg1(initiator)
    Session.handle_packet(session_pid, Packet.build_hello(msg1_payload), client_addr)

    Process.sleep(50)
    {:ok, {_ip, _port, msg2_raw}} = :gen_udp.recv(client_sock, 0, 2_000)
    {:ok, %{payload: msg2_payload}} = Packet.parse(msg2_raw)
    {initiator, _} = Handshake.process_msg2(initiator, msg2_payload)

    {initiator, msg3_payload} = Handshake.create_msg3(initiator)
    msg3_pkt = Packet.build_handshake(:hello, session_id, payload: msg3_payload)
    Session.handle_packet(session_pid, Packet.serialize_handshake(msg3_pkt), client_addr)

    {:ok, client_keys} = Handshake.split(initiator, session_id)
    {:ok, legacy_backend_sock} = :gen_tcp.accept(listen_sock, 2_000)

    Process.sleep(50)

    %{
      session_pid: session_pid,
      session_id: session_id,
      client_addr: client_addr,
      client_sock: client_sock,
      gw_sock: gw_sock,
      i2r_key: client_keys.i2r_key,
      r2i_key: client_keys.r2i_key,
      listen_sock: listen_sock,
      backend_port: backend_port,
      legacy_backend_sock: legacy_backend_sock
    }
  end

  defp send_encrypted_frame(ctx, plaintext, seq) do
    nonce = <<0::32, seq::little-64>>
    {ct, tag} = Crypto.encrypt(ctx.i2r_key, nonce, plaintext, <<>>)
    encrypted = ct <> tag

    pkt =
      Packet.build_data(ctx.session_id, seq,
        payload: encrypted,
        payload_len: byte_size(encrypted)
      )

    packet = Packet.serialize_data_with_auth(pkt, ctx.i2r_key)
    Session.handle_packet(ctx.session_pid, packet, ctx.client_addr)
  end

  # Read UDP packets sent by gateway to client and decrypt any data frames
  defp recv_decrypted_frames(ctx, timeout) do
    do_recv_decrypted_frames(ctx, timeout, [])
  end

  defp do_recv_decrypted_frames(ctx, timeout, acc) do
    case :gen_udp.recv(ctx.client_sock, 0, timeout) do
      {:ok, {_ip, _port, raw}} ->
        acc =
          case Packet.parse(raw) do
            {:ok, %{type: :data_compact, packet_seq: seq, payload: encrypted}} ->
              case decrypt_r2i(ctx.r2i_key, seq, encrypted) do
                {:ok, pt} -> [pt | acc]
                :error -> acc
              end

            _ ->
              acc
          end

        do_recv_decrypted_frames(ctx, 100, acc)

      {:error, :timeout} ->
        Enum.reverse(acc)
    end
  end

  defp decrypt_r2i(key, seq, encrypted) when byte_size(encrypted) >= 16 do
    ct_len = byte_size(encrypted) - 16
    <<ct::binary-size(ct_len), tag::binary-size(16)>> = encrypted
    nonce = <<0::32, seq::little-64>>

    case Crypto.decrypt(key, nonce, ct, <<>>, tag) do
      {:ok, pt} when is_binary(pt) -> {:ok, pt}
      pt when is_binary(pt) -> {:ok, pt}
      _ -> :error
    end
  end

  defp decrypt_r2i(_key, _seq, _encrypted), do: :error

  defp has_stream_close?(frames, stream_id) do
    # Session wraps :stream_close in FRAME_DATA (0x00) with stream_id, data_seq, and @frame_close (0x05)
    Enum.any?(frames, fn
      <<0x00, ^stream_id::big-32, _data_seq::big-64, 0x05>> -> true
      _ -> false
    end)
  end

  defp cleanup(ctx) do
    if Process.alive?(ctx.session_pid), do: GenServer.stop(ctx.session_pid)
    try_close(ctx.legacy_backend_sock)
    try_close(ctx.listen_sock)
    :gen_udp.close(ctx.client_sock)
    :gen_udp.close(ctx.gw_sock)
  end

  defp try_close(sock) do
    try do
      :gen_tcp.close(sock)
    rescue
      _ -> :ok
    catch
      _, _ -> :ok
    end
  end

  describe "#7 mux injection failure notifies client with FRAME_CLOSE" do
    test "connected mux stream injection failure enqueues and flushes :stream_close" do
      ctx = setup_session()

      svc = "default"
      send_encrypted_frame(ctx, <<0x06, 11::big-32, byte_size(svc)::8, svc::binary>>, 0)
      {:ok, mux_sock} = :gen_tcp.accept(ctx.listen_sock, 2_000)
      Process.sleep(100)

      # Drain any initial ACK frames
      _ = recv_decrypted_frames(ctx, 100)

      # Send malformed HTTP over mux stream 11 -> injector fails closed
      bad_http = "NOT_HTTP_LINE\r\n\r\n"
      send_encrypted_frame(ctx, <<0x00, 11::big-32, bad_http::binary>>, 1)
      Process.sleep(150)

      state = :sys.get_state(ctx.session_pid)
      refute Map.has_key?(state.streams, 11)

      frames = recv_decrypted_frames(ctx, 400)
      assert has_stream_close?(frames, 11),
             "expected FRAME_CLOSE (0x04) for stream 11, got frames: #{inspect(frames)}"

      try_close(mux_sock)
      cleanup(ctx)
    end

    test "buffered connect-flush injection failure enqueues and flushes :stream_close" do
      ctx = setup_session()

      # Put a :connecting stream directly into session state with malformed buffered HTTP,
      # then deliver {:backend_connect_result, stream_id, {:ok, backend_pid}}.
      {:ok, backend_pid} = Backend.start_link({~c"127.0.0.1", ctx.backend_port, ctx.session_pid, 12})
      {:ok, mux_sock} = :gen_tcp.accept(ctx.listen_sock, 2_000)

      :sys.replace_state(ctx.session_pid, fn st ->
        stream = %{
          state: :connecting,
          service: "default",
          backend_pid: nil,
          buffer: ["NOT_HTTP_BUFFERED\r\n\r\n"],
          connect_buffer_bytes: 21,
          connect_timeout_ref: nil,
          first_chunk: true,
          tls_creds: nil,
          http_injector: nil
        }

        %{st | streams: Map.put(st.streams, 12, stream)}
      end)

      _ = recv_decrypted_frames(ctx, 100)

      send(ctx.session_pid, {:backend_connect_result, 12, {:ok, backend_pid}})
      Process.sleep(150)

      state = :sys.get_state(ctx.session_pid)
      refute Map.has_key?(state.streams, 12)

      frames = recv_decrypted_frames(ctx, 400)
      assert has_stream_close?(frames, 12),
             "expected FRAME_CLOSE (0x04) for stream 12 after buffered flush failure, got: #{inspect(frames)}"

      try_close(mux_sock)
      cleanup(ctx)
    end
  end

  describe "#8 Backend.send_data/2 error handling" do
    test "connect-buffer flush write failure does not mark stream :connected and sends :stream_close" do
      ctx = setup_session()

      # Start a Backend process, then close its underlying socket so Backend.send_data returns {:error, :closed}
      {:ok, backend_pid} = Backend.start_link({~c"127.0.0.1", ctx.backend_port, ctx.session_pid, 21})
      {:ok, mux_sock} = :gen_tcp.accept(ctx.listen_sock, 2_000)
      # Force the Backend's TCP socket closed without stopping the GenServer
      backend_state = :sys.get_state(backend_pid)
      :gen_tcp.close(backend_state.socket)

      valid_http = "GET /buf HTTP/1.1\r\nHost: default\r\n\r\n"

      :sys.replace_state(ctx.session_pid, fn st ->
        stream = %{
          state: :connecting,
          service: "default",
          backend_pid: nil,
          buffer: [valid_http],
          connect_buffer_bytes: byte_size(valid_http),
          connect_timeout_ref: nil,
          first_chunk: true,
          tls_creds: nil,
          http_injector: nil
        }

        %{st | streams: Map.put(st.streams, 21, stream)}
      end)

      _ = recv_decrypted_frames(ctx, 100)

      send(ctx.session_pid, {:backend_connect_result, 21, {:ok, backend_pid}})
      Process.sleep(150)

      state = :sys.get_state(ctx.session_pid)
      refute Map.has_key?(state.streams, 21),
             "stream 21 must NOT be marked :connected after Backend.send_data error"

      frames = recv_decrypted_frames(ctx, 400)
      assert has_stream_close?(frames, 21),
             "expected FRAME_CLOSE (0x04) for stream 21 on flush write error, got: #{inspect(frames)}"

      try_close(mux_sock)
      cleanup(ctx)
    end

    test "live mux forwarding write failure closes stream and sends :stream_close" do
      ctx = setup_session()

      svc = "default"
      send_encrypted_frame(ctx, <<0x06, 22::big-32, byte_size(svc)::8, svc::binary>>, 0)
      {:ok, mux_sock} = :gen_tcp.accept(ctx.listen_sock, 2_000)
      Process.sleep(100)

      # Force the backend's TCP socket closed so Backend.send_data returns {:error, :closed}
      state_before = :sys.get_state(ctx.session_pid)
      backend_pid = state_before.streams[22].backend_pid
      backend_state = :sys.get_state(backend_pid)
      :gen_tcp.close(backend_state.socket)

      _ = recv_decrypted_frames(ctx, 100)

      valid_http = "GET /live HTTP/1.1\r\nHost: default\r\n\r\n"
      send_encrypted_frame(ctx, <<0x00, 22::big-32, valid_http::binary>>, 1)
      Process.sleep(150)

      state_after = :sys.get_state(ctx.session_pid)
      refute Map.has_key?(state_after.streams, 22),
             "stream 22 must be removed on Backend.send_data failure"

      frames = recv_decrypted_frames(ctx, 400)
      assert has_stream_close?(frames, 22),
             "expected FRAME_CLOSE (0x04) for stream 22 on live write error, got: #{inspect(frames)}"

      try_close(mux_sock)
      cleanup(ctx)
    end
  end

  describe "#9 legacy_http_injector reset on reconnect" do
    test "reconnecting legacy backend after EOF mid-body resets legacy_http_injector for next request" do
      ctx = setup_session()

      # Send an HTTP POST with Content-Length: 100 but only send the headers (leaves injector in {:body, 100})
      req1 = "POST /partial HTTP/1.1\r\nHost: default\r\nContent-Length: 100\r\n\r\n"
      send_encrypted_frame(ctx, <<0x00, 0::big-64, req1::binary>>, 0)
      {:ok, received1} = :gen_tcp.recv(ctx.legacy_backend_sock, 0, 2_000)
      assert String.contains?(received1, "X-ZTLP-Node-ID:")

      # Backend closes (EOF) -> Session clears backend_pid
      :gen_tcp.close(ctx.legacy_backend_sock)
      Process.sleep(150)

      state_mid = :sys.get_state(ctx.session_pid)
      assert state_mid.backend_pid == nil

      # Next HTTP request triggers legacy reconnect on a brand-new backend socket.
      # Without the fix, the old injector is still in {:body, 100} and forwards req2 raw
      # without stripping forged X-ZTLP headers or injecting real ones!
      req2 = "GET /fresh HTTP/1.1\r\nHost: default\r\nX-ZTLP-Node-ID: forged-after-eof\r\n\r\n"
      send_encrypted_frame(ctx, <<0x00, 1::big-64, req2::binary>>, 1)

      {:ok, reconnected_sock} = :gen_tcp.accept(ctx.listen_sock, 2_000)
      {:ok, received2} = :gen_tcp.recv(reconnected_sock, 0, 2_000)

      assert String.contains?(received2, "GET /fresh HTTP/1.1")
      assert String.contains?(received2, "X-ZTLP-Node-ID:")
      refute String.contains?(received2, "forged-after-eof")

      try_close(reconnected_sock)
      cleanup(ctx)
    end

    test "reconnecting legacy backend after injection failure resets :failed legacy_http_injector" do
      ctx = setup_session()

      # Send malformed HTTP -> injector enters :failed and closes backend_pid
      send_encrypted_frame(ctx, <<0x00, 0::big-64, "GARBAGE\r\n\r\n">>, 0)
      Process.sleep(150)

      state_failed = :sys.get_state(ctx.session_pid)
      assert state_failed.backend_pid == nil
      assert state_failed.legacy_http_injector.mode == :failed

      # Next valid HTTP request reconnects a replacement socket and must succeed
      req2 = "GET /recovered HTTP/1.1\r\nHost: default\r\nX-ZTLP-Node-ID: forged-2\r\n\r\n"
      send_encrypted_frame(ctx, <<0x00, 1::big-64, req2::binary>>, 1)

      {:ok, reconnected_sock} = :gen_tcp.accept(ctx.listen_sock, 2_000)
      {:ok, received2} = :gen_tcp.recv(reconnected_sock, 0, 2_000)

      assert String.contains?(received2, "GET /recovered HTTP/1.1")
      assert String.contains?(received2, "X-ZTLP-Node-ID:")
      refute String.contains?(received2, "forged-2")

      try_close(reconnected_sock)
      cleanup(ctx)
    end
  end

  describe "r2 #5 legacy session uses resolved backend name (not 16-byte hash) for HTTP policy" do
    test "initial forwarding, reconnect, and RESET honor SNI passthrough route by resolved backend name" do
      {gw_pub, gw_priv} = Crypto.generate_keypair()
      {client_pub, client_priv} = Crypto.generate_keypair()

      {:ok, client_sock} = :gen_udp.open(0, [:binary, {:active, false}])
      {:ok, client_port} = :inet.port(client_sock)
      client_addr = {{127, 0, 0, 1}, client_port}

      {:ok, gw_sock} = :gen_udp.open(0, [:binary, {:active, false}])
      {:ok, listen_sock} = :gen_tcp.listen(0, [:binary, {:active, false}, {:reuseaddr, true}])
      {:ok, backend_port} = :inet.port(listen_sock)

      service_name = "raw-hashed-svc"
      service_hash = Packet.service_hash(service_name)
      assert byte_size(service_hash) == 16

      prev_backends = Application.get_env(:ztlp_gateway, :backends)

      Application.put_env(:ztlp_gateway, :backends, [
        %{name: service_name, host: ~c"127.0.0.1", port: backend_port, protocol: :tcp}
      ])

      PolicyEngine.put_rule(service_name, :all)
      SniRouter.put_route(service_name, "127.0.0.1:#{backend_port}", auth_mode: :passthrough)

      on_exit(fn ->
        if :ets.info(:ztlp_sni_routes) != :undefined do
          try do
            SniRouter.delete_route(service_name)
          rescue
            ArgumentError -> :ok
          end
        end

        PolicyEngine.delete_rule(service_name)
        Application.put_env(:ztlp_gateway, :backends, prev_backends || [])
      end)

      session_id = :crypto.strong_rand_bytes(12)

      {:ok, session_pid} =
        Session.start_link(%{
          session_id: session_id,
          client_addr: client_addr,
          udp_socket: gw_sock,
          static_pub: gw_pub,
          static_priv: gw_priv,
          service: service_hash
        })

      initiator = Handshake.init_initiator(client_pub, client_priv)
      {initiator, msg1_payload} = Handshake.create_msg1(initiator)
      Session.handle_packet(session_pid, Packet.build_hello(msg1_payload), client_addr)

      Process.sleep(50)
      {:ok, {_ip, _port, msg2_raw}} = :gen_udp.recv(client_sock, 0, 2_000)
      {:ok, %{payload: msg2_payload}} = Packet.parse(msg2_raw)
      {initiator, _} = Handshake.process_msg2(initiator, msg2_payload)

      {initiator, msg3_payload} = Handshake.create_msg3(initiator)
      msg3_pkt = Packet.build_handshake(:hello, session_id, payload: msg3_payload)
      Session.handle_packet(session_pid, Packet.serialize_handshake(msg3_pkt), client_addr)

      {:ok, client_keys} = Handshake.split(initiator, session_id)
      {:ok, sock1} = :gen_tcp.accept(listen_sock, 2_000)
      Process.sleep(50)

      ctx = %{
        session_pid: session_pid,
        session_id: session_id,
        client_addr: client_addr,
        client_sock: client_sock,
        gw_sock: gw_sock,
        i2r_key: client_keys.i2r_key,
        r2i_key: client_keys.r2i_key,
        listen_sock: listen_sock,
        legacy_backend_sock: sock1
      }

      # 1. Initial forwarding: raw non-HTTP datagram passes through untouched (not buffered/rejected as HTTP)
      raw1 = <<0xDE, 0xAD, 0xBE, 0xEF, "hello-initial">>
      send_encrypted_frame(ctx, <<0x00, 0::big-64, raw1::binary>>, 0)
      assert {:ok, ^raw1} = :gen_tcp.recv(sock1, 0, 2_000)

      # 2. Reconnect after backend EOF: still uses resolved backend name ("raw-hashed-svc")
      :gen_tcp.close(sock1)
      Process.sleep(150)

      raw2 = <<0xCA, 0xFE, 0xBA, 0xBE, "hello-reconnect">>
      send_encrypted_frame(ctx, <<0x00, 1::big-64, raw2::binary>>, 1)
      {:ok, sock2} = :gen_tcp.accept(listen_sock, 2_000)
      assert {:ok, ^raw2} = :gen_tcp.recv(sock2, 0, 2_000)

      # 3. FRAME_RESET: still uses resolved backend name ("raw-hashed-svc")
      send_encrypted_frame(ctx, <<0x04>>, 2)
      {:ok, sock3} = :gen_tcp.accept(listen_sock, 2_000)
      Process.sleep(50)

      raw3 = <<0x01, 0x02, 0x03, 0x04, "hello-reset">>
      send_encrypted_frame(ctx, <<0x00, 2::big-64, raw3::binary>>, 3)
      assert {:ok, ^raw3} = :gen_tcp.recv(sock3, 0, 2_000)

      try_close(sock2)
      try_close(sock3)
      cleanup(ctx)
    end

    test "r3 #3 legacy injection failure sends FIN to client so it does not hang" do
      ctx = setup_session()

      # Feed malformed HTTP on legacy path -> fails closed and sends legacy FIN control frame
      send_encrypted_frame(ctx, <<0x00, 0::big-64, "NOT_HTTP\r\n\r\n">>, 0)
      Process.sleep(100)

      state = :sys.get_state(ctx.session_pid)
      assert state.backend_pid == nil
      assert state.legacy_http_injector.mode == :failed

      # Client UDP socket receives a decrypted legacy FIN control frame (0x02 | seq::64)
      frames = recv_decrypted_frames(ctx, 1_500)
      assert Enum.any?(frames, &match?(<<0x02, _::big-64>>, &1))

      cleanup(ctx)
    end

    test "r3 #4 16-byte resolved backend name is not misread as a routing hash on bare FRAME_OPEN" do
      orig_backends = Application.get_env(:ztlp_gateway, :backends)
      {:ok, listen_sock} = :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true])
      {:ok, port} = :inet.port(listen_sock)

      # Exactly 16 bytes!
      name16 = "internal-service"
      assert byte_size(name16) == 16

      Application.put_env(:ztlp_gateway, :backends, [
        %{name: name16, host: {127, 0, 0, 1}, port: port, protocol: :tcp, http_inject: false}
      ])

      PolicyEngine.put_rule(name16, :all)

      on_exit(fn ->
        try_close(listen_sock)
        PolicyEngine.delete_rule(name16)
        if orig_backends == nil,
          do: Application.delete_env(:ztlp_gateway, :backends),
          else: Application.put_env(:ztlp_gateway, :backends, orig_backends)
      end)

      # Handshake using the 16-byte service hash of "internal-service"
      svc_hash = Packet.service_hash(name16)
      {gw_pub, gw_priv} = :crypto.generate_key(:ecdh, :x25519)
      {client_pub, client_priv} = :crypto.generate_key(:ecdh, :x25519)
      {:ok, gw_sock} = :gen_udp.open(0, [:binary, active: false])
      {:ok, client_sock} = :gen_udp.open(0, [:binary, active: false])
      {:ok, client_port} = :inet.port(client_sock)
      client_addr = {{127, 0, 0, 1}, client_port}
      session_id = :crypto.strong_rand_bytes(12)

      {:ok, session_pid} =
        Session.start_link(%{
          session_id: session_id,
          client_addr: client_addr,
          udp_socket: gw_sock,
          static_pub: gw_pub,
          static_priv: gw_priv,
          service: svc_hash
        })

      initiator = Handshake.init_initiator(client_pub, client_priv)
      {initiator, msg1_payload} = Handshake.create_msg1(initiator)
      Session.handle_packet(session_pid, Packet.build_hello(msg1_payload), client_addr)
      Process.sleep(50)
      {:ok, {_ip, _port, msg2_raw}} = :gen_udp.recv(client_sock, 0, 2_000)
      {:ok, %{payload: msg2_payload}} = Packet.parse(msg2_raw)
      {initiator, _} = Handshake.process_msg2(initiator, msg2_payload)
      {initiator, msg3_payload} = Handshake.create_msg3(initiator)
      msg3_pkt = Packet.build_handshake(:hello, session_id, payload: msg3_payload)
      Session.handle_packet(session_pid, Packet.serialize_handshake(msg3_pkt), client_addr)
      {:ok, client_keys} = Handshake.split(initiator, session_id)
      {:ok, legacy_sock} = :gen_tcp.accept(listen_sock, 2_000)
      Process.sleep(50)

      ctx = %{
        session_pid: session_pid,
        session_id: session_id,
        client_addr: client_addr,
        client_sock: client_sock,
        gw_sock: gw_sock,
        i2r_key: client_keys.i2r_key,
        r2i_key: client_keys.r2i_key,
        listen_sock: listen_sock,
        legacy_backend_sock: legacy_sock
      }

      # Send bare FRAME_OPEN (0x06 | stream_id=1) — must resolve "internal-service" by name, not hash!
      send_encrypted_frame(ctx, <<0x06, 1::big-32>>, 0)
      {:ok, mux_sock} = :gen_tcp.accept(listen_sock, 2_000)
      Process.sleep(50)

      state = :sys.get_state(session_pid)
      assert %{service: ^name16, state: :connected} = Map.get(state.streams, 1)

      try_close(mux_sock)
      cleanup(ctx)
    end

    test "r4 {:tls_decrypted, stream_id, data} strips forged X-ZTLP headers and fails closed on malformed HTTP" do
      ctx = setup_session()

      # Open mux stream 55 to default HTTP backend
      send_encrypted_frame(ctx, <<0x06, 55::big-32, 7::8, "default">>, 0)
      {:ok, mux_sock} = :gen_tcp.accept(ctx.listen_sock, 2_000)
      Process.sleep(50)

      # Deliver decrypted HTTP with forged X-ZTLP-Node-ID over {:tls_decrypted, 55, ...}
      send(
        ctx.session_pid,
        {:tls_decrypted, 55,
         "GET /private HTTP/1.1\r\nHost: default\r\nX-ZTLP-Node-ID: forged-attacker\r\n\r\n"}
      )

      assert {:ok, forwarded} = :gen_tcp.recv(mux_sock, 0, 2_000)
      refute String.contains?(forwarded, "forged-attacker")
      assert String.contains?(forwarded, "X-ZTLP-Node-Name:")

      # Malformed HTTP on same TLS stream fails closed and closes backend/stream
      send(ctx.session_pid, {:tls_decrypted, 55, "NOT_HTTP\r\n\r\n"})
      Process.sleep(100)
      state = :sys.get_state(ctx.session_pid)
      refute Map.has_key?(state.streams, 55)

      try_close(mux_sock)
      cleanup(ctx)
    end

    test "r5 TLS-active mux stream drains encrypted response/rejection before removing stream" do
      ctx = setup_session()

      # Open mux stream 56 to default backend
      send_encrypted_frame(ctx, <<0x06, 56::big-32, 7::8, "default">>, 0)
      {:ok, mux_sock} = :gen_tcp.accept(ctx.listen_sock, 2_000)
      Process.sleep(50)

      # Attach a mock TLS loopback socket + bridge process to stream 56
      {:ok, tls_listen} = :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true])
      {:ok, tls_port} = :inet.port(tls_listen)
      {:ok, client_tls_sock} = :gen_tcp.connect({127, 0, 0, 1}, tls_port, [:binary, active: true])
      {:ok, server_tls_sock} = :gen_tcp.accept(tls_listen, 2_000)
      :ok = :gen_tcp.controlling_process(client_tls_sock, ctx.session_pid)

      test_pid = self()

      bridge_pid =
        spawn_link(fn ->
          receive do
            :close ->
              :gen_tcp.send(server_tls_sock, "ENCRYPTED_FINAL_BYTES")
              Process.sleep(30)
              :gen_tcp.close(server_tls_sock)
              send(test_pid, :bridge_drained)
          end
        end)

      :sys.replace_state(ctx.session_pid, fn st ->
        stream =
          st.streams[56]
          |> Map.put(:tls_state, :active)
          |> Map.put(:tls_socket, client_tls_sock)
          |> Map.put(:tls_bridge_pid, bridge_pid)

        %{st | streams: Map.put(st.streams, 56, stream)}
      end)

      # Trigger backend EOF — stream must stay mapped until bridge flushes and closes loopback socket
      send(ctx.session_pid, {:backend_closed, 56})
      assert_receive :bridge_drained, 2_000
      Process.sleep(100)

      # Stream is cleaned up AFTER encrypted bytes were delivered over client_tls_sock
      state = :sys.get_state(ctx.session_pid)
      refute Map.has_key?(state.streams, 56)

      frames = recv_decrypted_frames(ctx, 1_500)
      assert Enum.any?(frames, &String.contains?(&1, "ENCRYPTED_FINAL_BYTES"))

      try_close(tls_listen)
      try_close(mux_sock)
      cleanup(ctx)
    end
  end
end
