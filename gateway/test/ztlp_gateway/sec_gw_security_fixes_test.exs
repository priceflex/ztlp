defmodule ZtlpGateway.SecGwSecurityFixesTest do
  @moduledoc """
  Regression tests for SEC-50..SEC-53 (CodeRabbit 2026-12-22 MEDIUM findings).
  All test data uses example.com / example.ztlp / 127.0.0.1 / 203.0.113.x only.
  """
  use ExUnit.Case, async: false

  alias ZtlpGateway.{Identity, SniRouter, TlsSession}

  # ═════════════════════════════════════════════════════════════════════
  # SEC-50: Permanent identity cache bypasses revocation (CWE-613)
  # ═════════════════════════════════════════════════════════════════════

  describe "SEC-50: identity cache entries expire" do
    setup do
      Identity.init_cache()
      Identity.clear()
      on_exit(fn -> Identity.clear() end)
      :ok
    end

    test "resolve/1 rejects an expired cached binding and re-resolves" do
      pubkey = :binary.copy(<<0xA5>>, 32)

      Identity.register(pubkey, "node1.example.ztlp", 60)
      assert {:ok, "node1.example.ztlp"} = Identity.resolve(pubkey)

      # Force the cached binding's expiration into the past.
      # With bounded-lifetime enforcement, the expired entry must NOT be
      # returned as a cache hit; resolve must fall through to NS (absent in
      # this test) and report :unknown instead of resurrecting stale state.
      now = System.system_time(:second)
      :ets.insert(:ztlp_gateway_identity_cache, {pubkey, "node1.example.ztlp", now - 10})

      assert :unknown = Identity.resolve(pubkey)
    end

    test "invalidate/1 removes a cached binding (revocation hook)" do
      pubkey = :binary.copy(<<0xB6>>, 32)

      assert Identity.register(pubkey, "node2.example.ztlp", 60) == :ok
      assert {:ok, "node2.example.ztlp"} = Identity.resolve(pubkey)

      # Revocation path: an operator/NS event must be able to drop the
      # binding so it can never again satisfy name-based access policy.
      assert Identity.invalidate(pubkey) == :ok
      assert :unknown = Identity.resolve(pubkey)
    end

    test "invalidate/1 also evicts the NsClient cache entry (both caches populated)" do
      # Regression test (CodeRabbit SEC-50 finding): invalidation must evict
      # BOTH cache layers. Previously only the identity cache row was deleted,
      # while NsClient's cache (lifetime = record TTL, up to 86400s) kept
      # returning the stale record, so the revoked identity was resurrected
      # for another hour without contacting NS.
      pubkey = :binary.copy(<<0xC3>>, 32)
      pubkey_hex = Base.encode16(pubkey, case: :lower)

      # Seed BOTH caches directly (no live NS needed): the identity cache via
      # register/3, the NS cache via the NsClient ETS table in the exact
      # {pubkey_hex, {record_map, expires_at}} shape handle_call writes.
      Identity.init_cache()
      Identity.register(pubkey, "node3.example.ztlp", 86400)

      case :ets.whereis(:ztlp_gateway_ns_cache) do
        :undefined ->
          # Table normally created by NsClient init; create it for this test.
          :ets.new(:ztlp_gateway_ns_cache, [:named_table, :set, :public, read_concurrency: true])

        _ ->
          :ok
      end

      record = %{name: "node3.example.ztlp", type: :key, ttl: 86400}
      far_future = System.system_time(:second) + 86400
      :ets.insert(:ztlp_gateway_ns_cache, {pubkey_hex, {record, far_future}})

      # Sanity: the NS cache is populated before invalidation.
      assert [{^pubkey_hex, {^record, _}}] =
               :ets.lookup(:ztlp_gateway_ns_cache, pubkey_hex)

      assert Identity.invalidate(pubkey) == :ok

      # The NS cache row must be gone even though its record TTL (86400s)
      # has not expired — otherwise the revoked identity would be restored.
      assert [] = :ets.lookup(:ztlp_gateway_ns_cache, pubkey_hex)
    end
  end

  # ═════════════════════════════════════════════════════════════════════
  # SEC-51: Rejected connections exhaust gateway monitoring (CWE-772)
  # ═════════════════════════════════════════════════════════════════════

  describe "SEC-51: burst-rejected connections release their slot" do
    setup do
      :persistent_term.erase({ZtlpGateway.MetricsServer, :conns})
      :persistent_term.erase({ZtlpGateway.MetricsServer, :burst_counters})
      :persistent_term.erase({ZtlpGateway.MetricsServer, :conn_counter})

      # Save previous settings to restore on exit
      prev_port = Application.get_env(:ztlp_gateway, :metrics_port)
      prev_enabled = Application.get_env(:ztlp_gateway, :metrics_enabled)
      prev_max_conn = Application.get_env(:ztlp_gateway, :metrics_max_connections)
      prev_max_ip = Application.get_env(:ztlp_gateway, :metrics_max_requests_per_ip)
      prev_window = Application.get_env(:ztlp_gateway, :metrics_rate_window_seconds)

      on_exit(fn ->
        # Restore previous settings (or delete if they were nil)
        restore_env(:metrics_port, prev_port)
        restore_env(:metrics_enabled, prev_enabled)
        restore_env(:metrics_max_connections, prev_max_conn)
        restore_env(:metrics_max_requests_per_ip, prev_max_ip)
        restore_env(:metrics_rate_window_seconds, prev_window)

        :persistent_term.erase({ZtlpGateway.MetricsServer, :conns})
        :persistent_term.erase({ZtlpGateway.MetricsServer, :burst_counters})
        :persistent_term.erase({ZtlpGateway.MetricsServer, :conn_counter})
      end)

      :ok
    end

    defp start_metrics(port, max_per_ip, window) do
      Application.put_env(:ztlp_gateway, :metrics_port, port)
      Application.put_env(:ztlp_gateway, :metrics_enabled, true)
      Application.put_env(:ztlp_gateway, :metrics_max_connections, 50)
      Application.put_env(:ztlp_gateway, :metrics_max_requests_per_ip, max_per_ip)
      Application.put_env(:ztlp_gateway, :metrics_rate_window_seconds, window)
      {:ok, pid} = ZtlpGateway.MetricsServer.start_link(name: nil)
      Process.sleep(100)
      pid
    end

    defp stop_metrics(pid) do
      if Process.alive?(pid), do: GenServer.stop(pid)
    end

    defp restore_env(key, value) do
      if value != nil do
        Application.put_env(:ztlp_gateway, key, value)
      else
        Application.delete_env(:ztlp_gateway, key)
      end
    end

    defp conn_count do
      # Read from the :counters-based global connection counter
      ref = :persistent_term.get({ZtlpGateway.MetricsServer, :conn_counter}, nil)
      if ref do
        :counters.get(ref, 1)
      else
        0
      end
    end

    test "conns counter returns to 0 after burst-rejected connections" do
      port = 21_100 + :erlang.phash2(node(), 200)
      # max_per_ip=2, window=30s: connections 1-2 pass, 3+ get 429
      pid = start_metrics(port, 2, 30)

      # SEC-51 fix: assert that connections succeed and we observe 429s
      results = Enum.map(1..6, fn _ ->
        case :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 1000) do
          {:ok, sock} ->
            Process.sleep(60)
            # Try to read the response (should be 429 for excess connections)
            response =
              try do
                case :gen_tcp.recv(sock, 0, 100) do
                  {:ok, data} -> data
                  _ -> :no_response
                end
              catch
                _, _ -> :error
              end
            :gen_tcp.close(sock)
            response
          {:error, reason} ->
            {:connect_error, reason}
        end
      end)

      # At least some connections should have succeeded (not all connection errors)
      connect_errors = Enum.count(results, fn r -> match?({:connect_error, _}, r) end)
      assert connect_errors < 6, "All connections failed to connect — port #{port} may be occupied"

      # At least one connection should have received a 429 response
      got_429 = Enum.any?(results, fn r -> is_binary(r) and String.contains?(r, "429") end)
      assert got_429, "No 429 responses observed — burst rejection may not have triggered"

      # Give the accept loop time to process all 6 connections.
      Process.sleep(600)

      # Every connection is now closed (rejected or handled). The global
      # counter must have been fully released — no leaked reservations.
      assert conn_count() == 0,
             "global conns counter leaked #{conn_count()} reservation(s) after burst rejections"

      # And the listener must still admit a fresh connection.
      assert Process.alive?(pid)

      stop_metrics(pid)
    end
  end

  # ═════════════════════════════════════════════════════════════════════
  # SEC-52: Unbound name-service replies bypass gateway policy (CWE-287)
  # ═════════════════════════════════════════════════════════════════════

  describe "SEC-52: NS replies must be bound to the requested key" do
    # The public-key resolver must reject a response whose record is not a
    # :key record, or whose embedded subject public key does not exactly
    # equal the requested peer key, BEFORE anything is returned or cached.
    #
    # The response-validation entry point is ZtlpGateway.NsClient.parse_response/2
    # extended (or complemented) to take the requested pubkey. We test the
    # security decision function directly so no live NS/UDP is needed.

    test "response validation exists and is exported for policy checks" do
      # SEC-52 fix contract: parse_response/3 (with requested-key binding)
      # must be reachable for tests. On unfixed code this function
      # (arity 3) does not exist -> the test fails first.
      assert function_exported?(ZtlpGateway.NsClient, :parse_response, 3)
    end

    test "signed but mismatched-subject record is rejected" do
      # Build a signed KEY record for attacker-controlled name/key that is
      # NOT the requested pubkey. Even with a valid signature from a
      # trusted signer, binding to the requested key must reject it.
      {signer_pub, signer_priv} = :crypto.generate_key(:eddsa, :ed25519)

      requested_key = :binary.copy(<<0xC7>>, 32)
      wrong_subject_key = :binary.copy(<<0xD8>>, 32)

      name = "evil.example.ztlp"
      data = %{"public_key" => Base.encode16(wrong_subject_key, case: :lower)}
      data_bin = ZtlpGateway.Cbor.encode(data)

      type_byte = 1
      name_len = byte_size(name)
      data_len = byte_size(data_bin)
      created_at = 1_700_000_000
      ttl = 3600
      serial = 1

      canonical =
        <<type_byte::8, name_len::16, name::binary, data_len::32, data_bin::binary,
          created_at::unsigned-big-64, ttl::unsigned-big-32, serial::unsigned-big-64>>

      sig = :crypto.sign(:eddsa, :none, canonical, [signer_priv, :ed25519])

      record_bin =
        <<type_byte::8, name_len::16, name::binary, data_len::32, data_bin::binary,
          created_at::unsigned-big-64, ttl::unsigned-big-32, serial::unsigned-big-64,
          byte_size(sig)::16, sig::binary, byte_size(signer_pub)::16, signer_pub::binary>>

      response = <<0x02, record_bin::binary>>
      trust_anchors = %{"ns-anchor" => signer_pub}

      # With the SEC-52 fix: subject key mismatch => rejected, never cached.
      assert {:error, _reason} =
               ZtlpGateway.NsClient.parse_response(response, trust_anchors, requested_key)

      # Sanity: the identical record for its OWN key passes binding.
      assert {:ok, record} =
               ZtlpGateway.NsClient.parse_response(response, trust_anchors, wrong_subject_key)

      assert record.name == name
    end

    test "non-key record type is rejected for pubkey queries" do
      {signer_pub, signer_priv} = :crypto.generate_key(:eddsa, :ed25519)
      subject_key = :binary.copy(<<0xE9>>, 32)

      name = "svc.example.ztlp"
      data = %{"public_key" => Base.encode16(subject_key, case: :lower)}
      data_bin = ZtlpGateway.Cbor.encode(data)

      type_byte = 2 # :svc — wrong type for a pubkey lookup
      name_len = byte_size(name)
      data_len = byte_size(data_bin)
      created_at = 1_700_000_001
      ttl = 3600
      serial = 2

      canonical =
        <<type_byte::8, name_len::16, name::binary, data_len::32, data_bin::binary,
          created_at::unsigned-big-64, ttl::unsigned-big-32, serial::unsigned-big-64>>

      sig = :crypto.sign(:eddsa, :none, canonical, [signer_priv, :ed25519])

      record_bin =
        <<type_byte::8, name_len::16, name::binary, data_len::32, data_bin::binary,
          created_at::unsigned-big-64, ttl::unsigned-big-32, serial::unsigned-big-64,
          byte_size(sig)::16, sig::binary, byte_size(signer_pub)::16, signer_pub::binary>>

      response = <<0x02, record_bin::binary>>
      trust_anchors = %{"ns-anchor" => signer_pub}

      assert {:error, _reason} =
               ZtlpGateway.NsClient.parse_response(response, trust_anchors, subject_key)
    end
  end

  # ═════════════════════════════════════════════════════════════════════
  # SEC-53: Service aliases bypass TLS route authentication (CWE-863)
  # ═════════════════════════════════════════════════════════════════════

  describe "SEC-53: route policy follows the resolved route, not a lossy alias" do
    setup do
      # Ensure the TlsSession module is loaded so function_exported?/3 works
      # (BEAM loads modules lazily; the app doesn't boot a TLS session in tests).
      Code.ensure_loaded!(ZtlpGateway.TlsSession)

      # Ensure SniRouter is running; stop it afterwards if we started it.
      case SniRouter.start_link([]) do
        {:ok, pid} -> {:ok, [started_router: pid]}
        {:error, {:already_started, _pid}} -> :ok
      end
    end

    test "auth_mode lookup for an aliased service fails closed" do
      # Route: hostname "web.example.ztlp" -> service alias "web-svc"
      # with auth_mode :enforce (mTLS required).
      SniRouter.delete_route("web.example.ztlp")
      SniRouter.delete_route("web-svc")

      :ok =
        SniRouter.put_route("web.example.ztlp", "127.0.0.1:8080",
          service: "web-svc",
          auth_mode: :enforce,
          min_assurance: :software
        )

      # resolve/1 rewrites the hostname into the alias "web-svc".
      assert SniRouter.resolve("web.example.ztlp") == "web-svc"

      # Before the fix, get_route_auth_mode("web-svc") missed (no route is
      # keyed by the alias) and silently returned :passthrough — weakening
      # :enforce to anonymous access. With the fix, the security settings
      # of the SELECTED route must be recoverable (or the session rejected).
      #
      # The fix contract: TlsSession.route_security/1 (or equivalent) must
      # exist and resolve auth_mode/min_assurance for the resolved service
      # by walking back to the owning route. On unfixed code the function
      # is not exported -> this assertion fails first.
      assert function_exported?(TlsSession, :resolve_route_security, 1),
             "SEC-53: TlsSession.resolve_route_security/1 missing — route security not carried through alias resolution"

      security = TlsSession.resolve_route_security("web-svc")
      assert security.auth_mode == :enforce,
             "aliased service silently weakened to #{inspect(security.auth_mode)}"

      assert security.min_assurance == :software
    end

    test "resolve_route_security fails closed for an unknown service" do
      assert function_exported?(TlsSession, :resolve_route_security, 1)
      security = TlsSession.resolve_route_security("no-such-service.example.ztlp")
      assert security.auth_mode == nil,
             "unknown service must NOT default to :passthrough"
    end
  end
end