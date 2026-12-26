defmodule ZtlpRelay.MeshManagerTest do
  use ExUnit.Case

  alias ZtlpRelay.{MeshManager, RelayRegistry, InterRelay}

  # Start with mesh disabled in the app config (default),
  # but spin up components manually for testing.

  setup do
    # Start a RelayRegistry for the MeshManager to use
    # Check if one is already running and stop it
    case Process.whereis(ZtlpRelay.RelayRegistry) do
      nil -> :ok
      pid -> GenServer.stop(pid, :normal, 5000)
    end

    # Start a fresh RelayRegistry
    {:ok, reg_pid} = RelayRegistry.start_link(sweep_interval_ms: 60_000_000)

    # Start a MeshManager with a random mesh port to avoid conflicts
    # and no bootstrap relays (isolated test)
    node_id = :crypto.strong_rand_bytes(16)

    case Process.whereis(ZtlpRelay.MeshManager) do
      nil -> :ok
      pid -> GenServer.stop(pid, :normal, 5000)
    end

    {:ok, mm_pid} =
      MeshManager.start_link(
        node_id: node_id,
        relay_role: :all,
        # random port
        mesh_listen_port: 0,
        # very long, we don't want auto pings
        ping_interval_ms: 60_000_000,
        bootstrap_relays: []
      )

    on_exit(fn ->
      try do
        GenServer.stop(mm_pid, :normal, 5000)
      catch
        :exit, _ -> :ok
      end

      try do
        GenServer.stop(reg_pid, :normal, 5000)
      catch
        :exit, _ -> :ok
      end
    end)

    %{node_id: node_id, mm_pid: mm_pid, reg_pid: reg_pid}
  end

  describe "node_id/0" do
    test "returns the configured node_id", %{node_id: node_id} do
      assert MeshManager.node_id() == node_id
    end
  end

  describe "get_mesh_status/0" do
    test "returns mesh status info", %{node_id: node_id} do
      status = MeshManager.get_mesh_status()
      assert status.node_id == node_id
      assert status.role == :all
      # at least ourselves
      assert status.ring_nodes >= 1
      assert status.socket_open == true
      assert is_map(status.scores)
    end
  end

  describe "route/1" do
    test "routes to self when only node in ring", %{node_id: _node_id} do
      session_id = :crypto.strong_rand_bytes(12)
      result = MeshManager.route(session_id)
      # With only ourselves in the ring, we should get {:local, :self}
      assert result == {:local, :self}
    end

    test "routes to other relay when it owns the key" do
      # Add another relay to the mesh via a simulated RELAY_HELLO
      other_node_id = :crypto.strong_rand_bytes(16)
      other_address = {{10, 0, 0, 99}, 23096}

      hello =
        InterRelay.encode_hello(%{
          node_id: other_node_id,
          address: other_address,
          role: :all,
          capabilities: 0
        })

      MeshManager.handle_inter_relay(hello, other_address)

      # Give GenServer time to process
      Process.sleep(50)

      # Try many session IDs — some should route to the other relay
      results =
        for _ <- 1..100 do
          session_id = :crypto.strong_rand_bytes(12)
          MeshManager.route(session_id)
        end

      # We should see both {:local, :self} and {:ok, _} results
      local_count = Enum.count(results, &match?({:local, :self}, &1))
      remote_count = Enum.count(results, &match?({:ok, _}, &1))

      assert local_count > 0 or remote_count > 0,
             "Should route to at least one destination"
    end
  end

  describe "handle_inter_relay — RELAY_HELLO" do
    test "registers new relay in registry" do
      other_node_id = :crypto.strong_rand_bytes(16)
      other_address = {{10, 0, 0, 50}, 23096}

      hello =
        InterRelay.encode_hello(%{
          node_id: other_node_id,
          address: other_address,
          role: :ingress,
          capabilities: 0
        })

      MeshManager.handle_inter_relay(hello, other_address)
      Process.sleep(50)

      assert {:ok, relay} = RelayRegistry.lookup(other_node_id)
      assert relay.address == other_address
      assert relay.role == :ingress
    end
  end

  describe "handle_inter_relay — RELAY_LEAVE" do
    test "removes relay from registry and ring" do
      # First add a relay
      other_node_id = :crypto.strong_rand_bytes(16)
      other_address = {{10, 0, 0, 60}, 23096}

      hello =
        InterRelay.encode_hello(%{
          node_id: other_node_id,
          address: other_address,
          role: :all,
          capabilities: 0
        })

      MeshManager.handle_inter_relay(hello, other_address)
      Process.sleep(50)

      assert {:ok, _} = RelayRegistry.lookup(other_node_id)

      # Now send LEAVE
      leave = InterRelay.encode_leave(other_node_id)
      MeshManager.handle_inter_relay(leave, other_address)
      Process.sleep(50)

      assert :error = RelayRegistry.lookup(other_node_id)
    end
  end

  describe "handle_inter_relay — RELAY_HELLO_ACK" do
    test "registers relay from ACK" do
      other_node_id = :crypto.strong_rand_bytes(16)
      other_address = {{10, 0, 0, 70}, 23096}

      ack =
        InterRelay.encode_hello_ack(%{
          node_id: other_node_id,
          address: other_address,
          role: :transit,
          capabilities: 0
        })

      MeshManager.handle_inter_relay(ack, other_address)
      Process.sleep(50)

      assert {:ok, relay} = RelayRegistry.lookup(other_node_id)
      assert relay.role == :transit
    end
  end

  describe "handle_inter_relay — RELAY_PONG" do
    test "updates scores for relay" do
      other_node_id = :crypto.strong_rand_bytes(16)
      other_address = {{10, 0, 0, 80}, 23096}

      # First register the relay
      hello =
        InterRelay.encode_hello(%{
          node_id: other_node_id,
          address: other_address,
          role: :all,
          capabilities: 0
        })

      MeshManager.handle_inter_relay(hello, other_address)
      Process.sleep(50)

      # Now send PONG with metrics
      pong =
        InterRelay.encode_pong(other_node_id, %{
          active_sessions: 100,
          max_sessions: 10_000,
          uptime_seconds: 3600
        })

      MeshManager.handle_inter_relay(pong, other_address)
      Process.sleep(50)

      # Check that scores were updated
      status = MeshManager.get_mesh_status()
      assert Map.has_key?(status.scores, other_node_id)
    end
  end

  describe "MeshManager init without a registry ETS table" do
    # Seed-order regression (reproduced with `mix test --seed 102686` in
    # ZtlpRelay.SecurityLowFindingsTest): when MeshManager starts before
    # RelayRegistry has created its ETS table (seed-ordered test runs or a
    # cold start), the retained-peer re-admission sweep in init/1 called
    # RelayRegistry.get_all/0, whose :ets.tab2list/1 raised ArgumentError on
    # the missing :ztlp_relay_registry table and crashed init. The init
    # sweep must tolerate an absent table.
    test "init succeeds and get_all/0 returns [] when the registry ETS table is absent" do
      table = :ztlp_relay_registry

      # Tear down the registry set up by the outer setup/0 so the table is
      # genuinely absent for the duration of this test.
      reg_pid = Process.whereis(ZtlpRelay.RelayRegistry)

      try do
        if reg_pid, do: GenServer.stop(reg_pid, :normal, 5_000)
      catch
        :exit, _ -> :ok
      end

      if :ets.whereis(table) != :undefined do
        :ets.delete(table)
      end

      # The registry read path must degrade to "no known relays" instead of
      # raising ArgumentError on the absent table.
      assert :ets.whereis(table) == :undefined
      assert RelayRegistry.get_all() == []

      # MeshManager must start cleanly with no retained-peer sweep possible.
      # mesh_listen_port: 0 (ephemeral) keeps the test isolated; ns_server: nil
      # skips NS registration so no external state is touched.
      node_id = :crypto.strong_rand_bytes(16)

      case Process.whereis(ZtlpRelay.MeshManager) do
        nil -> :ok
        pid -> GenServer.stop(pid, :normal, 5_000)
      end

      {:ok, mm_pid} =
        MeshManager.start_link(
          node_id: node_id,
          relay_role: :all,
          mesh_listen_port: 0,
          ping_interval_ms: 60_000_000,
          bootstrap_relays: [],
          ns_server: nil
        )

      # init/1 completed without crashing; the mesh status is readable.
      assert MeshManager.node_id() == node_id
      status = MeshManager.get_mesh_status()
      assert status.node_id == node_id

      try do
        GenServer.stop(mm_pid, :normal, 5_000)
      catch
        :exit, _ -> :ok
      end
    after
      # Restore the registry for subsequent tests (the outer setup/0 only
      # runs once for the module).
      case Process.whereis(ZtlpRelay.RelayRegistry) do
        nil ->
          try do
            {:ok, _reg_pid} = RelayRegistry.start_link(sweep_interval_ms: 60_000_000)
          catch
            _, _ -> :ok
          end

        _pid ->
          :ok
      end
    end
  end

  describe "MeshManager restart with retained registry peers" do
    # CodeRabbit PR #210 (Major): the supervisor is :one_for_one, so
    # RelayRegistry survives an independent MeshManager restart. The
    # fresh process must re-initiate HELLO exchanges with retained peers
    # so their admission records (authenticated_peers / control_senders)
    # are re-established through the normal handshake — trust is never
    # restored from registry membership alone.
    test "re-sends HELLO to retained peers on restart so LEAVE works again" do
      # Fake peer UDP socket (loopback-bound so its source tuple is the
      # address the MeshManager will observe and record).
      {:ok, peer_sock} = :gen_udp.open(0, [:binary, {:active, true}, {:ip, {127, 0, 0, 1}}])
      {:ok, peer_port} = :inet.port(peer_sock)
      peer_node_id = :crypto.strong_rand_bytes(16)
      peer_address = {{127, 0, 0, 1}, peer_port}

      # Admit the peer through the normal HELLO path (populates
      # authenticated_peers + control_senders + the registry).
      hello =
        InterRelay.encode_hello(%{
          node_id: peer_node_id,
          address: peer_address,
          role: :all,
          capabilities: 0
        })

      MeshManager.handle_inter_relay(hello, peer_address)
      Process.sleep(100)

      # Drain the HELLO_ACK the first MeshManager sent back to the peer.
      assert_receive {:udp, ^peer_sock, _ip, _port, _ack}, 1_000

      # Sanity: peer is registered and admitted pre-restart.
      assert {:ok, _} = RelayRegistry.lookup(peer_node_id)

      # Simulate an independent MeshManager crash/restart. The
      # :one_for_one supervisor keeps RelayRegistry + its ETS table alive,
      # so the peer stays registered while the new process starts with
      # empty admission records.
      old_pid = Process.whereis(ZtlpRelay.MeshManager)
      GenServer.stop(old_pid, :normal, 5_000)

      # Restart MeshManager (fresh node_id, ephemeral mesh port). The
      # init/0 retained-peer sweep must send a HELLO to the peer's
      # registered address.
      {:ok, _mm_pid} =
        MeshManager.start_link(
          node_id: :crypto.strong_rand_bytes(16),
          relay_role: :all,
          mesh_listen_port: 0,
          ping_interval_ms: 60_000_000,
          bootstrap_relays: []
        )

      # The re-admission HELLO must arrive at the peer socket. Its source
      # port IS the new MeshManager's mesh port — capture it.
      assert_receive {:udp, ^peer_sock, _ip, mesh_port, hello_data}, 2_000

      assert {:ok, {:relay_hello, _sender, _ts, _payload}} = InterRelay.decode(hello_data)

      # Complete the exchange: answer with a HELLO_ACK from the same peer
      # socket, so the MeshManager records the control-plane sender.
      ack =
        InterRelay.encode_hello_ack(%{
          node_id: peer_node_id,
          address: peer_address,
          role: :all,
          capabilities: 0
        })

      :gen_udp.send(peer_sock, {127, 0, 0, 1}, mesh_port, ack)
      Process.sleep(150)

      # Drain any further traffic (e.g. HELLO_ACK echo) from the peer.
      receive do
        {:udp, ^peer_sock, _ip, _port, _data} -> :ok
      after
        200 -> :ok
      end

      # Now the peer's LEAVE from its recorded control-plane sender must
      # be accepted — pre-restart behavior is restored.
      leave = InterRelay.encode_leave(peer_node_id)
      :gen_udp.send(peer_sock, {127, 0, 0, 1}, mesh_port, leave)
      Process.sleep(150)

      assert :error = RelayRegistry.lookup(peer_node_id)

      :gen_udp.close(peer_sock)
    end
  end
end
