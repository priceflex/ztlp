defmodule ZtlpRelay.MeshManager do
  @moduledoc """
  Mesh lifecycle manager for the ZTLP relay mesh.
  """

  use GenServer
  require Logger

  alias ZtlpRelay.NsClient

  alias ZtlpRelay.{
    Config,
    HashRing,
    PathScore,
    RelayRegistry,
    InterRelay,
    RoutePlanner,
    ForwardingTable
  }

  @probe_window_size 20

  @type probe_state :: %{
          seq: non_neg_integer(),
          probes: %{non_neg_integer() => map()},
          rtt_samples: [float()],
          missed_sweeps: non_neg_integer()
        }

  @type state :: %{
          node_id: binary(),
          role: atom(),
          ring: HashRing.ring(),
          socket: :gen_udp.socket() | nil,
          mesh_port: non_neg_integer(),
          mesh_signing_key: binary() | nil,
          ping_interval: non_neg_integer(),
          scores: %{binary() => PathScore.metrics()},
          ping_sent_at: %{binary() => integer()},
          probe_states: %{binary() => probe_state()},
          authenticated_peers: MapSet.t(binary()),
          control_senders: %{binary() => {:inet.ip_address(), :inet.port_number()}}
        }

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @spec route(binary()) :: {:ok, map()} | {:forward, map(), [map()]} | {:local, :self} | :error
  def route(session_id), do: GenServer.call(__MODULE__, {:route, session_id})

  @spec forward_multihop(binary(), binary(), [map()], non_neg_integer()) :: :ok | {:error, atom()}
  def forward_multihop(inner_packet, sender_node_id, path, ttl \\ InterRelay.default_ttl()) do
    GenServer.call(__MODULE__, {:forward_multihop, inner_packet, sender_node_id, path, ttl})
  end

  @spec get_mesh_status() :: map()
  def get_mesh_status, do: GenServer.call(__MODULE__, :get_mesh_status)

  @spec handle_inter_relay(binary(), {:inet.ip_address(), :inet.port_number()}) :: :ok
  def handle_inter_relay(data, sender),
    do: GenServer.cast(__MODULE__, {:inter_relay_message, data, sender})

  @spec node_id() :: binary()
  def node_id, do: GenServer.call(__MODULE__, :node_id)

  @doc "Broadcast drain notification to mesh peers."
  @spec broadcast_drain() :: :ok
  def broadcast_drain, do: GenServer.cast(__MODULE__, :broadcast_drain)

  @doc "Broadcast drain cancel notification to mesh peers."
  @spec broadcast_drain_cancel() :: :ok
  def broadcast_drain_cancel, do: GenServer.cast(__MODULE__, :broadcast_drain_cancel)

  @impl true
  def init(opts) do
    node_id = Keyword.get(opts, :node_id, Config.relay_node_id())
    role = Keyword.get(opts, :relay_role, Config.relay_role())
    mesh_port = Keyword.get(opts, :mesh_listen_port, Config.mesh_listen_port())
    mesh_signing_key = Keyword.get(opts, :mesh_signing_key, Config.mesh_signing_key())
    ping_interval = Keyword.get(opts, :ping_interval_ms, Config.ping_interval_ms())
    bootstrap_relays = Keyword.get(opts, :bootstrap_relays, Config.mesh_bootstrap_relays())
    ns_server = Keyword.get(opts, :ns_server, Config.ns_server())
    ns_discovery_zone = Keyword.get(opts, :ns_discovery_zone, Config.ns_discovery_zone())

    ns_refresh_interval =
      Keyword.get(opts, :ns_refresh_interval_ms, Config.ns_refresh_interval_ms())

    socket =
      case :gen_udp.open(mesh_port, [:binary, {:active, true}]) do
        {:ok, sock} ->
          {:ok, _actual_port} = :inet.port(sock)
          Logger.info("ZTLP Mesh socket opened")
          sock

        {:error, _reason} ->
          Logger.warning("Could not open mesh port #{mesh_port}, mesh forwarding disabled")

          nil
      end

    our_info = %{
      node_id: node_id,
      address: {Config.listen_address(), Config.listen_port()},
      role: role
    }

    ring = HashRing.new([our_info])

    # SECURITY (CodeRabbit, PR #210): the supervisor uses :one_for_one, so
    # RelayRegistry (and its ETS table) survives an independent MeshManager
    # restart. Without action, the fresh process-local admission records
    # (authenticated_peers/control_senders) start empty while retained peers
    # stay registered: periodic PING sweeps never restore either record, so
    # a retained peer's LEAVE hits the missing-record branch and its
    # otherwise-valid SESSION_SYNC is rejected in unkeyed mode. Re-initiate
    # a HELLO exchange with every retained peer so each one re-establishes
    # verifiable admission provenance through the normal handshake — trust
    # is NEVER restored from registry membership alone.
    #
    # When the registry ETS table is not up yet (MeshManager bootstrapped
    # without RelayRegistry under a seed-ordered test run, or during a cold
    # start), there are no retained peers to re-admit — skip the sweep
    # instead of crashing init on RelayRegistry's ArgumentError.
    if socket && :ets.whereis(:ztlp_relay_registry) != :undefined do
      Enum.each(RelayRegistry.get_all(), fn relay ->
        if relay.node_id != node_id do
          send_hello(socket, node_id, our_info, relay)
        end
      end)
    end

    state = %{
      node_id: node_id,
      role: role,
      ring: ring,
      socket: socket,
      mesh_port: mesh_port,
      mesh_signing_key: mesh_signing_key,
      ping_interval: ping_interval,
      scores: %{},
      ping_sent_at: %{},
      probe_states: %{},
      authenticated_peers: MapSet.new(),
      control_senders: %{}
    }

    if socket do
      bootstrap(socket, node_id, our_info, bootstrap_relays)
      schedule_ping_sweep(ping_interval)
    end

    if socket && ns_server do
      ns_register_self(node_id, ns_discovery_zone, socket)
      send(self(), :ns_discover)
      schedule_ns_refresh(ns_refresh_interval)
    end

    {:ok, state}
  end

  @impl true
  def handle_call({:route, session_id}, _from, state) do
    # Check forwarding table cache first
    cached_path =
      try do
        ForwardingTable.get(session_id)
      catch
        :error, :badarg -> nil
      end

    case cached_path do
      path when is_list(path) and path != [] ->
        registry_map = Map.new(RelayRegistry.get_all(), fn r -> {r.node_id, r} end)
        first_hop_id = hd(path)

        case Map.get(registry_map, first_hop_id) do
          nil ->
            try do
              ForwardingTable.delete(session_id)
            catch
              :error, :badarg -> :ok
            end

            {:reply, do_route(session_id, state), state}

          first_hop ->
            full_path = Enum.map(path, fn nid -> Map.get(registry_map, nid, %{node_id: nid}) end)
            {:reply, {:forward, first_hop, full_path}, state}
        end

      _ ->
        {:reply, do_route(session_id, state), state}
    end
  end

  def handle_call({:forward_multihop, inner_packet, sender_node_id, path, ttl}, _from, state) do
    if state.socket == nil do
      {:reply, {:error, :no_socket}, state}
    else
      path_node_ids =
        Enum.map(path, fn
          %{node_id: nid} -> nid
          nid when is_binary(nid) -> nid
        end)

      forward_data =
        InterRelay.encode_forward(sender_node_id, inner_packet, ttl: ttl, path: path_node_ids)

      case path do
        [%{address: {dest_ip, dest_port}} | _] ->
          :gen_udp.send(state.socket, dest_ip, dest_port, forward_data)
          {:reply, :ok, state}

        _ ->
          {:reply, {:error, :no_address}, state}
      end
    end
  end

  def handle_call(:get_mesh_status, _from, state) do
    status = %{
      node_id: state.node_id,
      role: state.role,
      ring_nodes: HashRing.node_count(state.ring),
      known_relays: RelayRegistry.count(),
      scores: state.scores,
      mesh_port: state.mesh_port,
      socket_open: state.socket != nil
    }

    {:reply, status, state}
  end

  def handle_call(:node_id, _from, state), do: {:reply, state.node_id, state}

  @impl true
  def handle_cast(:broadcast_drain, state) do
    peers = RelayRegistry.get_all()
    Logger.info("[mesh] Broadcasting DRAIN to #{length(peers)} peers")
    Enum.each(peers, fn relay ->
      {ip, port} = relay.address
      :gen_udp.send(state.socket, ip, port,
        InterRelay.encode(:drain, state.node_id, %{timeout_ms: 300_000}))
    end)
    {:noreply, state}
  end

  def handle_cast(:broadcast_drain_cancel, state) do
    peers = RelayRegistry.get_all()
    Logger.info("[mesh] Broadcasting DRAIN_CANCEL to #{length(peers)} peers")
    Enum.each(peers, fn relay ->
      {ip, port} = relay.address
      :gen_udp.send(state.socket, ip, port,
        InterRelay.encode(:drain_cancel, state.node_id, %{}))
    end)
    {:noreply, state}
  end

  def handle_cast({:inter_relay_message, data, sender}, state) do
    case InterRelay.handle_message_with_auth(data, sender, state.mesh_signing_key) do
      {:ok, decoded} ->
        {:noreply, handle_decoded_message(decoded, sender, state)}

      {:error, _reason} ->
        Logger.debug("Failed to decode inter-relay message from #{inspect(sender)}")
        {:noreply, state}
    end
  end

  @impl true
  def handle_info({:udp, _socket, src_ip, src_port, data}, state) do
    sender = {src_ip, src_port}

    case InterRelay.handle_message_with_auth(data, sender, state.mesh_signing_key) do
      {:ok, decoded} ->
        {:noreply, handle_decoded_message(decoded, sender, state)}

      {:error, _reason} ->
        Logger.debug("Failed to decode mesh UDP from #{inspect(sender)}")
        {:noreply, state}
    end
  end

  def handle_info(:ping_sweep, state) do
    state = do_ping_sweep(state)
    schedule_ping_sweep(state.ping_interval)
    {:noreply, state}
  end

  def handle_info(:ns_discover, state) do
    state = do_ns_discovery(state)
    {:noreply, state}
  end

  def handle_info(:ns_refresh, state) do
    state = do_ns_discovery(state)
    ns_register_self(state.node_id, state.ns_discovery_zone, state.socket)
    schedule_ns_refresh(state.ns_refresh_interval)
    {:noreply, state}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, %{socket: socket}) when socket != nil do
    :gen_udp.close(socket)
    :ok
  end

  def terminate(_reason, _state), do: :ok

  # Route planning (extracted for multi-hop support)

  defp do_route(session_id, state) do
    candidates = HashRing.get_nodes(state.ring, session_id, 3)

    case candidates do
      [] ->
        :error

      _ ->
        reachable =
          Enum.filter(candidates, fn c ->
            c.node_id == state.node_id or RelayRegistry.get_health(c.node_id) != :unreachable
          end)

        case reachable do
          [] ->
            :error

          _ ->
            first = hd(reachable)

            if first.node_id == state.node_id do
              {:local, :self}
            else
              best =
                case PathScore.select_best(reachable, state.scores) do
                  {:ok, b} -> b
                  :error -> first
                end

              if best.node_id == state.node_id do
                {:local, :self}
              else
                registry = RelayRegistry.get_all()

                case RoutePlanner.plan(state.node_id, best.node_id, registry) do
                  {:ok, []} ->
                    {:local, :self}

                  {:ok, path} when length(path) > 1 ->
                    path_ids = Enum.map(path, & &1.node_id)

                    try do
                      ForwardingTable.put(session_id, path_ids)
                    catch
                      :error, :badarg -> :ok
                    end

                    {:forward, hd(path), path}

                  {:ok, [single]} ->
                    {:ok, single}

                  {:error, _} ->
                    {:ok, best}
                end
              end
            end
        end
    end
  end

  defp handle_decoded_message({:relay_hello, sender_node_id, _ts, payload}, sender, state) do
    # SECURITY (SEC-204): When component authentication or TLS is enabled,
    # reject unauthenticated HELLO messages. The mesh_signing_key check
    # already happens in handle_message_with_auth, but we also verify that
    # any configured authentication policy is being enforced.
    if state.mesh_signing_key == nil and requires_authentication?() do
      Logger.warning(
        "[mesh] Rejecting unauthenticated HELLO from #{inspect(sender_node_id)} — " <>
          "authentication policy enabled but no signing key configured"
      )

      state
    else
      Logger.debug("Received RELAY_HELLO from \#{inspect(sender_node_id)}")
      relay_info = %{node_id: sender_node_id, address: payload.address, role: payload.role}
      RelayRegistry.register(relay_info)
      ring = HashRing.add_node(state.ring, relay_info)

      # SECURITY (SEC-207): Record this peer as having completed a HELLO
      # exchange so SESSION_SYNC will trust it (in unkeyed mode).
      authenticated_peers = MapSet.put(state.authenticated_peers, sender_node_id)

      # SECURITY (SEC-206): Record the control-plane sender (the UDP source
      # tuple that sent this HELLO) separately from the advertised address in
      # the payload. LEAVE validation uses this recorded sender, not the
      # client-facing routing address (which may differ from the mesh socket).
      control_senders = Map.put(state.control_senders, sender_node_id, sender)

      if state.socket do
        our_info = %{
          node_id: state.node_id,
          address: {Config.listen_address(), Config.listen_port()},
          role: state.role,
          capabilities: 0
        }

        ack_data = InterRelay.encode_hello_ack(our_info)
        {ip, port} = payload.address
        :gen_udp.send(state.socket, ip, port, ack_data)
      end

      %{state | ring: ring, authenticated_peers: authenticated_peers, control_senders: control_senders}
    end
  end

  defp handle_decoded_message({:relay_hello_ack, sender_node_id, _ts, payload}, sender, state) do
    # SECURITY (SEC-204): Apply the same authentication policy check to HELLO_ACK
    # as HELLO. Without this, an attacker can send an unsolicited HELLO_ACK to
    # register itself and gain SESSION_SYNC trust even when authentication is required.
    if state.mesh_signing_key == nil and requires_authentication?() do
      Logger.warning(
        "[mesh] Rejecting unauthenticated HELLO_ACK from #{inspect(sender_node_id)} — " <>
          "authentication policy enabled but no signing key configured"
      )

      state
    else
      Logger.debug("Received RELAY_HELLO_ACK from \#{inspect(sender_node_id)}")
      relay_info = %{node_id: sender_node_id, address: payload.address, role: payload.role}
      RelayRegistry.register(relay_info)
      ring = HashRing.add_node(state.ring, relay_info)

      # SECURITY (SEC-207): Record this peer as having completed a HELLO_ACK
      # exchange so SESSION_SYNC will trust it (in unkeyed mode).
      authenticated_peers = MapSet.put(state.authenticated_peers, sender_node_id)

      # SECURITY (SEC-206): Record the control-plane sender for LEAVE validation.
      control_senders = Map.put(state.control_senders, sender_node_id, sender)

      %{state | ring: ring, authenticated_peers: authenticated_peers, control_senders: control_senders}
    end
  end

  defp handle_decoded_message({:relay_ping, sender_node_id, _ts, payload}, _sender, state) do
    seq = Map.get(payload, :seq, 0)

    if state.socket do
      metrics = %{
        active_sessions: ZtlpRelay.SessionRegistry.count(),
        max_sessions: Config.max_sessions(),
        uptime_seconds: div(System.monotonic_time(:second), 1)
      }

      pong_data = InterRelay.encode_pong(state.node_id, metrics, seq)

      case RelayRegistry.lookup(sender_node_id) do
        {:ok, relay} ->
          {ip, port} = relay.address
          :gen_udp.send(state.socket, ip, port, pong_data)

        :error ->
          Logger.debug("Cannot respond to PING - unknown relay \#{inspect(sender_node_id)}")
      end
    end

    RelayRegistry.touch(sender_node_id)
    state
  end

  defp handle_decoded_message({:relay_pong, sender_node_id, _ts, payload}, _sender, state) do
    now = System.monotonic_time(:millisecond)
    echo_seq = Map.get(payload, :echo_seq, 0)
    probe_state = Map.get(state.probe_states, sender_node_id, new_probe_state())

    {rtt, probe_state} =
      case Map.get(probe_state.probes, echo_seq) do
        %{sent_at: sent_at, acked: false} ->
          rtt = max(now - sent_at, 1) / 1.0
          probes = Map.put(probe_state.probes, echo_seq, %{sent_at: sent_at, acked: true})
          {rtt, %{probe_state | probes: probes}}

        _ ->
          fallback_rtt =
            case Map.get(state.ping_sent_at, sender_node_id) do
              nil -> 100.0
              sent_at -> max(now - sent_at, 1) / 1.0
            end

          {fallback_rtt, probe_state}
      end

    probe_state = %{probe_state | missed_sweeps: 0}
    rtt_samples = Enum.take([rtt | probe_state.rtt_samples], @probe_window_size)
    probe_state = %{probe_state | rtt_samples: rtt_samples}
    loss_rate = compute_loss_rate(probe_state)
    jitter_ms = PathScore.compute_jitter(rtt_samples)
    load_factor = PathScore.compute_load_factor(payload.active_sessions, payload.max_sessions)

    old_metrics =
      Map.get(state.scores, sender_node_id, %{
        rtt_ms: rtt,
        loss_rate: 0.0,
        load_factor: 0.0,
        jitter_ms: 0.0
      })

    old_rtt = Map.get(old_metrics, :rtt_ms, rtt)
    new_rtt = PathScore.update_rtt(old_rtt, rtt)

    metrics = %{
      rtt_ms: new_rtt,
      loss_rate: loss_rate,
      load_factor: load_factor,
      jitter_ms: jitter_ms
    }

    RelayRegistry.update_metrics(sender_node_id, metrics)
    RelayRegistry.touch(sender_node_id)

    RelayRegistry.update_health(sender_node_id,
      loss_rate: loss_rate,
      rtt_ms: new_rtt,
      missed_sweeps: 0,
      pong_received: true
    )

    ping_sent_at = Map.delete(state.ping_sent_at, sender_node_id)
    probe_states = Map.put(state.probe_states, sender_node_id, probe_state)

    %{
      state
      | scores: Map.put(state.scores, sender_node_id, metrics),
        ping_sent_at: ping_sent_at,
        probe_states: probe_states
    }
  end

  defp handle_decoded_message({:relay_leave, sender_node_id, _ts, _payload}, sender, state) do
    # SECURITY (SEC-206): In the supported unkeyed mesh mode, the LEAVE handler
    # previously removed membership using only the packet's claimed peer identifier
    # without establishing that the sender owns that identity. This allowed peer
    # impersonation: an unauthenticated sender could remove any registered peer.
    #
    # Fix: require that the sender's UDP address matches the control-plane
    # sender recorded when this peer completed its HELLO/HELLO_ACK exchange
    # before removing it. The control-plane sender is the actual UDP source
    # tuple that sent the mesh message, NOT the client-facing routing address
    # advertised in the HELLO payload (which may differ when the peer uses a
    # separate mesh socket). This binds the authenticated sender (the UDP
    # source tuple) to the affected peer identity. In keyless mode this is the
    # strongest available binding — the XDP identifier lookup remains a
    # preliminary traffic filter, not an authorization decision.
    case Map.fetch(state.control_senders, sender_node_id) do
      {:ok, recorded_sender} when recorded_sender == sender ->
        # Sender address matches the recorded control-plane sender — accept
        Logger.info("Relay \#{inspect(sender_node_id)} leaving mesh (address-verified)")

        RelayRegistry.unregister(sender_node_id)
        RelayRegistry.remove_health(sender_node_id)
        ring = HashRing.remove_node(state.ring, sender_node_id)
        scores = Map.delete(state.scores, sender_node_id)
        probe_states = Map.delete(state.probe_states, sender_node_id)

        # SECURITY (SEC-208 follow-up): Remove the departed peer from the
        # authenticated-peers set and control-sender map so the sets stay
        # aligned with peer expiry and do not retain historical IDs forever.
        authenticated_peers = MapSet.delete(state.authenticated_peers, sender_node_id)
        control_senders = Map.delete(state.control_senders, sender_node_id)

        %{
          state
          | ring: ring,
            scores: scores,
            probe_states: probe_states,
            authenticated_peers: authenticated_peers,
            control_senders: control_senders
        }

      {:ok, recorded_sender} ->
        # Sender claims to be sender_node_id but its UDP address does not match
        # the recorded control-plane sender — reject as potential impersonation.
        Logger.warning(
          "[mesh] Rejecting LEAVE from \#{inspect(sender_node_id)} at #{inspect(sender)} — " <>
            "sender address does not match recorded control-plane sender #{inspect(recorded_sender)}"
        )

        state

      :error ->
        # Unknown node_id or no recorded control-plane sender — nothing to
        # remove, but log for visibility.
        Logger.debug(
          "[mesh] Received LEAVE for unknown relay \#{inspect(sender_node_id)} at #{inspect(sender)}"
        )

        state
    end
  end

  defp handle_decoded_message(
         {:relay_forward, _sender_node_id, _ts, %{inner_packet: inner} = payload},
         _sender,
         state
       ) do
    ttl = Map.get(payload, :ttl, InterRelay.default_ttl())
    path = Map.get(payload, :path, [])

    Logger.debug(
      "Received RELAY_FORWARD with #{byte_size(inner)} byte inner packet, TTL=#{ttl}, path_len=#{length(path)}"
    )

    state
  end

  defp handle_decoded_message(
         {:relay_session_sync, sender_node_id, _ts, payload},
         sender,
         state
       ) do
    # Reject SESSION_SYNC from unknown relays to prevent session-mapping hijack (CWE-639).
    # Only relays that have successfully performed a HELLO handshake and are registered
    # in the RelayRegistry are trusted to sync session state.
    #
    # SECURITY (SEC-207): When the mesh verification key is nil, HELLO and unsolicited
    # HELLO_ACK messages immediately establish attacker-selected peer identities and
    # addresses. SESSION_SYNC treats that self-created membership and matching source
    # tuple as authority to replace session endpoints.
    #
    # Fix: track which peers were admitted via a HELLO exchange (not merely claimed
    # via SESSION_SYNC). Only peers present in `state.authenticated_peers` — the set
    # of node_ids this relay has exchanged HELLO/HELLO_ACK with — may sync sessions.
    # When a mesh signing key IS configured, signature verification upstream already
    # authenticates the sender, so the set check is subsumed by the key check.
    authenticated? =
      state.mesh_signing_key != nil or
        MapSet.member?(state.authenticated_peers, sender_node_id)

    cond do
      not authenticated? ->
        Logger.warning(
          "[mesh] Dropping SESSION_SYNC from peer #{inspect(sender_node_id)} at #{inspect(sender)} " <>
            "— no authenticated HELLO exchange on record (SEC-207)"
        )

      true ->
        case RelayRegistry.lookup(sender_node_id) do
          {:ok, relay} ->
            # Verify the source address matches the registered relay address to prevent
            # spoofed node_id attacks on unauthenticated (dev-mode) meshes.
            if relay.address == sender do
              Logger.debug(
                "Received SESSION_SYNC from #{inspect(sender_node_id)} for #{inspect(payload.session_id)}"
              )

              ZtlpRelay.SessionRegistry.register_session(
                payload.session_id,
                payload.peer_a,
                payload.peer_b
              )
            else
              Logger.warning(
                "[mesh] Dropping SESSION_SYNC from address-mismatched sender #{inspect(sender)} " <>
                  "(registered address #{inspect(relay.address)})"
              )
            end

          :error ->
            Logger.warning(
              "[mesh] Dropping SESSION_SYNC from unknown relay #{inspect(sender_node_id)} at #{inspect(sender)}"
            )
        end
    end

    state
  end

  # SECURITY (SEC-205): Handle DRAIN, DRAIN_CANCEL, and PEER_EXCHANGE messages
  # that the decoder accepts but the dispatcher previously didn't handle.
  # Without these clauses, an accepted message would raise FunctionClauseError
  # and crash the shared MeshManager GenServer.

  defp handle_decoded_message({:relay_drain, sender_node_id, _ts, _payload}, sender, state) do
    # DRAIN message: peer is gracefully draining and should not receive new sessions.
    # For now, log it and mark the peer as draining in the registry if supported.
    Logger.info("[mesh] Received DRAIN from #{inspect(sender_node_id)} at #{inspect(sender)}")

    # Future: mark relay as draining in RelayRegistry to avoid routing new sessions
    state
  end

  defp handle_decoded_message(
         {:relay_drain_cancel, sender_node_id, _ts, _payload},
         sender,
         state
       ) do
    # DRAIN_CANCEL message: peer has cancelled its drain and is back to normal.
    Logger.info(
      "[mesh] Received DRAIN_CANCEL from #{inspect(sender_node_id)} at #{inspect(sender)}"
    )

    # Future: clear draining status in RelayRegistry
    state
  end

  defp handle_decoded_message(
         {:relay_peer_exchange, sender_node_id, _ts, payload},
         _sender,
         state
       ) do
    # PEER_EXCHANGE message: peer is sharing its known peer list.
    # For security, we log it but do not automatically trust or register
    # the advertised peers — they must perform their own HELLO handshake.
    peers = Map.get(payload, :peers, [])
    Logger.debug(
      "[mesh] Received PEER_EXCHANGE from #{inspect(sender_node_id)} with #{length(peers)} peers"
    )

    # Future: could use this to discover new relays, but each would still
    # need to authenticate via HELLO before being trusted.
    state
  end

  defp bootstrap(socket, node_id, our_info, bootstrap_relays) do
    hello = encode_self_hello(node_id, our_info)

    Enum.each(bootstrap_relays, fn relay_str ->
      case parse_relay_address(relay_str) do
        {:ok, {host, port}} ->
          case resolve_host(host) do
            {:ok, ip} ->
              :gen_udp.send(socket, ip, port, hello)
              Logger.debug("Sent RELAY_HELLO to \#{relay_str}")

            {:error, _reason} ->
              Logger.warning("Cannot resolve bootstrap relay #{relay_str}")
          end

        {:error, _reason} ->
          Logger.warning("Invalid bootstrap relay address #{relay_str}")
      end
    end)
  end

  # Encode our own HELLO from the node_id/our_info pair. Shared by the
  # bootstrap path and the post-restart re-admission sweep.
  defp encode_self_hello(node_id, our_info) do
    InterRelay.encode_hello(%{
      node_id: node_id,
      address: our_info.address,
      role: our_info[:role] || :all,
      capabilities: 0
    })
  end

  # Re-initiate the HELLO exchange with one retained peer (see init/0 for
  # why this is needed after a MeshManager-only restart). Uses the address
  # recorded in the surviving registry entry; a peer that is actually gone
  # simply never answers, and the entry ages out of the registry on its
  # own sweep schedule.
  defp send_hello(socket, node_id, our_info, relay) do
    hello = encode_self_hello(node_id, our_info)
    {ip, port} = relay.address
    :gen_udp.send(socket, ip, port, hello)
    Logger.debug("[mesh] Re-sent RELAY_HELLO to retained peer \#{inspect(relay.node_id)} after restart")
  end

  defp do_ping_sweep(state) do
    relays = RelayRegistry.get_all()
    now = System.monotonic_time(:millisecond)
    loss_threshold = now - state.ping_interval * 2
    probe_states = detect_losses(state.probe_states, loss_threshold)

    probe_states =
      Enum.reduce(relays, probe_states, fn relay, ps_acc ->
        if relay.node_id != state.node_id do
          probe_st = Map.get(ps_acc, relay.node_id, new_probe_state())
          last_seq = probe_st.seq

          last_acked =
            case Map.get(probe_st.probes, last_seq) do
              %{acked: true} -> true
              _ -> last_seq == 0
            end

          if not last_acked and last_seq > 0 do
            missed = probe_st.missed_sweeps + 1
            probe_st = %{probe_st | missed_sweeps: missed}
            loss_rate = compute_loss_rate(probe_st)

            old_rtt =
              case Map.get(state.scores, relay.node_id) do
                %{rtt_ms: rtt} -> rtt
                _ -> 0.0
              end

            RelayRegistry.update_health(relay.node_id,
              loss_rate: loss_rate,
              rtt_ms: old_rtt,
              missed_sweeps: missed,
              pong_received: false
            )

            Map.put(ps_acc, relay.node_id, probe_st)
          else
            ps_acc
          end
        else
          ps_acc
        end
      end)

    {ping_sent_at, probe_states} =
      Enum.reduce(relays, {state.ping_sent_at, probe_states}, fn relay, {psa, ps} ->
        if relay.node_id != state.node_id and state.socket != nil do
          probe_st = Map.get(ps, relay.node_id, new_probe_state())
          new_seq = probe_st.seq + 1
          ping_data = InterRelay.encode_ping(state.node_id, new_seq)
          {ip, port} = relay.address
          :gen_udp.send(state.socket, ip, port, ping_data)
          probes = Map.put(probe_st.probes, new_seq, %{sent_at: now, acked: false})
          probes = trim_probes(probes, new_seq, @probe_window_size)
          probe_st = %{probe_st | seq: new_seq, probes: probes}
          {Map.put(psa, relay.node_id, now), Map.put(ps, relay.node_id, probe_st)}
        else
          {psa, ps}
        end
      end)

    scores =
      Enum.reduce(probe_states, state.scores, fn {node_id, probe_st}, scores_acc ->
        loss_rate = compute_loss_rate(probe_st)
        jitter_ms = PathScore.compute_jitter(probe_st.rtt_samples)

        case Map.get(scores_acc, node_id) do
          nil ->
            scores_acc

          metrics ->
            Map.put(
              scores_acc,
              node_id,
              Map.merge(metrics, %{loss_rate: loss_rate, jitter_ms: jitter_ms})
            )
        end
      end)

    %{state | ping_sent_at: ping_sent_at, probe_states: probe_states, scores: scores}
  end

  defp schedule_ping_sweep(interval), do: Process.send_after(self(), :ping_sweep, interval)

  defp new_probe_state, do: %{seq: 0, probes: %{}, rtt_samples: [], missed_sweeps: 0}

  defp detect_losses(probe_states, loss_threshold) do
    Enum.into(probe_states, %{}, fn {node_id, probe_st} ->
      probes =
        Enum.into(probe_st.probes, %{}, fn {seq, probe} ->
          if probe.acked == false and probe.sent_at < loss_threshold do
            {seq, %{probe | acked: :lost}}
          else
            {seq, probe}
          end
        end)

      {node_id, %{probe_st | probes: probes}}
    end)
  end

  defp trim_probes(probes, current_seq, window_size) do
    min_seq = max(current_seq - window_size + 1, 1)
    probes |> Enum.filter(fn {seq, _} -> seq >= min_seq end) |> Enum.into(%{})
  end

  defp compute_loss_rate(%{probes: probes}) when map_size(probes) == 0, do: 0.0

  defp compute_loss_rate(%{probes: probes}) do
    total = map_size(probes)
    lost = Enum.count(probes, fn {_seq, p} -> p.acked == :lost end)
    pending = Enum.count(probes, fn {_seq, p} -> p.acked == false end)
    resolved = total - pending
    if resolved > 0, do: lost / resolved, else: 0.0
  end

  defp parse_relay_address(str) when is_binary(str) do
    case String.split(str, ":") do
      [host, port_str] ->
        case Integer.parse(port_str) do
          {port, ""} -> {:ok, {host, port}}
          _ -> {:error, :invalid_port}
        end

      _ ->
        {:error, :invalid_format}
    end
  end

  defp resolve_host(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, ip} ->
        {:ok, ip}

      {:error, _} ->
        case :inet.getaddr(String.to_charlist(host), :inet) do
          {:ok, ip} -> {:ok, ip}
          {:error, reason} -> {:error, reason}
        end
    end
  end

  # ── NS Discovery ──────────────────────────────────────────────────

  defp do_ns_discovery(state) do
    case NsClient.discover_relays(state.ns_discovery_zone) do
      {:ok, records} ->
        Enum.each(records, fn record -> process_ns_relay_record(record, state) end)
        state

      {:error, _} ->
        state
    end
  end

  defp process_ns_relay_record(record, state) do
    data = record.data
    node_id_hex = data[:node_id] || data["node_id"]
    endpoints = data[:endpoints] || data["endpoints"] || []

    if is_nil(node_id_hex) or endpoints == [] do
      :ok
    else
      case Base.decode16(node_id_hex, case: :mixed) do
        {:ok, node_id} when node_id != state.node_id ->
          case parse_first_endpoint(endpoints) do
            {:ok, {host, port}} ->
              case resolve_host(host) do
                {:ok, ip} ->
                  RelayRegistry.register(%{node_id: node_id, address: {ip, port}, role: :all})

                  if state.socket do
                    hello =
                      InterRelay.encode_hello(%{
                        node_id: state.node_id,
                        address: {Config.listen_address(), Config.listen_port()},
                        role: state.role,
                        capabilities: 0
                      })

                    :gen_udp.send(state.socket, ip, port, hello)
                  end

                _ ->
                  :ok
              end

            _ ->
              :ok
          end

        _ ->
          :ok
      end
    end
  end

  defp parse_first_endpoint([ep | _]) when is_binary(ep), do: parse_relay_address(ep)
  defp parse_first_endpoint(_), do: {:error, :no_endpoints}

  defp ns_register_self(node_id, zone, socket) do
    mesh_port =
      case :inet.port(socket) do
        {:ok, p} -> p
        _ -> Config.mesh_listen_port()
      end

    info = %{
      node_id: node_id,
      endpoints: ["127.0.0.1:" <> Integer.to_string(mesh_port)],
      capacity: Config.max_sessions(),
      region: Config.relay_region()
    }

    NsClient.register_self(zone, info)
  end

  defp schedule_ns_refresh(interval) do
    Process.send_after(self(), :ns_refresh, interval)
  end

  # SECURITY (SEC-204): Check whether any peer-authentication policy is
  # enabled that the mesh transport should enforce. When this returns true
  # and mesh_signing_key is nil, unauthenticated mesh messages must be
  # rejected rather than silently accepted.
  defp requires_authentication? do
    # Component authentication enabled?
    component_auth_enabled = Application.get_env(:ztlp_relay, :component_auth_enabled, false)

    # TLS enabled?
    tls_enabled = ZtlpRelay.TlsConfig.enabled?()

    component_auth_enabled or tls_enabled
  end
end
