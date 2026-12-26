defmodule ZtlpGateway.Listener do
  @moduledoc """
  UDP listener for the ZTLP Gateway.

  Binds to the configured port and receives all incoming ZTLP packets.
  Each packet runs through the admission pipeline (Layer 1 + 2), then
  is dispatched to the appropriate Session process.

  For HELLO packets (new session requests), the Listener creates a
  new Session process under the SessionSupervisor.

  ## Flow

      UDP packet arrives
      → Layer 1: magic check (reject non-ZTLP)
      → Layer 2: SessionID lookup
        → Known session → forward to Session pid
        → HELLO → create new Session, forward
        → Unknown → drop
  """

  use GenServer

  require Logger

  alias ZtlpGateway.{Packet, Pipeline, Session, SessionRegistry, Config, Stats}

  # ---------------------------------------------------------------------------
  # Client API
  # ---------------------------------------------------------------------------

  @doc "Start the UDP listener."
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @doc """
  Get the port the listener is bound to.

  Useful when port=0 is used (tests) and we need to know the actual port.
  """
  @spec port() :: non_neg_integer()
  def port do
    GenServer.call(__MODULE__, :get_port)
  end

  @doc """
  Get the UDP socket (for sending responses from Session processes).
  """
  @spec socket() :: port()
  def socket do
    GenServer.call(__MODULE__, :get_socket)
  end

  # ---------------------------------------------------------------------------
  # GenServer callbacks
  # ---------------------------------------------------------------------------

  @impl true
  def init(opts) do
    port = Keyword.get(opts, :port, Config.get(:port))

    # The gateway's long-term X25519 keypair.
    # In production this would be loaded from a keystore.
    # For the prototype, generate fresh on startup.
    {static_pub, static_priv} = ZtlpGateway.Crypto.generate_keypair()

    # Use a large receive buffer (4 MB) so that bursts of concurrent sessions
    # don't overflow the socket while the Listener GenServer is busy creating
    # session processes.  Without this, 10+ simultaneous handshakes cause
    # RcvbufErrors and silently dropped data packets.
    case :gen_udp.open(port, [
           :binary,
           {:active, true},
           {:reuseaddr, true},
           {:recbuf, 4_194_304},
           {:sndbuf, 4_194_304}
         ]) do
      {:ok, socket} ->
        {:ok, actual_port} = :inet.port(socket)
        Logger.info("[Listener] ZTLP Gateway listening on UDP port #{actual_port}")

        case Config.get(:legacy_udp_handshakes) do
          :allow ->
            Logger.warning(
              "[Listener] legacy raw-UDP handshakes ALLOWED (ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES=allow); " <>
                "this transport is deprecated; use QUIC"
            )

          :refuse ->
            Logger.info(
              "[Listener] legacy raw-UDP handshakes are refused (set ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES=allow to accept)"
            )
        end

        {:ok,
         %{
           socket: socket,
           port: actual_port,
           static_pub: static_pub,
           static_priv: static_priv,
           legacy_refused: 0,
           # [SEC-159 review fix] Pending replacements bounded per UDP source.
           # Each entry: {session_id, pid, addr, deadline_ms}. The listener retires
           # the previous session only after a replacement authenticates.
           pending: []
         }}

      {:error, reason} ->
        {:stop, {:listen_failed, reason}}
    end
  end

  @impl true
  def handle_call(:get_port, _from, state) do
    {:reply, state.port, state}
  end

  def handle_call(:get_socket, _from, state) do
    {:reply, state.socket, state}
  end

  # Incoming UDP packet
  @impl true
  def handle_info({:udp, _socket, ip, port, data}, state) do
    state =
      case Pipeline.admit(data) do
        {:ok, :new_session} ->
          maybe_start_new_session(data, {ip, port}, state)

        {:ok, :known_session, pid} ->
          Session.handle_packet(pid, data, {ip, port})
          state

        {:reject, reason} ->
          # Log rejections to diagnose concurrent session failures
          session_hex =
            case Packet.extract_session_id(data) do
              {:ok, sid} -> Base.encode16(sid)
              _ -> "??"
            end

          Logger.debug(
            "[Listener] Rejected packet: reason=#{reason} session=#{session_hex} len=#{byte_size(data)} from=#{:inet.ntoa(ip)}:#{port}"
          )

          state
      end

    {:noreply, state}
  end

  @impl true
  def handle_info({:session_done, session_id}, state) do
    # [Greptile P1 fix] Session signalled it finished (authenticated or
    # terminated). Retire its pending entry so completed attempts stop
    # occupying bounded per-source slots and a third fresh connection from the
    # same address is not rejected while stale entries live out their deadline.
    {:noreply, retire_pending(session_id, state)}
  end

  def handle_info(_msg, state) do
    {:noreply, state}
  end

  # ---------------------------------------------------------------------------
  # Internal
  # ---------------------------------------------------------------------------

  # Legacy raw-UDP HELLOs are only turned into sessions when explicitly
  # allowed (see Config.get(:legacy_udp_handshakes)).
  defp maybe_start_new_session(data, {ip, port} = client_addr, state) do
    case Config.get(:legacy_udp_handshakes) do
      :allow ->
        # [CodeRabbit #2 fix] Propagate the updated Listener state through the
        # :allow branch. start_new_session may add pending entries (for new
        # sessions) or leave state unchanged (for retransmissions/rejections).
        # Returning the original state would discard the pending entry, allowing
        # unbounded unauthenticated sessions from a single source (CWE-770).
        start_new_session(data, client_addr, state)

      :refuse ->
        refused = Map.get(state, :legacy_refused, 0) + 1

        if refused <= 20 or rem(refused, 1000) == 0 do
          Logger.warning(
            "[Listener] REFUSED legacy raw-UDP HELLO from #{:inet.ntoa(ip)}:#{port} " <>
              "(legacy UDP handshakes disabled; total_refused=#{refused}). " <>
              "Clients must use QUIC; ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES=allow re-enables (deprecated)"
          )
        end

        Stats.handshake_fail()
        Map.put(state, :legacy_refused, refused)
    end
  end

  # Remove a session's pending entry once the attempt is no longer unfinished
  # (authenticated or terminated). Keeps the per-source limit on in-flight
  # attempts only, so finished attempts never block reconnects (Greptile P1).
  defp retire_pending(session_id, state) do
    %{state | pending: Enum.reject(state.pending, fn {sid, _pid, _addr, _deadline} -> sid == session_id end)}
  end

  defp start_new_session(packet_data, client_addr, state) do
    # Check session limit
    current = SessionRegistry.count()
    max = Config.get(:max_sessions)

    # [CodeRabbit #1 fix] Check for retransmitted HELLO BEFORE capacity check.
    # A retransmitted HELLO for an already-registered SessionID does not need
    # capacity (resend_hello_ack just casts to the existing session), so the
    # lookup must happen before the max_sessions check.
    case Packet.extract_session_id(packet_data) do
      {:ok, sid} ->
        case SessionRegistry.lookup(sid) do
          {:ok, old_pid} ->
            # Retransmitted HELLO for existing session: resend HELLO_ACK and
            # retire this session's pending entry. The session is registered,
            # so the attempt is no longer an unfinished handshake; keeping the
            # entry would let two attempts from the same address fill both
            # bounded slots and reject a third fresh connection (Greptile P1).
            retire_pending(sid, state)
            resend_hello_ack(old_pid, packet_data, client_addr)
            state

          :error ->
            # New session: enforce capacity limit
            if current < max do
              start_replacement(packet_data, client_addr, state)
            else
              Logger.warning("[Listener] Max sessions (#{max}) reached, rejecting HELLO")
              state
            end
        end

      _ ->
        # New session (no SessionID or invalid): enforce capacity limit
        if current < max do
          start_replacement(packet_data, client_addr, state)
        else
          Logger.warning("[Listener] Max sessions (#{max}) reached, rejecting HELLO")
          state
        end
    end
  end

  # Retransmitted HELLO (same SessionID): resend the pending session's
  # HELLO_ACK so the client's retry loop recovers when the first ACK is lost.
  # The original registration is reused; no replacement child is started.
  defp resend_hello_ack(old_pid, _packet_data, client_addr) do
    Logger.info(
      "[Listener] Retransmitted HELLO for existing session — resending HELLO_ACK (SEC-159 review fix)"
    )

    # [Greptile P1 fix] When the first HELLO_ACK is lost, the Rust client retransmits
    # the same HELLO packet. The session is in :awaiting_msg3, so treating this as message 3
    # would cause it to stop on error. Instead, we need to resend the original HELLO_ACK
    # without advancing the handshake. The session already has the HELLO_ACK stored in its
    # handshake state; we'll send it to the client again.
    GenServer.cast(old_pid, {:resend_hello_ack, client_addr})
  end

  # Fresh HELLO: start a replacement session under bounded pending state.
  defp start_replacement(packet_data, client_addr, state) do
    now = System.monotonic_time(:millisecond)

    # Prune expired pending entries before counting.
    pending = Enum.reject(state.pending, fn {_sid, _pid, _addr, deadline} -> now >= deadline end)

    pending_from_source =
      Enum.count(pending, fn {_sid, _pid, addr, _deadline} -> addr == client_addr end)

    max_pending_per_source = 2

    if pending_from_source < max_pending_per_source do
      # Use the client's SessionID from the HELLO packet (echoed in HELLO_ACK)
      session_id =
        case Packet.extract_session_id(packet_data) do
          {:ok, <<0::96>>} -> :crypto.strong_rand_bytes(12)
          {:ok, sid} -> sid
          _ -> :crypto.strong_rand_bytes(12)
        end

      # Option C: dst_svc_hash is now an opaque 16-byte truncated SHA-256, not a
      # printable name. Carry the raw hash on the session; find_backend/2 resolves
      # it against the configured backends.
      service_hash = Packet.extract_service_hash(packet_data)

      opts = %{
        session_id: session_id,
        client_addr: client_addr,
        udp_socket: state.socket,
        static_pub: state.static_pub,
        static_priv: state.static_priv,
        service: service_hash
      }

      case DynamicSupervisor.start_child(
             ZtlpGateway.SessionSupervisor,
             {Session, opts}
           ) do
        {:ok, pid} ->
          # Track this as a pending replacement; retire the previous session only
          # after this one authenticates (see Session notify_listener_replacement).
          timeout_ms = Config.get(:session_timeout_ms)
          deadline = now + timeout_ms + 5_000
          pending = [{session_id, pid, client_addr, deadline} | pending]

          # Forward the HELLO packet to the new session
          Session.handle_packet(pid, packet_data, client_addr)
          %{state | pending: pending}

        {:error, reason} ->
          Logger.warning("[Listener] Failed to start session: #{inspect(reason)}")
          state
      end
    else
      Logger.warning(
        "[Listener] Too many pending replacements from #{inspect(client_addr)} — rejecting (CWE-770 bound)"
      )

      state
    end
  end
end
