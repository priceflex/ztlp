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
           legacy_refused: 0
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
        start_new_session(data, client_addr, state)
        state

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

  defp start_new_session(packet_data, client_addr, state) do
    # Check session limit
    current = SessionRegistry.count()
    max = Config.get(:max_sessions)

    if current < max do
      # [SEC-159 fix] Do NOT terminate an existing session solely because a
      # HELLO prefix arrived from a matching source tuple. UDP source addresses
      # are not authenticated, so an off-path attacker who spoofs a client's
      # {ip, port} could destroy that client's active session (routing entry +
      # process) before any authentication happens. The old session stays
      # active; the new HELLO is treated as a fresh session attempt and the
      # replacement decision is made by the new session once it authenticates
      # and proves authority over the client address (see Session handshake).
      case SessionRegistry.lookup_by_addr(client_addr) do
        {:ok, {old_sid, _old_pid}} ->
          Logger.info(
            "[Listener] HELLO from #{inspect(client_addr)} while session " <>
              "#{Base.encode16(old_sid)} is active — keeping existing session (SEC-159)"
          )

        :error ->
          :ok
      end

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
          # Forward the HELLO packet to the new session
          Session.handle_packet(pid, packet_data, client_addr)

        {:error, reason} ->
          Logger.warning("[Listener] Failed to start session: #{inspect(reason)}")
      end
    else
      Logger.warning("[Listener] Max sessions (#{max}) reached, rejecting HELLO")
    end
  end
end
