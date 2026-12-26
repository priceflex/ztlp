defmodule ZtlpGateway.Quic.StreamProxy do
  @moduledoc """
  One QUIC bidi stream <-> one TCP connection to the resolved backend.

  QUIC -> TCP: reassemble `0x5A|len|payload` frames (`Quic.Frame.decode/1`),
  run `HttpHeaderInjector.inject/3` on every HTTP request start (keep-alive
  safe: injection re-arms whenever the previous request's bytes ended at a
  header/body boundary we can't track cheaply, so we inject whenever a chunk
  *starts* with an HTTP method — same heuristic the legacy `Session` uses),
  write plaintext to TCP.

  TCP -> QUIC: `Frame.encode/1` each TCP read (<= 65000 bytes) and
  `:quicer.send/2`.

  FIN mapping: `peer_send_shutdown` -> `:gen_tcp.shutdown(:write)`;
  TCP closed -> graceful `shutdown_stream` (FIN); `stream_closed` -> close TCP.
  Backpressure: QUIC stream runs `active: 32` and is re-armed on
  `{:quic, :passive, ...}`; TCP runs `active: :once`.
  """

  use GenServer, restart: :temporary
  require Logger

  alias ZtlpGateway.{HttpHeaderInjector, Stats}
  alias ZtlpGateway.Quic.Frame

  @tcp_connect_timeout 10_000
  @active_n 32
  @max_tcp_read 65_000

  defstruct [
    :stream,
    :sock,
    :backend,
    :identity,
    :service,
    :session_id,
    :http_injector,
    :parent,
    :parent_ref,
    buf: <<>>,
    tcp_closed: false,
    quic_fin: false,
    rejected: false
  ]

  def start(args), do: GenServer.start(__MODULE__, args)

  @doc """
  Stop the StreamProxy process (and close its backend socket via terminate/2).
  Used by the parent connection when a stream handoff fails (SEC-160).
  """
  @spec stop(pid()) :: :ok
  def stop(pid) do
    if Process.alive?(pid) do
      try do
        # [review #13 fix] Handle a stop timeout separately from other exits.
        # GenServer.stop/3 can time out when the proxy is blocked in backend connect
        # (10s timeout) while stop/3 waits only 1s. A timeout does NOT kill the proxy,
        # so force termination and confirm process death before returning :ok.
        GenServer.stop(pid, :normal, 1_000)
        :ok
      catch
        :exit, {:timeout, {GenServer, :stop, _pid, _timeout}} ->
          # Stop timed out — force kill and wait for the process to die.
          Process.exit(pid, :kill)
          wait_for_death(pid)
          :ok

        :exit, _ ->
          :ok
      end
    else
      :ok
    end
  end

  # Wait up to 5 seconds for a process to die (poll at 50ms intervals).
  defp wait_for_death(pid) do
    Enum.reduce_while(1..100, :timeout, fn _i, _acc ->
      if Process.alive?(pid) do
        Process.sleep(50)
        {:cont, :timeout}
      else
        {:halt, :ok}
      end
    end)
  end

  @impl true
  def init(args) do
    state = %__MODULE__{
      stream: args.stream,
      backend: args.backend,
      identity: args.identity,
      service: args.service,
      session_id: args.session_id,
      http_injector: HttpHeaderInjector.stream_new(args.identity, args.service, args.backend),
      # [SEC-160 fix] Monitor the parent QUIC connection so this proxy stops
      # (and closes its backend socket) when the connection ends — even if the
      # stream handoff failed and no one else is tracking this process.
      parent: Map.get(args, :parent),
      parent_ref: safe_monitor(Map.get(args, :parent))
    }

    {:ok, state, {:continue, :connect}}
  end

  defp safe_monitor(nil), do: nil

  defp safe_monitor(pid) when is_pid(pid) do
    Process.monitor(pid)
  rescue
    _ -> nil
  end

  @impl true
  def handle_continue(:connect, state) do
    %{host: host, port: port} = state.backend

    case :gen_tcp.connect(host, port, [:binary, active: :once, packet: :raw, nodelay: true], @tcp_connect_timeout) do
      {:ok, sock} ->
        {:noreply, %{state | sock: sock}}

      {:error, reason} ->
        Logger.warning("[Quic.StreamProxy] backend connect #{inspect(host)}:#{port} failed: #{inspect(reason)}")
        Stats.backend_error()
        :quicer.async_shutdown_stream(state.stream, 6, 0)
        {:stop, :normal, state}
    end
  end

  # --- ownership handoff (quicer buffers signals until this arrives) ----------

  @impl true
  def handle_info({:handoff_done, stream, _data}, %{stream: stream} = state) do
    :quicer.setopt(stream, :active, @active_n)
    {:noreply, state}
  end

  # --- QUIC -> TCP -------------------------------------------------------------

  def handle_info({:quic, data, stream, _props}, %{stream: stream, rejected: true} = state)
      when is_binary(data) do
    # Discard queued incoming frames after HTTP auth rejection so the stream owner
    # stays alive until MsQuic finishes flushing the graceful 401/403 send shutdown.
    {:noreply, state}
  end

  def handle_info({:quic, data, stream, _props}, %{stream: stream} = state) when is_binary(data) do
    Stats.bytes_received(byte_size(data))
    drain(%{state | buf: state.buf <> data})
  end

  def handle_info({:quic, :passive, stream, _}, %{stream: stream} = state) do
    :quicer.setopt(stream, :active, @active_n)
    {:noreply, state}
  end

  def handle_info({:quic, :peer_send_shutdown, stream, _}, %{stream: stream} = state) do
    # Client finished sending: half-close TCP so the backend sees EOF.
    if state.sock, do: :gen_tcp.shutdown(state.sock, :write)
    maybe_finish(%{state | quic_fin: true})
  end

  def handle_info({:quic, :send_shutdown_complete, stream, _}, %{stream: stream, rejected: true} = state) do
    {:stop, :normal, state}
  end

  def handle_info({:quic, :peer_send_aborted, stream, _}, %{stream: stream, rejected: true} = state) do
    # Keep owner alive until graceful send shutdown or stream close completes.
    {:noreply, state}
  end

  def handle_info({:quic, evt, stream, _}, %{stream: stream} = state)
      when evt in [:peer_send_aborted, :peer_receive_aborted, :stream_closed] do
    {:stop, :normal, state}
  end

  def handle_info({:quic, _evt, _h, _}, state), do: {:noreply, state}

  # [SEC-160 fix] Parent QUIC connection died — stop this proxy and close the
  # backend socket (terminate/2 handles the close). Without this, a proxy whose
  # handoff failed would outlive its connection and leak the socket.
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{parent_ref: ref} = state) do
    {:stop, :normal, %{state | sock: nil}}
  end

  # --- TCP -> QUIC -------------------------------------------------------------

  def handle_info({:tcp, sock, data}, %{sock: sock} = state) do
    :ok = send_framed(state.stream, data)
    :inet.setopts(sock, active: :once)
    {:noreply, state}
  end

  def handle_info({:tcp_closed, sock}, %{sock: sock} = state) do
    # Backend EOF -> FIN our send half on the stream (graceful).
    :quicer.async_shutdown_stream(state.stream, 1, 0)
    maybe_finish(%{state | tcp_closed: true, sock: nil})
  end

  def handle_info({:tcp_error, sock, reason}, %{sock: sock} = state) do
    Logger.debug("[Quic.StreamProxy] tcp error: #{inspect(reason)}")
    Stats.backend_error()
    :quicer.async_shutdown_stream(state.stream, 6, 0)
    {:stop, :normal, %{state | sock: nil}}
  end

  def handle_info(_other, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, %{sock: sock}) when sock != nil do
    :gen_tcp.close(sock)
    :ok
  end

  def terminate(_reason, _), do: :ok

  # ---------------------------------------------------------------------------

  defp drain(%{buf: buf} = state) do
    case Frame.decode(buf) do
      {:ok, payload, rest} ->
        case forward_to_tcp(payload, state) do
          {:ok, next_state} -> drain(%{next_state | buf: rest})
          {:reject, next_state} -> maybe_finish(%{next_state | buf: <<>>})
          {:error, _} -> {:stop, :normal, %{state | buf: rest}}
        end

      {:more, _} ->
        {:noreply, state}

      {:error, reason} ->
        Logger.warning("[Quic.StreamProxy] bad frame from client: #{inspect(reason)}")
        :quicer.async_shutdown_stream(state.stream, 6, 0)
        {:stop, :normal, state}
    end
  end

  defp forward_to_tcp(_payload, %{rejected: true} = state), do: {:ok, state}
  defp forward_to_tcp(_payload, %{sock: nil}), do: {:error, :no_backend}

  defp forward_to_tcp(payload, state) do
    case HttpHeaderInjector.stream_feed(state.http_injector, payload) do
      {:ok, <<>>, injector} ->
        {:ok, %{state | http_injector: injector}}

      {:ok, data, injector} ->
        case :gen_tcp.send(state.sock, data) do
          :ok -> {:ok, %{state | http_injector: injector}}
          {:error, reason} -> {:error, reason}
        end

      {:reject, resp, failed_injector} ->
        if state.sock, do: :gen_tcp.close(state.sock)
        _ = send_framed(state.stream, resp)
        # Use graceful send shutdown (flag 1) so MsQuic flushes the queued 401/403
        # response before closing the send half, and abort receive (flag 4) so the
        # receive half closes cleanly.
        :quicer.async_shutdown_stream(state.stream, 1, 0)
        :quicer.async_shutdown_stream(state.stream, 4, 0)
        {:reject, %{state | sock: nil, tcp_closed: true, rejected: true, http_injector: failed_injector}}

      {:error, reason, _injector} ->
        Logger.warning(
          "[Quic.StreamProxy] HTTP header injection failed closed: #{inspect(reason)}"
        )

        :quicer.async_shutdown_stream(state.stream, 6, 0)
        {:error, reason}
    end
  end

  defp send_framed(_stream, <<>>), do: :ok

  defp send_framed(stream, data) when byte_size(data) > @max_tcp_read do
    <<head::binary-size(@max_tcp_read), rest::binary>> = data
    :ok = send_framed(stream, head)
    send_framed(stream, rest)
  end

  defp send_framed(stream, data) do
    frame = Frame.encode(data)
    Stats.bytes_sent(byte_size(data))

    case :quicer.send(stream, frame) do
      {:ok, _} -> :ok
      :ok -> :ok
      {:error, reason} -> {:error, reason}
      {:error, reason, _} -> {:error, reason}
    end
  end

  # Once both directions are done, let the stream close and exit.
  # Rejected streams stay alive until :send_shutdown_complete or :stream_closed
  # so MsQuic finishes flushing the queued 401/403 response.
  defp maybe_finish(%{rejected: true} = state), do: {:noreply, state}
  defp maybe_finish(%{tcp_closed: true, quic_fin: true} = state), do: {:stop, :normal, state}
  defp maybe_finish(state), do: {:noreply, state}
end
