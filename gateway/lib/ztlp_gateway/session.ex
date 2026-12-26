defmodule ZtlpGateway.Sack do
  @moduledoc """
  Pure-function helpers for Selective Acknowledgment (SACK) in ZTLP.

  Provides SACK block generation, serialization, and parsing used by
  `ZtlpGateway.Session` for selective retransmission. Extracted as a
  separate module for direct testability (like `ZtlpGateway.RecvWindow`
  and `ZtlpGateway.Rekey`).

  ## SACK ACK Format

  Extends the cumulative ACK frame with optional SACK blocks:

      [0x01 | cumulative_ack(8 BE) | sack_count(1) | sack_block_1_start(8 BE) | sack_block_1_end(8 BE) | ...]

  - `cumulative_ack`: highest contiguous delivered sequence (unchanged)
  - `sack_count`: number of SACK blocks (0 = legacy cumulative ACK, max 3)
  - Each SACK block: `[start_seq, end_seq]` — inclusive range of received-but-not-contiguous sequences

  When `sack_count` is 0, the frame is backward-compatible with legacy ACK.
  """

  @max_sack_blocks 3

  @doc "Maximum number of SACK blocks per ACK frame."
  def max_sack_blocks, do: @max_sack_blocks

  @doc """
  Build SACK blocks from the receive window state.

  Given the current `recv_window` MapSet and `recv_window_base`, finds
  contiguous ranges of received sequences above the base (which represent
  out-of-order packets). Returns up to 3 blocks as `[{start, end}, ...]`.

  Returns an empty list when there are no gaps (all received packets are
  contiguous from the base).
  """
  def build_sack_blocks(recv_window, recv_window_base) do
    recv_window
    |> MapSet.to_list()
    |> Enum.filter(&(&1 > recv_window_base))
    |> Enum.sort()
    |> chunk_contiguous()
    |> Enum.take(@max_sack_blocks)
  end

  @doc """
  Group a sorted list of integers into contiguous ranges.

  ## Examples

      iex> ZtlpGateway.Sack.chunk_contiguous([6, 7, 8, 11, 12, 13, 14, 15])
      [{6, 8}, {11, 15}]

      iex> ZtlpGateway.Sack.chunk_contiguous([])
      []
  """
  def chunk_contiguous([]), do: []

  def chunk_contiguous([first | rest]) do
    chunk_contiguous(rest, first, first, [])
  end

  defp chunk_contiguous([], start, stop, acc) do
    Enum.reverse([{start, stop} | acc])
  end

  defp chunk_contiguous([n | rest], start, stop, acc) when n == stop + 1 do
    chunk_contiguous(rest, start, n, acc)
  end

  defp chunk_contiguous([n | rest], start, stop, acc) do
    chunk_contiguous(rest, n, n, [{start, stop} | acc])
  end

  @doc """
  Encode a SACK ACK frame (without the FRAME_ACK type byte prefix — caller adds it).

  Returns the binary: `<<cumulative_ack::64, sack_count::8, sack_data::binary>>`

  The caller prepends `<<@frame_ack>>` before encrypting.
  """
  def encode_sack_ack(cumulative_ack, sack_blocks) do
    sack_data =
      Enum.reduce(sack_blocks, <<>>, fn {start, stop}, acc ->
        acc <> <<start::big-64, stop::big-64>>
      end)

    <<cumulative_ack::big-64, length(sack_blocks)::8, sack_data::binary>>
  end

  @doc """
  Parse SACK blocks from the trailing data after the cumulative ACK.

  Given `sack_count` and `sack_data` binary, returns a list of `{start, end}` tuples.
  Returns an empty list for count 0 or malformed data.
  """
  def parse_sack_blocks(0, _sack_data), do: []

  def parse_sack_blocks(count, sack_data) when is_integer(count) and count > 0 do
    parse_sack_blocks_loop(count, sack_data, [])
  end

  def parse_sack_blocks(_count, _sack_data), do: []

  defp parse_sack_blocks_loop(0, _data, acc), do: Enum.reverse(acc)

  defp parse_sack_blocks_loop(remaining, <<start::big-64, stop::big-64, rest::binary>>, acc)
       when remaining > 0 do
    parse_sack_blocks_loop(remaining - 1, rest, [{start, stop} | acc])
  end

  defp parse_sack_blocks_loop(_remaining, _data, acc), do: Enum.reverse(acc)

  @doc """
  Process incoming SACK blocks into a sacked_set (range list).

  Takes an existing sacked_set (list of `{start, stop}` tuples, sorted,
  non-overlapping) and a list of new `{start, end}` SACK blocks.
  Returns an updated sacked_set with all ranges merged.

  The sacked_set is a list of non-overlapping, sorted ranges — never a
  MapSet of individual sequence numbers.  This avoids algorithmic DoS
  from huge SACK ranges (e.g. `{0, 2**64-1}` would need billions of
  MapSet.insert calls).  Membership is checked with
  `seq_in_sacked_range/2` which is O(blocks).
  """
  def add_to_sacked_set(sacked_set, sack_blocks) do
    # Merge existing ranges + new blocks into a unified, deduplicated,
    # sorted list of non-overlapping ranges.
    (sacked_set ++ sack_blocks)
    |> Enum.sort()
    |> merge_sack_ranges()
  end

  defp merge_sack_ranges([]), do: []
  defp merge_sack_ranges([{start, stop}]), do: [{start, stop}]

  defp merge_sack_ranges([{s1, e1}, {s2, e2} | rest]) when e1 >= s2 - 1 do
    # Overlapping or adjacent (e.g. {1,3},{4,6} → {1,6})
    merged = {s1, max(e1, e2)}
    [merged | rest]
    |> merge_sack_ranges()
  end

  defp merge_sack_ranges([{s1, e1}, {s2, e2} | rest]) do
    # Disjoint — emit first, continue with rest
    [{s1, e1} | merge_sack_ranges([{s2, e2} | rest])]
  end

  @doc """
  Prune the sacked_set by removing ranges fully at or below the cumulative ACK.

  Ranges that straddle the cumulative ACK are trimmed to start above it.
  Ranges entirely above the cumulative ACK are kept unchanged.
  """
  def prune_sacked_set(sacked_set, cumulative_ack) do
    Enum.reduce(sacked_set, [], fn {start, stop}, acc ->
      cond do
        stop <= cumulative_ack ->
          # Entire range is at or below cumulative ACK — drop it
          acc

        start <= cumulative_ack ->
          # Range straddles — trim to (cumulative_ack+1 .. stop)
          [{cumulative_ack + 1, stop} | acc]

        true ->
          # Entirely above — keep
          [{start, stop} | acc]
      end
    end)
    |> Enum.reverse()
  end

  @doc """
  Check if a sequence number is covered by any range in the sacked_set.

  The sacked_set is a sorted list of `{start, stop}` tuples.
  Returns `true` if `seq` falls within any range.
  """
  def seq_in_sacked_range(_ranges, seq) when is_nil(seq) or not is_integer(seq), do: false

  def seq_in_sacked_range([], _seq), do: false

  def seq_in_sacked_range([{start, _stop} | _rest], seq) when seq < start do
    # Sorted — seq is before first range, no need to check further
    false
  end

  def seq_in_sacked_range([{start, stop} | _rest], seq) when seq >= start and seq <= stop do
    true
  end

  def seq_in_sacked_range([{_start, stop} | rest], seq) when seq > stop do
    # Skip to next range
    seq_in_sacked_range(rest, seq)
  end

  def seq_in_sacked_range([{_start, _stop} | rest], seq) do
    seq_in_sacked_range(rest, seq)
  end
end

defmodule ZtlpGateway.Rekey do
  @moduledoc """
  Pure-function helpers for FRAME_REKEY session key rotation.

  Provides key derivation and rekey state management used by
  `ZtlpGateway.Session` for periodic key rotation. Extracted as a
  separate module for direct testability (like `ZtlpGateway.RecvWindow`).

  ## Protocol

  FRAME_REKEY (0x0A) rotates encryption keys every 2^32 packets or 24 hours
  (whichever comes first) without disconnecting.

  1. Gateway sends `<<0x0A, key_material::32-bytes>>` encrypted with current r2i_key
  2. Client ACKs with `<<0x0A, client_key_material::32-bytes>>` encrypted with current i2r_key
  3. Both sides derive new keys: `BLAKE2s(current_key || key_material)`
  4. Keys switch atomically after ACK
  """

  @default_rekey_interval_ms 86_400_000
  @default_rekey_packet_limit 4_294_967_296

  @doc "Returns the default rekey interval in milliseconds (24 hours)."
  def default_interval_ms, do: @default_rekey_interval_ms

  @doc "Returns the default rekey packet limit (2^32)."
  def default_packet_limit, do: @default_rekey_packet_limit

  @doc """
  Create initial rekey state fields.

  Returns a map of rekey-related fields to merge into the session state.
  """
  def initial_state(opts \\ %{}) do
    %{
      rekey_packet_count: 0,
      rekey_interval_ms: Map.get(opts, :rekey_interval_ms, @default_rekey_interval_ms),
      rekey_packet_limit: Map.get(opts, :rekey_packet_limit, @default_rekey_packet_limit),
      rekey_pending: false,
      rekey_timer_ref: nil,
      pending_r2i_key: nil,
      pending_i2r_key: nil,
      rekey_count: 0
    }
  end

  @doc """
  Derive a new key from the current key and fresh key material using BLAKE2s.

  Returns a 32-byte binary.
  """
  def derive_new_key(current_key, key_material) do
    :crypto.hash(:blake2s, current_key <> key_material)
  end

  @doc """
  Check whether a rekey should be initiated based on the current state.

  Returns `:initiate` if a rekey should start, or `:skip` with a reason.
  """
  def should_rekey?(state) do
    cond do
      state.rekey_pending ->
        {:skip, :already_pending}

      state.rekey_packet_count >= state.rekey_packet_limit ->
        :initiate

      true ->
        {:skip, :below_threshold}
    end
  end

  @doc """
  Apply rekey initiation to state: set pending flag and compute pending r2i key.

  Takes the current state and key_material (32 random bytes).
  Returns updated state fields as a map (caller merges into full state).
  """
  def initiate(state, key_material) do
    pending_r2i = derive_new_key(state.r2i_key, key_material)

    %{
      rekey_pending: true,
      pending_r2i_key: pending_r2i
    }
  end

  @doc """
  Complete a rekey after receiving the client's ACK with their key material.

  Returns updated state fields as a map, or `:not_pending` if no rekey was in progress.
  """
  def complete(state, client_key_material) do
    if state.rekey_pending do
      new_i2r = derive_new_key(state.i2r_key, client_key_material)

      {:ok,
       %{
         r2i_key: state.pending_r2i_key,
         i2r_key: new_i2r,
         rekey_pending: false,
         pending_r2i_key: nil,
         pending_i2r_key: nil,
         rekey_packet_count: 0,
         rekey_count: state.rekey_count + 1
       }}
    else
      :not_pending
    end
  end
end

defmodule ZtlpGateway.RecvWindow do
  @moduledoc """
  Pure-function sliding receive window for out-of-order packet acceptance.

  Tracks received packet sequence numbers within a fixed-size window and
  buffers payloads for in-order delivery. This module is used by
  `ZtlpGateway.Session` for its receive path and is also directly testable.
  """

  @recv_window_size 65536

  @doc "Returns the window size constant."
  def window_size, do: @recv_window_size

  @doc """
  Create a new receive window state.

  With no arguments, creates an unanchored window — the base will be set
  to the first accepted packet's sequence number. Pass an integer base
  to create a window anchored at that sequence.
  """
  def new(base \\ :unset) do
    %{
      recv_window: MapSet.new(),
      recv_window_base: base,
      recv_buffer: %{}
    }
  end

  @doc """
  Attempt to accept a packet with the given sequence number and data.

  If the window base is `:unset`, the first accepted packet anchors the window.

  Returns:
  - `{:ok, window_state}` — packet accepted and added to buffer
  - `{:duplicate, :below_window}` — seq is below the window base (already delivered)
  - `{:duplicate, :already_received}` — seq is within window but already received
  - `{:rejected, :beyond_window}` — seq is beyond the window (too far ahead)
  """
  def accept(window, seq, data) do
    # Anchor the window on first packet if unset
    window =
      if window.recv_window_base == :unset do
        %{window | recv_window_base: seq}
      else
        window
      end

    cond do
      seq < window.recv_window_base ->
        {:duplicate, :below_window}

      seq >= window.recv_window_base + @recv_window_size ->
        {:rejected, :beyond_window}

      MapSet.member?(window.recv_window, seq) ->
        {:duplicate, :already_received}

      true ->
        {:ok,
         %{
           window
           | recv_window: MapSet.put(window.recv_window, seq),
             recv_buffer: Map.put(window.recv_buffer, seq, data)
         }}
    end
  end

  @doc """
  Deliver as many contiguous packets as possible starting from the window base.

  Returns `{delivered_packets, new_window_state}` where `delivered_packets`
  is an ordered list of `{seq, data}` tuples.
  """
  def deliver(window) do
    deliver_loop(window, [])
  end

  defp deliver_loop(window, acc) do
    base = window.recv_window_base

    if MapSet.member?(window.recv_window, base) do
      data = window.recv_buffer[base]

      window = %{
        window
        | recv_window: MapSet.delete(window.recv_window, base),
          recv_buffer: Map.delete(window.recv_buffer, base),
          recv_window_base: base + 1
      }

      deliver_loop(window, [{base, data} | acc])
    else
      {Enum.reverse(acc), window}
    end
  end

  @doc """
  Returns the cumulative ACK value: the highest contiguously delivered sequence.
  This is `recv_window_base - 1`. Returns `nil` if no packets have been delivered
  (base is still at the initial value or `:unset`).
  """
  def cumulative_ack(window, initial_base \\ :unset) do
    cond do
      window.recv_window_base == :unset -> nil
      window.recv_window_base == initial_base -> nil
      true -> window.recv_window_base - 1
    end
  end

  @doc "Returns the number of buffered (out-of-order) packets."
  def buffered_count(window), do: map_size(window.recv_buffer)
end

defmodule ZtlpGateway.Session do
  @moduledoc """
  Per-session GenServer for the ZTLP Gateway.

  Each active ZTLP session gets its own Session process that manages:

  1. **Handshake state machine** — Noise_XX as responder
  2. **Decryption** — incoming ZTLP data → plaintext
  3. **Backend forwarding** — plaintext → TCP backend
  4. **Response encryption** — backend TCP data → ZTLP data packet
  5. **Replay protection** — sequence number tracking
  6. **Idle timeout** — configurable, default 5 minutes

  ## State Machine

      :awaiting_msg1 → (receive msg1) → :awaiting_msg3
                                      → (send msg2)
      :awaiting_msg3 → (receive msg3) → :established
                                      → (policy check)
                                      → (connect backend)
      :established   → (data packets) → decrypt + forward

  ## Lifecycle

  The Session is started by the Listener when a HELLO packet arrives.
  It registers itself in the SessionRegistry. When the session ends
  (timeout, error, or clean close), it unregisters and stops.
  """

  use GenServer

  require Logger

  alias ZtlpGateway.{
    Bbr,
    Cbor,
    Config,
    Crypto,
    Handshake,
    Listener,
    Packet,
    Rekey,
    Sack,
    SessionRegistry,
    Backend,
    BackendPool,
    UdpBackend,
    PolicyEngine,
    Identity,
    AuditLog,
    AuditCollector,
    Stats,
    CertProvisioner,
    TlsTerminator
  }

  # ---------------------------------------------------------------------------
  # Constants
  # ---------------------------------------------------------------------------

  # Sliding receive window size for out-of-order packet acceptance.
  # Packets within [recv_window_base, recv_window_base + window_size) are
  # accepted and buffered; delivered to the backend in sequence order.
  # NOTE: This must be large enough to admit the burst of ACK packets the
  # client sends in response to a gateway data burst. With cwnd up to a few
  # thousand packets, the client emits a corresponding ACK per data packet,
  # so the receive window must be at least as large as cwnd. Was 256, raised
  # to 4096 (2026-05-17) after observing ACKs being silently dropped as
  # `WINDOW_REJECT seq=1586 beyond window [121..376]` causing 30s stalls.
  @recv_window_size 65536

  # Max packets buffered in pending_packets while awaiting handshake
  # completion (:awaiting_msg1 / :awaiting_msg3). [CWE-770 cjm-gxet]
  # Before this cap, an unauthenticated sender could keep creating a
  # session and flooding it with non-handshake packets pre-auth,
  # growing pending_packets without bound while reset_timeout/1 kept
  # the session alive indefinitely. Once at the cap, further
  # non-handshake packets during the pre-auth phases are dropped
  # (logged) rather than buffered — legitimate clients don't send
  # dozens of packets before completing a 2-RTT Noise handshake, so
  # this has no impact on normal traffic.
  @max_pending_packets 32

  # Tunnel frame types (must match Rust tunnel.rs / mux.rs constants)
  @frame_data 0x00
  @frame_ack 0x01
  @frame_fin 0x02
  @frame_nack 0x03
  @frame_reset 0x04
  @frame_close 0x05
  @frame_open 0x06
  @frame_ping 0x07
  @frame_pong 0x08
  @frame_rekey 0x0A
  # FRAME_ACK_V2 — byte-unit (KB) receive-window advertisement.
  # Wire: [0x10 | cumulative_ack(8 BE) | window_kb(2 BE)] = 11 bytes.
  # Client → gateway direction only (gateway ACKs stay on 0x01/SACK).
  # See proto/src/mux.rs::FRAME_ACK_V2.
  @frame_ack_v2 0x10

  # ARQ constants (KCP-inspired, tuned for relay paths)
  # Default initial RTO accommodates full relay round-trip:
  # phone → cell tower (50-200ms) → internet → relay → gateway → back.
  # The adaptive EWMA (RFC 6298) converges to actual RTT within 3-4 packets.
  @initial_rto_ms 300
  @min_rto_ms 100
  @mobile_initial_rto_ms 1_500
  @mobile_min_rto_ms 500
  # Max per-packet RTO after exponential backoff. MUST be well below
  # @stall_timeout_ms — if max_rto >= stall_timeout, high-retransmit-count
  # packets never get re-sent before the stall detector kills the session.
  # At 5s, even the most backed-off packet retransmits 6x within 30s stall window.
  # Total retransmits per packet before giving up.
  @max_retransmits 60
  @retransmit_check_interval_ms 50
  # NOTE: pacing/cwnd tuned 2026-04-01 for mobile (iOS over relay) paths
  # Linger timeout removed — legacy sessions no longer drain on backend close.
  # The :linger_timeout handler remains as a safety no-op.

  # Congestion control (TCP-style slow start + AIMD)
  # Start at 10 packets (standard TCP IW=10, RFC 6928) and grow via slow start.
  # cwnd doubles per RTT until ssthresh, then grows linearly (congestion avoidance).
  # On loss: cwnd halved (multiplicative decrease).
  # 2026-04-07: Conservative mobile tuning. See TUNING-LOG.md for rationale.
  # Previous: cwnd=32, max=512, ssthresh=512, beta=0.75 → dup ACK spirals at cwnd~60
  # 2026-04-08: Phase 1 — Cubic-style beta for cellular. loss_beta 0.5→0.7, max_cwnd 24→32.
  # See TUNING-LOG.md Change 4 for full rationale.
  @initial_cwnd 10.0
  # Maximum congestion window. 32 × 1140 = 36.5KB inflight max.
  # Gives headroom above sustainable 16-24 range so sawtooth stays in range.
  # @max_cwnd 32
  # Minimum cwnd — low floor allows meaningful recovery (cwnd 22→4 vs old 12→10)
  @min_cwnd 4
  # Minimum ssthresh floor. Low floor for deep lossy-path backoff.
  @min_ssthresh 8
  # Loss reduction factor (β). Cubic-style 0.7 for cellular.
  # After loss: 32×0.7=22 (sustainable range) vs old 32×0.5=16 (below sustainable).
  # Random cellular drops shouldn't halve the window.
  @loss_beta 0.7
  # Backpressure thresholds for the send queue. When the queue exceeds @queue_high,
  # we stop reading from the backend (don't call resume_read). When it drops below
  # @queue_low, we resume. This prevents the queue from ballooning to 50K+ packets
  # when the backend dumps a large response faster than the tunnel can deliver.
  #
  # 2026-05-02: Vaultwarden/WKWebView still wedges late in the page load on iOS even
  # with rwnd pinned at 4. Live logs showed the gateway still holding a long tail
  # backlog (~339 queued packets) while the phone had stopped making useful progress
  # and eventually hit session-health reconnect. Make the queue shallower again so
  # backend TCP backpressure engages sooner and the gateway does not build such a
  # large browser-response tail behind a 4-packet peer window.
  @queue_high 16384
  @queue_low 4096
  # Mobile browser sessions must not let backend responses balloon into thousands
  # of queued packets. The iOS NE is stable at rwnd=8, but once the gateway has
  # queued 6K packets, the browser sees multi-second delays and churns streams.
  # Keep gateway buffering shallow and rely on TCP/backend backpressure.
  # @max_cwnd 20480
  # @max_mux_streams bounds the total concurrent connected + connecting streams.
  # @max_connecting_buffer_bytes bounds early data accepted before a backend finishes connecting.
  @max_mux_streams 32
  @max_connecting_buffer_bytes 65_536
  # Session stall detection. If ACK sequence hasn't advanced for this long
  # while data is in flight, the session is a zombie (phone dropped off,
  # path died, etc). Tear it down so the phone reconnects with a fresh session.
  # 30s gives headroom for 5MB at 3 Mbps (~13s baseline + recovery delays).
  @stall_timeout_ms 30_000
  # Slow-start threshold — set above max_cwnd so slow start hits cwnd cap naturally.
  # Previous 32=max_cwnd meant immediate CA entry at ceiling.
  # Initial slow-start threshold. cwnd grows exponentially (per-ACK doubling)
  # in slow start; once cwnd >= ssthresh, it switches to congestion avoidance
  # (additive per-RTT). Was 64 (too low for WAN BDP, capped throughput at ~110 pkts).
  # Bumped to 4096 (2026-05-17) — first successful 10MB transfer (15.7s, 0.6 MB/s).
  # IMPORTANT: this constant is OVERRIDDEN at session-init by ClientProfile-based
  # CC profile (see ZtlpGateway.CcProfile / `cc_profile.ssthresh` around line 1531).
  # Desktop class profile sets ssthresh=128, so changing @initial_ssthresh here
  # alone has NO runtime effect for desktop clients. Must edit the CC profile.
  @initial_ssthresh 4096
  # Maximum packets to retransmit per RTO firing (prevents flooding phone
  # with duplicates which trigger dup ACK storms that collapse cwnd)
  @max_rto_retransmit_per_tick 128
  @mobile_rto_retransmit_per_tick 2

  # Toggle BBR congestion control (true = BBR, false = legacy AIMD)
  @use_bbr true

  # Pacing interval: ms between burst sends.
  # 4ms × 3 packets = 855 bytes/ms = ~6.8 Mbps pacing rate.
  # Aligns with LTE TTI scheduling (1ms). Previous 5ms×2 = 3.6 Mbps was too slow.
  # @pacing_interval_ms 0
  # Max packets sent per pacing tick — 3×1140=3420 bytes per burst.
  # LTE handles 3-packet bursts well. Previous 2 was too conservative.
  # @burst_size 256

  # Receiver-window default when the client sends legacy ACK frames without an
  # explicit rwnd. This preserves backward compatibility while allowing newer
  # iOS clients to throttle gateway egress by advertising smaller windows.
  @default_peer_rwnd 512

  # Maximum plaintext payload per ZTLP data packet.
  # Max plaintext payload per ZTLP packet.
  # Wire size = header(46) + payload + AEAD(16) + UDP(8) + IP(20) = payload + 90
  # At 1140: wire = 1230 bytes, fits in 1280 (IPv6 min) with room for
  # SD-WAN/VPN tunnel overhead. Previous 1200 → wire 1290, broke SD-WAN paths.
  @max_payload_bytes 1140

  # ---------------------------------------------------------------------------
  # Types
  # ---------------------------------------------------------------------------

  @type session_state :: :awaiting_msg1 | :awaiting_msg3 | :established

  # ---------------------------------------------------------------------------
  # Client API
  # ---------------------------------------------------------------------------

  @doc """
  Start a new session process.

  ## Parameters (as a map)
  - `:session_id` — 12-byte SessionID for this session (96-bit per ZTLP spec)
  - `:client_addr` — `{ip, port}` of the ZTLP client
  - `:udp_socket` — the gateway's UDP socket (for sending responses)
  - `:static_pub` — gateway's X25519 static public key
  - `:static_priv` — gateway's X25519 static private key
  - `:service` — target backend service name (default: "default")
  """
  @spec start_link(map()) :: GenServer.on_start()
  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts)
  end

  @doc """
  Child specification for Session processes.

  Uses `restart: :temporary` to ensure that when a Session exits normally
  (e.g., empty-payload HELLO rejection), it does not restart. This prevents
  the per-source pending limit bypass where a restarted session would skip
  Listener's pending insertion logic, allowing fresh SessionIDs to exhaust
  the restart budget and terminate other sessions.
  """
  @spec child_spec(map()) :: Supervisor.child_spec()
  def child_spec(opts) do
    %{
      id: __MODULE__,
      start: {__MODULE__, :start_link, [opts]},
      restart: :temporary,
      type: :worker
    }
  end

  @doc """
  Deliver a packet to this session for processing.

  Called by the Listener after Layer 1+2 admission passes.
  The session handles the rest (handshake progression or decryption).
  """
  @spec handle_packet(pid(), binary(), {tuple(), non_neg_integer()}) :: :ok
  def handle_packet(pid, packet_data, from_addr) do
    GenServer.cast(pid, {:packet, packet_data, from_addr})
  end

  # ---------------------------------------------------------------------------
  # GenServer callbacks
  # ---------------------------------------------------------------------------

  @impl true
  def init(opts) do
    session_id = Map.fetch!(opts, :session_id)
    client_addr = Map.fetch!(opts, :client_addr)
    udp_socket = Map.fetch!(opts, :udp_socket)
    static_pub = Map.fetch!(opts, :static_pub)
    static_priv = Map.fetch!(opts, :static_priv)
    service = Map.get(opts, :service, "default")

    # Register in the session registry (with client_addr for dedup lookup).
    # [SEC-159 fix] replace_addr: true removes any stale addr-index entry so
    # the new session claims the address without destroying the old session.
    # The old session is retired only after this replacement authenticates.
    :ok = SessionRegistry.register(session_id, self(), client_addr, replace_addr: true)
    Stats.session_opened()

    # Initialize the Noise handshake as responder
    hs = Handshake.init_responder(static_pub, static_priv)

    timeout_ms = Config.get(:session_timeout_ms)

    rekey_state = Rekey.initial_state()

    state =
      %{
        session_id: session_id,
        client_addr: client_addr,
        udp_socket: udp_socket,
        service: service,
        handshake: hs,
        phase: :awaiting_msg1,
        # Transport keys (set after handshake)
        # client→gateway decrypt key
        i2r_key: nil,
        # gateway→client encrypt key
        r2i_key: nil,
        # Sliding receive window for out-of-order packet acceptance.
        # Replaces strict recv_seq > check with a window that buffers and
        # reorders packets — critical for cellular where reordering is common.
        # Transport packet_seq always starts at 0 for a fresh client session,
        # so initialize the base at 0. Anchoring to the first packet received
        # is wrong under reordering: if seq=1 (e.g. mux CLOSE) arrives before
        # seq=0 (e.g. mux OPEN), the later seq=0 gets dropped as BELOW_BASE and
        # the stream never opens.
        recv_window: MapSet.new(),
        recv_window_base: 0,
        recv_buffer: %{},
        # Timestamp when recv_window_base last advanced (for gap-skip detection)
        recv_window_base_last_advance: nil,
        # Timer ref for recv gap check
        recv_gap_timer_ref: nil,
        send_seq: 0,
        # Tunnel framing: data_seq for ordered reassembly
        send_data_seq: 0,
        # Backend connection
        backend_pid: nil,
        # Stats
        bytes_in: 0,
        bytes_out: 0,
        started_at: System.monotonic_time(:millisecond),
        # Timeout
        timeout_ms: timeout_ms,
        timer_ref: schedule_timeout(timeout_ms),
        identity: nil,
        backend_name: nil,
        backend_config: nil,
        legacy_first_chunk: false,
        legacy_http_injector: nil,
        # Buffer for packets that arrive before handshake completes
        pending_packets: [],
        # Send buffer for retransmission (KCP-inspired ARQ)
        # %{packet_seq => {plaintext_frame, sent_at_mono, retransmit_count, data_seq}}
        send_buffer: %{},
        rto_ms: @initial_rto_ms,
        srtt_ms: nil,
        rttvar_ms: nil,
        retransmit_timer_ref: nil,
        # Draining: backend closed, but we keep the session alive to retransmit
        draining: false,
        # Paced send queue: list of plaintext chunks waiting to be sent
        # Each entry is a raw plaintext (not yet framed/encrypted)
        send_queue: :queue.new(),
        # Per-stream queued response byte accounting for Vaultwarden/WKWebView
        # close-tail diagnostics. Counts bytes sitting in send_queue, not bytes
        # already in send_buffer/in flight.
        stream_queue_bytes: %{},
        stream_queue_chunks: %{},
        # Backend address for legacy reconnection on idle-close
        backend_addr: nil,
        # Backend transport protocol (`:tcp` or `:udp`). Set when the backend
        # is first launched from the configured backend map; used by the
        # legacy-reconnect path so a UDP service does not silently re-launch
        # over TCP after an idle close.
        backend_protocol: :tcp,
        # Stream multiplexing: %{stream_id => %{backend_pid: pid}}
        # When populated, the session is in multiplexed mode.
        streams: %{},
        mux_mode: false,
        pacing_timer_ref: nil,
        # Congestion control — BBR (default) or AIMD (fallback)
        bbr: if(@use_bbr, do: Bbr.new(), else: nil),
        cwnd: @initial_cwnd,
        ssthresh: @initial_ssthresh,
        # Track data_seq of last ACK for duplicate detection
        last_acked_data_seq: -1,
        # Duplicate ACK counter for fast retransmit
        dup_ack_count: 0,
        # Whether fast retransmit already fired for this loss event
        fast_retransmit_sent: false,
        # TCP NewReno-style recovery: when in recovery, don't halve cwnd on
        # duplicate ACKs (they're caused by our own retransmits). Recovery
        # ends when ACK advances past recovery_data_seq.
        in_recovery: false,
        recovery_data_seq: 0,
        # cwnd value at recovery entry — restored on exit (inflation is temporary)
        # 16.0 after mobile tuning
        recovery_cwnd: @initial_cwnd,
        # SACK: set of data_seqs that have been selectively acknowledged
        # by the client. Retransmit logic skips these sequences.
        sacked_set: [],  # list of {start, stop} tuples — NOT a MapSet (avoids algorithmic DoS)
        # Backpressure: when send_queue exceeds @queue_high, we stop
        # reading from backends. Tracks which backend pids are paused.
        backends_paused: false,
        # Stall detection: track when ACK last advanced (monotonic ms).
        # If no ACK progress for @stall_timeout_ms while data is in flight,
        # the session is a zombie — tear it down so the phone reconnects.
        last_ack_advance_at: System.monotonic_time(:millisecond),
        # Client-type detection: parsed from msg3 CBOR payload
        client_profile: nil,
        # Per-session congestion control profile (selected from client_profile)
        cc_profile: nil,
        initial_rto_ms: @initial_rto_ms,
        min_rto_ms: @min_rto_ms,
        # Client-advertised receive window in packets. New iOS ACK frames carry
        # this as a u16 after ack_seq; legacy clients use @default_peer_rwnd.
        peer_rwnd: @default_peer_rwnd,
        # Phase B: byte-oriented peer window (only meaningful once the
        # client has sent a FRAME_ACK_V2). Kept alongside peer_rwnd for
        # diagnostics; effective_window still uses packet-count math.
        peer_rwnd_bytes: @default_peer_rwnd * @max_payload_bytes,
        # Sticky flag: set true on the first FRAME_ACK_V2 received. Once
        # true, a session never downgrades back to V1.
        peer_uses_v2: false,
        # [CodeRabbit #3 fix] Cache the serialized HELLO_ACK for retransmission.
        # On first send, we store the exact bytes so retries resend the same
        # response instead of generating a fresh msg2 (which would advance the
        # handshake transcript and produce an incompatible response).
        hello_ack_cache: nil
      }
      |> Map.merge(rekey_state)

    # v30 DIAGNOSTIC: kick off per-second CC telemetry tick. The handler
    # logs only when phase == :established, but reschedules unconditionally
    # so it starts firing the moment the handshake completes.
    Process.send_after(self(), :cc_telemetry, 1000)

    {:ok, state}
  end

  @impl true
  def handle_cast({:packet, packet_data, from_addr}, state) do
    Stats.bytes_received(byte_size(packet_data))

    if state.phase == :established and state.in_recovery do
      pkt_seq =
        case Packet.parse(packet_data) do
          {:ok, %{packet_seq: s}} -> s
          _ -> -1
        end

      Logger.warning(
        "[Session] PKT_IN_RECOVERY len=#{byte_size(packet_data)} pkt_seq=#{pkt_seq} recv_base=#{state.recv_window_base} window_max=#{state.recv_window_base + 256} last_acked=#{state.last_acked_data_seq} inflight=#{map_size(state.send_buffer)} dup_ack=#{state.dup_ack_count}"
      )
    end

    Logger.debug(
      "[Session] Received #{byte_size(packet_data)} bytes in phase=#{state.phase} from #{inspect(from_addr)}"
    )

    # Reset idle timeout on every packet
    state = reset_timeout(state)

    case state.phase do
      :awaiting_msg1 ->
        # Check if it's a handshake packet; buffer data packets for later
        if Packet.handshake?(packet_data) do
          handle_handshake_msg1(packet_data, from_addr, state)
        else
          {:noreply, buffer_pending_packet(packet_data, from_addr, state, "msg1")}
        end

      :awaiting_msg3 ->
        if Packet.handshake?(packet_data) do
          handle_handshake_msg3(packet_data, from_addr, state)
        else
          {:noreply, buffer_pending_packet(packet_data, from_addr, state, "msg3")}
        end

      :established ->
        handle_data_packet(packet_data, from_addr, state)
    end
  end

  def handle_cast({:resend_hello_ack, client_addr}, state) do
    # Only resend if we're still waiting for msg3 (not already established)
    if state.phase == :awaiting_msg3 do
      Logger.info(
        "[Session] Resending HELLO_ACK for retransmitted HELLO from #{inspect(client_addr)} (Greptile P1 fix)"
      )

      # [CodeRabbit #3 fix] Resend the cached HELLO_ACK instead of calling
      # Handshake.create_msg2/2 again. Calling create_msg2 generates a fresh
      # ephemeral keypair and advances the handshake transcript, producing an
      # incompatible response that the client cannot use. The cached bytes are
      # the exact response sent initially, so the client's retry will succeed.
      case state.hello_ack_cache do
        nil ->
          # Fallback: cache not populated (should not happen after fix)
          Logger.warning(
            "[Session] HELLO_ACK cache missing for session #{Base.encode16(state.session_id)}, cannot resend"
          )

        response ->
          result = send_udp(state, response)

          Logger.info(
            "[Session] Resent msg2 (#{byte_size(response)} bytes) to #{inspect(state.client_addr)}, result=#{inspect(result)}"
          )
      end
    end

    {:noreply, state}
  end

  # Backend sent data — enqueue for paced sending
  @impl true
  def handle_info({:backend_data, data}, state) do
    Logger.debug("[Session] BACKEND_READ_LEGACY bytes=#{byte_size(data)}")
    chunks = chunk_data(data, @max_payload_bytes)

    send_queue =
      Enum.reduce(chunks, state.send_queue, fn chunk, q ->
        :queue.in(chunk, q)
      end)

    state = %{state | send_queue: send_queue}

    # Try to send immediately if window allows
    state = flush_send_queue(state)

    # Backpressure: if queue is small enough, tell backend to send more
    state = maybe_resume_backends(state)
    {:noreply, state}
  end

  # Backend closed the TCP connection
  # In mux mode: drain that stream's data and keep session alive (handled separately)
  # In legacy mode: backend may close idle connections (e.g. vaultwarden HTTP timeout).
  # Instead of killing the session, clear backend_pid so it reconnects on next data.
  def handle_info(:backend_closed, state) do
    if state.mux_mode do
      # Mux mode shouldn't get bare :backend_closed (uses {:backend_closed, stream_id}).
      # If it does, ignore — individual stream closures handle their own cleanup.
      Logger.warning("[Session] Unexpected bare :backend_closed in mux mode, ignoring")
      {:noreply, state}
    else
      queue_len = :queue.len(state.send_queue)
      buf_len = map_size(state.send_buffer)

      # For legacy sessions, keep alive for backend reconnect instead of draining.
      # Even if there are a few unacked packets in send_buffer, those will be
      # retransmitted by the existing retransmit timer. No need to kill the session.
      Logger.info(
        "[Session] Legacy backend closed (#{queue_len} queued, #{buf_len} in send_buffer, cwnd=#{Float.round(state.cwnd + 0.0, 1)}), flushing + FIN"
      )

      state = %{state | backend_pid: nil}
      # Flush remaining queued data to the client — the backend sent its response
      # and closed, but we still need to deliver the queued packets.
      # Then queue a FIN so the client knows the response is complete.
      state =
        if queue_len > 0 or buf_len > 0 do
          # Queue FIN after remaining data
          send_queue = :queue.in(:legacy_fin, state.send_queue)
          state = %{state | send_queue: send_queue}
          state = flush_send_queue(state)

          Logger.info(
            "[Session] After flush: #{:queue.len(state.send_queue)} queued, #{map_size(state.send_buffer)} in send_buffer, pacing_timer=#{inspect(state.pacing_timer_ref != nil)}"
          )

          state
        else
          state
        end

      {:noreply, state}
    end
  end

  # Linger timeout expired — terminate even if send_buffer not empty
  def handle_info(:linger_timeout, state) do
    if state.draining do
      Logger.info(
        "[Session] Linger timeout expired, #{map_size(state.send_buffer)} unacked packets remaining"
      )

      terminate_session(state, :linger_timeout)
    else
      {:noreply, state}
    end
  end

  # Backend error (legacy single-stream)
  def handle_info({:backend_error, _reason}, state) do
    Stats.backend_error()
    terminate_session(state, :backend_error)
  end

  # ── TLS terminator messages ──

  # Decrypted data from TLS bridge (scoped by bridge_pid so a retired bridge
  # can never inject plaintext into a replacement stream that reused stream_id).
  def handle_info({:tls_decrypted, stream_id, bridge_pid, data}, state) when is_pid(bridge_pid) do
    case Map.get(state.streams, stream_id) do
      %{tls_bridge_pid: ^bridge_pid} = stream ->
        handle_tls_decrypted_stream(stream_id, stream, data, state)

      _ ->
        Logger.debug("[Session] Ignoring stale {:tls_decrypted, #{stream_id}} from retired bridge")
        {:noreply, state}
    end
  end

  # Backward-compatible untagged form for direct unit tests
  def handle_info({:tls_decrypted, stream_id, data}, state) do
    case Map.get(state.streams, stream_id) do
      %{} = stream ->
        handle_tls_decrypted_stream(stream_id, stream, data, state)

      _ ->
        Logger.warning("[Session] TLS decrypted data for unknown stream #{stream_id}")
        {:noreply, state}
    end
  end

  # TLS bridge closed (scoped by bridge_pid so a retired bridge cannot close a
  # replacement stream that reused stream_id).
  def handle_info({:tls_closed, stream_id, bridge_pid}, state) when is_pid(bridge_pid) do
    case Map.get(state.streams, stream_id) do
      %{tls_bridge_pid: ^bridge_pid} = stream ->
        Logger.info("[Session] TLS bridge closed for stream #{stream_id}")
        if timer = Map.get(stream, :tls_drain_timer), do: Process.cancel_timer(timer)
        {:noreply, close_tls_mux_stream_fail_closed(stream_id, stream, state)}

      _ ->
        {:noreply, state}
    end
  end

  # Backward-compatible untagged form
  def handle_info({:tls_closed, stream_id}, state) do
    Logger.info("[Session] TLS bridge closed for stream #{stream_id}")

    case Map.get(state.streams, stream_id) do
      %{} = stream ->
        if timer = Map.get(stream, :tls_drain_timer), do: Process.cancel_timer(timer)
        {:noreply, close_tls_mux_stream_fail_closed(stream_id, stream, state)}

      _ ->
        {:noreply, state}
    end
  end

  # Bounded fallback for TLS response draining, scoped to the exact drain
  # instance token so an expired timer can never close a replacement stream
  # that later reused the same numeric stream_id.
  def handle_info({:tls_drain_timeout, stream_id, drain_ref}, state) do
    case Map.get(state.streams, stream_id) do
      %{tls_drain_ref: ^drain_ref} = stream ->
        Logger.warning("[Session] TLS drain timeout for stream #{stream_id}; forcing close")
        {:noreply, close_tls_mux_stream_fail_closed(stream_id, stream, state)}

      _ ->
        {:noreply, state}
    end
  end

  # Encrypted TLS response data from the local socket pair.
  # When the TLS bridge encrypts backend response data, it comes out
  # the client_socket side as raw bytes. We send these to the phone
  # via the ZTLP mux stream.
  def handle_info({:tcp, socket, data}, state) do
    # Find which stream owns this socket
    case find_stream_by_tls_socket(state.streams, socket) do
      {stream_id, _stream} ->
        # Mux overhead: FRAME_DATA(1) + stream_id(4) + data_seq(8) = 13 bytes
        # Or if legacy: FRAME_DATA(1) + data_seq(8) = 9 bytes
        overhead = if not state.mux_mode and map_size(state.streams) == 1, do: 9, else: 13
        chunks = chunk_data(data, @max_payload_bytes - overhead)
        state = enqueue_stream_chunks_with_accounting(state, stream_id, chunks)
        state = flush_send_queue(state)
        # Backpressure on TLS bridge sockets: pause reading from this socket
        # when queue is high. Without this, the TLS bridge keeps delivering
        # data even when backend TCP is paused, ballooning queue to 40K+.
        state = maybe_pause_tls_socket(state, socket)
        state = maybe_resume_backends(state)
        {:noreply, state}

      nil ->
        # Not a TLS socket — might be a stale connection
        {:noreply, state}
    end
  end

  def handle_info({:tcp_closed, socket}, state) do
    case find_stream_by_tls_socket(state.streams, socket) do
      {stream_id, stream} ->
        Logger.info("[Session] TLS client socket closed for stream #{stream_id}")
        if timer = Map.get(stream, :tls_drain_timer), do: Process.cancel_timer(timer)
        {:noreply, close_tls_mux_stream_fail_closed(stream_id, stream, state)}

      _ ->
        {:noreply, state}
    end
  end

  # ── Multiplexed stream backend messages ──

  # Backend sent data on a specific stream — enqueue with stream_id tag
  # For TLS-terminated streams, route through TLS bridge for re-encryption
  def handle_info({:backend_data, stream_id, data}, state) when is_integer(stream_id) do
    case Map.get(state.streams, stream_id) do
      %{tls_state: :active, tls_bridge_pid: bridge_pid} when bridge_pid != nil ->
        # TLS stream: send to bridge for encryption, encrypted data comes
        # back via {:tcp, client_socket, encrypted_data} in handle_info
        send(bridge_pid, {:backend_response, data})
        {:noreply, state}

      _ ->
        # Plain stream: send directly
        # Mux overhead: FRAME_DATA(1) + stream_id(4) + data_seq(8) = 13 bytes
        overhead = if not state.mux_mode and map_size(state.streams) == 1, do: 9, else: 13
        chunks = chunk_data(data, @max_payload_bytes - overhead)
        state = enqueue_stream_chunks_with_accounting(state, stream_id, chunks)
        state = flush_send_queue(state)
        state = maybe_resume_backends(state)
        {:noreply, state}
    end
  end

  # Backend closed on a specific stream — for TLS-terminated streams, tell the
  # TLS bridge to flush encrypted response bytes and close cleanly before
  # removing the stream; for plain streams, send stream FIN immediately.
  def handle_info({:backend_closed, stream_id}, state) when is_integer(stream_id) do
    Logger.info("[Session] Stream #{stream_id} backend closed")

    case Map.get(state.streams, stream_id) do
      %{tls_state: :active, tls_bridge_pid: bridge_pid, tls_socket: sock} = stream
      when is_pid(bridge_pid) and sock != nil ->
        if Process.alive?(bridge_pid) do
          {:noreply, drain_and_close_tls_stream(stream_id, stream, nil, state)}
        else
          {:noreply, finish_plain_mux_stream(stream_id, state)}
        end

      _ ->
        {:noreply, finish_plain_mux_stream(stream_id, state)}
    end
  end

  # Backend error on a specific stream — close that stream, keep session alive
  def handle_info({:backend_error, stream_id, reason}, state) when is_integer(stream_id) do
    Logger.warning("[Session] Stream #{stream_id} backend error: #{inspect(reason)}")
    # Send stream close to client
    send_queue = :queue.in({:stream_close, stream_id}, state.send_queue)
    streams = Map.delete(state.streams, stream_id)
    state = %{state | send_queue: send_queue, streams: streams}
    state = flush_send_queue(state)
    {:noreply, state}
  end

  # Idle timeout
  def handle_info(:session_timeout, state) do
    terminate_session(state, :timeout)
  end

  # Pacing timer — send next packet from queue if window allows
  # Recv window gap-skip: if recv_window_base hasn't advanced for 2+ seconds
  # and there are buffered packets beyond the gap, skip the missing packet(s).
  def handle_info(:recv_gap_check, state) do
    state = %{state | recv_gap_timer_ref: nil}

    if state.phase != :established do
      {:noreply, state}
    else
      now = System.monotonic_time(:millisecond)
      stuck_since = state.recv_window_base_last_advance || now
      stuck_ms = now - stuck_since
      buffered_data = map_size(state.recv_buffer)
      buffered_total = MapSet.size(state.recv_window)

      if stuck_ms >= 500 and buffered_total > 0 do
        # Find the next available seq in the receive window (includes data AND fast-tracked ACKs)
        next_available =
          state.recv_window
          |> Enum.filter(fn seq -> seq > state.recv_window_base end)
          |> Enum.sort()
          |> List.first()

        if next_available do
          skipped = next_available - state.recv_window_base

          Logger.warning(
            "[Session] RECV_GAP_SKIP: base=#{state.recv_window_base} -> #{next_available} (skipped #{skipped} lost packets, #{buffered_data} data buffered, stuck #{stuck_ms}ms)"
          )

          # Advance recv_window_base to the next available seq, clearing the gap
          state = %{
            state
            | recv_window_base: next_available,
              # Cleanup any elements that were strictly less than next_available (should be none, but to be sure)
              recv_window: Enum.reject(state.recv_window, fn seq -> seq < next_available end) |> MapSet.new(),
              recv_window_base_last_advance: now
          }

          # Since we advanced the base, we need to try delivering the now-available head
          # and also run the ACK-skip logic for the new base.
          state = advance_recv_window_base(state)
          
          new_state = case deliver_recv_window(state) do
            {:noreply, st} -> st
            {:stop, _reason, st} -> st
          end

          ref = Process.send_after(self(), :recv_gap_check, 500)
          {:noreply, %{new_state | recv_gap_timer_ref: ref}}
        else
          ref = Process.send_after(self(), :recv_gap_check, 500)
          {:noreply, %{state | recv_gap_timer_ref: ref}}
        end
      else
        # Not stuck long enough or no buffered packets
        ref = if buffered_total > 0 do
          Process.send_after(self(), :recv_gap_check, 500)
        else
          nil
        end
        {:noreply, %{state | recv_gap_timer_ref: ref}}
      end
    end
  end

  def handle_info(:pacing_tick, state) do
    queue_len = :queue.len(state.send_queue)
    buf_len = map_size(state.send_buffer)

    if queue_len > 0 do
      effective_window = max(trunc(state.cwnd), 4096)
      effective_window = max(effective_window, 40960)

      window_open = buf_len < effective_window

      Logger.debug(
        "[Session] pacing_tick: #{queue_len} queued, #{buf_len}/#{effective_window} inflight/cwnd, ssthresh=#{trunc(state.ssthresh)} open=#{window_open}"
      )
    end

    state = %{state | pacing_timer_ref: nil}
    state = flush_send_queue(state)
    state = maybe_resume_backends(state)
    {:noreply, state}
  end

  # v30 DIAGNOSTIC: per-second CC telemetry. Always reschedules; logs only
  # while the session is :established. Designed to be greppable: fields are
  # space-separated key=value pairs on a single [CC_TELEM] line.
  def handle_info(:cc_telemetry, state) do
    if state.phase == :established do
      Logger.warning(
        "[CC_TELEM] inflight=#{map_size(state.send_buffer)} cwnd=#{Float.round(state.cwnd * 1.0, 1)} ssthresh=#{trunc(state.ssthresh)} dup_ack=#{state.dup_ack_count} in_recovery=#{state.in_recovery} last_acked=#{state.last_acked_data_seq} recv_base=#{inspect(state.recv_window_base)} peer_rwnd=#{state.peer_rwnd || 0} queue=#{:queue.len(state.send_queue)} fast_rt_sent=#{state.fast_retransmit_sent}"
      )
    end

    Process.send_after(self(), :cc_telemetry, 1000)
    {:noreply, state}
  end

  # Retransmit timer — check send_buffer for timed-out packets.
  # Key design: only retransmit the OLDEST @max_rto_retransmit_per_tick packets
  # per firing. Retransmitting the entire buffer floods the phone with dups,
  # which triggers dup ACK storms that collapse cwnd (double-punishment).
  # Also enters "recovery mode" to prevent cwnd reduction on dup ACKs caused
  # by our own retransmits (TCP NewReno-style).
  def handle_info(:retransmit_check, state) do
    now = System.monotonic_time(:millisecond)

    # First pass: clean up SACK'd and max-retransmit entries
    {state, expired_count} =
      Enum.reduce(state.send_buffer, {state, 0}, fn {seq,
                                                     {packet, _sent_at, retransmit_count, ds}},
                                                    {acc, exp_count} ->
        cond do
          is_integer(ds) and Sack.seq_in_sacked_range(acc.sacked_set, ds) ->
            acc =
              if @use_bbr do
                %{acc | bbr: Bbr.release_bytes(acc.bbr, byte_size(packet))}
              else
                acc
              end

            {%{acc | send_buffer: Map.delete(acc.send_buffer, seq)}, exp_count}

          retransmit_count >= @max_retransmits ->
            Logger.warning(
              "[Session] RTO: data_seq=#{ds} exceeded #{@max_retransmits} retransmits, dropping"
            )

            acc =
              if @use_bbr do
                %{acc | bbr: Bbr.release_bytes(acc.bbr, byte_size(packet))}
              else
                acc
              end

            {%{acc | send_buffer: Map.delete(acc.send_buffer, seq)}, exp_count + 1}

          true ->
            {acc, exp_count}
        end
      end)

    if expired_count > 0 do
      Logger.debug("[Session] RTO: dropped #{expired_count} packets exceeding max retransmits")
    end

    # Second pass: find expired packets for retransmission.
    #
    # CRITICAL: prioritize the FIRST packet the client is missing (last_acked + 1)
    # rather than blindly retransmitting the N lowest data_seqs. The phone uses
    # cumulative ACKs — it can only advance its ACK when it receives the next
    # in-order data_seq. If we retransmit data_seqs the phone already has (but
    # hasn't ACK'd because of a hole), we waste the entire per-tick budget on
    # duplicates the phone discards, never reaching the actually-missing packet.
    #
    # Strategy: split into "head" (the first few after last_acked — most likely
    # to contain the hole) and "tail" (the rest). Send head first, then fill
    # remaining budget from tail. This ensures the missing packet gets
    # retransmitted within 1-2 ticks instead of N ticks.
    last_acked = state.last_acked_data_seq

    all_expired =
      state.send_buffer
      |> Enum.filter(fn {_seq, {_pkt, sent_at, rc, _ds}} ->
        elapsed = now - sent_at
        elapsed > per_packet_rto(state, rc)
      end)
      |> Enum.sort_by(fn {_seq, {_pkt, _ts, _rc, ds}} -> if is_integer(ds), do: ds, else: 0 end)

    # Prioritize: the packet at last_acked+1 is the one the client is
    # most likely stuck on (cumulative ACK means it has everything up to
    # last_acked). Put it at the front of the retransmit list.
    # Then add the remaining expired in data_seq order.
    first_missing_ds = last_acked + 1

    {priority, rest} =
      Enum.split_with(all_expired, fn {_seq, {_pkt, _ts, _rc, ds}} ->
        is_integer(ds) and ds == first_missing_ds
      end)

    expired_entries = (priority ++ rest) |> Enum.take(effective_rto_retransmit_limit(state))

    # Retransmit selected packets; halve cwnd ONCE for the entire batch
    {state, retransmit_count, _loss_reduced} =
      Enum.reduce(expired_entries, {state, 0, false}, fn {original_seq,
                                                          {packet, sent_at, retransmit_count, ds}},
                                                         {acc, rt_count, loss_reduced} ->
        new_seq = acc.send_seq + 1
        acc = %{acc | send_seq: new_seq}
        nonce = <<0::32, new_seq::little-64>>
        {ct, tag} = Crypto.encrypt(acc.r2i_key, nonce, packet, <<>>)
        encrypted = ct <> tag

        new_pkt =
          Packet.build_data(acc.session_id, new_seq,
            payload: encrypted,
            payload_len: byte_size(encrypted)
          )

        new_packet = Packet.serialize_data_with_auth(new_pkt, acc.r2i_key)

        Logger.debug(
          "[Session] RTO retransmit data_seq=#{ds} original_seq=#{original_seq} new_seq=#{new_seq} elapsed=#{now - sent_at}ms rto=#{per_packet_rto(acc, retransmit_count)}ms attempt=#{retransmit_count + 1}"
        )

        send_udp(acc, new_packet)

        # Multiplicative decrease ONCE per loss event, and NEVER during recovery.
        # When in recovery, new packets timing out for the first time are part
        # of the same loss event that triggered recovery — don't double-punish.
        {acc, loss_reduced} =
          if retransmit_count == 0 and not loss_reduced and not acc.in_recovery do
            new_ssthresh = max(trunc(acc.cwnd * cc_loss_beta(acc)), @min_ssthresh)
            new_cwnd = max(new_ssthresh, map_size(acc.send_buffer) / 2.0)
            new_cwnd = max(new_cwnd, @min_cwnd) * 1.0

            Logger.info(
              "[Session] RTO loss: cwnd #{Float.round(acc.cwnd * 1.0, 1)} → #{Float.round(new_cwnd, 1)}, ssthresh → #{new_ssthresh}"
            )

            recovery_target = max(acc.send_data_seq - 1, acc.last_acked_data_seq)

            Logger.warning(
              "[CC_ENTER_RECOVERY] reason=rto cwnd_before=#{Float.round(acc.cwnd * 1.0, 1)} cwnd_after=#{Float.round(new_cwnd, 1)} ssthresh=#{trunc(new_ssthresh)} inflight=#{map_size(acc.send_buffer)} last_acked=#{acc.last_acked_data_seq} dup_ack=#{acc.dup_ack_count}"
            )

            {%{
               acc
               | cwnd: new_cwnd,
                 ssthresh: new_ssthresh,
                 in_recovery: true,
                 recovery_data_seq: recovery_target,
                 recovery_cwnd: new_cwnd
             }, true}
          else
            {acc, loss_reduced}
          end

        updated_buffer = acc.send_buffer |> Map.delete(original_seq) |> Map.put(new_seq, {packet, now, retransmit_count + 1, ds})
        {%{acc | send_buffer: updated_buffer}, rt_count + 1, loss_reduced}
      end)

    # Enter recovery mode after RTO retransmit. While in recovery, dup ACKs
    # caused by our retransmits won't halve cwnd again. Recovery ends when
    # a new ACK advances past the highest data_seq at time of loss.
    state =
      if retransmit_count > 0 and not state.in_recovery do
        highest_ds =
          state.send_buffer
          |> Enum.map(fn {_seq, {_pkt, _ts, _rc, ds}} -> if is_integer(ds), do: ds, else: 0 end)
          |> Enum.max(fn -> 0 end)

        Logger.info(
          "[Session] Entering recovery mode (recovery_data_seq=#{highest_ds}, retransmitted=#{retransmit_count})"
        )

        Logger.warning(
          "[CC_ENTER_RECOVERY] reason=fast_rt cwnd_before=#{Float.round(state.cwnd * 1.0, 1)} cwnd_after=#{Float.round(state.cwnd * 1.0, 1)} ssthresh=#{trunc(state.ssthresh)} inflight=#{map_size(state.send_buffer)} last_acked=#{state.last_acked_data_seq} dup_ack=#{state.dup_ack_count}"
        )

        %{state | in_recovery: true, recovery_data_seq: highest_ds}
      else
        state
      end

    # Session teardown check: kill if data in flight but no ACKs for 30s.
    stall_age = now - state.last_ack_advance_at

    if map_size(state.send_buffer) > 0 and stall_age > @stall_timeout_ms do
      stream_dump =
        state.streams
        |> Enum.map(fn {sid, s} ->
          "#{sid}:#{Map.get(s, :service, "?")}:#{Map.get(s, :state, :unknown)}:buf=#{Map.get(s, :connect_buffer_bytes, 0)}:chunks=#{length(Map.get(s, :buffer, []))}"
        end)
        |> Enum.join(",")

      Logger.warning(
        "[Session] STALL: no ACK advance for #{div(stall_age, 1000)}s inflight=#{map_size(state.send_buffer)} last_acked=#{state.last_acked_data_seq} recv_base=#{state.recv_window_base} dup_ack=#{state.dup_ack_count} recovery=#{state.in_recovery} queue=#{:queue.len(state.send_queue)} backends_paused=#{state.backends_paused} streams=[#{stream_dump}] — tearing down"
      )

      {:stop, {:shutdown, :stall_timeout}, state}
    else
      # Reschedule if buffer is non-empty
      retransmit_timer_ref =
        if map_size(state.send_buffer) > 0 do
          interval = min(div(state.rto_ms, 2), @retransmit_check_interval_ms)
          interval = max(interval, 10)
          Process.send_after(self(), :retransmit_check, interval)
        else
          nil
        end

      {:noreply, %{state | retransmit_timer_ref: retransmit_timer_ref}}
    end
  end

  # ── Async backend connect results (mux streams) ──

  # Backend connection succeeded — transition stream to :connected, flush buffer.
  # Scoped by connect_ref so a stale checkout from a retired stream_id can never
  # attach to a replacement stream opened for a different service.
  def handle_info({:backend_connect_result, stream_id, connect_ref, {:ok, pid}}, state)
      when is_reference(connect_ref) do
    case Map.get(state.streams, stream_id) do
      %{state: :connecting, connect_ref: ^connect_ref} = stream ->
        complete_backend_connect_ok(stream_id, stream, pid, state)

      _ ->
        if Process.alive?(pid), do: BackendPool.close(pid)

        Logger.warning(
          "[Session] Stream #{stream_id} stale connect_ref result arrived, closing backend"
        )

        {:noreply, state}
    end
  end

  # Backward-compatible untagged form for direct unit tests
  def handle_info({:backend_connect_result, stream_id, {:ok, pid}}, state) do
    case Map.get(state.streams, stream_id) do
      %{state: :connecting} = stream ->
        complete_backend_connect_ok(stream_id, stream, pid, state)

      _ ->
        if Process.alive?(pid), do: BackendPool.close(pid)

        Logger.warning(
          "[Session] Stream #{stream_id} connect result arrived but stream already gone, closing backend reason=client_close_before_connect queue=#{:queue.len(state.send_queue)} total_streams=#{map_size(state.streams)}"
        )

        {:noreply, state}
    end
  end

  # Backend connection failed — send FRAME_CLOSE to client, remove stream
  def handle_info({:backend_connect_result, stream_id, connect_ref, {:error, reason}}, state)
      when is_reference(connect_ref) do
    case Map.get(state.streams, stream_id) do
      %{state: :connecting, connect_ref: ^connect_ref, connect_timeout_ref: tref} = stream ->
        if tref, do: Process.cancel_timer(tref)
        Logger.warning("[Session] Stream #{stream_id} backend connect failed: #{inspect(reason)}")
        {:noreply, close_connecting_stream_fail_closed(stream_id, stream, state)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:backend_connect_result, stream_id, {:error, reason}}, state) do
    case Map.get(state.streams, stream_id) do
      %{state: :connecting, connect_timeout_ref: tref} = stream ->
        if tref, do: Process.cancel_timer(tref)
        Logger.warning("[Session] Stream #{stream_id} backend connect failed: #{inspect(reason)}")
        {:noreply, close_connecting_stream_fail_closed(stream_id, stream, state)}

      _ ->
        # Stream already gone — nothing to do
        {:noreply, state}
    end
  end

  # Connect timeout expired — close the stream if still connecting for this connect_ref
  def handle_info({:connect_timeout, stream_id, connect_ref}, state)
      when is_reference(connect_ref) do
    case Map.get(state.streams, stream_id) do
      %{state: :connecting, connect_ref: ^connect_ref} = stream ->
        Logger.warning("[Session] Stream #{stream_id} connect timeout (10s), sending FRAME_CLOSE")
        {:noreply, close_connecting_stream_fail_closed(stream_id, stream, state)}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:connect_timeout, stream_id}, state) do
    case Map.get(state.streams, stream_id) do
      %{state: :connecting} = stream ->
        Logger.warning("[Session] Stream #{stream_id} connect timeout (10s), sending FRAME_CLOSE")
        {:noreply, close_connecting_stream_fail_closed(stream_id, stream, state)}

      _ ->
        # Stream already connected or gone — ignore stale timeout
        {:noreply, state}
    end
  end

  # Rekey timer — initiate key rotation if not already pending
  def handle_info(:rekey_timer, state) do
    if state.phase == :established and not state.rekey_pending do
      Logger.info("[Session] Rekey timer fired, initiating key rotation")
      state = do_initiate_rekey(state)
      {:noreply, state}
    else
      # Reschedule if pending (will be rescheduled after completion)
      {:noreply, state}
    end
  end

  # Ignore stale timers
  def handle_info({:shutdown, :replaced_by_new_session}, state) do
    # [Greptile P1 fix] This session was replaced by a newer authenticated one.
    # Tell the Listener to retire this session's pending entry so it stops
    # occupying a bounded per-source slot before the process exits.
    if ZtlpGateway.Config.get(:legacy_udp_handshakes) == :allow do
      send(Listener, {:session_done, state.session_id})
    end

    {:stop, :normal, state}
  end

  def handle_info({:shutdown, reason}, state) do
    # Other shutdown reasons (e.g. {:shutdown, :stall_timeout}) — log and stop.
    Logger.info("[Session] Received shutdown signal: #{inspect(reason)}")

    if ZtlpGateway.Config.get(:legacy_udp_handshakes) == :allow do
      send(Listener, {:session_done, state.session_id})
    end

    {:stop, :normal, state}
  end

  def handle_info(_msg, state) do
    {:noreply, state}
  end

  @impl true
  def terminate(_reason, state) do
    # Clean up: unregister, close backend, log
    SessionRegistry.unregister(state.session_id, self())

    # [Greptile P1 fix] Notify the Listener that this session is done so its
    # pending entry is retired immediately, keeping the bounded per-source
    # limit on unfinished attempts only (finished attempts never block
    # reconnects).
    if ZtlpGateway.Config.get(:legacy_udp_handshakes) == :allow do
      send(Listener, {:session_done, state.session_id})
    end

    Stats.session_closed()

    if state.backend_pid && Process.alive?(state.backend_pid) do
      Backend.close(state.backend_pid)
    end

    duration = System.monotonic_time(:millisecond) - state.started_at

    AuditLog.session_terminated(
      state.session_id,
      :normal,
      duration,
      state.bytes_in,
      state.bytes_out
    )

    # Audit: session terminated
    AuditCollector.log_event(%{
      event: "session.terminated",
      component: "gateway",
      level: "info",
      details: %{
        session_id: Base.encode16(state.session_id),
        reason: "normal",
        duration_ms: duration,
        bytes_in: state.bytes_in,
        bytes_out: state.bytes_out
      }
    })

    :ok
  end

  # ---------------------------------------------------------------------------
  # Handshake Message 1 — → e
  # ---------------------------------------------------------------------------

  defp handle_handshake_msg1(packet_data, _from_addr, state) do
    # Parse the packet to extract the handshake payload
    case Packet.parse(packet_data) do
      {:ok, %{type: :handshake, payload: payload}} ->
        case Handshake.handle_msg1(state.handshake, payload) do
          {:error, reason} ->
            Logger.warning("[Session] Handshake msg1 failed: #{inspect(reason)}")
            Stats.handshake_fail()
            {:stop, :normal, state}

          {hs, _empty_payload} ->
            # Create and send Message 2
            {hs, msg2_bytes} = Handshake.create_msg2(hs)

            # Wrap msg2 in a HELLO_ACK packet
            response = Packet.build_hello_ack(state.session_id, msg2_bytes)
            result = send_udp(state, response)

            Logger.info(
              "[Session] Sent msg2 (#{byte_size(response)} bytes) to #{inspect(state.client_addr)}, result=#{inspect(result)}"
            )

            # [CodeRabbit #3 fix] Cache the serialized HELLO_ACK so retries
            # resend the exact same bytes instead of regenerating msg2.
            {:noreply, %{state | handshake: hs, phase: :awaiting_msg3, hello_ack_cache: response}}
        end

      _ ->
        {:noreply, state}
    end
  end

  # [SEC-159 fix] Retire the previous session for this client_addr after the
  # replacement has authenticated. The old session stays intact during the
  # handshake so a legitimate reconnection does not destroy an active session;
  # once the replacement proves its identity the old session is no longer needed.
  defp retire_previous_session(new_session_id, client_addr) do
    case SessionRegistry.lookup_by_addr(client_addr) do
      {:ok, {old_sid, old_pid}} when old_sid != new_session_id ->
        Logger.info(
          "[Session] Replacement authenticated — retiring previous session #{Base.encode16(old_sid)} for #{inspect(client_addr)} (SEC-159)"
        )

        # [Greptile P1 fix] Do NOT call Session.terminate/2 directly — that's the GenServer
        # cleanup callback, not a function that stops a process. When two attempts share an address
        # and the earlier one finishes first, calling terminate/2 would run inside that session with
        # :replaced_by_new_session as its state, and the callback would immediately read state.session_id
        # and raise, crashing the successful attempt.
        # Instead, send the old session a message to gracefully stop itself.
        send(old_pid, {:shutdown, :replaced_by_new_session})

      _ ->
        :ok
    end
  end

  # ---------------------------------------------------------------------------
  # Handshake Message 3 — → s, se
  # ---------------------------------------------------------------------------

  defp handle_handshake_msg3(packet_data, _from_addr, state) do
    case Packet.parse(packet_data) do
      {:ok, %{type: :handshake, payload: payload}} ->
        case Handshake.handle_msg3(state.handshake, payload) do
          {:error, reason} ->
            Logger.warning("[Session] Handshake msg3 failed: #{inspect(reason)}")
            Stats.handshake_fail()
            {:stop, :normal, state}

          {hs, profile_payload} ->
            # Parse ClientProfile from msg3 payload (CBOR-encoded client type info)
            client_profile = parse_client_profile(profile_payload)
            cc_profile = select_cc_profile(client_profile)

            Logger.info(
              "[Session] ClientProfile: class=#{client_profile.client_class} " <>
                "iface=#{client_profile.interface_type} radio=#{inspect(client_profile.radio_tech)} " <>
                "→ CC: cwnd=#{cc_profile.initial_cwnd} max=#{cc_profile.max_cwnd} " <>
                "ssthresh=#{cc_profile.ssthresh} pacing=#{cc_profile.pacing_interval_ms}ms " <>
                "burst=#{cc_profile.burst_size} beta=#{cc_profile.loss_beta} " <>
                "rto=#{cc_profile.initial_rto_ms}/min=#{cc_profile.min_rto_ms}"
            )

            # Derive transport keys
            {:ok, keys} = Handshake.split(hs, state.session_id)

            # Extract client identity from handshake
            remote_static = hs.rs
            identity = Identity.resolve_or_hex(remote_static)

            # Try to resolve the backend service name before policy check
            backends = Config.get(:backends)
            case find_backend(backends, state.service) do
              {:ok, %{name: resolved_name, host: host, port: port} = backend_map} ->
                # Policy check — is this identity allowed to access the service?
                if PolicyEngine.authorize?(identity, resolved_name) do
                  case start_backend_for(backend_map, self()) do
                    {:ok, backend_pid} ->
                      Stats.handshake_ok()

                      AuditLog.session_established(
                        state.session_id,
                        remote_static,
                        state.client_addr,
                        resolved_name
                      )

                      # Start rekey timer for periodic key rotation
                      rekey_timer_ref =
                        Process.send_after(self(), :rekey_timer, state.rekey_interval_ms)

                      new_state = %{
                        state
                        | handshake: hs,
                          phase: :established,
                          i2r_key: keys.i2r_key,
                          r2i_key: keys.r2i_key,
                          backend_pid: backend_pid,
                          backend_addr: {host, port, self()},
                          # Carry the negotiated protocol on the state so the
                          # legacy-reconnect path (handle_data / line ~2057) can
                          # re-launch the same kind of backend if vaultwarden
                          # or another idle-closer drops the connection. Default
                          # remains :tcp for any state initialized without this
                          # field (older clauses + tests).
                          backend_protocol: Map.get(backend_map, :protocol, :tcp),
                          backend_name: resolved_name,
                          backend_config: backend_map,
                          pending_packets: [],
                          rekey_timer_ref: rekey_timer_ref,
                          client_profile: client_profile,
                          cc_profile: cc_profile,
                          identity: identity,
                          legacy_first_chunk: true,
                          legacy_http_injector:
                            ZtlpGateway.HttpHeaderInjector.stream_new(
                              identity,
                              resolved_name,
                              backend_map
                            ),
                          cwnd: cc_profile.initial_cwnd,
                          ssthresh: cc_profile.ssthresh,
                          recovery_cwnd: cc_profile.initial_cwnd,
                          initial_rto_ms: cc_profile.initial_rto_ms,
                          min_rto_ms: cc_profile.min_rto_ms
                      }

                      # [SEC-159 fix] Retire the previous session for this
                      # client_addr now that this replacement has authenticated.
                      # The old session stays intact during the handshake so a
                      # legitimate reconnection does not destroy an active
                      # session; once the replacement proves its identity the
                      # old session is no longer needed and is terminated.
                      retire_previous_session(state.session_id, state.client_addr)

                      # [Greptile P1 fix] This session authenticated; retire its
                      # pending entry in the Listener immediately so finished
                      # attempts stop occupying bounded per-source slots.
                      if Config.get(:legacy_udp_handshakes) == :allow do
                        send(Listener, {:session_done, state.session_id})
                      end

                      # Process any packets that arrived during handshake
                      new_state =
                        process_pending_packets(Enum.reverse(state.pending_packets), new_state)

                      {:noreply, new_state}

                    {:error, reason} ->
                      Logger.warning("[Session] Backend connect failed: #{inspect(reason)}")
                      Stats.backend_error()
                      {:stop, :normal, state}
                  end
                else
                  # Policy denied
                  Logger.info("[Session] Policy denied: #{identity} → #{resolved_name}")
                  Stats.policy_denied()
                  
                  AuditLog.policy_denied(
                    remote_static,
                    state.client_addr,
                    resolved_name,
                    :not_authorized
                  )
                  
                  {:stop, :normal, state}
                end

              :error ->
                Logger.warning("[Session] No backend configured for service hash: #{inspect(state.service)}")
                Stats.backend_error()
                {:stop, :normal, state}
            end
        end

      _ ->
        {:noreply, state}
    end
  end

  # ---------------------------------------------------------------------------
  # Data packets — decrypt and forward to backend
  # ---------------------------------------------------------------------------

  defp handle_data_packet(packet_data, _from_addr, state) do
    case Packet.parse(packet_data) do
      {:ok, %{type: type, packet_seq: seq, payload: encrypted_payload}}
      when type in [:data, :data_compact] ->
        Logger.debug(
          "[Session] Data packet: type=#{type} seq=#{seq} payload_len=#{byte_size(encrypted_payload)} window_base=#{state.recv_window_base}"
        )

        # Sliding receive window: accept packets within
        # [recv_window_base, recv_window_base + @recv_window_size).
        # recv_window_base is initialized to 0 for fresh sessions so packet 0
        # remains admissible even if packet 1 arrives first.
        cond do
          # Already delivered (below window base) — re-ACK so the sender
          # can clear its send_buffer (the original ACK may have been lost)
          seq < state.recv_window_base ->
            Logger.info(
              "[Session] BELOW_BASE seq=#{seq} base=#{state.recv_window_base} last_acked=#{state.last_acked_data_seq} inflight=#{map_size(state.send_buffer)}"
            )

            state = send_ack(state.recv_window_base - 1, state)
            {:noreply, state}

          # Beyond window (too far ahead)
          seq >= state.recv_window_base + @recv_window_size ->
            Logger.warning(
              "[Session] WINDOW_REJECT seq=#{seq} beyond window [#{state.recv_window_base}..#{state.recv_window_base + @recv_window_size - 1}] last_acked=#{state.last_acked_data_seq} inflight=#{map_size(state.send_buffer)}"
            )

            {:noreply, state}

          # Already received (within window but duplicate) — re-ACK
          MapSet.member?(state.recv_window, seq) ->
            Logger.debug("[Session] Duplicate seq=#{seq} already in window, re-ACKing")
            state = send_ack(state.recv_window_base - 1, state)
            {:noreply, state}

          # Within window, not yet received — decrypt and accept
          true ->
            decrypt_and_accept(packet_data, seq, encrypted_payload, state)
        end

      {:ok, other} ->
        Logger.warning(
          "[Session] NON_DATA_PKT in established phase: type=#{Map.get(other, :type, :unknown)} len=#{byte_size(packet_data)}"
        )

        {:noreply, state}

      {:error, reason} ->
        Logger.warning(
          "[Session] PARSE_FAIL: #{inspect(reason)} len=#{byte_size(packet_data)} first_bytes=#{Base.encode16(binary_part(packet_data, 0, min(16, byte_size(packet_data))))}"
        )

        {:noreply, state}
    end
  end

  # Decrypt a packet and, on success, add it to the receive window buffer.
  # Then deliver as many in-order packets as possible.
  defp decrypt_and_accept(packet_data, seq, encrypted_payload, state) do
    # Decrypt the payload using the initiator→responder key
    # The nonce is derived from the packet sequence number
    nonce = <<0::32, seq::little-64>>

    # The encrypted payload is ciphertext + 16-byte tag appended
    if byte_size(encrypted_payload) >= 16 do
      ct_len = byte_size(encrypted_payload) - 16
      ct = binary_part(encrypted_payload, 0, ct_len)
      tag = binary_part(encrypted_payload, ct_len, 16)

      case Crypto.decrypt(state.i2r_key, nonce, ct, <<>>, tag) do
        :error ->
          Logger.warning(
            "[Session] Decrypt FAILED seq=#{seq} window_base=#{state.recv_window_base} key_len=#{byte_size(state.i2r_key)} ct_len=#{ct_len} tag_len=#{byte_size(tag)} last_acked=#{state.last_acked_data_seq}"
          )

          {:noreply, state}

        plaintext ->
          Logger.debug(
            "[Session] Decrypted #{byte_size(plaintext)} bytes, first_byte=#{:binary.at(plaintext, 0)}"
          )

          # FAST-PATH for ACK frames: process immediately without waiting for
          # in-order delivery. ACK frames (0x01 + 8-byte data_seq, optionally
          # + SACK blocks) carry no data payload — they only advance the send
          # window. Blocking ACKs behind missing upload data packets causes
          # 30-second stalls: the phone re-ACKs duplicates but the re-ACK
          # shares the upload seq space and gets head-of-line blocked behind
          # a gap in the recv_window.
          #
          # Phase B: FRAME_ACK_V2 (0x10) is also an ACK frame and must take
          # the same fast-path. Its length is exactly 11 bytes
          # ([0x10 | ack_seq(8) | window_kb(2)]).
          first_byte = if byte_size(plaintext) > 0, do: :binary.at(plaintext, 0), else: nil

          is_ack_frame =
            (first_byte == @frame_ack and byte_size(plaintext) >= 9) or
              (first_byte == @frame_ack_v2 and byte_size(plaintext) == 11) or
              (first_byte == @frame_nack)

          is_probe_frame = first_byte in [@frame_ping, @frame_pong] and byte_size(plaintext) >= 9

          if is_ack_frame or is_probe_frame do
            # Process ACK/probe control frames immediately — don't buffer them.
            # Mark the seq as received (so it's not accepted again) but
            # don't add to recv_buffer (no data to deliver in order).
            state = %{
              state
              | recv_window: MapSet.put(state.recv_window, seq),
                bytes_in: state.bytes_in + byte_size(packet_data)
            }

            state = advance_recv_window_base(state)

            # Ensure the gap timer is running if there are out-of-order packets waiting!
            state = maybe_schedule_recv_gap_timer(state)

            # Now handle the control frame directly — bypasses in-order delivery
            handle_tunnel_frame(plaintext, state)
          else
            # Normal path: buffer for in-order delivery
            state = %{
              state
              | recv_window: MapSet.put(state.recv_window, seq),
                recv_buffer: Map.put(state.recv_buffer, seq, plaintext),
                bytes_in: state.bytes_in + byte_size(packet_data)
            }

            # Deliver as many contiguous packets as possible
            deliver_recv_window(state)
          end
      end
    else
      Logger.warning("[Session] Payload too short: #{byte_size(encrypted_payload)} bytes")
      {:noreply, state}
    end
  end

  # Advance recv_window_base past any seq slots that are marked as received
  # but have no buffered data (e.g., ACK frames that were fast-tracked).
  # This prevents ACK-only seqs from permanently blocking the recv window.
  defp advance_recv_window_base(state) do
    base = state.recv_window_base

    if MapSet.member?(state.recv_window, base) and not Map.has_key?(state.recv_buffer, base) do
      # This seq was received (ACK fast-path) but has no buffered data —
      # advance past it so in-order delivery isn't blocked.
      state = %{
        state
        | recv_window: MapSet.delete(state.recv_window, base),
          recv_window_base: base + 1
      }

      advance_recv_window_base(state)
    else
      state
    end
  end

  # Deliver buffered packets in sequence order starting from recv_window_base.
  # Each delivered packet is passed to handle_tunnel_frame/2.
  # After delivery, sends a cumulative ACK for the highest contiguous seq.
  defp deliver_recv_window(state) do
    case deliver_recv_window_loop(state, false) do
      {:stop, reason, stop_state} ->
        {:stop, reason, stop_state}

      {:ok, new_state, true} ->
        # Delivered at least one packet — send cumulative ACK
        new_state = send_ack(new_state.recv_window_base - 1, new_state)
        # Base advanced — reset stuck timer
        new_state = %{
          new_state
          | recv_window_base_last_advance: System.monotonic_time(:millisecond)
        }

        new_state = cancel_recv_gap_timer(new_state)
        {:noreply, new_state}

      {:ok, new_state, false} ->
        # No contiguous delivery possible (gap at base), packet is buffered.
        # Schedule gap-skip timer if not already set and there are buffered packets.
        new_state = maybe_schedule_recv_gap_timer(new_state)
        {:noreply, new_state}
    end
  end

  defp maybe_schedule_recv_gap_timer(state) do
    if (map_size(state.recv_buffer) > 0 or MapSet.size(state.recv_window) > 0) and is_nil(state.recv_gap_timer_ref) do
      now = System.monotonic_time(:millisecond)

      state =
        if is_nil(state.recv_window_base_last_advance) do
          %{state | recv_window_base_last_advance: now}
        else
          state
        end

      ref = Process.send_after(self(), :recv_gap_check, 500)
      %{state | recv_gap_timer_ref: ref}
    else
      state
    end
  end

  defp deliver_recv_window_loop(state, delivered_any) do
    base = state.recv_window_base

    if MapSet.member?(state.recv_window, base) do
      plaintext = state.recv_buffer[base]
      # Advance window BEFORE delivering, so handle_tunnel_frame sees updated state
      state = %{
        state
        | recv_window: MapSet.delete(state.recv_window, base),
          recv_buffer: Map.delete(state.recv_buffer, base),
          recv_window_base: base + 1
      }

      if plaintext == nil do
        # This was an ACK frame (fast tracked). Just skip it!
        deliver_recv_window_loop(state, delivered_any)
      else
        case handle_tunnel_frame(plaintext, state) do
          {:noreply, new_state} ->
            deliver_recv_window_loop(new_state, true)

          {:stop, reason, stop_state} ->
            {:stop, reason, stop_state}
        end
      end
    else
      {:ok, state, delivered_any}
    end
  end

  # Parse tunnel frame
  # Multiplexed mode: [FRAME_DATA | stream_id(4 BE) | payload]
  # Legacy mode: [FRAME_DATA | data_seq(8 BE) | payload]
  #
  # IMPORTANT: Use `mux_mode` flag (set on first FRAME_OPEN) instead of
  # checking map_size(streams) > 0. There's a race between FRAME_CLOSE
  defp mux_payload?(<<type, _rest::binary>>) when type in [@frame_open, @frame_close] do
    true
  end

  defp mux_payload?(<<@frame_data, stream_id::big-32, _payload::binary>>) when stream_id > 0 do
    true
  end

  defp mux_payload?(_), do: false

  defp handle_inner_mux_payload(payload, state) do
    state = %{state | mux_mode: true}
    handle_tunnel_frame(payload, state)
  end

  # removing the last stream and the next FRAME_OPEN arriving — during that
  # window, streams is empty but the client is still in mux mode. Without
  # this flag, the FRAME_DATA gets misinterpreted as legacy format.
  defp handle_tunnel_frame(<<@frame_data, rest::binary>>, state) do
    Logger.debug("[Session] handle_tunnel_frame START FRAME_DATA")

    if state.mux_mode do
      # Support BOTH inbound client formats:
      #   1. True mux outer frame:   [stream_id(4) | payload]
      #   2. Legacy outer frame:     [data_seq(8) | inner_mux_payload]
      # iOS relay-side VIP currently uses (2): ztlp_frame_data wraps the inner
      # mux OPEN/DATA/CLOSE payload in the legacy transport envelope. Once
      # mux_mode flips true after FRAME_OPEN, keep accepting that legacy outer
      # framing or later packets get misparsed as stream_id=0.
      <<candidate::big-32, _::binary>> = rest

      if candidate == 0 and byte_size(rest) >= 8 do
        <<data_seq::big-64, payload::binary>> = rest

        Logger.debug(
          "[Session] FRAME_DATA data_seq=#{data_seq} payload_len=#{byte_size(payload)} backend_pid=#{inspect(state.backend_pid)} mux_mode_legacy_outer=true"
        )

        if byte_size(payload) > 0 and mux_payload?(payload) do
          Logger.info(
            "[Session] Detected inner mux payload while in mux mode with legacy outer framing; dispatching as mux frame"
          )

          handle_inner_mux_payload(payload, state)
        else
          Logger.warning(
            "[Session] Legacy-outer FRAME_DATA in mux mode without inner mux payload, dropping #{byte_size(payload)} bytes"
          )

          {:noreply, state}
        end
      else
        # True mux outer frame: [stream_id(4) | payload]
        <<stream_id::big-32, payload::binary>> = rest

        state =
          case Map.get(state.streams, stream_id) do
            %{tls_state: :active, tls_socket: tls_sock} when tls_sock != nil ->
              # TLS-terminated stream: write encrypted data to local TLS bridge socket
              if byte_size(payload) > 0 do
                :gen_tcp.send(tls_sock, payload)
              end

              state

            %{tls_state: :pending_handshake, tls_creds: creds} = stream ->
              # First data on a TLS stream — start the TLS bridge and write the ClientHello
              case TlsTerminator.start_bridge(
                     creds.cert_pem,
                     creds.key_pem,
                     creds.chain_pem,
                     self(),
                     stream_id
                   ) do
                {:ok, client_socket, bridge_pid} ->
                  if byte_size(payload) > 0 do
                    :gen_tcp.send(client_socket, payload)
                  end

                  updated = %{
                    stream
                    | tls_state: :active,
                      tls_socket: client_socket,
                      tls_bridge_pid: bridge_pid
                  }

                  %{state | streams: Map.put(state.streams, stream_id, updated)}

                {:error, reason} ->
                  Logger.warning(
                    "[Session] TLS bridge failed for stream #{stream_id}: #{inspect(reason)}"
                  )

                  state
              end

            %{state: :connecting, buffer: buffer} = stream ->
              # Stream is still connecting — buffer data for flush on connect,
              # but protect gateway memory with a strict per-stream cap.
              if byte_size(payload) > 0 do
                current_bytes = stream[:connect_buffer_bytes] || connecting_buffer_bytes(stream)
                new_bytes = current_bytes + byte_size(payload)

                if new_bytes > @max_connecting_buffer_bytes do
                  Logger.warning(
                    "[Session] Stream #{stream_id} exceeded connecting buffer cap (#{new_bytes} > #{@max_connecting_buffer_bytes}), closing stream"
                  )

                  send_queue = :queue.in({:stream_close, stream_id}, state.send_queue)
                  streams = Map.delete(state.streams, stream_id)
                  state = %{state | send_queue: send_queue, streams: streams}
                  flush_send_queue(state)
                else
                  Logger.debug(
                    "[Session] Stream #{stream_id} buffering #{byte_size(payload)} bytes during connect (total=#{new_bytes})"
                  )

                  updated = %{
                    stream
                    | buffer: [payload | buffer],
                      connect_buffer_bytes: new_bytes
                  }

                  %{state | streams: Map.put(state.streams, stream_id, updated)}
                end
              else
                state
              end

            %{backend_pid: pid} = stream when pid != nil ->
              # Plain stream: forward through streaming HTTP header injector (fail-closed)
              state =
                if byte_size(payload) > 0 do
                  Logger.debug(
                    "[Session] Stream #{stream_id} forwarding #{byte_size(payload)} bytes to backend: #{inspect(String.slice(payload, 0..60))}"
                  )

                  injector =
                    Map.get(stream, :http_injector) ||
                      ZtlpGateway.HttpHeaderInjector.stream_new(state.identity, stream.service)

                  case ZtlpGateway.HttpHeaderInjector.stream_feed(injector, payload) do
                    {:ok, <<>>, next_inj} ->
                      updated = %{stream | first_chunk: false, http_injector: next_inj}
                      %{state | streams: Map.put(state.streams, stream_id, updated)}

                    {:ok, data_to_send, next_inj} ->
                      case Backend.send_data(pid, data_to_send) do
                        :ok ->
                          updated = %{stream | first_chunk: false, http_injector: next_inj}
                          %{state | streams: Map.put(state.streams, stream_id, updated)}

                        {:error, reason} ->
                          Logger.warning(
                            "[Session] Stream #{stream_id} backend send failed: #{inspect(reason)}"
                          )

                          close_mux_stream_with_notify(state, stream_id, pid)
                      end

                    {:reject, resp, _next_inj} ->
                      Logger.warning(
                        "[Session] Stream #{stream_id} HTTP auth rejected; closing backend"
                      )

                      state = enqueue_rejection_response(state, stream_id, resp)
                      close_mux_stream_with_notify(state, stream_id, pid)

                    {:error, reason, _next_inj} ->
                      Logger.warning(
                        "[Session] Stream #{stream_id} HTTP header injection failed closed: #{inspect(reason)}"
                      )

                      close_mux_stream_with_notify(state, stream_id, pid)
                  end
                else
                  state
                end

              state

            _ ->
              Logger.warning(
                "[Session] Data for unknown stream #{stream_id}, dropping #{byte_size(payload)} bytes"
              )

              state
          end

        # ACK is sent by deliver_recv_window after in-order delivery
        {:noreply, state}
      end
    else
      # Legacy single-stream mode: [data_seq(8) | payload]
      <<data_seq::big-64, payload::binary>> = rest

      Logger.debug(
        "[Session] FRAME_DATA data_seq=#{data_seq} payload_len=#{byte_size(payload)} backend_pid=#{inspect(state.backend_pid)}"
      )

      # Relay-side VIP on iOS wraps mux OPEN/DATA/CLOSE frames inside the outer
      # transport FRAME_DATA envelope. When the session starts in legacy mode,
      # detect those inner mux payloads here and dispatch them through the mux
      # handlers instead of forwarding the raw control bytes to the backend.
      if byte_size(payload) > 0 and mux_payload?(payload) do
        Logger.info(
          "[Session] Detected inner mux payload while in legacy mode; dispatching as mux frame"
        )

        handle_inner_mux_payload(payload, state)
      else
        # Reconnect backend if it was closed (e.g. idle timeout from vaultwarden)
        state =
          if is_nil(state.backend_pid) and byte_size(payload) > 0 and not state.draining do
            Logger.debug(
              "[Session] Legacy backend nil, reconnecting to #{inspect(state.backend_addr)} " <>
                "(#{state.backend_protocol})"
            )

            # Reconstruct a minimal backend_map so the dispatcher can re-launch
            # the right kind of connector. `backend_addr` carries {host, port,
            # owner_when_first_launched} — we re-use host+port and pass the
            # current self() so the new backend reports back to us.
            {host, port, _old_owner} = state.backend_addr

            reconnect_map =
              case Map.get(state, :backend_config) do
                %{} = cfg -> Map.merge(cfg, %{host: host, port: port, protocol: state.backend_protocol})
                _ -> %{host: host, port: port, protocol: state.backend_protocol}
              end

            case start_backend_for(reconnect_map, self()) do
              {:ok, pid} ->
                Logger.debug("[Session] Legacy backend reconnected: #{inspect(pid)}")

                %{
                  state
                  | backend_pid: pid,
                    legacy_first_chunk: true,
                    legacy_http_injector:
                      ZtlpGateway.HttpHeaderInjector.stream_new(
                        state.identity,
                        legacy_service_name(state),
                        reconnect_map
                      )
                }

              {:error, reason} ->
                Logger.warning("[Session] Legacy backend reconnect failed: #{inspect(reason)}")
                state
            end
          else
            state
          end

        state =
          if state.backend_pid && byte_size(payload) > 0 do
            Logger.debug(
              "[Session] Forwarding #{byte_size(payload)} bytes to backend: #{inspect(String.slice(payload, 0..60))}"
            )

            injector =
              Map.get(state, :legacy_http_injector) ||
                ZtlpGateway.HttpHeaderInjector.stream_new(
                  state.identity,
                  legacy_service_name(state),
                  Map.get(state, :backend_config)
                )

            case ZtlpGateway.HttpHeaderInjector.stream_feed(injector, payload) do
              {:ok, <<>>, next_inj} ->
                %{state | legacy_first_chunk: false, legacy_http_injector: next_inj}

              {:ok, data_to_send, next_inj} ->
                case legacy_backend_send(state, data_to_send) do
                  :ok ->
                    %{state | legacy_first_chunk: false, legacy_http_injector: next_inj}

                  {:error, reason} ->
                    Logger.warning(
                      "[Session] Legacy backend send failed: #{inspect(reason)}; closing backend"
                    )

                    legacy_backend_close(state)
                    send_queue = :queue.in(:legacy_fin, state.send_queue)

                    %{
                      state
                      | backend_pid: nil,
                        legacy_first_chunk: true,
                        legacy_http_injector: nil,
                        send_queue: send_queue
                    }
                    |> flush_send_queue()
                end

              {:reject, resp, next_inj} ->
                Logger.warning("[Session] Legacy HTTP auth rejected; closing backend")
                legacy_backend_close(state)

                send_queue =
                  state.send_queue
                  |> then(fn q -> if is_binary(resp) and byte_size(resp) > 0, do: :queue.in(resp, q), else: q end)
                  |> then(&:queue.in(:legacy_fin, &1))

                %{
                  state
                  | backend_pid: nil,
                    legacy_first_chunk: false,
                    legacy_http_injector: next_inj,
                    send_queue: send_queue
                }
                |> flush_send_queue()

              {:error, reason, next_inj} ->
                Logger.warning(
                  "[Session] Legacy HTTP header injection failed closed: #{inspect(reason)}"
                )

                legacy_backend_close(state)
                send_queue = :queue.in(:legacy_fin, state.send_queue)

                %{
                  state
                  | backend_pid: nil,
                    legacy_first_chunk: false,
                    legacy_http_injector: next_inj,
                    send_queue: send_queue
                }
                |> flush_send_queue()
            end
          else
            state
          end

        # ACK is sent by deliver_recv_window after in-order delivery
        {:noreply, state}
      end
    end
  end

  # Keepalive: exactly 1-byte 0x01 frame from iOS VPN extension.
  # This matches BEFORE the ACK handler because @frame_ack == 0x01 and a
  # proper ACK frame is 9+ bytes (1 type + 8 data_seq). A single-byte 0x01
  # is a keepalive — just reset the idle timer, never forward to the backend.
  # This prevents the keepalive → backend reconnect → immediate close cycle
  # that occurs when vaultwarden closes idle TCP connections.
  defp handle_tunnel_frame(<<0x01>>, state) do
    Logger.debug("[Session] handle_tunnel_frame START Keepalive(0x01)")
    {:noreply, reset_timeout(state)}
  end

  defp handle_tunnel_frame(<<@frame_ping, nonce::big-64>>, state) do
    Logger.info("[Session] SESSION_PING nonce=#{nonce}")
    {:noreply, send_probe_pong(nonce, reset_timeout(state))}
  end

  defp handle_tunnel_frame(<<@frame_pong, nonce::big-64>>, state) do
    Logger.info("[Session] SESSION_PONG nonce=#{nonce}")
    {:noreply, reset_timeout(state)}
  end

  # ACK with receiver window but no SACK blocks:
  # [FRAME_ACK | ack_seq(8) | rwnd(2)] = 11 bytes.
  # This clause MUST come before the SACK clause because otherwise rwnd's first
  # byte would be misread as sack_count.
  defp handle_tunnel_frame(<<@frame_ack, acked_data_seq::big-64, rwnd::big-16>>, state) do
    Logger.debug(
      "[Session] handle_tunnel_frame START FRAME_ACK with rwnd=#{rwnd} ack_seq=#{acked_data_seq}"
    )

    Logger.info(
      "[Session] CLIENT_ACK data_seq=#{acked_data_seq} rwnd=#{rwnd} last_acked=#{state.last_acked_data_seq} inflight=#{map_size(state.send_buffer)} recovery=#{state.in_recovery}"
    )

    state = %{state | peer_rwnd: max(1, rwnd)}
    state = log_ack_latency(state, acked_data_seq)
    state = process_cumulative_ack(acked_data_seq, state)

    state = flush_send_queue(state)
    state = maybe_resume_backends(state)

    if state.draining and map_size(state.send_buffer) == 0 and :queue.is_empty(state.send_queue) do
      Logger.info("[Session] All data ACKed during drain, terminating cleanly")
      terminate_session(state, :drain_complete)
    else
      {:noreply, state}
    end
  end

  # FRAME_ACK_V2: byte-unit window. [0x10 | ack_seq(8) | window_kb(2)] = 11 bytes.
  #
  # Convert window_kb → packet-equivalent via div(window_bytes, @max_payload_bytes)
  # so the existing packet-count cwnd math in effective_window keeps working. We
  # keep the raw byte value in `peer_rwnd_bytes` for diagnostics and future
  # byte-native flow control.
  #
  # A client that upgrades to V2 doesn't downgrade — set `peer_uses_v2 = true`
  # (sticky) so future logging and tuning can rely on it.
  defp handle_tunnel_frame(<<@frame_ack_v2, acked_data_seq::big-64, window_kb::big-16>>, state) do
    Logger.debug("[Session] handle_tunnel_frame START FRAME_ACK_V2")
    window_bytes = window_kb * 1024
    # At least one packet of headroom even if the client advertises zero —
    # otherwise effective_window collapses to 0 and the session stalls.
    rwnd_packets = max(1, div(window_bytes, @max_payload_bytes))

    Logger.info(
      "[Session] CLIENT_ACK_V2 data_seq=#{acked_data_seq} window_kb=#{window_kb} (=#{rwnd_packets} packets) last_acked=#{state.last_acked_data_seq} inflight=#{map_size(state.send_buffer)} recovery=#{state.in_recovery}"
    )

    state =
      state
      |> Map.put(:peer_rwnd, rwnd_packets)
      |> Map.put(:peer_rwnd_bytes, window_bytes)
      |> Map.put(:peer_uses_v2, true)

    state = log_ack_latency(state, acked_data_seq)
    state = process_cumulative_ack(acked_data_seq, state)
    state = flush_send_queue(state)
    state = maybe_resume_backends(state)

    if state.draining and map_size(state.send_buffer) == 0 and :queue.is_empty(state.send_queue) do
      Logger.info("[Session] All data ACKed during drain, terminating cleanly")
      terminate_session(state, :drain_complete)
    else
      {:noreply, state}
    end
  end

  defp handle_tunnel_frame(
         <<@frame_ack, acked_data_seq::big-64, sack_count::8, sack_data::binary>>,
         state
       ) do
    Logger.debug("[Session] handle_tunnel_frame START FRAME_ACK with sack_count=#{sack_count}")

    Logger.info(
      "[Session] CLIENT_ACK data_seq=#{acked_data_seq} sack_count=#{sack_count} rwnd=#{state.peer_rwnd} last_acked=#{state.last_acked_data_seq} inflight=#{map_size(state.send_buffer)} recovery=#{state.in_recovery}"
    )

    state = log_ack_latency(state, acked_data_seq)
    # Cumulative ACK with SACK blocks from client
    state = process_cumulative_ack(acked_data_seq, state)

    # Process SACK blocks — mark those data_seqs as selectively acknowledged
    # [SEC-162 fix] Filter SACK blocks to only those describing packets the
    # gateway has actually transmitted (data_seqs present in send_buffer).
    # Client-supplied ranges for sequences never sent are discarded, and the
    # retained list is bounded so session age cannot increase ACK processing
    # cost indefinitely.
    sack_blocks = Sack.parse_sack_blocks(sack_count, sack_data)

    # send_buffer values are {framed, sent_at, retransmit_count, data_seq}
    # Compute the min/max data_seq range for efficient overlap checking
    {min_outstanding, max_outstanding} =
      case Map.values(state.send_buffer) do
        [] -> {0, 0}
        values ->
          data_seqs = Enum.map(values, fn {_f, _ts, _rc, ds} -> ds end)
          {Enum.min(data_seqs), Enum.max(data_seqs)}
      end

    filtered_blocks =
      if min_outstanding == 0 and max_outstanding == 0 do
        # [review #7 fix] Empty send_buffer: reject ALL SACK ranges.
        # The {0, 0} fallback would otherwise admit {0, large_value} through.
        []
      else
        # [review #7 fix] Clip accepted ranges to the transmitted window.
        # Previously an entire range was kept when just one part overlapped
        # outstanding data; {100, 1_000_000} with outstanding 100-110 would
        # suppress retries for newly sent sequences beyond 110.
        Enum.flat_map(sack_blocks, fn {start, stop} ->
          clipped_start = max(start, min_outstanding)
          clipped_stop = min(stop, max_outstanding)

          if clipped_start <= clipped_stop do
            [{clipped_start, clipped_stop}]
          else
            []
          end
        end)
      end

    sacked_set = Sack.add_to_sacked_set(state.sacked_set, filtered_blocks)
    sacked_set = Sack.prune_sacked_set(sacked_set, acked_data_seq)

    # [review #14 fix] Reclaim obsolete SACK ranges BEFORE applying the cap.
    # The retransmit handler removes SACKed packets from send_buffer but leaves
    # their ranges in sacked_set. Those stale ranges can occupy all 64 slots and
    # exclude newer valid SACKs. Remove ranges that no longer cover outstanding
    # packets in send_buffer, then enforce the 64-range bound.
    outstanding_seqs =
      state.send_buffer
      |> Map.values()
      |> Enum.map(fn {_f, _ts, _rc, ds} -> ds end)

    sacked_set =
      if outstanding_seqs == [] do
        []
      else
        min_out = Enum.min(outstanding_seqs)
        max_out = Enum.max(outstanding_seqs)

        Enum.filter(sacked_set, fn {start, stop} ->
          # Keep the range only if it still overlaps [min_out, max_out]
          not (stop < min_out or start > max_out)
        end)
      end

    # Bound the sacked_set to prevent unbounded growth from repeated small frames
    sacked_set = Enum.take(sacked_set, 64)
    state = %{state | sacked_set: sacked_set}

    # ACK freed window space — try to flush more from the queue
    state = flush_send_queue(state)
    # Resume backends if queue drained below low-water mark
    state = maybe_resume_backends(state)

    # If draining with empty queue and empty send_buffer, all data delivered
    if state.draining and map_size(state.send_buffer) == 0 and :queue.is_empty(state.send_queue) do
      Logger.info("[Session] All data ACKed during drain, terminating cleanly")
      terminate_session(state, :drain_complete)
    else
      {:noreply, state}
    end
  end

  # Legacy ACK without SACK blocks (backward compatible)
  defp handle_tunnel_frame(<<@frame_ack, acked_data_seq::big-64>>, state) do
    Logger.debug("[Session] handle_tunnel_frame START bare FRAME_ACK")

    Logger.info(
      "[Session] CLIENT_ACK data_seq=#{acked_data_seq} (no sack) last_acked=#{state.last_acked_data_seq} inflight=#{map_size(state.send_buffer)} recovery=#{state.in_recovery}"
    )

    state = log_ack_latency(state, acked_data_seq)
    state = process_cumulative_ack(acked_data_seq, state)

    state = flush_send_queue(state)
    state = maybe_resume_backends(state)

    if state.draining and map_size(state.send_buffer) == 0 and :queue.is_empty(state.send_queue) do
      Logger.info("[Session] All data ACKed during drain, terminating cleanly")
      terminate_session(state, :drain_complete)
    else
      {:noreply, state}
    end
  end

  defp handle_tunnel_frame(<<@frame_ack, _rest::binary>>, state) do
    # Malformed ACK (too short) — ignore
    {:noreply, state}
  end

  defp handle_tunnel_frame(<<@frame_nack, count::big-16, rest::binary>>, state) do
    # NACK from client: list of missing data_seqs to retransmit immediately
    nacked_data_seqs = parse_nack_seqs(rest, count, [])

    Logger.debug(
      "[Session] NACK received: #{count} missing data_seqs: #{inspect(nacked_data_seqs)}"
    )

    now = System.monotonic_time(:millisecond)

    # Enter recovery mode (no cwnd reduction). On lossy WiFi, NACKs indicate
    # random packet drops, not congestion. Only RTO should reduce cwnd.
    state =
      if not state.in_recovery do
        Logger.info(
          "[Session] NACK loss: entering recovery (cwnd #{Float.round(state.cwnd * 1.0, 1)} kept)"
        )

        recovery_target = max(state.send_data_seq - 1, state.last_acked_data_seq)

        Logger.warning(
          "[CC_ENTER_RECOVERY] reason=nack cwnd_before=#{Float.round(state.cwnd * 1.0, 1)} cwnd_after=#{Float.round(state.cwnd * 1.0, 1)} ssthresh=#{trunc(state.ssthresh)} inflight=#{map_size(state.send_buffer)} last_acked=#{state.last_acked_data_seq} dup_ack=#{state.dup_ack_count}"
        )

        %{
          state
          | in_recovery: true,
            recovery_data_seq: recovery_target,
            recovery_cwnd: state.cwnd
        }
      else
        Logger.debug("[Session] NACK during recovery — skipping")
        state
      end

    # Filter out data_seqs that were already SACK'd — the client has them
    nacked_data_seqs = Enum.reject(nacked_data_seqs, &Sack.seq_in_sacked_range(state.sacked_set, &1))

    state =
      Enum.reduce(nacked_data_seqs, state, fn nacked_ds, acc ->
        # Find the send_buffer entry matching this data_seq
        case Enum.find(acc.send_buffer, fn {_seq, {_pkt, _sent_at, _rc, ds}} ->
               ds == nacked_ds
             end) do
          {seq, {plaintext_frame, _sent_at, retransmit_count, ds}} ->
            if retransmit_count < @max_retransmits do
              # Retransmit with ORIGINAL packet_seq (same nonce = deterministic
              # ciphertext). Using new seqs exhausts the client's recv_window.
              nonce = <<0::32, seq::little-64>>
              {ct, tag} = Crypto.encrypt(acc.r2i_key, nonce, plaintext_frame, <<>>)
              encrypted = ct <> tag

              new_pkt =
                Packet.build_data(acc.session_id, seq,
                  payload: encrypted,
                  payload_len: byte_size(encrypted)
                )

              new_packet = Packet.serialize_data_with_auth(new_pkt, acc.r2i_key)

              Logger.debug(
                "[Session] NACK retransmit data_seq=#{ds} seq=#{seq} attempt=#{retransmit_count + 1}"
              )

              send_udp(acc, new_packet)

              updated_buffer =
                Map.put(acc.send_buffer, seq, {plaintext_frame, now, retransmit_count + 1, ds})

              %{acc | send_buffer: updated_buffer}
            else
              Logger.warning(
                "[Session] NACK retransmit data_seq=#{ds} exceeded max_retransmits, dropping"
              )

              acc =
                if @use_bbr do
                  %{acc | bbr: Bbr.release_bytes(acc.bbr, byte_size(plaintext_frame))}
                else
                  acc
                end

              %{acc | send_buffer: Map.delete(acc.send_buffer, seq)}
            end

          nil ->
            Logger.debug("[Session] NACK for unknown data_seq=#{nacked_ds}, ignoring")
            acc
        end
      end)

    {:noreply, state}
  end

  defp handle_tunnel_frame(<<@frame_nack, _rest::binary>>, state) do
    # Malformed NACK (too short for count) — ignore
    {:noreply, state}
  end

  defp handle_tunnel_frame(<<@frame_reset, _rest::binary>>, state) do
    # Client is starting a new TCP stream — reconnect backend.
    # Clear ALL pending send state: the old backend's response data is
    # irrelevant to the new TCP connection. Without clearing, old response
    # chunks (with stale data_seqs) interleave with new response data,
    # causing out-of-order delivery to the client's VIP proxy.
    Logger.info(
      "[Session] Received RESET frame, reconnecting backend (clearing #{:queue.len(state.send_queue)} queued + #{map_size(state.send_buffer)} in-flight)"
    )

    if state.backend_pid && Process.alive?(state.backend_pid) do
      close_backend_pid(state.backend_pid, state.backend_protocol)
    end

    # Cancel any pending retransmit/pacing timers
    state = cancel_timers(state)

    backends = Config.get(:backends)

    case find_backend(backends, state.service) do
      {:ok, %{name: resolved_name} = backend_map} ->
        case start_backend_for(backend_map, self()) do
          {:ok, new_pid} ->
            # Reset all send state for new stream, including congestion control
            retransmit_ref =
              Process.send_after(self(), :retransmit_check, @retransmit_check_interval_ms)

            {:noreply,
             %{
               state
               | backend_pid: new_pid,
                 backend_name: resolved_name,
                 backend_config: backend_map,
                 backend_protocol: Map.get(backend_map, :protocol, :tcp),
                 send_data_seq: 0,
                 send_queue: :queue.new(),
                 send_buffer: %{},
                 draining: false,
                 cwnd: @initial_cwnd,
                 ssthresh: @initial_ssthresh,
                 last_acked_data_seq: -1,
                 dup_ack_count: 0,
                 fast_retransmit_sent: false,
                 in_recovery: false,
                 recovery_data_seq: 0,
                 recovery_cwnd: 0,
                 retransmit_timer_ref: retransmit_ref,
                 bbr: if(@use_bbr, do: Bbr.new(), else: nil),
                 last_ack_advance_at: System.monotonic_time(:millisecond),
                 legacy_first_chunk: true,
                 legacy_http_injector:
                   ZtlpGateway.HttpHeaderInjector.stream_new(
                     state.identity,
                     resolved_name,
                     backend_map
                   )
             }}

          {:error, _reason} ->
            terminate_session(state, :backend_reconnect_failed)
        end

      :error ->
        terminate_session(state, :no_backend)
    end
  end

  # FRAME_OPEN with service name: [0x06 | stream_id(4) | svc_len(1) | svc_name]
  # The packet router sends per-stream service names for VIP routing.
  defp handle_tunnel_frame(
         <<@frame_open, stream_id::big-32, svc_len::8, svc_name::binary-size(svc_len)>>,
         state
       ) do
    Logger.info("[Session] FRAME_OPEN stream_id=#{stream_id} service=#{svc_name}")
    open_mux_stream(stream_id, {:name, svc_name}, state)
  end

  # FRAME_OPEN without service name: [0x06 | stream_id(4)]
  # Legacy VIP proxy sends bare FRAME_OPEN; use session-level resolved backend name
  # (tagged {:name, name} so 16-byte names are never misread as routing hashes).
  defp handle_tunnel_frame(<<@frame_open, stream_id::big-32>>, state) do
    svc =
      case Map.get(state, :backend_name) do
        name when is_binary(name) -> {:name, name}
        _ -> state.service
      end

    Logger.info("[Session] FRAME_OPEN stream_id=#{stream_id} (session service=#{inspect(svc)})")
    open_mux_stream(stream_id, svc, state)
  end

  # FRAME_CLOSE: client is closing a stream
  defp handle_tunnel_frame(<<@frame_close, stream_id::big-32>>, state) do
    close_reason =
      case Map.get(state.streams, stream_id) do
        %{state: :connecting, connect_timeout_ref: tref} = stream ->
          # Cancel connect timeout; the spawned connect will send a result
          # message that we'll ignore since the stream is already removed.
          if tref, do: Process.cancel_timer(tref)

          "client_close_before_connect service=#{Map.get(stream, :service, "?")} buffered_bytes=#{Map.get(stream, :connect_buffer_bytes, 0)} buffered_chunks=#{length(Map.get(stream, :buffer, []))}"

        %{backend_pid: pid, service: service, state: stream_state} when pid != nil ->
          # Return pooled connection for reuse instead of closing it
          if Process.alive?(pid), do: BackendPool.checkin(pid)
          "client_close_after_connect service=#{service} stream_state=#{stream_state}"

        %{service: service, state: stream_state} ->
          "client_close_stream service=#{service} stream_state=#{stream_state}"

        nil ->
          "client_close_unknown_stream"
      end

    queued_bytes = Map.get(state.stream_queue_bytes || %{}, stream_id, 0)
    queued_chunks = Map.get(state.stream_queue_chunks || %{}, stream_id, 0)

    {send_queue, dropped_chunks, dropped_bytes} =
      drop_queued_stream_items(state.send_queue, stream_id)

    Logger.warning(
      "[Session] FRAME_CLOSE stream_id=#{stream_id} reason=#{close_reason} queue=#{:queue.len(state.send_queue)} stream_queue_chunks=#{queued_chunks} stream_queue_bytes=#{queued_bytes} dropped_chunks=#{dropped_chunks} dropped_bytes=#{dropped_bytes} total_streams=#{map_size(state.streams)}"
    )

    # Audit: stream closed
    AuditCollector.log_event(%{
      event: "stream.closed",
      component: "gateway",
      level: "info",
      details: %{
        session_id: Base.encode16(state.session_id),
        stream_id: stream_id,
        reason: close_reason
      }
    })

    streams = Map.delete(state.streams, stream_id)
    stream_queue_bytes = Map.delete(state.stream_queue_bytes || %{}, stream_id)
    stream_queue_chunks = Map.delete(state.stream_queue_chunks || %{}, stream_id)

    {:noreply,
     %{
       state
       | streams: streams,
         send_queue: send_queue,
         stream_queue_bytes: stream_queue_bytes,
         stream_queue_chunks: stream_queue_chunks
     }}
  end

  # FRAME_REKEY: client's ACK with their key material for key rotation
  defp handle_tunnel_frame(<<@frame_rekey, client_key_material::binary-32>>, state) do
    case Rekey.complete(state, client_key_material) do
      {:ok, rekey_updates} ->
        Logger.info("[Session] Rekey ##{rekey_updates.rekey_count} complete, keys rotated")
        # Schedule next rekey timer
        rekey_timer_ref = Process.send_after(self(), :rekey_timer, state.rekey_interval_ms)

        state =
          state
          |> Map.merge(rekey_updates)
          |> Map.put(:rekey_timer_ref, rekey_timer_ref)

        {:noreply, state}

      :not_pending ->
        # Client-initiated rekey or stale — ignore for now
        Logger.debug("[Session] Received FRAME_REKEY but no rekey pending, ignoring")
        {:noreply, state}
    end
  end

  # Client FIN: the client's TCP side closed (e.g. POST body fully sent).
  # Close the write half of the backend TCP connection so the backend knows
  # no more data is coming and can finalize its response.
  defp handle_tunnel_frame(<<@frame_fin, fin_data_seq::big-64>>, state) do
    Logger.info("[Session] Received client FIN (data_seq=#{fin_data_seq})")

    if state.backend_pid && Process.alive?(state.backend_pid) do
      # Shutdown the write side of the backend socket so the backend sees EOF
      # and sends its response. The read side stays open for the response.
      Backend.shutdown_write(state.backend_pid)
    end

    {:noreply, state}
  end

  defp handle_tunnel_frame(<<type, _rest::binary>> = payload, state) do
    Logger.debug(
      "[Session] handle_tunnel_frame START fallback type=#{type} len=#{byte_size(payload)}"
    )

    Logger.warning("[Session] Unhandled tunnel frame of length #{byte_size(payload)}")
    {:noreply, state}
  end

  # ── Mux stream opener (extracted to avoid splitting handle_tunnel_frame clauses) ──

  defp reject_mux_stream(stream_id, reason, state) do
    Logger.warning("[Session] Rejecting mux stream #{stream_id}: #{reason}")
    send_queue = :queue.in({:stream_close, stream_id}, state.send_queue)
    state = %{state | send_queue: send_queue}
    state = flush_send_queue(state)
    {:noreply, state}
  end

  defp connecting_buffer_bytes(stream) do
    stream.buffer
    |> Enum.reduce(0, fn chunk, acc -> acc + byte_size(chunk) end)
  end

  defp enqueue_stream_chunks(send_queue, stream_id, chunks) do
    Enum.reduce_while(chunks, send_queue, fn chunk, q ->
      if :queue.len(q) >= @queue_high do
        {:halt, q}
      else
        {:cont, :queue.in({:stream, stream_id, chunk}, q)}
      end
    end)
  end

  defp enqueue_stream_chunks_with_accounting(state, stream_id, chunks) do
    before_len = :queue.len(state.send_queue)
    send_queue = enqueue_stream_chunks(state.send_queue, stream_id, chunks)
    after_len = :queue.len(send_queue)
    enqueued_chunks = max(after_len - before_len, 0)

    enqueued_bytes =
      chunks
      |> Enum.take(enqueued_chunks)
      |> Enum.reduce(0, fn chunk, acc -> acc + byte_size(chunk) end)

    if enqueued_chunks < length(chunks) do
      Logger.debug(
        "[Session] Stream #{stream_id} enqueue capped enqueued_chunks=#{enqueued_chunks} requested_chunks=#{length(chunks)} queue=#{after_len} high=#{@queue_high}"
      )
    end

    stream_queue_bytes =
      Map.update(
        state.stream_queue_bytes || %{},
        stream_id,
        enqueued_bytes,
        &(&1 + enqueued_bytes)
      )

    stream_queue_chunks =
      Map.update(
        state.stream_queue_chunks || %{},
        stream_id,
        enqueued_chunks,
        &(&1 + enqueued_chunks)
      )

    %{
      state
      | send_queue: send_queue,
        stream_queue_bytes: stream_queue_bytes,
        stream_queue_chunks: stream_queue_chunks
    }
  end

  defp decrement_stream_queue_accounting(state, stream_id, bytes) do
    stream_queue_bytes =
      Map.update(state.stream_queue_bytes || %{}, stream_id, 0, fn current ->
        max(current - bytes, 0)
      end)

    stream_queue_chunks =
      Map.update(state.stream_queue_chunks || %{}, stream_id, 0, fn current ->
        max(current - 1, 0)
      end)

    %{state | stream_queue_bytes: stream_queue_bytes, stream_queue_chunks: stream_queue_chunks}
  end

  defp drop_queued_stream_items(send_queue, stream_id) do
    {kept, dropped_chunks, dropped_bytes} =
      :queue.to_list(send_queue)
      |> Enum.reduce({[], 0, 0}, fn
        {:stream, ^stream_id, chunk}, {acc, chunks, bytes} ->
          {acc, chunks + 1, bytes + byte_size(chunk)}

        {:stream_fin, ^stream_id}, {acc, chunks, bytes} ->
          {acc, chunks + 1, bytes}

        {:stream_close, ^stream_id}, {acc, chunks, bytes} ->
          {acc, chunks + 1, bytes}

        item, {acc, chunks, bytes} ->
          {[item | acc], chunks, bytes}
      end)

    {kept |> Enum.reverse() |> :queue.from_list(), dropped_chunks, dropped_bytes}
  end

  defp open_mux_stream(stream_id, service_name, state) do
    # Once we see a FRAME_OPEN, this session is permanently in mux mode.
    # This prevents a race where all streams close temporarily and the next
    # FRAME_DATA gets misinterpreted as legacy format.
    state = %{state | mux_mode: true}
    backends = Config.get(:backends)
    queue_len = :queue.len(state.send_queue)
    total_streams = map_size(state.streams)

    cond do
      Map.has_key?(state.streams, stream_id) ->
        Logger.warning(
          "[Session] Duplicate FRAME_OPEN for existing stream #{stream_id}, ignoring"
        )

        {:noreply, state}

      total_streams >= @max_mux_streams ->
        reject_mux_stream(
          stream_id,
          "max mux streams reached (#{total_streams}/#{@max_mux_streams})",
          state
        )

      false and queue_len >= @queue_high ->
        # Do not reject browser mux streams just because an earlier response is
        # backpressured. Admitting the stream and pausing backend reads avoids
        # client-side close/retry churn; queue depth is controlled at enqueue time.
        reject_mux_stream(
          stream_id,
          "send_queue already overloaded (queue=#{queue_len}, high=#{@queue_high})",
          state
        )

      true ->
        # Resolve the backend, then authorize this stream's target service
        # against the session identity. The handshake already authorized the
        # session-level `state.service` (see handle_handshake_msg3), but a mux
        # FRAME_OPEN carries a client-controlled `service_name` — without a
        # per-stream check, a client authorized for service A could open a
        # tunnel to ANY configured backend (lateral-movement authz bypass,
        # CWE-639). [SAST: mux-per-stream-authz]
        case find_backend(backends, service_name) do
          {:ok, %{name: resolved_service, host: host, port: port} = backend_map} ->
            if PolicyEngine.authorize?(state.identity, resolved_service) do
              # Check if we should do TLS termination for this stream.
              # When a cert is provisioned for this service, gateway terminates
              # TLS and forwards plain HTTP to the backend.
              tls_creds =
                case CertProvisioner.lookup(resolved_service) do
                  {:ok, creds} -> creds
                  :error -> nil
                end

              # Async backend connection: spawn a process to connect without
              # blocking the session GenServer. Data arriving for this stream
              # during connection is buffered and flushed on success.
              # Uses the BackendPool for connection reuse across mux streams.
              session_pid = self()
              connect_ref = make_ref()

              spawn(fn ->
                result = BackendPool.checkout(host, port, session_pid, stream_id)
                send(session_pid, {:backend_connect_result, stream_id, connect_ref, result})
              end)

              # 10-second connect timeout prevents hanging streams
              timeout_ref =
                Process.send_after(self(), {:connect_timeout, stream_id, connect_ref}, 10_000)

              stream_state = %{
                state: :connecting,
                backend_pid: nil,
                buffer: [],
                connect_buffer_bytes: 0,
                connect_ref: connect_ref,
                connect_timeout_ref: timeout_ref,
                tls_state: if(tls_creds, do: :pending_handshake, else: nil),
                tls_creds: tls_creds,
                tls_socket: nil,
                tls_bridge_pid: nil,
                service: resolved_service,
                first_chunk: true,
                http_injector:
                  ZtlpGateway.HttpHeaderInjector.stream_new(
                    state.identity,
                    resolved_service,
                    backend_map
                  )
              }

              streams = Map.put(state.streams, stream_id, stream_state)

              Logger.info(
                "[Session] Stream #{stream_id} connecting async (service=#{resolved_service}), total_streams=#{map_size(streams)}, queue=#{queue_len}"
              )

              {:noreply, %{state | streams: streams}}
            else
              # Per-stream policy denied: reject the stream and surface an
              # audit event so the attempt is observable.
              Logger.info(
                "[Session] Per-stream policy denied: identity not authorized for service=#{resolved_service} (stream #{stream_id})"
              )

              Stats.policy_denied()

              AuditLog.policy_denied(
                state.identity,
                state.client_addr,
                resolved_service,
                :not_authorized
              )

              reject_mux_stream(stream_id, "policy denied for service #{resolved_service}", state)
            end

          :error ->
            Logger.warning("[Session] No backend for service #{inspect(service_name)}")
            {:noreply, state}
        end
    end
  end

  defp finish_plain_mux_stream(stream_id, state) do
    send_queue = :queue.in({:stream_fin, stream_id}, state.send_queue)
    streams = Map.delete(state.streams, stream_id)
    %{state | send_queue: send_queue, streams: streams} |> flush_send_queue()
  end

  # Close backend immediately (fail-closed) while retaining the TLS stream
  # mapping so any encrypted response/rejection bytes flushed by TlsTerminator
  # over the loopback socket arrive via {:tcp, sock, data} and are enqueued
  # before {:tcp_closed, sock} triggers {:tls_closed, stream_id}.
  defp drain_and_close_tls_stream(stream_id, stream, resp, state) do
    if pid = Map.get(stream, :backend_pid), do: if(Process.alive?(pid), do: Backend.close(pid))
    bridge_pid = Map.get(stream, :tls_bridge_pid)
    sock = Map.get(stream, :tls_socket)

    if is_pid(bridge_pid) and Process.alive?(bridge_pid) and sock != nil do
      if is_binary(resp) and byte_size(resp) > 0 do
        send(bridge_pid, {:backend_response, resp})
      end

      send(bridge_pid, :close)
      drain_ref = make_ref()
      timer_ref = Process.send_after(self(), {:tls_drain_timeout, stream_id, drain_ref}, 5_000)

      draining_stream =
        stream
        |> Map.put(:state, :draining)
        |> Map.put(:backend_pid, nil)
        |> Map.put(:buffer, [])
        |> Map.put(:connect_buffer_bytes, 0)
        |> Map.put(:connect_ref, nil)
        |> Map.put(:connect_timeout_ref, nil)
        |> Map.put(:tls_draining, true)
        |> Map.put(:tls_drain_ref, drain_ref)
        |> Map.put(:tls_drain_timer, timer_ref)

      %{state | streams: Map.put(state.streams, stream_id, draining_stream)}
    else
      close_tls_mux_stream_fail_closed(stream_id, stream, state)
    end
  end

  defp handle_tls_decrypted_stream(_stream_id, %{tls_draining: true}, _data, state) do
    {:noreply, state}
  end

  defp handle_tls_decrypted_stream(stream_id, %{backend_pid: pid} = stream, data, state)
       when pid != nil do
    injector =
      Map.get(stream, :http_injector) ||
        ZtlpGateway.HttpHeaderInjector.stream_new(
          state.identity,
          Map.get(stream, :service),
          Map.get(stream, :backend_config)
        )

    case ZtlpGateway.HttpHeaderInjector.stream_feed(injector, data) do
      {:ok, out, next_inj} ->
        updated_stream = Map.put(stream, :http_injector, next_inj)
        streams = Map.put(state.streams, stream_id, updated_stream)

        send_res =
          if byte_size(out) > 0, do: Backend.send_data(pid, out), else: :ok

        case send_res do
          :ok ->
            {:noreply, %{state | streams: streams}}

          {:error, reason} ->
            Logger.warning(
              "[Session] TLS stream #{stream_id} backend send failed: #{inspect(reason)}; closing stream"
            )

            {:noreply, close_tls_mux_stream_fail_closed(stream_id, updated_stream, state)}
        end

      {:reject, resp, next_inj} ->
        Logger.warning("[Session] TLS stream #{stream_id} HTTP auth rejected; draining TLS rejection")
        updated_stream = Map.put(stream, :http_injector, next_inj)
        {:noreply, drain_and_close_tls_stream(stream_id, updated_stream, resp, state)}

      {:error, reason, next_inj} ->
        Logger.warning(
          "[Session] TLS stream #{stream_id} HTTP header injection failed closed: #{inspect(reason)}"
        )

        updated_stream = Map.put(stream, :http_injector, next_inj)
        {:noreply, close_tls_mux_stream_fail_closed(stream_id, updated_stream, state)}
    end
  end

  defp handle_tls_decrypted_stream(stream_id, %{state: :connecting} = stream, data, state) do
    # Buffer decrypted client request bytes while backend checkout is still in
    # flight; flush_stream_buffer/3 will feed them through HttpHeaderInjector
    # once the backend connects.
    buffered_bytes = (stream[:connect_buffer_bytes] || connecting_buffer_bytes(stream)) + byte_size(data)

    if buffered_bytes > @max_connecting_buffer_bytes do
      Logger.warning(
        "[Session] TLS stream #{stream_id} connecting buffer exceeded (#{buffered_bytes} > #{@max_connecting_buffer_bytes}); closing fail-closed"
      )

      {:noreply, close_tls_mux_stream_fail_closed(stream_id, stream, state)}
    else
      updated_stream = %{
        stream
        | buffer: [data | Map.get(stream, :buffer, [])],
          connect_buffer_bytes: buffered_bytes
      }

      {:noreply, %{state | streams: Map.put(state.streams, stream_id, updated_stream)}}
    end
  end

  defp handle_tls_decrypted_stream(stream_id, _stream, _data, state) do
    Logger.warning("[Session] TLS decrypted data for stream #{stream_id} without active backend")
    {:noreply, state}
  end

  defp enqueue_rejection_response(state, stream_id, resp)
       when is_binary(resp) and byte_size(resp) > 0 do
    chunks = chunk_data(resp, @max_payload_bytes - 13)
    # Give small terminal HTTP 401/403 responses a bounded margin above
    # @queue_high so a full regular data queue never drops the status before
    # :stream_close, while still bounding memory under send-window stalls.
    terminal_cap = @queue_high + 16

    send_queue =
      Enum.reduce_while(chunks, state.send_queue, fn chunk, q ->
        if :queue.len(q) >= terminal_cap do
          {:halt, q}
        else
          {:cont, :queue.in({:stream, stream_id, chunk}, q)}
        end
      end)

    %{state | send_queue: send_queue}
  end

  defp enqueue_rejection_response(state, _stream_id, _resp), do: state

  defp legacy_backend_send(%{backend_protocol: :udp, backend_pid: pid}, data) do
    UdpBackend.send_data(pid, data)
  end

  defp legacy_backend_send(%{backend_pid: pid}, data) do
    Backend.send_data(pid, data)
  end

  defp legacy_backend_close(%{backend_protocol: :udp, backend_pid: pid}) when is_pid(pid) do
    if Process.alive?(pid), do: UdpBackend.close(pid)
  end

  defp legacy_backend_close(%{backend_pid: pid}) when is_pid(pid) do
    if Process.alive?(pid), do: Backend.close(pid)
  end

  defp legacy_backend_close(_), do: :ok

  defp complete_backend_connect_ok(stream_id, %{connect_timeout_ref: tref} = stream, pid, state) do
    if tref, do: Process.cancel_timer(tref)
    Process.link(pid)

    buffered_chunks = length(stream.buffer)
    buffered_bytes = stream[:connect_buffer_bytes] || connecting_buffer_bytes(stream)

    Logger.info(
      "[Session] Stream #{stream_id} connected, buffered_chunks=#{buffered_chunks} buffered_bytes=#{buffered_bytes}"
    )

    if state.backends_paused do
      Backend.pause_read(pid)
    end

    case flush_stream_buffer(stream, pid, state) do
      {:ok, injector} ->
        updated = %{
          stream
          | state: :connected,
            backend_pid: pid,
            buffer: [],
            connect_buffer_bytes: 0,
            connect_timeout_ref: nil,
            first_chunk: false,
            http_injector: injector
        }

        streams = Map.put(state.streams, stream_id, updated)

        if updated.tls_creds do
          Logger.info(
            "[Session] Stream #{stream_id} opened with TLS termination (service=#{updated.service}), total_streams=#{map_size(streams)}"
          )
        else
          Logger.info(
            "[Session] Stream #{stream_id} opened (service=#{updated.service}), total_streams=#{map_size(streams)}"
          )
        end

        AuditCollector.log_event(%{
          event: "stream.opened",
          component: "gateway",
          level: "info",
          service: updated.service,
          details: %{
            session_id: Base.encode16(state.session_id),
            stream_id: stream_id,
            total_streams: map_size(streams)
          }
        })

        {:noreply, %{state | streams: streams}}

      {:reject, resp} ->
        Logger.warning(
          "[Session] Stream #{stream_id} HTTP auth rejected during buffer flush; closing backend"
        )

        if Map.get(stream, :tls_state) == :active and Map.get(stream, :tls_bridge_pid) != nil do
          stream_with_pid = Map.put(stream, :backend_pid, pid)
          {:noreply, drain_and_close_tls_stream(stream_id, stream_with_pid, resp, state)}
        else
          state = enqueue_rejection_response(state, stream_id, resp)
          {:noreply, close_mux_stream_with_notify(state, stream_id, pid)}
        end

      {:error, reason} ->
        Logger.warning(
          "[Session] Stream #{stream_id} failed during buffer flush: #{inspect(reason)}"
        )

        if Map.get(stream, :tls_state) == :active do
          stream_with_pid = Map.put(stream, :backend_pid, pid)
          {:noreply, close_tls_mux_stream_fail_closed(stream_id, stream_with_pid, state)}
        else
          {:noreply, close_mux_stream_with_notify(state, stream_id, pid)}
        end
    end
  end

  defp close_connecting_stream_fail_closed(stream_id, stream, state) do
    if Map.get(stream, :tls_state) == :active or Map.get(stream, :tls_bridge_pid) != nil do
      close_tls_mux_stream_fail_closed(stream_id, stream, state)
    else
      close_mux_stream_with_notify(state, stream_id, Map.get(stream, :backend_pid))
    end
  end

  defp close_tls_mux_stream_fail_closed(stream_id, stream, state) do
    if pid = Map.get(stream, :backend_pid), do: if(Process.alive?(pid), do: Backend.close(pid))
    if bridge = Map.get(stream, :tls_bridge_pid), do: if(Process.alive?(bridge), do: send(bridge, :close))
    if sock = Map.get(stream, :tls_socket), do: :gen_tcp.close(sock)
    send_queue = :queue.in({:stream_close, stream_id}, state.send_queue)
    streams = Map.delete(state.streams, stream_id)
    %{state | send_queue: send_queue, streams: streams} |> flush_send_queue()
  end

  # Send an ACK frame back to the client with SACK blocks (returns updated state)
  defp send_ack(packet_seq, state) do
    seq = state.send_seq + 1
    nonce = <<0::32, seq::little-64>>

    # Build SACK blocks from the receive window (out-of-order packets above base)
    sack_blocks = Sack.build_sack_blocks(state.recv_window, state.recv_window_base)
    sack_payload = Sack.encode_sack_ack(packet_seq, sack_blocks)

    # ACK frame: [FRAME_ACK(1) | cumulative_ack(8 BE) | sack_count(1) | sack_blocks...]
    ack_frame = <<@frame_ack, sack_payload::binary>>
    {ct, tag} = Crypto.encrypt(state.r2i_key, nonce, ack_frame, <<>>)
    encrypted = ct <> tag

    pkt =
      Packet.build_data(state.session_id, seq,
        payload: encrypted,
        payload_len: byte_size(encrypted)
      )

    packet = Packet.serialize_data_with_auth(pkt, state.r2i_key)

    send_udp(state, packet)
    %{state | send_seq: seq}
  end

  defp send_probe_pong(nonce, state) do
    encrypt_and_send_probe(<<@frame_pong, nonce::big-64>>, state)
  end

  # ---------------------------------------------------------------------------
  # Encrypt and send response to client
  # ---------------------------------------------------------------------------

  # Backpressure: resume backend reads when queue is below low-water mark.
  # When the queue was above @queue_high, backends were paused (active: :once
  # not re-armed). Once queue drops below @queue_low, re-arm all backends.
  defp maybe_resume_backends(state) do
    queue_len = :queue.len(state.send_queue)

    cond do
      queue_len >= @queue_high and not state.backends_paused ->
        # Queue is full — pause all backends AND TLS bridge sockets
        Logger.info("[Session DIAG] Backpressure ON: pausing backend reads (queue=#{queue_len})")

        for {_stream_id, stream_info} <- state.streams do
          if pid = stream_info[:backend_pid], do: Backend.pause_read(pid)
          # Also pause TLS bridge client sockets to stop encrypted data delivery
          if socket = stream_info[:tls_socket] do
            :inet.setopts(socket, active: false)
          end
        end

        if state.backend_pid, do: Backend.pause_read(state.backend_pid)
        %{state | backends_paused: true}

      queue_len <= @queue_low and state.backends_paused ->
        # Queue drained — resume all stream backends AND TLS bridge sockets
        Logger.debug("[Session] Backpressure OFF: resuming backend reads (queue=#{queue_len})")

        for {_stream_id, stream_info} <- state.streams do
          if pid = stream_info[:backend_pid], do: Backend.resume_read(pid)
          # Resume TLS bridge client sockets
          if socket = stream_info[:tls_socket] do
            :inet.setopts(socket, active: true)
          end
        end

        if state.backend_pid, do: Backend.resume_read(state.backend_pid)
        %{state | backends_paused: false}

      true ->
        # Between high and low, or already in correct state — no change (hysteresis)
        state
    end
  end

  # Pause a TLS bridge client socket when queue exceeds high-water mark.
  # This prevents the TLS bridge from delivering encrypted data when the
  # send queue is already overloaded — without this, pausing the backend
  # TCP socket alone is insufficient because the TLS bridge has its own
  # internal buffer that keeps draining into our send_queue.
  defp maybe_pause_tls_socket(state, socket) do
    queue_len = :queue.len(state.send_queue)

    if queue_len >= @queue_high do
      :inet.setopts(socket, active: false)
    end

    state
  end

  # Flush the send queue: send packets as long as the send window allows.
  # Paces sends by scheduling a timer for the next packet if the queue
  # is non-empty but the window is full.
  defp flush_send_queue(state) do
    if not state.mux_mode do
      # Limit to 32 packets per scheduled pacing tick for legacy
      flush_send_queue(state, cc_burst_size(state))
    else
      flush_send_queue(state, cc_burst_size(state))
    end
  end

  defp flush_send_queue(state, 0) do
    # Burst limit reached — schedule next tick if more to send
    if not :queue.is_empty(state.send_queue) do
      schedule_pacing_timer(state)
    else
      state
    end
  end

  defp flush_send_queue(state, remaining_burst) do
    inflight = map_size(state.send_buffer)

    # Sliding window: bounded by the MIN of cwnd (sender congestion control)
    # and peer_rwnd (receiver advertised window). Classic TCP-style.
    # Floor at 16 to avoid early-session collapse before first ACK.
    peer_rwnd = Map.get(state, :peer_rwnd, @default_peer_rwnd)
    effective_window = max(min(trunc(state.cwnd), peer_rwnd), 16)

    window_full = inflight >= effective_window

    # DIAG: log periodically (every ~50 packets) or when window goes full
    if not :queue.is_empty(state.send_queue) or inflight > 0 do
      if window_full or rem(inflight, 50) == 0 do
        Logger.info(
          "[Session DIAG] flush_send_queue_loop: queue=#{:queue.len(state.send_queue)} inflight=#{inflight} cwnd=#{state.cwnd} rwnd=#{peer_rwnd} effective_window=#{effective_window} window_full=#{window_full} backends_paused=#{state.backends_paused}"
        )
      end
    end

    cond do
      :queue.is_empty(state.send_queue) ->
        # Nothing to send. If draining with empty buffer, we're done.
        if state.draining and inflight == 0 do
          Logger.info("[Session] Send queue and buffer both empty during drain, sending FIN")
          send_fin(state)
        else
          state
        end

      window_full ->
        # Window full — schedule pacing timer to retry
        schedule_pacing_timer(state)

      true ->
        # Send one item from the queue
        {{:value, item}, remaining} = :queue.out(state.send_queue)
        state = %{state | send_queue: remaining}

        result =
          case item do
            {:stream, stream_id, plaintext} ->
              # Multiplexed data: [FRAME_DATA | stream_id(4 BE) | data_seq(8 BE) | payload]
              # Wait, if not mux_mode, and stream_id == 0, we bypass this enqueue.
              # Oh, legacy legacy_outer_mux is a thing.
              state = decrement_stream_queue_accounting(state, stream_id, byte_size(plaintext))
              encrypt_and_send_stream(stream_id, plaintext, state)

            {:stream_fin, stream_id} ->
              # Stream FIN: send as a data frame with a sentinel payload so it
              # participates in the reliable data_seq stream (retransmitted if
              # lost). The payload is <<@frame_fin>> which the client detects
              # after mux dispatch.
              encrypt_and_send_stream(stream_id, <<@frame_fin>>, state)

            {:stream_close, stream_id} ->
              # Stream close: same approach — wrapped in data frame for reliability
              encrypt_and_send_stream(stream_id, <<@frame_close>>, state)

            :legacy_fin ->
              # Legacy FIN: sent after backend closes and all data is flushed.
              # Include data_seq so client waits for all preceding data before closing.
              # send_data_seq is already the NEXT seq (one past last sent), which is
              # exactly what the client expects as the FIN boundary.
              fin_seq = state.send_data_seq

              Logger.info(
                "[Session] Sending legacy FIN to client (data_seq=#{fin_seq}, backend response complete)"
              )

              encrypt_and_send_control(<<@frame_fin, fin_seq::big-64>>, state)

            plaintext when is_binary(plaintext) ->
              # Legacy single-stream data
              encrypt_and_send(plaintext, state)
          end

        case result do
          {:ok, new_state} ->
            # Continue burst — send more packets in this tick
            flush_send_queue(new_state, remaining_burst - 1)

          {:error, _reason} ->
            state
        end
    end
  end

  defp schedule_pacing_timer(%{pacing_timer_ref: nil} = state) do
    interval =
      if not state.mux_mode do
        1
      else
        cc_pacing_interval_ms(state)
      end

    ref = Process.send_after(self(), :pacing_tick, interval)
    %{state | pacing_timer_ref: ref}
  end

  defp schedule_pacing_timer(state), do: state

  defp cancel_recv_gap_timer(state) do
    if state.recv_gap_timer_ref, do: Process.cancel_timer(state.recv_gap_timer_ref)
    %{state | recv_gap_timer_ref: nil}
  end

  # Cancel any pending retransmit, pacing, and rekey timers (used on RESET/cleanup).
  defp cancel_timers(state) do
    if state.retransmit_timer_ref, do: Process.cancel_timer(state.retransmit_timer_ref)
    if state.pacing_timer_ref, do: Process.cancel_timer(state.pacing_timer_ref)
    if state.rekey_timer_ref, do: Process.cancel_timer(state.rekey_timer_ref)
    if state.recv_gap_timer_ref, do: Process.cancel_timer(state.recv_gap_timer_ref)

    %{
      state
      | retransmit_timer_ref: nil,
        pacing_timer_ref: nil,
        rekey_timer_ref: nil,
        recv_gap_timer_ref: nil
    }
  end

  defp encrypt_and_send(plaintext, state) do
    Logger.debug(
      "[Session] encrypt_and_send: q_len=#{:queue.len(state.send_queue)} bytes=#{byte_size(plaintext)}"
    )

    seq = state.send_seq + 1
    data_seq = state.send_data_seq
    nonce = <<0::32, seq::little-64>>

    # Wrap in tunnel frame: [FRAME_DATA(1) | data_seq(8 BE) | payload]
    framed = <<@frame_data, data_seq::big-64, plaintext::binary>>

    {ct, tag} = Crypto.encrypt(state.r2i_key, nonce, framed, <<>>)
    encrypted = ct <> tag

    pkt =
      Packet.build_data(state.session_id, seq,
        payload: encrypted,
        payload_len: byte_size(encrypted)
      )

    packet = Packet.serialize_data_with_auth(pkt, state.r2i_key)

    send_udp(state, packet)
    Stats.bytes_sent(byte_size(packet))

    # Store plaintext frame in send buffer for retransmission.
    # We store the plaintext (not encrypted packet) because retransmits
    # need a NEW packet_seq (nonce) — reusing the same nonce would be
    # a nonce-reuse violation AND the client's anti-replay window would
    # reject duplicate packet_seqs.
    now = System.monotonic_time(:millisecond)
    send_buffer = Map.put(state.send_buffer, seq, {framed, now, 0, data_seq})

    # Schedule retransmit timer if not already scheduled
    retransmit_timer_ref = schedule_retransmit_timer(state.retransmit_timer_ref, state.rto_ms)

    new_state = %{
      state
      | send_seq: seq,
        send_data_seq: data_seq + 1,
        bytes_out: state.bytes_out + byte_size(packet),
        send_buffer: send_buffer,
        retransmit_timer_ref: retransmit_timer_ref,
        rekey_packet_count: state.rekey_packet_count + 1
    }

    # Track inflight in BBR
    new_state =
      if @use_bbr do
        %{new_state | bbr: Bbr.on_send(new_state.bbr, byte_size(framed))}
      else
        new_state
      end

    new_state = maybe_initiate_rekey(new_state)
    {:ok, new_state}
  end

  # Encrypt and send a multiplexed stream data frame.
  # Wire format: [FRAME_DATA | stream_id(4 BE) | data_seq(8 BE) | payload]
  defp encrypt_and_send_stream(stream_id, plaintext, state) do
    Logger.debug(
      "[Session] encrypt_and_send_stream: stream_id=#{stream_id} q_len=#{:queue.len(state.send_queue)} bytes=#{byte_size(plaintext)}"
    )

    seq = state.send_seq + 1
    data_seq = state.send_data_seq
    nonce = <<0::32, seq::little-64>>

    # Ensure backwards compatibility for clients without mux by falling back
    # to legacy if this stream is 0 and we are in a bare session. 
    # Mux framing includes the stream id.
    framed =
      if not state.mux_mode and map_size(state.streams) == 1 do
        <<@frame_data, data_seq::big-64, plaintext::binary>>
      else
        <<@frame_data, stream_id::big-32, data_seq::big-64, plaintext::binary>>
      end

    {ct, tag} = Crypto.encrypt(state.r2i_key, nonce, framed, <<>>)
    encrypted = ct <> tag

    pkt =
      Packet.build_data(state.session_id, seq,
        payload: encrypted,
        payload_len: byte_size(encrypted)
      )

    packet = Packet.serialize_data_with_auth(pkt, state.r2i_key)

    send_udp(state, packet)
    Stats.bytes_sent(byte_size(packet))

    now = System.monotonic_time(:millisecond)
    send_buffer = Map.put(state.send_buffer, seq, {framed, now, 0, data_seq})
    retransmit_timer_ref = schedule_retransmit_timer(state.retransmit_timer_ref, state.rto_ms)

    new_state = %{
      state
      | send_seq: seq,
        send_data_seq: data_seq + 1,
        bytes_out: state.bytes_out + byte_size(packet),
        send_buffer: send_buffer,
        retransmit_timer_ref: retransmit_timer_ref,
        rekey_packet_count: state.rekey_packet_count + 1
    }

    # Track inflight in BBR
    new_state =
      if @use_bbr do
        %{new_state | bbr: Bbr.on_send(new_state.bbr, byte_size(framed))}
      else
        new_state
      end

    new_state = maybe_initiate_rekey(new_state)
    {:ok, new_state}
  end

  # Encrypt and send a control frame (FIN/CLOSE per stream — no retransmit needed).
  defp encrypt_and_send_control(control_frame, state) do
    # Control frames are small and fire-and-forget today.
    seq = state.send_seq + 1
    nonce = <<0::32, seq::little-64>>

    {ct, tag} = Crypto.encrypt(state.r2i_key, nonce, control_frame, <<>>)
    encrypted = ct <> tag

    pkt =
      Packet.build_data(state.session_id, seq,
        payload: encrypted,
        payload_len: byte_size(encrypted)
      )

    packet = Packet.serialize_data_with_auth(pkt, state.r2i_key)

    send_udp(state, packet)
    Stats.bytes_sent(byte_size(packet))

    {:ok, %{state | send_seq: seq, bytes_out: state.bytes_out + byte_size(packet)}}
  end

  defp encrypt_and_send_probe(probe_frame, state) do
    seq = state.send_seq + 1
    nonce = <<0::32, seq::little-64>>

    {ct, tag} = Crypto.encrypt(state.r2i_key, nonce, probe_frame, <<>>)
    encrypted = ct <> tag

    pkt =
      Packet.build_data(state.session_id, seq,
        payload: encrypted,
        payload_len: byte_size(encrypted)
      )

    packet = Packet.serialize_data_with_auth(pkt, state.r2i_key)

    send_udp(state, packet)
    Stats.bytes_sent(byte_size(packet))

    %{state | send_seq: seq, bytes_out: state.bytes_out + byte_size(packet)}
  end

  # ---------------------------------------------------------------------------
  # Helpers
  # ---------------------------------------------------------------------------

  # Check if a rekey should be initiated based on packet count threshold.
  # Called after each data packet send.
  defp maybe_initiate_rekey(state) do
    case Rekey.should_rekey?(state) do
      :initiate -> do_initiate_rekey(state)
      {:skip, _reason} -> state
    end
  end

  # Initiate a rekey: generate key material, send FRAME_REKEY, update state.
  defp do_initiate_rekey(state) do
    key_material = :crypto.strong_rand_bytes(32)

    # Send FRAME_REKEY with key_material (encrypted with current r2i_key)
    frame = <<@frame_rekey, key_material::binary>>
    seq = state.send_seq + 1
    nonce = <<0::32, seq::little-64>>
    {ct, tag} = Crypto.encrypt(state.r2i_key, nonce, frame, <<>>)
    encrypted = ct <> tag

    pkt =
      Packet.build_data(state.session_id, seq,
        payload: encrypted,
        payload_len: byte_size(encrypted)
      )

    packet = Packet.serialize_data_with_auth(pkt, state.r2i_key)
    send_udp(state, packet)

    # Compute pending key and update state
    rekey_updates = Rekey.initiate(state, key_material)

    Logger.info(
      "[Session] Rekey initiated (packet_count=#{state.rekey_packet_count}), waiting for client ACK"
    )

    state
    |> Map.put(:send_seq, seq)
    |> Map.merge(rekey_updates)
  end

  defp send_udp(%{udp_socket: socket, client_addr: {ip, port}}, data) do
    :gen_udp.send(socket, ip, port, data)
  end

  # Find which stream owns a given TLS client socket
  defp find_stream_by_tls_socket(streams, socket) do
    Enum.find(streams, fn {_id, s} ->
      Map.get(s, :tls_socket) == socket
    end)
  end

  # Flush buffered data accumulated during :connecting state to the backend.
  # Buffer is a list with most recent data prepended (O(1) append), so we
  # reverse to restore original order before sending.
  defp flush_stream_buffer(stream, pid, state) do
    # Feed buffered chunks in chronological order through the streaming
    # HTTP header injector (fail-closed).
    chunks = Enum.reverse(stream.buffer)

    init_inj =
      Map.get(stream, :http_injector) ||
        ZtlpGateway.HttpHeaderInjector.stream_new(
          state.identity,
          stream.service,
          Map.get(stream, :backend_config)
        )

    Enum.reduce_while(chunks, {:ok, init_inj}, fn chunk, {:ok, inj} ->
      case ZtlpGateway.HttpHeaderInjector.stream_feed(inj, chunk) do
        {:ok, <<>>, next_inj} ->
          {:cont, {:ok, next_inj}}

        {:ok, out, next_inj} ->
          case Backend.send_data(pid, out) do
            :ok -> {:cont, {:ok, next_inj}}
            {:error, reason} -> {:halt, {:error, {:backend_send_failed, reason}}}
          end

        {:reject, resp, _next_inj} ->
          {:halt, {:reject, resp}}

        {:error, reason, _next_inj} ->
          {:halt, {:error, reason}}
      end
    end)
  end

  defp close_mux_stream_with_notify(state, stream_id, pid) do
    if pid && Process.alive?(pid), do: Backend.close(pid)
    send_queue = :queue.in({:stream_close, stream_id}, state.send_queue)
    streams = Map.delete(state.streams, stream_id)
    state = %{state | send_queue: send_queue, streams: streams}
    flush_send_queue(state)
  end

  @doc """
  Start the right backend connector for the given backend map.

  Looks at the `:protocol` field on the backend map (as produced by
  `ZtlpGateway.Config.get(:backends)` / `find_backend/2`) and dispatches:

    * `:tcp` (or missing — backward-compat default) → `ZtlpGateway.Backend`
    * `:udp` → `ZtlpGateway.UdpBackend`
    * anything else → `{:error, :unsupported_protocol}` (fail fast — never
      silently route over a protocol the operator did not configure)

  Returns whatever the underlying `start_link/1` returned (`{:ok, pid}` or
  `{:error, reason}`).

  ## Why public

  Exposed (rather than `defp`) so we can pin protocol-selection behaviour
  with a focused unit test (`session_backend_dispatch_test.exs`) without
  having to drive a full Noise handshake through a Listener fixture.
  """
  @spec start_backend_for(map(), pid()) :: {:ok, pid()} | {:error, term()}
  def start_backend_for(%{host: host, port: port} = backend_map, owner) when is_pid(owner) do
    case Map.get(backend_map, :protocol, :tcp) do
      :tcp -> Backend.start_link({host, port, owner})
      :udp -> UdpBackend.start_link({host, port, owner})
      _other -> {:error, :unsupported_protocol}
    end
  end

  @doc """
  Close a backend pid in a protocol-aware way.

  Mirrors `start_backend_for/2`: TCP backends are closed via
  `ZtlpGateway.Backend.close/1`, UDP backends via
  `ZtlpGateway.UdpBackend.close/1`. The two `close/1` functions are
  both fire-and-forget `GenServer.cast`s, so calling the wrong one on a
  pid would be a silent no-op rather than a crash — but we still want
  to be precise so the right monitored-DOWN cleanup runs.
  """
  @spec close_backend_pid(pid(), :tcp | :udp) :: :ok
  def close_backend_pid(pid, :udp) when is_pid(pid), do: UdpBackend.close(pid)
  def close_backend_pid(pid, _protocol) when is_pid(pid), do: Backend.close(pid)

  # Option C: `service` is the 16-byte routing hash extracted from the HELLO
  # packet's `dst_svc_hash` field. We resolve it by comparing against
  # `Packet.service_hash(b.name)` for each configured backend. The all-zero
  # sentinel (client sent no service) or any unmatched hash falls through to
  # the backend named "default" — preserving the historic single-service
  # convenience behaviour.
  defp legacy_service_name(state) do
    Map.get(state, :backend_name) || state.service
  end

  defp find_backend(backends, {:name, service}) when is_binary(service) do
    case Enum.find(backends, fn b -> b.name == service end) do
      nil ->
        case Enum.find(backends, fn b -> b.name == "default" end) do
          nil -> :error
          backend -> {:ok, backend}
        end

      backend ->
        {:ok, backend}
    end
  end

  defp find_backend(backends, <<service_hash::binary-size(16)>>) do
    case Enum.find(backends, fn b -> Packet.service_hash(b.name) == service_hash end) do
      nil ->
        # Fall back to "default" backend if the hash isn't recognized
        case Enum.find(backends, fn b -> b.name == "default" end) do
          nil -> :error
          backend -> {:ok, backend}
        end

      backend ->
        {:ok, backend}
    end
  end

  # Legacy fallback for any caller that still passes a string. The runtime
  # value flowing through Listener -> Session.opts -> state.service is the
  # 16-byte hash binary, so this clause is hit only by tests that still
  # construct sessions with `service: "name"`.
  defp find_backend(backends, service) when is_binary(service) do
    case Enum.find(backends, fn b -> b.name == service end) do
      nil ->
        case Enum.find(backends, fn b -> b.name == "default" end) do
          nil -> :error
          backend -> {:ok, backend}
        end

      backend ->
        {:ok, backend}
    end
  end

  defp schedule_timeout(ms) do
    Process.send_after(self(), :session_timeout, ms)
  end

  defp reset_timeout(state) do
    if state.timer_ref, do: Process.cancel_timer(state.timer_ref)
    %{state | timer_ref: schedule_timeout(state.timeout_ms)}
  end

  # Buffer a non-handshake packet received during a pre-auth phase,
  # subject to @max_pending_packets. [CWE-770 cjm-gxet] Once at the
  # cap, further packets are dropped (with a warning) instead of
  # appending, so an unauthenticated flood cannot grow this list
  # without bound. reset_timeout/1 has ALREADY been applied to state
  # by the caller before phase dispatch — left unchanged here since
  # session idle-timeout semantics are a separate, more invasive
  # change and the cap alone closes the unbounded-growth vector.
  defp buffer_pending_packet(packet_data, from_addr, state, phase_label) do
    if length(state.pending_packets) >= @max_pending_packets do
      Logger.warning(
        "[Session] Dropping #{byte_size(packet_data)} byte packet during #{phase_label} phase — " <>
          "pending_packets at cap (#{@max_pending_packets})"
      )

      state
    else
      Logger.debug(
        "[Session] Buffering #{byte_size(packet_data)} byte packet during #{phase_label} phase"
      )

      %{state | pending_packets: [{packet_data, from_addr} | state.pending_packets]}
    end
  end

  defp process_pending_packets([], state), do: state

  defp process_pending_packets([{packet_data, from_addr} | rest], state) do
    Logger.debug("[Session] Processing buffered #{byte_size(packet_data)} byte packet")

    case handle_data_packet(packet_data, from_addr, state) do
      {:noreply, new_state} ->
        process_pending_packets(rest, new_state)

      {:stop, _reason, new_state} ->
        # Session terminating, stop processing
        new_state
    end
  end

  defp terminate_session(state, reason) do
    # Close all multiplexed stream backends (including :connecting streams with nil backend_pid)
    Enum.each(state.streams, fn {_sid, stream} ->
      pid = Map.get(stream, :backend_pid)
      if pid && Process.alive?(pid), do: Backend.close(pid)
      # Cancel any pending connect timeout
      tref = Map.get(stream, :connect_timeout_ref)
      if tref, do: Process.cancel_timer(tref)
    end)

    # Send FIN to client if we have transport keys and not already draining
    # (draining already sent FIN on entry)
    state =
      if state.r2i_key && !state.draining do
        send_fin(state)
      else
        state
      end

    duration = System.monotonic_time(:millisecond) - state.started_at

    AuditLog.session_terminated(
      state.session_id,
      reason,
      duration,
      state.bytes_in,
      state.bytes_out
    )

    # Audit: session terminated (with reason)
    AuditCollector.log_event(%{
      event: "session.terminated",
      component: "gateway",
      level: "info",
      details: %{
        session_id: Base.encode16(state.session_id),
        reason: to_string(reason),
        duration_ms: duration,
        bytes_in: state.bytes_in,
        bytes_out: state.bytes_out
      }
    })

    {:stop, :normal, state}
  end

  # ---------------------------------------------------------------------------
  # Cumulative ACK processing (shared between SACK and legacy ACK handlers)
  # ---------------------------------------------------------------------------

  defp process_cumulative_ack(acked_data_seq, state) do
    Logger.debug(
      "[Session] process_cumulative_ack: ack_seq=#{acked_data_seq} l_ack=#{state.last_acked_data_seq}"
    )

    now = System.monotonic_time(:millisecond)

    {acked_entries, remaining} =
      if acked_data_seq <= state.last_acked_data_seq do
        {[], state.send_buffer}
      else
        Enum.split_with(state.send_buffer, fn {_seq, {_pkt, _sent_at, _rc, ds}} ->
          is_integer(ds) and ds <= acked_data_seq
        end)
      end

    newly_acked = length(acked_entries)

    if newly_acked > 0 do
      Logger.info(
        "[Session DIAG] process_cumulative_ack: ack_seq=#{acked_data_seq} l_ack=#{state.last_acked_data_seq} acked=#{newly_acked} rem_list_len=#{length(remaining)}"
      )
    end

    # Update RTT from acked entries (only non-retransmitted, per Karn's algorithm)
    state =
      Enum.reduce(acked_entries, state, fn {_seq, {_pkt, sent_at, retransmit_count, _ds}}, acc ->
        if retransmit_count == 0 do
          update_rtt(acc, now - sent_at)
        else
          acc
        end
      end)

    send_buffer = Map.new(remaining)

    # Congestion control: Always use TCP-style slow start + AIMD for cwnd.
    # BBR is used for bandwidth estimation / pacing rate only.
    state =
      if newly_acked > 0 and acked_data_seq > state.last_acked_data_seq do
        # Update BBR bandwidth estimation (if enabled)
        state =
          if @use_bbr do
            acked_bytes =
              Enum.reduce(acked_entries, 0, fn {_seq, {pkt, _sent_at, _rc, _ds}}, acc ->
                acc + byte_size(pkt)
              end)

            rtt_ms = state.srtt_ms || @initial_rto_ms
            # Pass monotonic time to on_ack (previously passing nil or failing to pass it)
            bbr = Bbr.on_ack(state.bbr, acked_bytes, rtt_ms, now)
            %{state | bbr: bbr}
          else
            state
          end

        # TCP-style cwnd growth: slow start (exponential) then congestion avoidance (linear)
        cwnd = state.cwnd
        ssthresh = state.ssthresh
        max_cw = max(cc_max_cwnd(state) * 1.0, 20480.0)

        new_cwnd =
          if cwnd < ssthresh do
            # Slow start: grow by newly_acked (doubles per RTT)
            min(cwnd + newly_acked, max_cw)
          else
            # Congestion avoidance: grow by ~1 packet per RTT
            min(cwnd + newly_acked / cwnd, max_cw)
          end

        # Legacy speed hack: do not throttle down the CWND artificially
        new_cwnd = max(new_cwnd, cwnd)

        %{state | cwnd: new_cwnd, last_acked_data_seq: acked_data_seq, last_ack_advance_at: now}
      else
        state
      end

    # Exit recovery mode when ACK advances past recovery_data_seq.
    # Restore cwnd to recovery_cwnd (the value at entry), stripping any
    # dup-ACK inflation that accumulated during recovery.
    state =
      if state.in_recovery and newly_acked > 0 and acked_data_seq >= state.recovery_data_seq do
        restored_cwnd = min(max(state.recovery_cwnd, @min_cwnd * 1.0), cc_max_cwnd(state) * 1.0)

        Logger.info(
          "[Session] Exiting recovery (acked=#{acked_data_seq} >= recovery=#{state.recovery_data_seq}), cwnd #{Float.round(state.cwnd * 1.0, 1)} → #{Float.round(restored_cwnd, 1)}"
        )

        %{state | in_recovery: false, recovery_data_seq: 0, recovery_cwnd: 0, cwnd: restored_cwnd}
      else
        state
      end

    # Duplicate ACK detection + fast retransmit (TCP NewReno-style).
    # In recovery mode, dup ACKs don't trigger fast retransmit or cwnd reduction
    # because they're caused by our own retransmits. Each dup ACK in recovery
    # inflates cwnd by 1 to allow new data (TCP NewReno "inflation").
    {dup_count, send_buffer, fast_retransmit_sent, state} =
      if newly_acked == 0 and acked_data_seq == state.last_acked_data_seq and
           map_size(send_buffer) > 0 do
        new_count = state.dup_ack_count + 1

        if state.in_recovery do
          # In recovery: inflate cwnd by 1 per dup ACK (NewReno) to allow
          # new data to flow. Cap at ssthresh + inflight to prevent runaway
          # inflation (hundreds of dup ACKs would balloon cwnd to 400+,
          # causing a massive burst on recovery exit).
          #
          # Plateau detection: if 20+ dup ACKs without ANY new data being
          # acked, the path is overwhelmed. Halve cwnd and ssthresh to drain.
          # This catches the case where cwnd is too large for the path —
          # receiver has a hole it can't fill because we're flooding it.
          inflight = map_size(send_buffer)
          max_recovery_cwnd = min(state.ssthresh + inflight, cc_max_cwnd(state)) * 1.0
          new_cwnd = min(state.cwnd + 1.0, max_recovery_cwnd)
          state = %{state | cwnd: new_cwnd}

          {new_count, send_buffer, state.fast_retransmit_sent, state}
        else
          # Not in recovery: normal fast retransmit at 3 dup ACKs
          {send_buffer, state} =
            if new_count == 3 and not state.fast_retransmit_sent do
              now_ms = System.monotonic_time(:millisecond)
              # Sort by data_seq (not packet_seq) so we retransmit the packets the
              # client actually needs. The old code sorted by Map.keys() (packet_seq),
              # which would retransmit already-ACK'd data_seqs, causing a 30s stall.
              oldest_seqs =
                send_buffer
                |> Enum.sort_by(fn {_seq, {_pkt, _ts, _rc, ds}} ->
                  if is_integer(ds), do: ds, else: 0
                end)
                |> Enum.take(4)
                |> Enum.map(fn {seq, _} -> seq end)

              {retransmit_count, updated_buffer, state} =
                Enum.reduce(oldest_seqs, {0, send_buffer, state}, fn original_seq, {count, buf, acc_state} ->
                  case Map.get(buf, original_seq) do
                    {packet, _sent_at, _rc, _ds} ->
                      new_seq = acc_state.send_seq + 1
                      acc_state = %{acc_state | send_seq: new_seq}
                      
                      nonce = <<0::32, new_seq::little-64>>
                      {ct, tag} = Crypto.encrypt(acc_state.r2i_key, nonce, packet, <<>>)
                      encrypted = ct <> tag

                      new_pkt =
                        Packet.build_data(acc_state.session_id, new_seq,
                          payload: encrypted,
                          payload_len: byte_size(encrypted)
                        )

                      new_packet = Packet.serialize_data_with_auth(new_pkt, acc_state.r2i_key)
                      send_udp(acc_state, new_packet)
                      
                      case Map.get(buf, original_seq) do
                        {packet, _sent_at, rc, ds} ->
                           updated_buf = buf |> Map.delete(original_seq) |> Map.put(new_seq, {packet, now_ms, rc, ds})
                           {count + 1, updated_buf, acc_state}
                        _ -> 
                           # Fallback if somehow it vanishes in transit
                           {count + 1, buf, acc_state}
                      end
                      
                    _ ->
                      {count, buf, acc_state}
                  end
                end)

              # Enter recovery WITHOUT reducing cwnd. On lossy WiFi, fast retransmits
              # are almost always random drops, not congestion. Reducing cwnd on every
              # 3-dup-ACK event pins throughput to min_ssthresh. Only RTO (true timeout)
              # should reduce cwnd — that's the real congestion signal.
              highest_ds =
                updated_buffer
                |> Enum.map(fn {_seq, {_pkt, _ts, _rc, ds}} ->
                  if is_integer(ds), do: ds, else: 0
                end)
                |> Enum.max(fn -> 0 end)

              Logger.info(
                "[Session] Fast retransmit: #{retransmit_count} packets (dup_ack=#{new_count}, data_seq=#{acked_data_seq}, buffer=#{map_size(updated_buffer)}), entering recovery (cwnd #{Float.round(state.cwnd * 1.0, 1)} kept)"
              )

              Logger.warning(
                "[CC_ENTER_RECOVERY] reason=dup_ack cwnd_before=#{Float.round(state.cwnd * 1.0, 1)} cwnd_after=#{Float.round(state.cwnd * 1.0, 1)} ssthresh=#{trunc(state.ssthresh)} inflight=#{map_size(updated_buffer)} last_acked=#{state.last_acked_data_seq} dup_ack=#{new_count}"
              )

              state = %{
                state
                | in_recovery: true,
                  recovery_data_seq: highest_ds,
                  recovery_cwnd: state.cwnd
              }

              {updated_buffer, state}
            else
              {send_buffer, state}
            end

          {new_count, send_buffer, new_count >= 3, state}
        end
      else
        # New data acked — reset dup counter and allow next fast retransmit
        {0, send_buffer, false, state}
      end

    Logger.debug(
      "[Session] ACK data_seq=#{acked_data_seq}, acked=#{newly_acked}, cwnd=#{Float.round(state.cwnd * 1.0, 1)}, ssthresh=#{trunc(state.ssthresh)}, buffer=#{map_size(send_buffer)}, dup_ack=#{dup_count}#{if state.in_recovery, do: " [RECOVERY]", else: ""}"
    )

    %{
      state
      | send_buffer: send_buffer,
        dup_ack_count: dup_count,
        fast_retransmit_sent: fast_retransmit_sent
    }
  end

  # ---------------------------------------------------------------------------
  # ARQ helpers — send buffer, retransmit, RTT estimation
  # ---------------------------------------------------------------------------

  # Send FIN frame to client with final data_seq
  defp send_fin(state) do
    seq = state.send_seq + 1
    nonce = <<0::32, seq::little-64>>
    fin_frame = <<@frame_fin, state.send_data_seq::big-64>>
    {ct, tag} = Crypto.encrypt(state.r2i_key, nonce, fin_frame, <<>>)
    encrypted = ct <> tag

    pkt =
      Packet.build_data(state.session_id, seq,
        payload: encrypted,
        payload_len: byte_size(encrypted)
      )

    packet = Packet.serialize_data_with_auth(pkt, state.r2i_key)

    send_udp(state, packet)

    # Buffer the FIN plaintext frame for retransmission (not encrypted packet)
    now = System.monotonic_time(:millisecond)
    send_buffer = Map.put(state.send_buffer, seq, {fin_frame, now, 0, :fin})
    retransmit_timer_ref = schedule_retransmit_timer(state.retransmit_timer_ref, state.rto_ms)

    Logger.info("[Session] Sent FIN with final data_seq=#{state.send_data_seq}")

    %{state | send_seq: seq, send_buffer: send_buffer, retransmit_timer_ref: retransmit_timer_ref}
  end

  # Update RTT estimates using TCP-style EWMA (RFC 6298)
  defp update_rtt(state, rtt) when rtt > 0 do
    case state.srtt_ms do
      nil ->
        # First RTT measurement
        srtt = rtt
        rttvar = div(rtt, 2)
        rto = srtt + max(100, 4 * rttvar)
        rto = clamp_rto(state, rto)
        %{state | srtt_ms: srtt, rttvar_ms: rttvar, rto_ms: rto}

      srtt ->
        # Subsequent measurements: EWMA
        rttvar = div(3 * state.rttvar_ms, 4) + div(abs(rtt - srtt), 4)
        new_srtt = div(7 * srtt, 8) + div(rtt, 8)
        rto = new_srtt + max(100, 4 * rttvar)
        rto = clamp_rto(state, rto)
        %{state | srtt_ms: new_srtt, rttvar_ms: rttvar, rto_ms: rto}
    end
  end

  defp update_rtt(state, _rtt), do: state

  defp clamp_rto(state, rto) do
    rto |> max(cc_min_rto_ms(state)) |> min(3000)
  end

  # Parse NACK payload: N x 8-byte big-endian data_seqs
  defp parse_nack_seqs(_rest, 0, acc), do: Enum.reverse(acc)

  defp parse_nack_seqs(<<ds::big-64, rest::binary>>, remaining, acc) when remaining > 0 do
    parse_nack_seqs(rest, remaining - 1, [ds | acc])
  end

  defp parse_nack_seqs(_rest, _remaining, acc), do: Enum.reverse(acc)

  # Schedule retransmit timer if not already scheduled
  defp schedule_retransmit_timer(nil, rto_ms) do
    interval = min(div(rto_ms, 2), @retransmit_check_interval_ms)
    interval = max(interval, 10)
    Process.send_after(self(), :retransmit_check, interval)
  end

  defp schedule_retransmit_timer(existing_ref, _rto_ms), do: existing_ref

  # Per-packet RTO with mild backoff (1.5x per attempt, KCP-style).
  # Pure exponential (2x) is too aggressive for high-loss paths — the later
  # retransmits are spaced too far apart. 1.5x is the KCP default.
  # Capped at @max_rto_ms.
  defp per_packet_rto(state, retransmit_count) do
    base_rto = Map.get(state, :rto_ms, @initial_rto_ms)
    backed_off = (base_rto * :math.pow(1.5, retransmit_count)) |> round()
    backed_off |> max(cc_min_rto_ms(state)) |> min(3000)
  end

  defp effective_rto_retransmit_limit(%{peer_rwnd: peer_rwnd})
       when is_integer(peer_rwnd) and peer_rwnd <= 8 do
    @mobile_rto_retransmit_per_tick
  end

  defp effective_rto_retransmit_limit(_state), do: @max_rto_retransmit_per_tick

  # Split binary data into chunks of at most `max_size` bytes.
  defp chunk_data(data, max_size) when byte_size(data) <= max_size, do: [data]

  defp chunk_data(data, max_size) do
    chunk_data_acc(data, max_size, [])
  end

  defp chunk_data_acc(<<>>, _max_size, acc), do: Enum.reverse(acc)

  defp chunk_data_acc(data, max_size, acc) when byte_size(data) <= max_size do
    Enum.reverse([data | acc])
  end

  defp chunk_data_acc(data, max_size, acc) do
    <<chunk::binary-size(max_size), rest::binary>> = data
    chunk_data_acc(rest, max_size, [chunk | acc])
  end

  # ---------------------------------------------------------------------------
  # Client-type detection: parse CBOR ClientProfile from msg3 payload
  # ---------------------------------------------------------------------------

  @doc false
  defp parse_client_profile(<<>>), do: default_client_profile()

  defp parse_client_profile(payload) when is_binary(payload) do
    case Cbor.decode(payload) do
      {:ok, map} when is_map(map) ->
        %{
          client_class: parse_client_class(Map.get(map, "c")),
          interface_type: parse_interface_type(Map.get(map, "i")),
          radio_tech: parse_radio_tech(Map.get(map, "r")),
          is_constrained: Map.get(map, "l", false) == true,
          software_id: Map.get(map, "s")
        }

      _ ->
        Logger.debug("[Session] Could not decode ClientProfile CBOR, using defaults")
        default_client_profile()
    end
  end

  defp parse_client_profile(_), do: default_client_profile()

  defp default_client_profile do
    %{
      client_class: :unknown,
      interface_type: :unknown,
      radio_tech: nil,
      is_constrained: false,
      software_id: nil
    }
  end

  defp parse_client_class("m"), do: :mobile
  defp parse_client_class("d"), do: :desktop
  defp parse_client_class("v"), do: :server
  defp parse_client_class(_), do: :unknown

  defp parse_interface_type("c"), do: :cellular
  defp parse_interface_type("w"), do: :wifi
  defp parse_interface_type("e"), do: :wired
  defp parse_interface_type(_), do: :unknown

  defp parse_radio_tech("4"), do: :lte
  defp parse_radio_tech("5n"), do: :nr_nsa
  defp parse_radio_tech("5s"), do: :nr_sa
  defp parse_radio_tech("3"), do: :gen3
  defp parse_radio_tech("2"), do: :gen2
  defp parse_radio_tech(_), do: nil

  # ---------------------------------------------------------------------------
  # CC profile selection based on client type
  # ---------------------------------------------------------------------------

  defp select_cc_profile(%{client_class: :mobile, interface_type: :cellular}) do
    %{
      initial_cwnd: 5.0,
      max_cwnd: 16,
      ssthresh: 32,
      pacing_interval_ms: 6,
      burst_size: 2,
      loss_beta: 0.7,
      initial_rto_ms: @mobile_initial_rto_ms,
      min_rto_ms: @mobile_min_rto_ms
    }
  end

  defp select_cc_profile(%{client_class: :mobile, interface_type: :wifi}) do
    mobile_wifi_profile()
  end

  defp select_cc_profile(%{client_class: :mobile, interface_type: :unknown}) do
    %{
      initial_cwnd: 5.0,
      max_cwnd: 16,
      ssthresh: 32,
      pacing_interval_ms: 6,
      burst_size: 2,
      loss_beta: 0.7,
      initial_rto_ms: @mobile_initial_rto_ms,
      min_rto_ms: @mobile_min_rto_ms
    }
  end

  defp select_cc_profile(%{client_class: :mobile}) do
    # mobile + other interface (unknown/wired) — same as wifi
    mobile_wifi_profile()
  end

  defp select_cc_profile(%{client_class: :desktop}) do
    # NOTE (2026-05-17): max_cwnd=256/ssthresh=128 caps desktop throughput at
    # ~256 packets inflight (~300KB). Tried raising to max_cwnd=4096/ssthresh=2048/
    # burst_size=32 (v28) but session went totally silent (0 bytes_out) even
    # though handshake completed. Reverted. NEXT-SESSION: investigate why
    # boosting burst_size=32 broke the data path. Possibly initial burst >
    # peer recv_window causes the client to drop everything.
    %{
      initial_cwnd: 64.0,
      max_cwnd: 4096,
      ssthresh: 2048,
      pacing_interval_ms: 1,
      burst_size: 8,
      loss_beta: 0.7,
      initial_rto_ms: @initial_rto_ms,
      min_rto_ms: @min_rto_ms
    }
  end

  defp select_cc_profile(%{client_class: :server}) do
    %{
      initial_cwnd: 64.0,
      max_cwnd: 512,
      ssthresh: 256,
      pacing_interval_ms: 1,
      burst_size: 16,
      loss_beta: 0.7,
      initial_rto_ms: @initial_rto_ms,
      min_rto_ms: @min_rto_ms
    }
  end

  # unknown / fallback — same as mobile+wifi (no regression from current defaults)
  defp select_cc_profile(_) do
    mobile_wifi_profile()
  end

  defp mobile_wifi_profile do
    %{
      initial_cwnd: 10.0,
      max_cwnd: 32,
      ssthresh: 64,
      pacing_interval_ms: 4,
      burst_size: 3,
      loss_beta: 0.7,
      initial_rto_ms: @initial_rto_ms,
      min_rto_ms: @min_rto_ms
    }
  end

  # CC profile accessors — fall back to module attributes when cc_profile is nil
  # (during handshake, before profile is set).
  defp cc_max_cwnd(%{cc_profile: %{max_cwnd: v}}), do: v
  defp cc_max_cwnd(_state), do: 20480

  defp cc_burst_size(%{cc_profile: %{burst_size: v}}), do: v
  defp cc_burst_size(_state), do: 256

  defp cc_pacing_interval_ms(%{cc_profile: %{pacing_interval_ms: v}}), do: v
  defp cc_pacing_interval_ms(_state), do: 1

  defp cc_loss_beta(%{cc_profile: %{loss_beta: v}}), do: v
  defp cc_loss_beta(_state), do: @loss_beta

  defp cc_min_rto_ms(%{cc_profile: %{min_rto_ms: v}}), do: v
  defp cc_min_rto_ms(%{min_rto_ms: v}) when is_integer(v), do: v
  defp cc_min_rto_ms(_state), do: @min_rto_ms

  defp log_ack_latency(state, acked_data_seq) do
    now = System.monotonic_time(:millisecond)

    case Enum.find(state.send_buffer, fn {_seq, {_pkt, _sent_at, _rc, ds}} ->
           ds == acked_data_seq
         end) do
      {seq, {_pkt, sent_at, retransmit_count, _ds}} ->
        latency_ms = max(now - sent_at, 0)

        Logger.info(
          "[Session] ACK_LATENCY data_seq=#{acked_data_seq} pkt_seq=#{seq} latency_ms=#{latency_ms} " <>
            "retransmits=#{retransmit_count} srtt=#{inspect(state.srtt_ms)} rto=#{state.rto_ms}"
        )

        state

      nil ->
        state
    end
  end
end
