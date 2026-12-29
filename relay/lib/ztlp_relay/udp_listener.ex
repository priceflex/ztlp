defmodule ZtlpRelay.UdpListener do
  @moduledoc """
  GenServer wrapping `:gen_udp` in active mode.

  Binds to the configured ZTLP port (default 23095 = 0x5A37) and processes
  incoming UDP packets through the admission pipeline.

  On packet receipt:
  1. Run through the three-layer pipeline
  2. If pass: look up session, forward to other peer via `:gen_udp.send`
  3. If handshake (HELLO/HELLO_ACK): handled for future session creation
  4. If VIP-proxied service: dispatch to VipTcpTerminator for TCP termination

  For relay forwarding: receive from peer A, send to peer B (same socket).

  In mesh mode (ZTLP_RELAY_MESH=true):
  - Packets for unknown sessions are routed via the hash ring
  - If this relay owns the session: handle normally
  - If another relay owns it: forward via InterRelay
  - RELAY_FORWARD messages are unwrapped and processed as inner packets
  """

  use GenServer

  require Logger

  alias ZtlpRelay.{
    Pipeline,
    SessionRegistry,
    Stats,
    Session,
    Config,
    InterRelay,
    MeshManager,
    GatewayForwarder,
    Packet,
    VipTcpTerminator,
    ZonePrecheck,
    HelloPrecheck,
    Transit
  }

  # v0.29.3: how often the GenServer sweeps stale `{:client_map, ...}` entries
  # out of `:ztlp_forwarded_quic_tuples`. Entries older than @client_route_ttl_ms
  # are deleted on each tick. The TTL itself is long enough to cover steady-state
  # tunnels through a periodic-keepalive QUIC config (see proto/src/quic_transport.rs);
  # tunnels with fresh traffic are not touched because `do_install_client_route`
  # refreshes the `inserted_at` whenever a new CLIENT_ROUTE arrives.
  @client_route_sweep_interval_ms 60_000
  @client_route_ttl_ms 300_000

  # ---------------------------------------------------------------------------
  # CLIENT_ROUTE Replay Protection (ADM-143 CodeRabbit Major Security Finding)
  # ---------------------------------------------------------------------------
  #
  # Issue: A captured signed CLIENT_ROUTE (V1 or V2) can be replayed from a
  # different UDP endpoint within the timestamp window. The signed material
  # does NOT bind the sender's IP:port, so an attacker who captures a valid
  # frame can resend it from their own endpoint. The relay accepts it
  # (timestamp still valid) and installs the zone claim for the NEW sender.
  # The attacker can then send HELLO and satisfy require_known_zone without
  # possessing the signing secret.
  #
  # Fix: Track accepted CLIENT_ROUTE HMACs in a replay cache keyed by the
  # HMAC itself (NOT bucketed by timestamp — a bucketed key would make the
  # same captured frame acceptable again once the clock moved into the next
  # bucket, weakening replay detection to "once per bucket"). An accepted
  # HMAC is rejected on every later arrival while its FULL acceptance
  # window is still open.
  #
  # Window: handlers accept `abs(now - timestamp) <= 300`, i.e. a frame's
  # timestamp is accepted from `timestamp - 300` through `timestamp + 300`.
  # Entries are therefore retained until `timestamp + 300` (the packet's
  # entire accepted window), measured against the relay clock the handlers
  # use for acceptance (`System.system_time(:second)`). Greptile PR #225
  # note: expiring entries 300s after RECEIPT instead would let a frame
  # whose client timestamp runs ahead (up to +300s) fall out of the cache
  # while it is still acceptable — the same frame could then install a
  # route and zone claim for another sender.
  #
  # Parallel-connection caveat (Greptile PR #225): the wire format carries
  # no per-request unique field — both `ztlp connect` and the agent sign
  # `0x0B ‖ node_id ‖ svc_len ‖ service ‖ timestamp` — so two LEGITIMATE
  # connections started in the same second (same secret, same service,
  # same NodeID) produce identical HMACs. While the replay cache rejects
  # the second one, the first connection has by then installed the
  # `{:client_map, sender}` route for its own 5-tuple, so the second
  # connection keeps working through the installed route — no timeout.
  # The residual gap (an identical-HMAC frame that arrives BEFORE any route
  # exists — same-second retry before the first route installed, or a
  # captured frame whose route has since been swept) requires client
  # support: a unique signed per-request identifier in the frame + a
  # matching client change (wire-format break, deferred to a future
  # protocol version). Do NOT "fix" that by bucketing or by disabling the
  # cache when the strict pre-check is off — the replay check is
  # unconditional on purpose (a captured frame can also satisfy
  # `require_known_zone` via a planted zone claim).
  #
  # Note: This is a server-side mitigation. A stronger fix would bind the
  # sender IP:port (or a per-request nonce) into the signed material
  # (requires wire format change + client update), deferred to a future
  # protocol version.
  @client_route_replay_table :ztlp_relay_client_route_replays

  # ADM-143 CodeRabbit r34 (Security & Privacy): GATEWAY_REGISTER
  # (0x0A/0x0D/0x0E) replay protection. V1/V2 gateway registration
  # signatures do NOT bind the UDP sender, and the handlers accept
  # repeated registrations within the ±300 s timestamp window. Without
  # a replay cache, a captured valid registration replayed from another
  # endpoint stores THAT endpoint as an authenticated gateway, and the
  # ADM-143 second-peer fallback then supplies its zone to strict
  # admission — an external sender with a captured registration and a
  # known half-open SessionID could join as peer_b without possessing
  # the zone secret. The cache is keyed by the accepted frame's full
  # signed material (type byte included, so a 0x0A frame cannot shadow
  # a 0x0D frame with otherwise identical fields) and retained until
  # the frame's ENTIRE acceptance window has ended (timestamp + 300),
  # mirroring the CLIENT_ROUTE cache above. Legitimate refresh
  # heartbeats are unaffected: each heartbeat carries a fresh
  # timestamp, so each is a new cache key.
  @gateway_replay_table :ztlp_relay_gateway_replays

  # Maximum accepted clock skew between the relay and a client timestamp,
  # in seconds. The V1/V2 handlers accept a frame while
  # `abs(System.system_time(:second) - timestamp) <= @client_route_max_skew_s`;
  # the replay cache keeps an accepted HMAC until
  # `timestamp + @client_route_max_skew_s` so the frame cannot reappear
  # while its window is still open (Greptile PR #225 — expiring on receipt
  # time would let a clock-ahead client's frame become reusable).
  @client_route_max_skew_s 300

  @type state :: %{
          socket: :gen_udp.socket() | nil,
          port: non_neg_integer(),
          mesh_enabled: boolean()
        }

  # Client API

  @doc """
  Start the UDP listener.
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @doc """
  Get the actual port the listener is bound to (useful when port 0 is configured).
  """
  @spec get_port() :: non_neg_integer()
  def get_port do
    GenServer.call(__MODULE__, :get_port)
  end

  @doc """
  Get the underlying socket (for testing).
  """
  @spec get_socket() :: :gen_udp.socket()
  def get_socket do
    GenServer.call(__MODULE__, :get_socket)
  end

  # GenServer callbacks

  @impl true
  def init(_opts) do
    port = Config.listen_port()
    address = Config.listen_address()
    mesh_enabled = Config.mesh_enabled?()

    case :gen_udp.open(port, [:binary, {:active, true}, {:ip, address}]) do
      {:ok, socket} ->
        {:ok, actual_port} = :inet.port(socket)
        Logger.info("ZTLP Relay listening on #{format_addr(address)}:#{actual_port}")

        if mesh_enabled do
          Logger.info("ZTLP Relay mesh mode enabled")
        end

        # v0.29.3: kick off the periodic stale-client-map sweeper. We send the
        # first tick after the full interval (not immediately) so test harnesses
        # that don't care about the sweeper aren't surprised by a sweep fire
        # during setup.
        Process.send_after(self(), :sweep_client_routes, @client_route_sweep_interval_ms)

        {:ok, %{socket: socket, port: actual_port, mesh_enabled: mesh_enabled}}

      {:error, reason} ->
        Logger.error("Failed to open UDP port #{port}: #{inspect(reason)}")
        {:stop, reason}
    end
  end

  @impl true
  def handle_call(:get_port, _from, state) do
    {:reply, state.port, state}
  end

  def handle_call(:get_socket, _from, state) do
    {:reply, state.socket, state}
  end

  @impl true
  def handle_info({:udp, socket, src_ip, src_port, data}, state) do
    sender = {src_ip, src_port}

    # ZTLP control frames addressed TO the relay itself must NEVER be
    # swallowed by the fast peer-table forward below, even when the
    # sender's 5-tuple happens to match the gateway side of an
    # established forwarded session. Without this gate, gateway
    # heartbeats sent from the same `{ip, port}` the gateway used for
    # an earlier HELLO_ACK get blind-forwarded to the client and the
    # gateway silently tombstones out of the relay's registration table
    # after one TTL.
    #
    # We match the EXACT control-type bytes the relay handles
    # (0x0A GATEWAY_REGISTER, 0x0B CLIENT_ROUTE, 0x0E GATEWAY_REGISTER_V2,
    # 0x0F CLIENT_ROUTE_V2, 0x0D GATEWAY_REGISTER_ADDR) rather than any
    # `0x5A 0x37 0x??` prefix.
    # The wider prefix match would have a 1-in-65536 chance of false-
    # positiving on legitimate Noise transport ciphertext whose first
    # two bytes happen to be `5A 37`, which on a busy tunnel translates
    # to real packet loss. Keep this list in sync with the type-byte
    # branches in the L1 classifier below (search for `0x5A, 0x37,`).
    # Any new control type added there MUST also be added here.
    #
    # The QUIC fast-5-tuple bypass branch below already has the same
    # protection (search `is_ztlp_control_frame`); this is the matching
    # protection for the post-handshake Noise-transport forwarder.
    #
    # Regression test: `heartbeat_after_session_test.exs`.
    # Discovered 2026-05-28 during the v0.34.0 end-to-end walkthrough
    # — the bug is latent since v0.29 (commit bf687ec) but only
    # manifests after a client connects and then the gateway tries to
    # send its next heartbeat from the same 5-tuple.
    is_ztlp_control_frame = relay_control_frame?(data)

    # ------------------------------------------------------------------
    # ADM-143 review fix (Greptile #1 / CodeRabbit #4): the fresh-HELLO
    # pre-check MUST run BEFORE every fast-forward path, not only in the
    # slow `handle_admitted_packet` branch. A sender with an accepted
    # `CLIENT_ROUTE` has a `{:client_map, sender}` route installed, and
    # the QUIC fast path / peer-table forward below would otherwise relay
    # its HELLO straight to the gateway (or to a peer) without ever
    # consulting `HelloPrecheck` — a blocked sender or zone could start a
    # handshake and `hello_precheck_rejected_total` would stay at zero.
    #
    # The gate only fires for genuine HELLO wire frames (ZTLP magic +
    # handshake hdr_len + msg_type 0x01) whose SessionID is NOT yet
    # registered. HELLO retransmits on an existing session keep their
    # previous behavior, and every other packet class (data, HELLO_ACK,
    # control frames, Noise-transport bytes) is untouched, so opaque
    # forwarding is fully preserved. Rejections are silent and counted by
    # `HelloPrecheck.check_and_log/2` (the counter the reviewers noted
    # stayed unchanged on the bypass paths).
    # ------------------------------------------------------------------
    if not is_ztlp_control_frame and ZtlpRelay.Packet.hello?(data) and
         fresh_hello_blocked?(sender, data) do
      # Denied by the strict pre-check: silent drop, no session, no
      # forwarding, no reply. Already logged + counted by the gate.
      {:noreply, state}
    else
      # First attempt to route known data flows dynamically
      is_data_forwarded =
        if is_ztlp_control_frame do
          false
        else
          GatewayForwarder.lookup_by_peer(sender)
          |> case do
            {:ok, _session_id, other_peer} ->
              :gen_udp.send(socket, elem(other_peer, 0), elem(other_peer, 1), data)
              ZtlpRelay.Stats.increment(:forwarded)
              true

            :error ->
              false
          end
        end

      # ------------------------------------------------------------------
      # QUIC fast 5-tuple bypass — STRICTLY gated.
      #
      # This path only fires when an explicit `{:client_map, sender}`
      # mapping already exists in `:ztlp_forwarded_quic_tuples`. There is
      # NO fallback "guess the gateway" branch and NO ALPN-byte regex
      # parsing — those approaches were tried and rejected because they
      # mangled legacy Noise-UDP traffic (commit 548fc64 regression).
      #
      # The mapping is installed by a future ZTLP control frame
      # (FRAME_CLIENT_ROUTE) that the client sends BEFORE its first QUIC
      # INITIAL packet. Until that frame is implemented, this block is
      # effectively dormant for client→gateway flow but still handles
      # gateway→client return traffic for any pre-existing mapping.
      #
      # Ordering: this runs BEFORE legacy L1 validation (handle_packet/3),
      # so it MUST be conservative — any false positive here will
      # silently drop legitimate Noise-UDP packets.
      # ------------------------------------------------------------------
      is_quic_forwarded =
        if not is_data_forwarded and
             :ets.info(:ztlp_forwarded_quic_tuples, :name) != :undefined do
          case :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, sender}) do
            [{{:client_map, ^sender}, {{gw_ip, gw_port}, _inserted_at}}] ->
              # Forward client → mapped gateway. We deliberately do NOT inspect
              # the payload here — the whole point of the QUIC bypass is that
              # the relay forwards opaque QUIC bytes without parsing them.
              #
              # EXCEPTION (review comment #12): enabled V3 control frames
              # (0x12 CLIENT_ROUTE_V3 / 0x13 GATEWAY_REGISTER_V3, only when
              # auth mode is :both or :identity) are addressed TO the relay and
              # must reach their handlers — never the opaque forward. Without
              # this gate a mapped sender's V3 frame would be forwarded
              # unverified, skip replay protection, and leave the old gateway
              # mapping intact while refreshing its lifetime. QUIC
              # short-header packets with control-like prefixes stay
              # forwardable because the discriminator is the exact V3 type
              # bytes under an enabled mode.
              #
              # v0.29.3: refresh `inserted_at` on every forwarded packet so the
              # periodic sweeper doesn't evict a long-lived active tunnel. ETS
              # `:set` `:ets.update_element` is atomic and cheap; this is the
              # idiomatic "touch" pattern.
              if enabled_v3_control_frame?(data) do
                false
              else
                now_ms = System.monotonic_time(:millisecond)

                :ets.update_element(
                  :ztlp_forwarded_quic_tuples,
                  {:client_map, sender},
                  {2, {{gw_ip, gw_port}, now_ms}}
                )

                # 2026-10-20: remember which client owns this QUIC connection so
                # the gateway's replies can be routed by connection ID (see
                # quic_cid_route/2) instead of "most recent client".
                learn_quic_cid(data, sender, {gw_ip, gw_port}, now_ms)

                :gen_udp.send(socket, gw_ip, gw_port, data)
                true
              end

            # v0.29.2 compat shim: in-flight entries written under the
            # pre-v0.29.3 schema (`gw_addr` directly, without `inserted_at`)
            # are still honoured for one TTL window after upgrade so we do
            # not break live tunnels on relay restart. New inserts always
            # use the tagged shape; the sweeper will GC the old ones.
            [{{:client_map, ^sender}, {gw_ip, gw_port}}] when is_tuple({gw_ip, gw_port}) ->
              if enabled_v3_control_frame?(data) do
                false
              else
                :gen_udp.send(socket, gw_ip, gw_port, data)
                true
              end

            [] ->
              # No client mapping. Check if `sender` is a registered gateway
              # returning traffic to a known client. We look up the reverse
              # mapping ({:client_map, _} -> sender) to find the client peer.
              #
              # CRITICAL: We must NEVER reverse-forward ZTLP control frames
              # (GATEWAY_REGISTER 0x5A 0x37 0x06, CLIENT_ROUTE 0x5A 0x37 0x0B,
              # etc.) because those packets are addressed TO the relay itself.
              # If we naively forward them based on the gateway's 5-tuple
              # matching some stale `{:client_map, _}` entry, the gateway's
              # registration heartbeat gets stolen and the gateway tombstones
              # out of the relay's state after one TTL. This was a v0.29.0
              # regression — fixed in v0.29.1 by gating the reverse forward
              # on the data NOT starting with a known control-frame magic.
              #
              # The bytes are filtered, not just the gw-class — any future
              # frame type that uses the 0x5A 0x37 prefix is automatically
              # protected.
              is_ztlp_control_frame =
                case data do
                  <<0x5A, 0x37, _type, _rest::binary>> -> true
                  _ -> false
                end

              cond do
                is_ztlp_control_frame ->
                  # Fall through to legacy classifier so handle_gateway_register/
                  # handle_client_route can do their thing.
                  false

                true ->
                  # 2026-10-20: route by QUIC connection ID first. Every reply
                  # from a gateway comes from the same gateway address, so the
                  # "most recent client" rule below can carry only one flow per
                  # gateway; the DCID names the exact client connection.
                  case quic_cid_route(data, sender) do
                    {:ok, {c_ip, c_port}} ->
                      :gen_udp.send(socket, c_ip, c_port, data)
                      true

                    :error ->
                      reverse_forward_most_recent(socket, sender, data)
                  end
              end
          end
        else
          false
        end

      if not is_data_forwarded and not is_quic_forwarded do
        # L1 validation
        #
        # IDENTITY-ONLY MODE (review comments #4/#10): when
        # ZTLP_RELAY_AUTH_MODE=identity, the legacy HMAC control frames
        # (0x0A GATEWAY_REGISTER, 0x0B CLIENT_ROUTE, 0x0D
        # GATEWAY_REGISTER_ADDR, 0x0E GATEWAY_REGISTER_V2, 0x0F
        # CLIENT_ROUTE_V2) are rejected before dispatch. Operators who
        # select identity mode are retiring shared-secret access; without
        # this gate a sender retaining a valid HMAC key could still
        # register a gateway or install a route without an identity
        # signature. In :hmac and :both modes the legacy behaviour is
        # preserved byte-for-byte.
        identity_mode = ZtlpRelay.AuthV3.auth_mode() == :identity

        case data do
          <<0x5A, 0x37, 0x0A, _rest::binary>> = frame when identity_mode ->
            reject_legacy_frame_in_identity_mode(frame, sender)

          <<0x5A, 0x37, 0x0B, _rest::binary>> = frame when identity_mode ->
            reject_legacy_frame_in_identity_mode(frame, sender)

          <<0x5A, 0x37, 0x0D, _rest::binary>> = frame when identity_mode ->
            reject_legacy_frame_in_identity_mode(frame, sender)

          <<0x5A, 0x37, 0x0E, _rest::binary>> = frame when identity_mode ->
            reject_legacy_frame_in_identity_mode(frame, sender)

          <<0x5A, 0x37, 0x0F, _rest::binary>> = frame when identity_mode ->
            reject_legacy_frame_in_identity_mode(frame, sender)

          <<0x5A, 0x37, 0x0A, rest::binary>> ->
            handle_gateway_register(rest, sender)

          <<0x5A, 0x37, 0x0B, rest::binary>> ->
            handle_client_route(rest, sender, state)

          # V2 wire frames (Task #2 Phase 1.5) — carry an explicit zone_id
          # field so per-zone HMAC verification doesn't rely on the V1
          # `gw-<zone>` service-name convention. See
          # `docs/per_zone_hmac_design.md` § "Wire format" for the byte
          # layout. Operators running per-zone secrets should migrate
          # senders to these frames; V1 frames remain accepted indefinitely
          # via the legacy/service-name-derived zone path.
          <<0x5A, 0x37, 0x0E, rest::binary>> ->
            handle_gateway_register_v2(rest, sender)

          <<0x5A, 0x37, 0x0F, rest::binary>> ->
            handle_client_route_v2(rest, sender, state)

          # GATEWAY_REGISTER_ADDR — gateway declares the address the relay
          # should forward to (QUIC gateways can't send from the msquic-owned
          # listening socket). See handle_gateway_register_addr/2.
          <<0x5A, 0x37, 0x0D, rest::binary>> ->
            handle_gateway_register_addr(rest, sender)

          # V3 identity-signed frames (RELAY-AUTH-V3). The handlers check
          # ZtlpRelay.AuthV3.auth_mode() and reject if mode is :hmac (default).
          # In :hmac mode these frames fall through to handle_packet/3 below.
          #
          # V3 uses type bytes 0x12/0x13 (not 0x10/0x11) to avoid collision with
          # V1 packet headers, which put 0x10 immediately after the magic bytes.
          # See review comments #1/#11.
          <<0x5A, 0x37, 0x12, _::binary>> = v3_frame ->
            handle_client_route_v3(v3_frame, sender, state)

          <<0x5A, 0x37, 0x13, _::binary>> = v3_frame ->
            handle_gateway_register_v3(v3_frame, sender)

          _ ->
            handle_packet(data, sender, state)
        end
      end

      {:noreply, state}
    end
  end

  def handle_info(:sweep_client_routes, state) do
    # v0.29.3: drop `{:client_map, _}` entries that haven't been refreshed by a
    # fresh CLIENT_ROUTE within @client_route_ttl_ms. Tunnels with active
    # traffic don't need a refresh — QUIC keepalives (see quic_transport.rs)
    # keep the path warm, and `do_install_client_route` updates `inserted_at`
    # whenever the client reconnects. This sweep only catches genuinely-dead
    # entries from old ephemeral source ports that the OS abandoned.
    swept =
      if :ets.info(:ztlp_forwarded_quic_tuples, :name) != :undefined do
        cutoff = System.monotonic_time(:millisecond) - @client_route_ttl_ms

        :ets.select_delete(
          :ztlp_forwarded_quic_tuples,
          [
            {
              {{:client_map, :"$1"}, {:"$2", :"$3"}},
              [{:<, :"$3", cutoff}],
              [true]
            },
            # ADM-143: zone claims installed at CLIENT_ROUTE admission age
            # out with the same TTL as the client_map route they belong to.
            # The claim is refreshed on every accepted CLIENT_ROUTE for the
            # same sender, so a live client's claim survives the sweep.
            # NOTE: the value pattern must use match variables (:"$2", :"$3"),
            # NOT literal strings ("$2") — a literal only matches a zone
            # literally named "$2", so ordinary claims never expired and
            # accumulated forever.
            {
              {{:client_zone, :"$1"}, {:"$2", :"$3"}},
              [{:<, :"$3", cutoff}],
              [true]
            },
            # 2026-10-20: connection-ID routes ({:cid, gw, cid} -> {client, last_seen})
            {
              {{:cid, :_, :_}, {:_, :"$1"}},
              [{:<, :"$1", cutoff}],
              [true]
            },
            {
              {{:cidp, :_, :_}, {:_, :"$1"}},
              [{:<, :"$1", cutoff}],
              [true]
            }
          ]
        )
      else
        0
      end

    if swept > 0 do
      Logger.info("[UdpListener] swept #{swept} stale client_map entries")
    end

    Process.send_after(self(), :sweep_client_routes, @client_route_sweep_interval_ms)
    {:noreply, state}
  end

  def handle_info(_msg, state) do
    {:noreply, state}
  end

  @impl true
  def terminate(_reason, %{socket: socket}) when socket != nil do
    :gen_udp.close(socket)
    :ok
  end

  def terminate(_reason, _state), do: :ok

  # ---------------------------------------------------------------------------
  # Gateway dynamic registration
  # ---------------------------------------------------------------------------

  # Handle a GATEWAY_REGISTER packet (magic + 0x0A already stripped).
  # Format after magic+type: [16 node_id][16 service_name][4 TTL][8 timestamp][32 HMAC]
  #
  # HMAC verification flows through `ZtlpRelay.HmacSecrets`, which
  # implements the per-zone secret table layered over the legacy
  # single-secret fallback. For V1 frames (this handler), the zone id
  # is derived from the service_name by stripping the `gw-` prefix
  # — operators running per-zone secrets should migrate to V2 frames
  # (type byte `0x0E`) once that wire change lands. Until then a
  # deprecation warning is emitted when a per-zone secret path is hit
  # via V1.
  #
  # See `docs/per_zone_hmac_design.md` for the full design.
  defp handle_gateway_register(
         <<node_id::binary-size(16), service_raw::binary-size(16), ttl::32, timestamp::64,
           hmac::binary-size(32)>>,
         sender
       ) do
    service_name =
      service_raw |> :binary.bin_to_list() |> Enum.take_while(&(&1 != 0)) |> to_string()

    zone_id = derive_zone_from_service(service_name)
    signed_data = <<0x0A, node_id::binary, service_raw::binary, ttl::32, timestamp::64>>

    case ZtlpRelay.HmacSecrets.verify_with_policy(zone_id, signed_data, hmac) do
      {:ok, class} ->
        # ADM-143 CodeRabbit r34: the authenticated flag is derived from
        # the verification class — only :primary/:grace/:legacy yield an
        # authenticated registration. :unverified_dev/:unverified_staging
        # registrations stay usable for ROUTING but are excluded from
        # authenticated zone admission (second-peer HELLO fallback), so
        # an unsigned gw: registration can never supply a zone to
        # require_known_zone.
        authenticated = class in [:primary, :grace, :legacy]

        # ADM-143 CodeRabbit r34 (Security): replay protection. The V1/V2
        # registration signatures do not bind the UDP sender, so a
        # captured valid frame replayed from another endpoint would
        # otherwise store the REPLAY sender as an authenticated gateway
        # and its zone would satisfy the second-peer fallback. Reject
        # repeated accepted frames within their full timestamp window;
        # legitimate refresh heartbeats carry fresh timestamps and are
        # unaffected (see @gateway_replay_table). Unverified
        # dev/staging frames never supply a zone claim, so they skip the
        # replay cache entirely — their behavior is unchanged.
        case class do
          cls when cls in [:primary, :grace, :legacy] ->
            case check_gateway_replay(signed_data, timestamp) do
              {:ok, now} ->
                if abs(now - timestamp) <= 300 do
                  log_v1_deprecation_if_zone_keyed(zone_id, sender)

                  if cls == :legacy do
                    Logger.warning(
                      "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} accepted via " <>\
                        "legacy ZTLP_RELAY_REGISTRATION_SECRET. Migrate to per-zone secret " <>\
                        "ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)}."
                    )
                  end

                  if cls == :grace do
                    Logger.info(
                      "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} verified " <>\
                        "with grace key — sender should upgrade to current primary key."
                    )
                  end

                  guard_timestamp_then_register(
                    sender,
                    node_id,
                    service_name,
                    ttl,
                    timestamp,
                    authenticated
                  )
                else
                  Logger.warning(
                    "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} rejected: timestamp too old " <>\
                      "(delta=#{now - timestamp}s)"
                  )
                end

              {:error, :replay} ->
                Logger.warning(
                  "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} rejected: " <>\
                    "replay detected (HMAC already accepted within timestamp window)"
                )

              {:error, :out_of_window, now} ->
                Logger.warning(
                  "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} rejected: timestamp too old " <>\
                    "(delta=#{now - timestamp}s)"
                )
            end

          :unverified_dev ->
            Logger.debug(
              "[UdpListener] Accepting unverified GATEWAY_REGISTER from #{inspect(sender)} (mode=dev)"
            )

            guard_timestamp_then_register(sender, node_id, service_name, ttl, timestamp, false)

          :unverified_staging ->
            Logger.warning(
              "[UdpListener] [STAGING] Accepting unverified GATEWAY_REGISTER from " <>\
                "#{inspect(sender)} service=#{escape_for_log(service_name)} zone=#{escape_for_log(zone_id)} — " <>\
                "configure ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>\
                "before promoting to prod."
            )

            guard_timestamp_then_register(sender, node_id, service_name, ttl, timestamp, false)
        end

      {:error, :bad_hmac} ->
        # T-10 (2026-12-19): a V1 (0x0A) frame whose HMAC field is the
        # all-zero 32-byte value `<<0::256>>` is the deprecated
        # zero-HMAC dev-mode frame that v0.37–v0.39.3 gateways emit
        # every 10 s alongside their signed V2 frame when `--zone` is
        # set. Relays with per-zone secrets reject every one of those
        # frames at warning level — ~4,680/hr (~112k/day) fleet-wide.
        #
        # The rejection itself is 100% unchanged (fail-closed: the
        # frame is still refused, nothing is registered). Only the LOG
        # LEVEL drops: the all-zero HMAC is a known signature of an
        # un-upgraded gateway, not a spoofing attempt, so it logs at
        # debug. Any NON-zero bad HMAC (potential spoofing /
        # misconfigured secret) keeps its warning-level log.
        if hmac == <<0::256>> do
          Logger.debug(
            "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} rejected: " <>
              "invalid HMAC (zone=#{escape_for_log(zone_id)}) -- deprecated zero-HMAC V1 frame " <>
              "(un-upgraded gateway; sends signed V2 0x0E frames instead)"
          )
        else
          Logger.warning(
            "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} rejected: invalid HMAC " <>
              "(zone=#{escape_for_log(zone_id)})"
          )
        end

      {:error, :no_secret_configured_prod} ->
        Logger.error(
          "[UdpListener] [PROD] GATEWAY_REGISTER from #{inspect(sender)} REJECTED: " <>
            "no secret configured for zone=#{escape_for_log(zone_id)}. " <>
            "Set ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>
            "and restart, or downgrade ZTLP_RELAY_HMAC_MODE to staging/dev."
        )
    end
  end

  # Packet too short or malformed
  defp handle_gateway_register(_data, sender) do
    Logger.warning("[UdpListener] Malformed GATEWAY_REGISTER from #{inspect(sender)}")
  end

  # Derive the per-zone key id from a service_name. V1 frames don't carry
  # an explicit zone field, so we use the service-name convention:
  # `gw-<zone>` → `<zone>`. V2-style `gw:<zone>` is also recognized (used
  # when a client supplies the new collision-safe routing key in a
  # CLIENT_ROUTE frame; see docs/plans/2026-05-24-zone-keyed-gateway-
  # register-IMPL.md). Services that don't match either convention use
  # their full service_name as the zone id, which means each such service
  # gets its own slot in the per-zone secret table.
  defp derive_zone_from_service("gw:" <> rest), do: rest
  defp derive_zone_from_service("gw-" <> rest), do: rest
  defp derive_zone_from_service(other), do: other

  # Only log the V1 deprecation when the verification used a per-zone
  # key (legacy + dev/staging unverified paths don't trigger this).
  defp log_v1_deprecation_if_zone_keyed(zone_id, sender) do
    if ZtlpRelay.HmacSecrets.verifying_secrets(zone_id) != [] do
      Logger.info(
        "[UdpListener] V1 GATEWAY_REGISTER from #{inspect(sender)} verified " <>
          "against per-zone key for zone=#{escape_for_log(zone_id)}. Migrate sender to V2 " <>
          "frame (type 0x0E) once available — see docs/per_zone_hmac_design.md."
      )
    end
  end

  defp guard_timestamp_then_register(sender, node_id, service_name, ttl, timestamp, authenticated) do
    now = System.system_time(:second)

    if abs(now - timestamp) <= 300 do
      do_register_gateway(sender, node_id, service_name, ttl, authenticated)
    else
      Logger.warning(
        "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} rejected: timestamp too old " <>
          "(delta=#{now - timestamp}s)"
      )
    end
  end

  defp do_register_gateway(sender, node_id, service_name, ttl, authenticated) do
    # Ensure GatewayForwarder is running
    case GenServer.whereis(GatewayForwarder) do
      nil ->
        Logger.warning(
          "[UdpListener] GATEWAY_REGISTER from #{inspect(sender)} but GatewayForwarder not running"
        )

      _pid ->
        GatewayForwarder.register_dynamic_gateway(sender, node_id, service_name, ttl, authenticated)
    end
  end

  # ---------------------------------------------------------------------------
  # GATEWAY_REGISTER_ADDR (0x5A 0x37 0x0D)
  # ---------------------------------------------------------------------------
  #
  # Identical to V1 GATEWAY_REGISTER except the gateway DECLARES the address
  # the relay must forward client traffic to, instead of the relay using
  # the datagram's source tuple. Needed by the QUIC gateway: msquic owns the
  # listening UDP socket, so registrations are sent from an ephemeral port
  # (an SO_REUSEPORT side socket steals inbound QUIC datagrams — measured
  # 300/300 stolen in the R1 spike, ztlp-cloud-demo-plan.md Task Q5).
  #
  # Wire format (after magic+type):
  #
  #   [1  addr_len]
  #   [addr_len addr]        ASCII "ip:port" or ":port" (1..=64 bytes)
  #   [16 node_id]
  #   [16 service_padded]
  #   [4  ttl]
  #   [8  timestamp]
  #   [32 hmac]              HMAC-SHA256 over 0x0D || addr_len || addr ||
  #                          node_id || service_padded || ttl || timestamp
  #
  # ":port" = "the source IP you observed me from, but this port". That form
  # cannot redirect traffic to a third party (only the port differs from the
  # sender) and is what NAT'd/containerised gateways should use. The full
  # "ip:port" form is accepted for fixed-address deployments; it is covered
  # by the HMAC, so under prod/staging-with-secret policy only a holder of
  # the zone secret can point the relay anywhere.
  @doc false
  @spec relay_control_frame?(binary()) :: boolean()
  def relay_control_frame?(<<0x5A, 0x37, type, _::binary>>)
      when type in [0x0A, 0x0B, 0x0D, 0x0E, 0x0F],
      do: true

  # V3 identity-signed frames (0x12 CLIENT_ROUTE_V3, 0x13 GATEWAY_REGISTER_V3)
  # are relay control frames whenever V3 acceptance is enabled — mode `both`
  # (migration) or `identity` (V3-only). In the default `hmac` mode they are
  # NOT control frames, so they fall through to the normal packet pipeline
  # exactly as before V3 existed (zero behaviour change for V2-only zones).
  #
  # V3 uses type bytes 0x12/0x13 (not 0x10/0x11) to avoid collision with
  # V1 packet headers. See review comments #1/#11.
  def relay_control_frame?(<<0x5A, 0x37, type, _::binary>>)
       when type in [0x12, 0x13] do
    ZtlpRelay.AuthV3.auth_mode() != :hmac
  end

  def relay_control_frame?(_), do: false

  # Enabled V3 control frames (review comment #12): exact V3 type bytes
  # (0x12/0x13) under an enabled auth mode. Used to keep V3 frames out of
  # the QUIC client-map forwarding bypass so they reach their handlers.
  @spec enabled_v3_control_frame?(binary()) :: boolean()
  def enabled_v3_control_frame?(<<0x5A, 0x37, type, _::binary>>)
      when type in [0x12, 0x13] do
    ZtlpRelay.AuthV3.auth_mode() != :hmac
  end

  def enabled_v3_control_frame?(_), do: false

  defp handle_gateway_register_addr(<<addr_len::8, rest::binary>>, sender)
       when addr_len >= 1 and addr_len <= 64 do
    case rest do
      <<addr::binary-size(addr_len), node_id::binary-size(16), service_raw::binary-size(16),
        ttl::32, timestamp::64, hmac::binary-size(32)>> ->
        service_name =
          service_raw |> :binary.bin_to_list() |> Enum.take_while(&(&1 != 0)) |> to_string()

        zone_id = derive_zone_from_service(service_name)

        signed_data =
          <<0x0D, addr_len::8, addr::binary, node_id::binary, service_raw::binary, ttl::32,
            timestamp::64>>

        with {:ok, gw_addr} <- resolve_declared_addr(addr, sender),
             {:ok, class} <- ZtlpRelay.HmacSecrets.verify_with_policy(zone_id, signed_data, hmac) do
          # ADM-143 CodeRabbit r34: preserve the verification class.
          # verify_with_policy/3 can return {:ok, :unverified_dev} or
          # {:ok, :unverified_staging} when no zone secret is configured
          # and the mode admits unsigned frames — marking BOTH as
          # authenticated (as this call previously did) would let an
          # unsigned gw: registration supply a zone to the second-peer
          # fallback and pass require_known_zone. The authenticated flag
          # is now derived from the class: only :primary/:grace/:legacy
          # are authenticated; unverified registrations stay usable for
          # routing but are excluded from authenticated zone admission.
          authenticated = class in [:primary, :grace, :legacy]

          # ADM-143 CodeRabbit r34 (Security): replay protection for the
          # declared-address variant — same rationale as the V1/V2
          # handlers (see @gateway_replay_table). Unverified frames skip
          # the replay cache (they never supply a zone claim).
          verified? =
            case class do
              cls when cls in [:primary, :grace, :legacy] ->
                case check_gateway_replay(signed_data, timestamp) do
                  {:ok, _now} -> true
                  {:error, :replay} ->
                    Logger.warning(
                      "[UdpListener] GATEWAY_REGISTER_ADDR from #{inspect(sender)} rejected: " <>\
                        "replay detected (HMAC already accepted within timestamp window)"
                    )

                    false

                  {:error, :out_of_window, now} ->
                    Logger.warning(
                      "[UdpListener] GATEWAY_REGISTER_ADDR from #{inspect(sender)} rejected: timestamp too old " <>\
                        "(delta=#{now - timestamp}s)"
                    )

                    false
                end

              _ ->
                true
            end

          if verified? do
            Logger.info(
              "[UdpListener] GATEWAY_REGISTER_ADDR from #{inspect(sender)} declares #{inspect(gw_addr)} " <>\
                "service=#{escape_for_log(service_name)} (#{class})"
            )

            if class in [:unverified_dev, :unverified_staging] do
              Logger.warning(
                "[UdpListener] [STAGING] GATEWAY_REGISTER_ADDR from #{inspect(sender)} zone=#{escape_for_log(zone_id)} " <>\
                  "accepted WITHOUT a verified signature — configure ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>\
                  "before promoting to prod."
              )
            end

            guard_timestamp_then_register(
              gw_addr,
              node_id,
              service_name,
              ttl,
              timestamp,
              authenticated
            )
          else
            :ok
          end
        else
          {:error, :bad_addr} ->
            Logger.warning(
              "[UdpListener] GATEWAY_REGISTER_ADDR from #{inspect(sender)} rejected: bad addr #{inspect(addr)}"
            )

          {:error, reason} ->
            Logger.warning(
              "[UdpListener] GATEWAY_REGISTER_ADDR from #{inspect(sender)} rejected: #{inspect(reason)} " <>
                "(zone=#{escape_for_log(zone_id)})"
            )
        end

      _ ->
        Logger.warning(
          "[UdpListener] Malformed GATEWAY_REGISTER_ADDR from #{inspect(sender)} (body too short)"
        )
    end
  end

  defp handle_gateway_register_addr(_data, sender) do
    Logger.warning(
      "[UdpListener] Malformed GATEWAY_REGISTER_ADDR from #{inspect(sender)} (addr_len out of range)"
    )
  end

  # ":port"  -> {sender_ip, port}
  # "ip:port" -> {ip, port}
  defp resolve_declared_addr(addr, {sender_ip, _sender_port}) do
    case String.split(addr, ":", parts: 2) do
      [ip_str, port_str] ->
        with {port, ""} <- Integer.parse(port_str),
             true <- port >= 1 and port <= 65_535,
             {:ok, ip} <- declared_ip(ip_str, sender_ip) do
          {:ok, {ip, port}}
        else
          _ -> {:error, :bad_addr}
        end

      _ ->
        {:error, :bad_addr}
    end
  end

  defp declared_ip("", sender_ip), do: {:ok, sender_ip}

  # SEC-101 fix: Validate UTF-8 encoding before converting to charlist.
  # String.to_charlist/1 raises UnicodeConversionError on invalid UTF-8,
  # which would crash the shared UDP listener process. We validate first
  # and return a normal error tuple for invalid input.
  defp declared_ip(ip_str, _sender_ip) do
    # Check if the string is valid UTF-8 before attempting conversion
    case valid_utf8?(ip_str) do
      true ->
        case :inet.parse_address(String.to_charlist(ip_str)) do
          {:ok, ip} -> {:ok, ip}
          _ -> {:error, :bad_addr}
        end
      false ->
        {:error, :bad_addr}
    end
  end

  # SEC-101: Check if a binary is valid UTF-8
  defp valid_utf8?(str) when is_binary(str) do
    # String.valid?/1 returns true if the binary is valid UTF-8
    String.valid?(str)
  rescue
    # Catch any unexpected errors from String.valid?/1
    _ -> false
  end

  defp valid_utf8?(_), do: false

  # ---------------------------------------------------------------------------
  # GATEWAY_REGISTER_V2 (FRAME_GATEWAY_REGISTER_V2 / 0x5A 0x37 0x0E)
  # ---------------------------------------------------------------------------
  #
  # Wire format (after `0x5A 0x37 0x0E` magic+type already stripped):
  #
  #   [1  zone_len]
  #   [zone_len  zone_id]              (1..=63 bytes, RFC1035 DNS label)
  #   [16 node_id]
  #   [16 service_padded]              (zero-padded ASCII, matches V1 layout)
  #   [4  ttl]                         (big-endian u32)
  #   [8  timestamp]                   (big-endian unix seconds)
  #   [32 hmac]                        (HMAC-SHA256)
  #
  # Signed material (what HMAC-SHA256 is computed over):
  #
  #   0x0E || zone_len (1B) || zone_id || node_id || service_padded
  #        || ttl (4B) || timestamp (8B)
  #
  # The wire magic (`0x5A 0x37`) is intentionally NOT part of the signed
  # material — it's a framing concern, not a payload concern. The HMAC
  # field itself is also excluded. This mirrors the V1 spec but with the
  # `zone_id` field included explicitly so per-zone secret lookup no
  # longer depends on the `gw-<zone>` service-name convention.
  #
  # See `docs/per_zone_hmac_design.md` § "Wire format" for the canonical
  # spec and rationale.
  defp handle_gateway_register_v2(
         <<zone_len::8, rest::binary>>,
         sender
       )
       when zone_len >= 1 and zone_len <= 63 do
    case rest do
      <<zone_id::binary-size(zone_len), node_id::binary-size(16), service_raw::binary-size(16),
        ttl::32, timestamp::64, hmac::binary-size(32)>> ->
        service_name =
          service_raw
          |> :binary.bin_to_list()
          |> Enum.take_while(&(&1 != 0))
          |> to_string()

        signed_data =
          <<0x0E, zone_len::8, zone_id::binary, node_id::binary, service_raw::binary, ttl::32,
            timestamp::64>>

        verify_gateway_register_v2(
          sender,
          zone_id,
          node_id,
          service_name,
          ttl,
          timestamp,
          signed_data,
          hmac
        )

      _ ->
        Logger.warning(
          "[UdpListener] Malformed GATEWAY_REGISTER_V2 from #{inspect(sender)} " <>
            "(zone_len=#{zone_len}, body too short)"
        )
    end
  end

  defp handle_gateway_register_v2(_data, sender) do
    Logger.warning(
      "[UdpListener] Malformed GATEWAY_REGISTER_V2 from #{inspect(sender)} " <>
        "(zone_len out of range 1..63)"
    )
  end

  defp verify_gateway_register_v2(
         sender,
         zone_id,
         node_id,
         service_name,
         ttl,
         timestamp,
         signed_data,
         hmac
       ) do
    # Routing key for V2 registrations is `gw:<zone_id>`, NOT the legacy
    # 16-byte truncated `service_name` field. This is the whole point of
    # V2: routing by zone prevents cross-tenant slug collisions (e.g.
    # "Tech Rockstars" and "Tech Rockstars Test" both truncating to
    # "gw-tech-rockst" in V1). The gateway continues to emit V1 frames
    # in parallel for back-compat — V1 routes by service_name as before.
    #
    # See docs/plans/2026-05-24-zone-keyed-gateway-register-IMPL.md.
    v2_routing_key = "gw:" <> zone_id

    case ZtlpRelay.HmacSecrets.verify_with_policy(zone_id, signed_data, hmac) do
      {:ok, class} when class in [:primary, :grace, :legacy] ->
        # ADM-143 CodeRabbit r34: only verified classes (:primary/:grace/
        # :legacy) produce an authenticated registration; unverified
        # dev/staging frames (handled below) are registered with
        # authenticated=false and can never supply a zone to the
        # second-peer admission fallback.
        #
        # ADM-143 CodeRabbit r34 (Security): replay protection — see the
        # V1 handler and @gateway_replay_table. A captured V2 registration
        # replayed from another endpoint must not store the replay sender
        # as an authenticated gateway.
        case check_gateway_replay(signed_data, timestamp) do
          {:ok, now} ->
            if abs(now - timestamp) <= 300 do
              cond do
                class == :grace ->
                  Logger.info(
                    "[UdpListener] GATEWAY_REGISTER_V2 from #{inspect(sender)} verified " <>\
                      "with grace key (zone=#{escape_for_log(zone_id)}) — sender should upgrade to current primary key."
                  )

                class == :legacy ->
                  # V2 frames carry an explicit zone_id; falling back to the
                  # legacy single secret is supported during migration but
                  # emits a louder warning than V1 because the operator
                  # clearly intended per-zone auth (or they would still be
                  # sending V1).
                  Logger.warning(
                    "[UdpListener] GATEWAY_REGISTER_V2 from #{inspect(sender)} zone=#{escape_for_log(zone_id)} " <>\
                      "accepted via legacy ZTLP_RELAY_REGISTRATION_SECRET. Configure " <>\
                      "ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>\
                      "and remove the legacy fallback."
                  )

                true ->
                  :ok
              end

              guard_timestamp_then_register(sender, node_id, v2_routing_key, ttl, timestamp, true)
            else
              Logger.warning(
                "[UdpListener] GATEWAY_REGISTER_V2 from #{inspect(sender)} rejected: timestamp too old " <>\
                  "(delta=#{now - timestamp}s)"
              )
            end

          {:error, :replay} ->
            Logger.warning(
              "[UdpListener] GATEWAY_REGISTER_V2 from #{inspect(sender)} rejected: " <>\
                "replay detected (HMAC already accepted within timestamp window, zone=#{escape_for_log(zone_id)})"
            )

          {:error, :out_of_window, now} ->
            Logger.warning(
              "[UdpListener] GATEWAY_REGISTER_V2 from #{inspect(sender)} rejected: timestamp too old " <>\
                "(delta=#{now - timestamp}s)"
            )
        end

      {:ok, :unverified_dev} ->
        Logger.debug(
          "[UdpListener] Accepting unverified GATEWAY_REGISTER_V2 from #{inspect(sender)} " <>\
            "zone=#{escape_for_log(zone_id)} (mode=dev) routing_key=#{escape_for_log(v2_routing_key)}"
        )

        # ADM-143 CodeRabbit r34: authenticated=false — usable for routing,
        # never for authenticated zone admission.
        guard_timestamp_then_register(sender, node_id, v2_routing_key, ttl, timestamp, false)

      {:ok, :unverified_staging} ->
        Logger.warning(
          "[UdpListener] [STAGING] Accepting unverified GATEWAY_REGISTER_V2 from " <>\
            "#{inspect(sender)} service=#{escape_for_log(service_name)} zone=#{escape_for_log(zone_id)} " <>\
            "routing_key=#{escape_for_log(v2_routing_key)} — " <>\
            "configure ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>\
            "before promoting to prod."
        )

        # ADM-143 CodeRabbit r34: authenticated=false — usable for routing,
        # never for authenticated zone admission.
        guard_timestamp_then_register(sender, node_id, v2_routing_key, ttl, timestamp, false)

      {:error, :bad_hmac} ->
        Logger.warning(
          "[UdpListener] GATEWAY_REGISTER_V2 from #{inspect(sender)} rejected: " <>
            "invalid HMAC (zone=#{escape_for_log(zone_id)})"
        )

      {:error, :no_secret_configured_prod} ->
        Logger.error(
          "[UdpListener] [PROD] GATEWAY_REGISTER_V2 from #{inspect(sender)} REJECTED: " <>
            "no secret configured for zone=#{escape_for_log(zone_id)}. " <>
            "Set ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>
            "and restart, or downgrade ZTLP_RELAY_HMAC_MODE to staging/dev."
        )
    end
  end

  # ---------------------------------------------------------------------------
  # CLIENT_ROUTE — α-relay routing setup (FRAME_CLIENT_ROUTE / 0x5A 0x37 0x0B)
  # ---------------------------------------------------------------------------
  #
  # Sent by a QUIC client BEFORE its first QUIC INITIAL packet so the relay
  # can install `{:client_map, sender} -> gateway_addr` in
  # `:ztlp_forwarded_quic_tuples`. Subsequent UDP from the same 5-tuple is
  # then transparently echoed to the registered gateway by the QUIC fast
  # bypass branch in `handle_info/2` above.
  #
  # Wire format (after 0x5A 0x37 0x0B magic+type already stripped):
  #   [16 node_id][1 svc_len][svc_len service][8 timestamp][32 hmac]
  #
  # REL-2 nonce-bearing variant (8 extra bytes between timestamp and hmac):
  #   [16 node_id][1 svc_len][svc_len service][8 timestamp][8 nonce][32 hmac]
  #
  # The HMAC scheme mirrors GATEWAY_REGISTER so the same shared secret in
  # `Config.registration_secret/0` covers both frames. In dev mode (nil
  # secret), the HMAC field is ignored and routing is accepted unverified.

  @doc """
  Parse a CLIENT_ROUTE V1 frame body (magic `0x5A 0x37` and type `0x0B`
  already stripped) into `{:ok, map}` or `:error`.

  Accepts BOTH the legacy shape

      [node_id(16) | svc_len(1) | service(svc_len) | timestamp(8) | hmac(32)]

  and the REL-2 nonce-bearing shape

      [node_id(16) | svc_len(1) | service(svc_len) | timestamp(8) | nonce(8) | hmac(32)]

  Returns `{:ok, %{node_id: binary, service_name: binary, timestamp:
  integer, nonce: binary | nil, hmac: binary}}`. Any other trailing length
  (including a nonce-length field that is neither absent nor exactly 8
  bytes) or an out-of-range `svc_len` (must be 1..63) is rejected with
  `:error`.
  """
  def parse_client_route_v1(
    <<node_id::binary-size(16), svc_len::8, service_name::binary-size(svc_len),
      timestamp::64-signed, hmac::binary-size(32)>>
  )
  when svc_len > 0 and svc_len <= 63 do
    {:ok,
     %{
       node_id: node_id,
       service_name: service_name,
       timestamp: timestamp,
       nonce: nil,
       hmac: hmac
     }}
  end

  def parse_client_route_v1(
    <<node_id::binary-size(16), svc_len::8, service_name::binary-size(svc_len),
      timestamp::64-signed, nonce::binary-size(8), hmac::binary-size(32)>>
  )
  when svc_len > 0 and svc_len <= 63 do
    {:ok,
     %{
       node_id: node_id,
       service_name: service_name,
       timestamp: timestamp,
       nonce: nonce,
       hmac: hmac
     }}
  end

  def parse_client_route_v1(_data), do: :error

  defp handle_client_route(data, sender, state) do
    case parse_client_route_v1(data) do
      {:ok, parsed} ->
        process_client_route(
          sender,
          parsed.node_id,
          parsed.service_name,
          parsed.timestamp,
          parsed.hmac,
          parsed.nonce
        )

      :error ->
        Logger.warning(
          "[UdpListener] CLIENT_ROUTE from #{inspect(sender)} rejected: malformed payload " <>
            "(svc_len out of range 1..63, trailing length not 0 or 8-byte nonce, or body short)"
        )
    end

    _ = state
  end

  defp process_client_route(sender, node_id, service_name, timestamp, hmac, nonce) do
    zone_id = derive_zone_from_service(service_name)

    # REL-2: when the frame carries a per-request nonce, it is part of the
    # signed material (matches the Rust client's
    # `build_client_route_packet_with_nonce`). Legacy frames sign without it.
    signed =
      case nonce do
        nil ->
          <<0x0B, node_id::binary, byte_size(service_name)::8, service_name::binary,
            timestamp::64-signed>>

        nonce ->
          <<0x0B, node_id::binary, byte_size(service_name)::8, service_name::binary,
            timestamp::64-signed, nonce::binary-size(8)>>
      end

    case ZtlpRelay.HmacSecrets.verify_with_policy(zone_id, signed, hmac) do
      {:ok, class} when class in [:primary, :grace, :legacy] ->
        if class == :legacy do
          Logger.warning(
            "[UdpListener] CLIENT_ROUTE from #{inspect(sender)} accepted via " <>
              "legacy ZTLP_RELAY_REGISTRATION_SECRET. Migrate to per-zone " <>
              "secret ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)}."
          )
        end

        # ADM-143 CodeRabbit Major: replay protection. Check if this HMAC has
        # been accepted before within its full timestamp window (see
        # check_client_route_replay/2). If so, reject as replay.
        case check_client_route_replay(hmac, timestamp) do
          {:ok, now} ->
            # Same 300-second skew window as GATEWAY_REGISTER. CLIENT_ROUTE is
            # one-shot (per-connection), so a tighter window would be safer in
            # production — leaving it consistent for now, revisit when
            # CLIENT_ROUTE replay protection becomes a separate hardening
            # pass. The replay cache retains this frame until
            # timestamp + @client_route_max_skew_s so a clock-ahead client's
            # frame cannot become reusable while still acceptable (Greptile
            # PR #225). The skew check uses the clock sample from the replay
            # check so both run against the same value (CodeRabbit PR #225).
            if abs(now - timestamp) <= 300 do
              # SEC-7 Finding #1 (CodeRabbit re-review): the V1 lookup order
              # MUST stay exactly as it was — the raw service_name first, then
              # the NodeID pin. The VERIFIED zone (primary/grace class from a
              # per-zone key) is NOT a lookup key: it must never trigger the
              # V2 zone-keyed `gw:<zone>` pick priority. It is carried ONLY as
              # the `precheck_zone` for `ZonePrecheck.check/2`, so a V1 frame
              # signed with zone-a's key still routes by service/NodeID and a
              # cross-zone fallback (e.g. onto a `gw:<zone_b>` registration) is
              # denied by the pre-check instead of being re-keyed. Legacy-key
              # V1 requests carry nil (no zone claim to enforce).
              verified_zone =
                case class do
                  :primary -> zone_id
                  :grace -> zone_id
                  :legacy -> nil
                end

              do_install_client_route(sender, node_id, service_name, :v1, verified_zone, verified_zone)
            else
              Logger.warning(
                "[UdpListener] CLIENT_ROUTE from #{inspect(sender)} rejected: timestamp too old " <>
                  "(delta=#{now - timestamp}s)"
              )
            end

          {:error, :replay} ->
            Logger.warning(
              "[UdpListener] CLIENT_ROUTE from #{inspect(sender)} rejected: " <>
                "replay detected (HMAC already accepted within timestamp window)"
            )

          {:error, :out_of_window, now} ->
            Logger.warning(
              "[UdpListener] CLIENT_ROUTE from #{inspect(sender)} rejected: timestamp too old " <>
                "(delta=#{now - timestamp}s)"
            )
        end

      {:ok, :unverified_dev} ->
        Logger.debug(
          "[UdpListener] Accepting unverified CLIENT_ROUTE from #{inspect(sender)} " <>
            "service=#{escape_for_log(service_name)} (mode=dev)"
        )

        do_install_client_route(sender, node_id, service_name, :v1, nil, nil)

      {:ok, :unverified_staging} ->
        Logger.warning(
          "[UdpListener] [STAGING] Accepting unverified CLIENT_ROUTE from " <>
            "#{inspect(sender)} service=#{escape_for_log(service_name)} zone=#{escape_for_log(zone_id)} — " <>
            "configure ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>
            "before promoting to prod."
        )

        do_install_client_route(sender, node_id, service_name, :v1, nil, nil)

      {:error, :bad_hmac} ->
        Logger.warning(
          "[UdpListener] CLIENT_ROUTE from #{inspect(sender)} rejected: invalid HMAC " <>
            "(zone=#{escape_for_log(zone_id)})"
        )

      {:error, :no_secret_configured_prod} ->
        Logger.error(
          "[UdpListener] [PROD] CLIENT_ROUTE from #{inspect(sender)} REJECTED: " <>
            "no secret configured for zone=#{escape_for_log(zone_id)}. " <>
            "Set ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>
            "and restart, or downgrade ZTLP_RELAY_HMAC_MODE to staging/dev."
        )
    end
  end

  # Fallback gateway lookup: try service_name first, then node_id.
  # Shared by both V1 and V2 paths — V2 reaches this only when the
  # zone-keyed lookup ("gw:<zone>") missed.
  #
  # SEC-7 / M3: this fallback MUST NOT cross zone boundaries. When the
  # sender carries an authenticated zone claim (`sender_zone`), a
  # candidate gateway whose registration is zone-scoped in a DIFFERENT
  # zone is a cross-tenant routing target: the route is rejected instead
  # of silently installed toward it. `sender_zone` is nil for legacy
  # unscoped V1 clients, which keeps the pre-V2 behaviour byte-for-byte.
  #
  # SEC-7 Finding #2: when the fallback selects an unscoped/legacy alias,
  # check if that same node_id OR {ip, port} has an active V2 gw:<zone>
  # registration. If so, enforce that live V2 gateway's zone policy.
  #
  # SEC-7 CodeRabbit re-review (udp_listener.ex:942): BOTH checks MUST
  # run. Checking ONLY the address match and short-circuiting lets a
  # different-address alias slip past the node_id check — the same
  # NodeID can hold a live `gw:<zone>` registration at a DIFFERENT
  # {ip, port} (reconnect, dual-homed gateway), and the legacy alias at
  # the picked address must still be bound by that live V2 zone's policy.
  # The pre-check is therefore run against EVERY distinct V2 zone found
  # (by selected address AND by selected node_id), and the route is
  # denied if ANY of them differs from the sender's zone.
  #
  # CWE-863: the zone pre-check is fed the SELECTED registration's OWN
  # `service_name` AND `node_id` (both returned directly by
  # `GatewayForwarder.pick_gateway_with_service/1`), NOT names or NodeIDs
  # reverse-looked-up from the picked address or echoed from the caller.
  # When two live registrations share one `{ip, port}`, a reverse lookup
  # returns the first registration at that address, which may not be the
  # selected one — the pre-check would then evaluate the wrong zone. The
  # same applies to a DIFFERENT-address alias: the selected registration's
  # own `node_id` is what catches a live V2 `gw:<zone>` registration for
  # the same NodeID registered at a different `{ip, port}` (reconnect,
  # dual-homed gateway).
  #
  # Returns `{:ok, gateway_addr}` / `:error` (the selected service name
  # and node_id are consumed here by the pre-check and not needed by the
  # caller).
  defp pick_fallback_gateway(service_name, node_id, sender_zone) do
    case do_pick_fallback_gateway(service_name, node_id) do
      {:ok, gateway_addr, selected_service_name, selected_node_id} ->
        # SEC-7 Finding #2 + CodeRabbit re-review: if the selected
        # registration is an unscoped legacy alias (no gw: prefix), check
        # BOTH for a co-resident V2 registration at the selected address
        # AND for a live V2 registration under the selected registration's
        # OWN node_id — which may live at a DIFFERENT {ip, port}
        # (reconnect, dual-homed gateway). Do NOT short-circuit after the
        # address match: run ZonePrecheck.check/2 against EVERY distinct
        # V2 zone found and deny the route if ANY of them differs from
        # the sender's zone.
        candidates =
          if String.starts_with?(selected_service_name, "gw:") do
            # Selected is already V2 zone-keyed, use sender_zone as-is
            [{sender_zone, selected_service_name}]
          else
            # Selected is unscoped/legacy. Collect the V2 zones from BOTH
            # lookups (address co-residency AND the selected registration's
            # own node_id). Never nil: a nil node_id would silently skip
            # the different-address alias check and let the legacy alias
            # slip past the V2 zone policy.
            #
            # Use `v2_service_names_for/1` (returns ALL live V2 zones)
            # instead of `has_v2_registration/1` (returns only the FIRST
            # match). A NodeID may hold MULTIPLE `gw:<zone>` registrations
            # at different `{ip, port}`s (reconnects, dual-homed gateways),
            # and EVERY one must be pre-checked — deny if ANY conflicts.
            v2_names_at_address = GatewayForwarder.v2_service_names_for(gateway_addr)

            v2_names_for_node = GatewayForwarder.v2_service_names_for(selected_node_id)

            zones =
              (v2_names_at_address ++ v2_names_for_node)
              |> Enum.uniq()

            # No co-resident V2 registration anywhere for this alias →
            # use sender_zone and the selected service (pre-V2 behaviour).
            if zones == [] do
              [{sender_zone, selected_service_name}]
            else
              Enum.map(zones, fn zone -> {sender_zone, "gw:#{zone}"} end)
            end
          end

        # Pre-check EVERY candidate V2 zone. A single cross-zone
        # candidate denies the route (and is counted/logged); the route
        # is installed only when ALL candidates allow it.
        Enum.reduce_while(candidates, {:ok, gateway_addr}, fn {sz, gz}, _acc ->
          case ZonePrecheck.check(sz, gz) do
            :allow ->
              {:cont, {:ok, gateway_addr}}

            {:deny, :cross_zone, d_sz, d_gz} ->
              ZonePrecheck.log_denial("CLIENT_ROUTE fallback", d_sz, d_gz)
              Stats.increment(:zone_precheck_denials)
              {:halt, :error}
          end
        end)

      :error ->
        :error
    end
  end

  defp do_pick_fallback_gateway(service_name, node_id) do
    case GatewayForwarder.pick_gateway_with_service(service_name) do
      # Return the SELECTED registration's own {address, service_name,
      # node_id} triple — the node_id feeds `has_v2_registration/1` in
      # the legacy-alias branch (CWE-863 different-address aliases), so
      # it must never be a caller-supplied or nil value.
      {:ok, {gateway_addr, selected_service_name, selected_node_id}} ->
        {:ok, gateway_addr, selected_service_name, selected_node_id}

      :error ->
        case node_id do
          <<0::128>> ->
            :error

          <<nid::binary-size(16)>> ->
            case GatewayForwarder.pick_gateway_with_service(nid) do
              {:ok, {gateway_addr, selected_service_name, selected_node_id}} ->
                {:ok, gateway_addr, selected_service_name, selected_node_id}

              :error ->
                :error
            end

          _ ->
            :error
        end
    end
  end

  # V2 CLIENT_ROUTE_V2 — explicit zone_id from the packet.
  #
  # The zone_id MUST be used to look up the correct gateway (zone-keyed
  # `"gw:<zone>"` routing key) instead of falling back to the raw
  # `service_name` (e.g. `"ssh"`) which ignores multi-tenant isolation.
  #
  # Without this, a CLIENT_ROUTE_V2 from zone "acme" with service_name
  # "ssh" could land on ANY gateway registered under "ssh" in any zone —
  # a cross-tenant routing leak. GATEWAY_REGISTER_V2 already routes by
  # zone via `v2_routing_key = "gw:" <> zone_id`; the client side must
  # do the same.
  #
  # SEC-7 / M3: the zone_id is an AUTHENTICATED sender zone claim (it is
  # covered by the per-zone HMAC). Every gateway candidate the route
  # could land on — the zone-keyed pick AND the service/NodeID fallback —
  # is passed through `ZonePrecheck.check/2` before the `{:client_map, ...}`
  # entry is installed, so a zone-A sender can never be routed onto a
  # zone-B registration even when the zone-keyed lookup misses.
  #
  # `lookup_mode` distinguishes the frame versions:
  #   * `:v2` (`CLIENT_ROUTE_V2`): an explicit signed zone claim. The
  #     zone-keyed `gw:<zone>` lookup runs FIRST (authoritative tenant
  #     isolation), with the raw service/NodeID fallback behind it.
  #     `lookup_zone` is the zone_id used for route selection; `claim_zone`
  #     is the AUTHENTICATED HELLO zone claim (nil for unverified frames —
  #     CodeRabbit re-review #1).
  #   * `:v3` (`CLIENT_ROUTE_V3`): an Ed25519-signed zone claim. Uses the
  #     same zone-keyed `gw:<zone>` lookup as V2 (see review comments
  #     #2/#13 — V3 clients must find their zone's gateway).
  #     `lookup_zone` is the signed zone_id.
  #   * `:v1` (`CLIENT_ROUTE`): the raw service_name is looked up first,
  #     then the NodeID pin — the historical V1 lookup order, preserved
  #     byte-for-byte. `lookup_zone` is the zone derived from the
  #     per-zone HMAC key (verified class only) and is used ONLY for
  #     `ZonePrecheck.check/2`; it must NEVER trigger the V2 zone-keyed
  #     pick priority. A V1 frame signed with zone-a's key still routes
  #     by service/NodeID, and a cross-zone fallback (e.g. onto a
  #     `gw:<zone_b>` registration) is denied by the pre-check instead of
  #     being re-keyed onto `gw:<zone_a>`.
  #
  # `claim_zone` is the sender's AUTHENTICATED HELLO zone claim (CodeRabbit
  # re-review #1): only an authenticated zone may be non-nil there, so an
  # unsigned route can never satisfy the HELLO allowlist or
  # `require_known_zone`. A non-nil claim is stored as `{:client_zone,
  # sender}` for `hello_precheck_zone/1` and CLEARED on unscoped
  # replacements (CodeRabbit re-review #2). Route selection — including the
  # service/NodeID fallback pre-check — is driven by `lookup_zone` and is
  # unchanged for unauthenticated routes (the unverified dev/staging
  # branches pass the wire zone_id as `lookup_zone` but nil as `claim_zone`;
  # Greptile PR #225).
  defp do_install_client_route(
         sender,
         node_id,
         service_name,
         lookup_mode,
         lookup_zone,
         claim_zone
       ) do
    case GenServer.whereis(GatewayForwarder) do
      nil ->
        Logger.warning(
          "[UdpListener] CLIENT_ROUTE from #{inspect(sender)} but GatewayForwarder not running"
        )

      _pid ->
        # Resolve the target gateway. Priority-ordered lookup:
        #
        # 1. V2/V3 (`lookup_mode in [:v2, :v3]`): zone-keyed service name
        #    (`"gw:<zone>"`). This is the authoritative match for
        #    CLIENT_ROUTE_V2/V3 where the zone_id is explicitly signed on the
        #    wire. A V1 frame's verified zone is NEVER used here — V1 keeps
        #    its historical lookup order.
        #
        # 2. raw service_name (V1 / explicit `--service NAME`). Legacy
        #    path for backward compatibility.
        #
        # 3. NS-resolved NodeID. REQUIRED for remote-site, symmetric-NAT'd
        #    endpoints where the operator dials a generic `--service ssh`
        #    but the gateway registered under its Z2LS service-name.
        #    The packet's 16-byte node_id IS the gateway's NS-resolved
        #    NodeID and is the canonical tenant pin.
        #
        # An all-zero node_id (direct ip:port connect, no NS resolution)
        # is NOT used as a fallback key — that would round-robin onto
        # an arbitrary tenant. Only a real, non-zero NodeID is tried.
        pick_result =
          cond do
            # V2/V3 path: zone-keyed lookup first (authoritative tenant isolation).
            # `lookup_zone` is the zone used for route selection (the signed
            # zone_id for authenticated V2 frames, or the unverified zone_id
            # for dev/staging — CodeRabbit re-review #1 keeps route selection
            # unchanged for unauthenticated routes).
            lookup_mode in [:v2, :v3] and is_binary(lookup_zone) and byte_size(lookup_zone) > 0 ->
              v2_key = "gw:" <> lookup_zone

              # Use the dedicated exact-service-name lookup for V2 zone keys.
              # A 13-byte zone produces a 16-byte `"gw:" <> zone` key that
              # `pick_gateway_with_service/1` would treat as a raw NodeID/hash
              # binary (16-byte branch), where an unrelated NodeID pin could
              # match first. `pick_gateway_by_service_name/1` matches ONLY on
              # exact service_name, so a V2 zone key NEVER collides with an
              # unrelated registration.
              case GatewayForwarder.pick_gateway_by_service_name(v2_key) do
                # The zone-keyed lookup resolves through
                # `pick_gateway_by_service_name/1`, which matches ONLY on
                # exact service_name (no NodeID/hash tiers), so the selected
                # registration's OWN service name is guaranteed to be the
                # V2 zone key. Run the zone pre-check on it anyway (CWE-863)
                # so a zone-A sender can never land on a zone-B `gw:<zone>`
                # registration. The selected registration is authoritative:
                # when several registrations share one {ip, port}, a reverse
                # address→service lookup could return the wrong zone.
                #
                # CodeRabbit re-review #1: the pre-check uses `lookup_zone`
                # (the route-selection zone), NOT `claim_zone` (the HELLO
                # claim). Unverified frames have nil `claim_zone` but still
                # need the cross-zone guard on `lookup_zone`.
                {:ok, {gw_addr, selected_service_name, _selected_node_id}} ->
                  case ZonePrecheck.check(lookup_zone, selected_service_name) do
                    :allow ->
                      {:ok, gw_addr}

                    {:deny, :cross_zone, sz, gz} ->
                      ZonePrecheck.log_denial("CLIENT_ROUTE_V2 zone-keyed pick", sz, gz)
                      Stats.increment(:zone_precheck_denials)
                      :error
                  end

                :error ->
                  # Fallback: pass `lookup_zone` (the route-selection zone)
                  # to the fallback pre-check — NOT `claim_zone`.
                  #
                  # Greptile PR #225: an unverified V2 frame has nil
                  # `claim_zone` but a non-nil `lookup_zone` (the wire
                  # zone_id). When the authoritative `gw:<zone>` lookup
                  # misses, the service/NodeID fallback can select another
                  # tenant's gateway; the pre-check must then evaluate the
                  # packet's own zone against the selected registration.
                  # Passing nil here would let `ZonePrecheck.check(nil, _)`
                  # allow the route, reinstating the cross-tenant routing
                  # leak that ADM-143 closes. `claim_zone` remains the
                  # stored HELLO claim only (see the `{:client_zone, ...}`
                  # store below) — it is never the route-selection zone.
                  pick_fallback_gateway(service_name, node_id, lookup_zone)
              end

            # V1 path (and V2 with an empty/nil zone): raw service_name first,
            # then NodeID — the historical V1 lookup order, byte-for-byte.
            # `lookup_zone` (when non-nil) is the VERIFIED per-zone key
            # claim and is passed as the pre-check zone ONLY: it never
            # re-keys the lookup.
            true ->
              pick_fallback_gateway(service_name, node_id, lookup_zone)
          end

        case pick_result do
          {:ok, gateway_addr} ->
            ensure_quic_tuple_table()

            # 2026-10-20: no same-IP purge. v0.29.3 deleted every other
            # client_map entry from this client IP to this gateway to stop
            # replies going to dead ports. The agent now opens one QUIC
            # connection per browser TCP connection, so that purge made a
            # page load's parallel connections delete each other's routes.
            # Replies are routed by QUIC connection ID (quic_cid_route/2) and
            # dead ports age out through the idle sweeper.
            inserted_at = System.monotonic_time(:millisecond)

            :ets.insert(
              :ztlp_forwarded_quic_tuples,
              {{:client_map, sender}, {gateway_addr, inserted_at}}
            )

            # ADM-143: record the sender's zone claim alongside the route
            # so the fresh-HELLO pre-check (`hello_precheck_zone/1`) can
            # present it. Only V2 zone-scoped admissions carry a claim;
            # V1/legacy admissions store nothing (nil claim). The entry is
            # swept by the same client_route TTL sweeper — it is added to
            # the sweeper's delete match below.
            #
            # ADM-143 CodeRabbit re-review #2: an unscoped replacement
            # (nil/empty `claim_zone`) must DELETE any earlier
            # `{:client_zone, sender}` claim instead of leaving it intact.
            # Otherwise the stale claim keeps satisfying `require_known_zone`
            # on fresh HELLOs until the sweeper fires, even though the
            # replacement admission carried no authenticated zone.
            #
            # CodeRabbit re-review #1: only the AUTHENTICATED `claim_zone`
            # reaches this store — the unverified dev/staging branches pass
            # nil, so an unsigned route never populates the HELLO zone claim.
            case claim_zone do
              zone when is_binary(zone) and byte_size(zone) > 0 ->
                :ets.insert(
                  :ztlp_forwarded_quic_tuples,
                  {{:client_zone, sender}, {zone, inserted_at}}
                )

              _ ->
                :ets.delete(:ztlp_forwarded_quic_tuples, {:client_zone, sender})
            end

            Logger.info(
              "[UdpListener] CLIENT_ROUTE accepted: client=#{inspect(sender)} " <>
                "service=#{escape_for_log(service_name)} gateway=#{inspect(gateway_addr)} " <>
                "node_id=#{Base.encode16(node_id)}"
            )

            :ok

          :error ->
            Logger.warning(
              "[UdpListener] CLIENT_ROUTE from #{inspect(sender)} rejected: " <>
                "no gateway registered for service=#{escape_for_log(service_name)}"
            )
        end
    end
  end

  # ---------------------------------------------------------------------------
  # CLIENT_ROUTE_V2 (FRAME_CLIENT_ROUTE_V2 / 0x5A 0x37 0x0F)
  # ---------------------------------------------------------------------------
  #
  # Wire format (after `0x5A 0x37 0x0F` magic+type already stripped):
  #
  #   [1  zone_len]
  #   [zone_len  zone_id]              (1..=63 bytes, RFC1035 DNS label)
  #   [16 node_id]
  #   [1  svc_len]
  #   [svc_len  service_name]          (1..=63 bytes, length-prefixed)
  #   [8  timestamp]                   (big-endian unix seconds, signed)
  #   [32 hmac]                        (HMAC-SHA256)
  #
  # Signed material:
  #
  #   0x0F || zone_len (1B) || zone_id || node_id || svc_len (1B)
  #        || service_name || timestamp (8B)
  #
  # Same exclusion rules as GATEWAY_REGISTER_V2: wire magic and the HMAC
  # field itself are NOT part of the signed material.
  defp handle_client_route_v2(
         <<zone_len::8, rest::binary>>,
         sender,
         _state
       )
       when zone_len >= 1 and zone_len <= 63 do
    case rest do
      <<zone_id::binary-size(zone_len), node_id::binary-size(16), svc_len::8, rest2::binary>>
      when svc_len >= 1 and svc_len <= 63 ->
        case rest2 do
          <<service_name::binary-size(svc_len), timestamp::64-signed, hmac::binary-size(32)>> ->
            signed_data =
              <<0x0F, zone_len::8, zone_id::binary, node_id::binary, svc_len::8,
                service_name::binary, timestamp::64-signed>>

            process_client_route_v2(
              sender,
              zone_id,
              node_id,
              service_name,
              timestamp,
              signed_data,
              hmac
            )

          # REL-2 nonce-bearing V2 frame: 8-byte nonce between timestamp and
          # hmac; the nonce is part of the signed material (mirrors the Rust
          # client's build_client_route_packet_with_nonce).
          <<service_name::binary-size(svc_len), timestamp::64-signed, nonce::binary-size(8),
            hmac::binary-size(32)>> ->
            signed_data =
              <<0x0F, zone_len::8, zone_id::binary, node_id::binary, svc_len::8,
                service_name::binary, timestamp::64-signed, nonce::binary-size(8)>>

            process_client_route_v2(
              sender,
              zone_id,
              node_id,
              service_name,
              timestamp,
              signed_data,
              hmac
            )

          _ ->
            Logger.warning(
              "[UdpListener] CLIENT_ROUTE_V2 from #{inspect(sender)} rejected: " <>
                "malformed payload (svc_len=#{svc_len})"
            )
        end

      _ ->
        Logger.warning(
          "[UdpListener] CLIENT_ROUTE_V2 from #{inspect(sender)} rejected: " <>
            "malformed header (zone_len=#{zone_len}, svc_len out of range or body short)"
        )
    end
  end

  defp handle_client_route_v2(_data, sender, _state) do
    Logger.warning(
      "[UdpListener] CLIENT_ROUTE_V2 from #{inspect(sender)} rejected: " <>
        "malformed header (zone_len out of range 1..63)"
    )
  end

  defp process_client_route_v2(
         sender,
         zone_id,
         node_id,
         service_name,
         timestamp,
         signed_data,
         hmac
       ) do
    case ZtlpRelay.HmacSecrets.verify_with_policy(zone_id, signed_data, hmac) do
      {:ok, class} when class in [:primary, :grace, :legacy] ->
        if class == :legacy do
          Logger.warning(
            "[UdpListener] CLIENT_ROUTE_V2 from #{inspect(sender)} zone=#{escape_for_log(zone_id)} " <>
              "accepted via legacy ZTLP_RELAY_REGISTRATION_SECRET. Configure " <>
              "ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>
              "and remove the legacy fallback."
          )
        end

        # ADM-143 CodeRabbit Major: replay protection. Check if this HMAC has
        # been accepted before within its full timestamp window (see
        # check_client_route_replay/2). If so, reject as replay.
        case check_client_route_replay(hmac, timestamp) do
          {:ok, now} ->
            if abs(now - timestamp) <= 300 do
              do_install_client_route(sender, node_id, service_name, :v2, zone_id, zone_id)
            else
              Logger.warning(
                "[UdpListener] CLIENT_ROUTE_V2 from #{inspect(sender)} rejected: " <>
                  "timestamp too old (delta=#{now - timestamp}s)"
              )
            end

          {:error, :replay} ->
            Logger.warning(
              "[UdpListener] CLIENT_ROUTE_V2 from #{inspect(sender)} rejected: " <>
                "replay detected (HMAC already accepted within timestamp window, zone=#{escape_for_log(zone_id)})"
            )

          {:error, :out_of_window, now} ->
            Logger.warning(
              "[UdpListener] CLIENT_ROUTE_V2 from #{inspect(sender)} rejected: " <>
                "timestamp too old (delta=#{now - timestamp}s)"
            )
        end

      {:ok, :unverified_dev} ->
        Logger.debug(
          "[UdpListener] Accepting unverified CLIENT_ROUTE_V2 from #{inspect(sender)} " <>
            "service=#{escape_for_log(service_name)} zone=#{escape_for_log(zone_id)} (mode=dev)"
        )

        # CodeRabbit re-review #1: pass zone_id as lookup_zone (for gw:<zone>
        # route selection — unchanged) but nil as claim_zone (so it is NOT
        # stored as the sender's HELLO zone claim). Unauthenticated routes
        # must not satisfy require_known_zone.
        do_install_client_route(sender, node_id, service_name, :v2, zone_id, nil)

      {:ok, :unverified_staging} ->
        Logger.warning(
          "[UdpListener] [STAGING] Accepting unverified CLIENT_ROUTE_V2 from " <>
            "#{inspect(sender)} service=#{escape_for_log(service_name)} zone=#{escape_for_log(zone_id)} — " <>
            "configure ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>
            "before promoting to prod."
        )

        # CodeRabbit re-review #1: pass zone_id as lookup_zone (for gw:<zone>
        # route selection — unchanged) but nil as claim_zone (so it is NOT
        # stored as the sender's HELLO zone claim). Unauthenticated routes
        # must not satisfy require_known_zone.
        do_install_client_route(sender, node_id, service_name, :v2, zone_id, nil)

      {:error, :bad_hmac} ->
        Logger.warning(
          "[UdpListener] CLIENT_ROUTE_V2 from #{inspect(sender)} rejected: " <>
            "invalid HMAC (zone=#{escape_for_log(zone_id)})"
        )

      {:error, :no_secret_configured_prod} ->
        Logger.error(
          "[UdpListener] [PROD] CLIENT_ROUTE_V2 from #{inspect(sender)} REJECTED: " <>
            "no secret configured for zone=#{escape_for_log(zone_id)}. " <>
            "Set ZTLP_HMAC_SECRET_#{ZtlpRelay.HmacSecrets.slugify_zone(zone_id)} " <>
            "and restart, or downgrade ZTLP_RELAY_HMAC_MODE to staging/dev."
        )
    end
  end

  # ---------------------------------------------------------------------------
  # IDENTITY-ONLY mode gate (review comments #4/#10)
  # ---------------------------------------------------------------------------
  #
  # When ZTLP_RELAY_AUTH_MODE=identity, legacy HMAC control frames are
  # rejected before dispatch so operators can actually retire
  # shared-secret access. The frame type byte is logged for diagnostics;
  # no route or registration side effect occurs.
  defp reject_legacy_frame_in_identity_mode(<<0x5A, 0x37, type, _::binary>>, sender) do
    Logger.warning(
      "[UdpListener] Legacy control frame type=0x#{Integer.to_string(type, 16)} " <>
        "from #{inspect(sender)} REJECTED: ZTLP_RELAY_AUTH_MODE=identity " <>
        "(identity-only mode disables HMAC-authorized registrations/routes)"
    )

    :ok
  end

  # ---------------------------------------------------------------------------
  # CLIENT_ROUTE_V3 (FRAME_CLIENT_ROUTE_V3 / 0x5A 0x37 0x12)
  # ---------------------------------------------------------------------------
  #
  # Wire format (after `0x5A 0x37 0x12` magic+type already stripped):
  #
  #   [1  zone_len]
  #   [zone_len  zone_id]              (1..=63 bytes)
  #   [16 node_id]
  #   [1  svc_len]
  #   [svc_len  service_name]          (1..=63 bytes)
  #   [8  timestamp]                   (big-endian unix seconds, signed)
  #   [32 ed25519_pubkey]
  #   [64 ed25519_sig]
  #
  # Signed material:
  #
  #   0x12 || zone_len (1B) || zone_id || node_id || svc_len (1B)
  #        || service_name || timestamp (8B)
  #
  # The signature is Ed25519 over the signed material, made with the
  # sender's identity signing key. Verification is fail-closed:
  # bad signature, stale timestamp, replayed nonce, and unauthorized
  # pubkey are all rejected. Authorization (NS pubkey lookup) is the
  # next step once W4 lands; until then the relay accepts any V3 frame
  # whose signature verifies against its own pubkey (self-attested).
  defp handle_client_route_v3(frame, sender, state) do
    # In default :hmac mode, V3 frames are not control frames — they are
    # regular ZTLP packets whose 3rd byte happens to be 0x12/0x13 (the data
    # plane uses the same 0x5A 0x37 magic). Fall through to handle_packet/3
    # so the normal pipeline (session lookup, HELLO handling, etc.) runs.
    if ZtlpRelay.AuthV3.auth_mode() == :hmac do
      handle_packet(frame, sender, state)
    else
      with {:ok, parsed} <- ZtlpRelay.AuthV3.parse_client_route_v3(frame),
           {:ok, :identity} <- ZtlpRelay.AuthV3.verify_v3_frame(:client_route_v3, parsed) do
        # Anti-replay: key by the authenticated frame's own discriminator
        # (signed material hash + pubkey), so fresh operations from the
        # same identity are accepted while byte-identical replays are
        # rejected (review comments #3/#14). Expiry covers the timestamp's
        # full validity window (review comment #8).
        replay_key = ZtlpRelay.AuthV3.frame_replay_key(:client_route_v3, parsed)

        case ZtlpRelay.AuthV3.check_and_record_nonce(replay_key, parsed.timestamp) do
          :ok ->
            # Authorization stub: for now, accept any valid signature.
            # W4 will add NS pubkey lookup here.
            Logger.info(
              "[UdpListener] CLIENT_ROUTE_V3 from #{inspect(sender)} verified " <>
                "with Ed25519 identity (zone=#{escape_for_log(parsed.zone_id)})"
            )

            do_install_client_route(
              sender,
              parsed.node_id,
              parsed.service,
              :v3,
              parsed.zone_id,
              parsed.zone_id
            )

          {:error, :replayed_nonce} ->
            Logger.warning(
              "[UdpListener] CLIENT_ROUTE_V3 from #{inspect(sender)} rejected: " <>
                "replayed nonce (zone=#{escape_for_log(parsed.zone_id)})"
            )

          {:error, :replay_cache_full} ->
            Logger.warning(
              "[UdpListener] CLIENT_ROUTE_V3 from #{inspect(sender)} rejected: " <>
                "replay cache full (zone=#{escape_for_log(parsed.zone_id)})"
            )
        end
      else
        {:error, reason} ->
          Logger.warning(
            "[UdpListener] CLIENT_ROUTE_V3 from #{inspect(sender)} rejected: " <>
              "#{inspect(reason)}"
          )
      end
    end
  end

  # ---------------------------------------------------------------------------
  # GATEWAY_REGISTER_V3 (FRAME_GATEWAY_REGISTER_V3 / 0x5A 0x37 0x13)
  # ---------------------------------------------------------------------------
  #
  # Wire format (after `0x5A 0x37 0x13` magic+type already stripped):
  #
  #   [1  zone_len]
  #   [zone_len  zone_id]              (1..=63 bytes)
  #   [16 node_id]
  #   [16 service]                     (zero-padded ASCII)
  #   [4  ttl]                         (big-endian u32)
  #   [8  timestamp]                   (big-endian unix seconds, signed)
  #   [32 ed25519_pubkey]
  #   [64 ed25519_sig]
  #
  # Signed material:
  #
  #   0x13 || zone_len (1B) || zone_id || node_id || service
  #        || ttl (4B) || timestamp (8B)
  #
  # The signature is Ed25519 over the signed material, made with the
  # gateway's identity signing key. Verification is fail-closed:
  # bad signature, stale timestamp, replayed nonce, and unauthorized
  # pubkey are all rejected.
  defp handle_gateway_register_v3(frame, sender) do
    # In default :hmac mode, V3 frames are not control frames — they are
    # regular ZTLP packets whose 3rd byte happens to be 0x12/0x13. Fall
    # through to the normal packet handling path.
    if ZtlpRelay.AuthV3.auth_mode() == :hmac do
      # This is a 2-arity fallback; the 3-arity handle_packet needs state.
      # Log and drop — in :hmac mode these bytes are data-plane packets
      # and the 3-arity CLIENT_ROUTE path handles the fall-through properly.
      Logger.debug(
        "[UdpListener] GATEWAY_REGISTER_V3-like frame ignored (auth_mode=:hmac)"
      )

      :ok
    else
      with {:ok, parsed} <- ZtlpRelay.AuthV3.parse_gateway_register_v3(frame),
           {:ok, :identity} <- ZtlpRelay.AuthV3.verify_v3_frame(:gateway_register_v3, parsed) do
        # Anti-replay: key by the authenticated frame's own discriminator
        # (signed material hash + pubkey), so fresh gateway refreshes
        # (new timestamp/TTL) are accepted while byte-identical replays
        # are rejected (review comments #3/#14). Expiry covers the
        # timestamp's full validity window (review comment #8).
        replay_key = ZtlpRelay.AuthV3.frame_replay_key(:gateway_register_v3, parsed)

        case ZtlpRelay.AuthV3.check_and_record_nonce(replay_key, parsed.timestamp) do
          :ok ->
            # Authorization stub: for now, accept any valid signature.
            # W4 will add NS pubkey lookup here.
            Logger.info(
              "[UdpListener] GATEWAY_REGISTER_V3 from #{inspect(sender)} verified " <>
                "with Ed25519 identity (zone=#{escape_for_log(parsed.zone_id)})"
            )

            # V3 uses the zone-keyed routing key (same as V2). The service field
            # is carried for diagnostics but routing is by zone.
            v3_routing_key = "gw:" <> parsed.zone_id

            # V3 frames carry an authenticated Ed25519 signature — treat as
            # authenticated=true for the registration timestamp guard.
            guard_timestamp_then_register(
              sender,
              parsed.node_id,
              v3_routing_key,
              parsed.ttl,
              parsed.timestamp,
              true
            )

          {:error, :replayed_nonce} ->
            Logger.warning(
              "[UdpListener] GATEWAY_REGISTER_V3 from #{inspect(sender)} rejected: " <>
                "replayed nonce (zone=#{escape_for_log(parsed.zone_id)})"
            )

          {:error, :replay_cache_full} ->
            Logger.warning(
              "[UdpListener] GATEWAY_REGISTER_V3 from #{inspect(sender)} rejected: " <>
                "replay cache full (zone=#{escape_for_log(parsed.zone_id)})"
            )
        end
      else
        {:error, reason} ->
          Logger.warning(
            "[UdpListener] GATEWAY_REGISTER_V3 from #{inspect(sender)} rejected: " <>
              "#{inspect(reason)}"
          )
      end
    end
  end

  # The QUIC tuple table is normally created on first GATEWAY_REGISTER. If a
  # CLIENT_ROUTE arrives before any gateway has registered, this guard makes
  # the relay tolerant of either ordering.

  # ------------------------------------------------------------------
  # QUIC connection-ID demux (2026-10-20)
  # ------------------------------------------------------------------
  # Replies from one gateway all arrive from the same gateway address, so the
  # relay cannot tell from the 5-tuple which client connection they belong
  # to. The client's long-header packets carry its Source Connection ID; the
  # gateway addresses every reply to it as the Destination Connection ID. We
  # learn {:cid, gateway, scid} -> client on the way in and route replies by
  # DCID on the way out. Keys include the gateway address so a CID learned for
  # one gateway can never steer another gateway's packets.

  # quinn's default local CID length is 8; try it first, then the rest of the
  # RFC 9000 range (short headers do not carry the length).
  @quic_cid_lengths [8, 16, 20, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19, 1, 2, 3]

  # Must match proto/src/quic_transport.rs RELAY_CID_LEN / RELAY_CID_PREFIX_LEN.
  @routable_cid_len 8
  @cid_prefix_len 4

  defp learn_quic_cid(
         <<1::1, _::7, _version::32, dcid_len, _dcid::binary-size(dcid_len), scid_len,
           scid::binary-size(scid_len), _::binary>>,
         client,
         gateway,
         now_ms
       )
       when dcid_len <= 20 and scid_len > 0 and scid_len <= 20 do
    # SEC-102 fix: Check if this CID is already owned by another active client.
    # If so, reject the claim to prevent one client from overwriting another's route.
    cid_key = {:cid, gateway, scid}

    # Also check if the prefix is owned by another active client before storing the CID
    if prefix_owned_by_other_active_client?(gateway, scid, scid_len, client, now_ms) do
      Logger.warning(
        "[UdpListener] SEC-102: Rejected CID claim from #{inspect(client)} " <>
          "— prefix owned by another active client"
      )

      {:error, :cid_hijack}
    else
      case :ets.lookup(:ztlp_forwarded_quic_tuples, cid_key) do
        [] ->
          # No existing owner — safe to claim
          insert_cid_claim(cid_key, client, now_ms, scid, scid_len, gateway)

        [{^cid_key, {existing_client, last_seen}}] ->
          # CID already exists. Check if the existing owner is still active.
          # If the entry is stale (older than TTL), allow the takeover.
          # Otherwise, reject the claim to prevent route hijacking.
          age_ms = now_ms - last_seen

          if age_ms > @client_route_ttl_ms do
            # Entry is stale — allow takeover
            Logger.debug(
              "[UdpListener] SEC-102: Allowing CID takeover (stale entry, age=#{age_ms}ms)"
            )

            insert_cid_claim(cid_key, client, now_ms, scid, scid_len, gateway)
          else
            # Entry is active and owned by another client — reject the claim
            if existing_client != client do
              Logger.warning(
                "[UdpListener] SEC-102: Rejected CID claim from #{inspect(client)} " <>
                  "for CID owned by #{inspect(existing_client)} (age=#{age_ms}ms)"
              )
            end

            :ok
          end
      end
    end
  end

  defp learn_quic_cid(_data, _client, _gateway, _now_ms), do: :ok

  # SEC-102: Check if a CID prefix is owned by another active client.
  # Returns true if another client owns the prefix (active), false otherwise.
  defp prefix_owned_by_other_active_client?(gateway, scid, scid_len, client, now_ms) do
    if scid_len == @routable_cid_len do
      <<prefix::binary-size(@cid_prefix_len), _::binary>> = scid
      prefix_key = {:cidp, gateway, prefix}

      case :ets.lookup(:ztlp_forwarded_quic_tuples, prefix_key) do
        [] ->
          false

        [{^prefix_key, {existing_client, last_seen}}] ->
          age_ms = now_ms - last_seen

          if age_ms > @client_route_ttl_ms do
            # Entry is stale — allow takeover
            false
          else
            # Entry is active. Same client refreshes its own prefix; different client is rejected.
            existing_client != client
          end
      end
    else
      false
    end
  end

  # SEC-102: Helper to insert CID claim and prefix if applicable
  defp insert_cid_claim(cid_key, client, now_ms, scid, scid_len, gateway) do
    :ets.insert(:ztlp_forwarded_quic_tuples, {cid_key, {client, now_ms}})

    # ZTLP clients stamp every CID of an endpoint with the same random
    # @cid_prefix_len-byte prefix (proto RelayRoutableCidGenerator), so the
    # prefix keeps routing after the gateway switches to a CID we never saw.
    if scid_len == @routable_cid_len do
      <<prefix::binary-size(@cid_prefix_len), _::binary>> = scid
      prefix_key = {:cidp, gateway, prefix}

      # SEC-102 fix: Check if this prefix is already owned by another active client.
      # If so, reject the prefix claim to prevent one client from hijacking another's route.
      case :ets.lookup(:ztlp_forwarded_quic_tuples, prefix_key) do
        [] ->
          # No existing owner — safe to claim
          :ets.insert(:ztlp_forwarded_quic_tuples, {prefix_key, {client, now_ms}})

        [{^prefix_key, {existing_client, last_seen}}] ->
          # Prefix already exists. Check if the existing owner is still active.
          # If the entry is stale (older than TTL), allow the takeover.
          # Otherwise, reject the prefix claim to prevent route hijacking.
          age_ms = now_ms - last_seen

          if age_ms > @client_route_ttl_ms do
            # Entry is stale — allow takeover
            Logger.debug(
              "[UdpListener] SEC-102: Allowing prefix takeover (stale entry, age=#{age_ms}ms)"
            )
            :ets.insert(:ztlp_forwarded_quic_tuples, {prefix_key, {client, now_ms}})
          else
            # Entry is active. Same client refreshes its own prefix; different client is rejected.
            if existing_client == client do
              :ets.insert(:ztlp_forwarded_quic_tuples, {prefix_key, {client, now_ms}})
            else
              Logger.warning(
                "[UdpListener] SEC-102: Rejected prefix claim from #{inspect(client)} " <>
                  "for prefix owned by #{inspect(existing_client)} (age=#{age_ms}ms)"
              )
            end
          end
      end
    end

    :ok
  end

  defp quic_cid_route(data, gateway) do
    case quic_exact_cid_route(data, gateway) do
      {:ok, _} = hit -> hit
      :error -> quic_cid_prefix_route(data, gateway)
    end
  end

  defp quic_exact_cid_route(data, gateway) do
    case data do
      <<1::1, _::7, _version::32, dcid_len, dcid::binary-size(dcid_len), _::binary>>
      when dcid_len > 0 and dcid_len <= 20 ->
        cid_lookup(gateway, dcid)

      # Short header: first bit 0. Do not require the fixed bit (0x40):
      # quinn greases it per RFC 9287, so real replies arrive as 0x2E etc.
      <<0::1, _::7, rest::binary>> ->
        Enum.find_value(@quic_cid_lengths, :error, fn len ->
          with <<dcid::binary-size(len), _::binary>> <- rest,
               {:ok, _client} = hit <- cid_lookup(gateway, dcid) do
            hit
          else
            _ -> nil
          end
        end)

      _ ->
        :error
    end
  end

  defp quic_cid_prefix_route(data, gateway) do
    prefix =
      case data do
        <<1::1, _::7, _version::32, @routable_cid_len, prefix::binary-size(@cid_prefix_len),
          _::binary>> ->
          prefix

        <<0::1, _::7, prefix::binary-size(@cid_prefix_len), _::binary>> ->
          prefix

        _ ->
          nil
      end

    if prefix, do: table_route_lookup({:cidp, gateway, prefix}), else: :error
  end

  defp cid_lookup(gateway, dcid), do: table_route_lookup({:cid, gateway, dcid})

  defp table_route_lookup(key) do
    case :ets.lookup(:ztlp_forwarded_quic_tuples, key) do
      [{^key, {client, _last_seen}}] ->
        :ets.update_element(
          :ztlp_forwarded_quic_tuples,
          key,
          {2, {client, System.monotonic_time(:millisecond)}}
        )

        {:ok, client}

      _ ->
        :error
    end
  end

  # Pre-2026-10-20 reverse path, kept as the fallback for traffic that is not
  # QUIC or whose connection ID the relay has not seen.
  defp reverse_forward_most_recent(socket, sender, data) do
    # v0.29.3: when multiple client_map entries point at the same
    # gateway 5-tuple (which happens whenever the same client host
    # has connected before from a different ephemeral UDP port —
    # the old entries don't auto-clean), we MUST pick the most
    # recently installed one. ETS `:set` `match_object` returns
    # entries in arbitrary hash-bucket order, so the naive `[head|_]`
    # pattern routes gateway-→-client responses to dead ephemeral
    # ports under load. Symptom: QUIC handshake completes on the
    # gateway side but never converges on the client (the response
    # was misrouted), so the user sees "error: connection error:
    # timed out" right after "CLIENT_ROUTE sent". See v0.29.3
    # release notes and `hermes_session_handoff.md` for the full
    # diagnosis.
    matches =
      :ets.match_object(
        :ztlp_forwarded_quic_tuples,
        {{:client_map, :"$1"}, {sender, :"$2"}}
      )

    pick =
      matches
      |> Enum.reduce(nil, fn
        {{:client_map, client_addr}, {^sender, inserted_at}}, nil ->
          {client_addr, inserted_at}

        {{:client_map, client_addr}, {^sender, inserted_at}}, {_, best_at} = _best
        when inserted_at > best_at ->
          {client_addr, inserted_at}

        _, best ->
          best
      end)

    # Legacy schema fallback (entries without inserted_at) — same
    # tail-pick behaviour as before so unupgraded entries still
    # route, but ONLY when no tagged entry is present.
    pick =
      case pick do
        nil ->
          case :ets.match_object(
                 :ztlp_forwarded_quic_tuples,
                 {{:client_map, :_}, sender}
               ) do
            [{{:client_map, client_addr}, ^sender} | _] ->
              {client_addr, 0}

            _ ->
              nil
          end

        other ->
          other
      end

    case pick do
      {{c_ip, c_port}, _inserted_at} ->
        :gen_udp.send(socket, c_ip, c_port, data)
        true

      _ ->
        # Sender is neither a mapped client nor a gateway with an
        # active client. Fall through to legacy L1 validation.
        false
    end
  end

  defp ensure_quic_tuple_table do
    if :ets.info(:ztlp_forwarded_quic_tuples, :name) == :undefined do
      :ets.new(:ztlp_forwarded_quic_tuples, [
        :named_table,
        :public,
        :set,
        read_concurrency: true,
        write_concurrency: true
      ])
    end

    :ok
  end

  # ---------------------------------------------------------------------------
  # Internal packet handling
  # ---------------------------------------------------------------------------

  # Process a raw UDP packet through the admission pipeline.
  # The relay passes `nil` for session_key, which means Layer 3
  # (HeaderAuthTag AEAD verification) is skipped — the relay has
  # no access to session keys.  This is the core zero-trust property:
  # the relay can route packets but never read or forge them.
  defp handle_packet(data, sender, state) do
    case Pipeline.process(data, nil) do
      {:pass, parsed} ->
        handle_admitted_packet(parsed, data, sender, state)

      {:drop, layer, reason} ->
        cond do
          # In mesh mode, check if this is a RELAY_FORWARD message
          # (which won't pass the ZTLP magic check since it uses inter-relay protocol)
          state.mesh_enabled and InterRelay.inter_relay_message?(data) ->
            handle_inter_relay_packet(data, sender, state)

          # Post-handshake Noise transport packets have no ZTLP header and
          # will fail the Layer 1 magic check. If the sender is a known peer
          # of an established forwarded session, blind-forward the raw bytes
          # to the other peer. This is the data-plane path for SSH-over-ZTLP
          # through the gateway forwarder; without it, only the handshake
          # packets ever cross the relay.
          true ->
            case GatewayForwarder.lookup_by_peer(sender) do
              {:ok, _session_id, {dest_ip, dest_port}} ->
                :gen_udp.send(state.socket, dest_ip, dest_port, data)
                Stats.increment(:forwarded)
                :ok

              :error ->
                Logger.debug(
                  "Dropped packet from #{inspect(sender)} at layer #{layer}: #{reason}"
                )

                :ok
            end
        end
    end
  end

  # Handle inter-relay protocol messages received on the client port.
  # Dispatches RELAY_FORWARD through multi-hop pipeline.
  defp handle_inter_relay_packet(data, sender, state) do
    signing_key = Config.mesh_signing_key()

    case InterRelay.handle_message_with_auth(data, sender, signing_key) do
      {:ok, {:relay_forward, sender_node_id, _ts, payload}} ->
        handle_relay_forward(sender_node_id, payload, sender, state)

      {:ok, _other} ->
        MeshManager.handle_inter_relay(data, sender)

      {:error, reason} ->
        Logger.debug("Failed to decode inter-relay message from #{inspect(sender)}: #{reason}")
        :ok
    end
  end

  # Multi-hop RELAY_FORWARD: check TTL, loop, then deliver or forward.
  defp handle_relay_forward(
         _sender_node_id,
         %{inner_packet: inner, ttl: ttl, path: path},
         _sender,
         state
       ) do
    our_node_id = get_our_node_id()

    cond do
      ttl <= 0 ->
        Logger.debug("Multi-hop: dropping packet with TTL=0")
        :ok

      InterRelay.loop_detected?(our_node_id, path) ->
        Logger.debug("Multi-hop: loop detected, dropping")
        :ok

      true ->
        case try_local_delivery(inner, state) do
          :delivered -> :ok
          :not_local -> forward_to_next_hop(inner, our_node_id, path, ttl - 1, state)
        end
    end
  end

  # Backward compat: RELAY_FORWARD without TTL/path
  defp handle_relay_forward(_sender_node_id, %{inner_packet: inner}, sender, state) do
    handle_packet(inner, sender, state)
  end

  defp try_local_delivery(inner, state) do
    case Pipeline.process(inner, nil) do
      {:pass, parsed} ->
        case SessionRegistry.lookup_session(parsed.session_id) do
          {:ok, {peer_a, _peer_b, _pid}} ->
            :gen_udp.send(state.socket, elem(peer_a, 0), elem(peer_a, 1), inner)
            Stats.increment(:forwarded)
            :delivered

          :error ->
            :not_local
        end

      {:drop, _layer, _reason} ->
        :not_local
    end
  end

  defp forward_to_next_hop(inner, our_node_id, path, ttl, state) do
    new_path = path ++ [our_node_id]

    case Packet.extract_session_id(inner) do
      {:ok, session_id} ->
        case MeshManager.route(session_id) do
          {:forward, next_hop, _} ->
            send_forward_to_relay(inner, our_node_id, new_path, ttl, next_hop, state)

          {:ok, relay} ->
            send_forward_to_relay(inner, our_node_id, new_path, ttl, relay, state)

          _ ->
            :ok
        end

      :error ->
        :ok
    end
  end

  defp send_forward_to_relay(inner, our_node_id, path, ttl, relay, state) do
    forward_data = InterRelay.encode_forward(our_node_id, inner, ttl: ttl, path: path)
    {dest_ip, dest_port} = relay.address
    :gen_udp.send(state.socket, dest_ip, dest_port, forward_data)
    :ok
  end

  defp get_our_node_id do
    try do
      MeshManager.node_id()
    catch
      :exit, _ -> <<0::128>>
    end
  end

  # ADM-143: fresh-HELLO admission gate. Resolves the sender's zone
  # claim (if any) and runs it through `ZtlpRelay.HelloPrecheck`.
  # Returns true when the HELLO may proceed to gateway forwarding /
  # half-open session creation, false when the pre-check denied it
  # (the denial was already logged and counted by the pre-check).
  defp admit_fresh_hello?(sender) do
    case HelloPrecheck.check_and_log(hello_precheck_zone(sender), sender) do
      :allow -> true
      {:deny, _reason} -> false
    end
  end

  # ADM-143 CodeRabbit security review: second-peer admission gate.
  #
  # When strict mode is ON, a sender that is NOT a known peer of an
  # existing half-open session must pass the same `HelloPrecheck`
  # policy as a fresh-HELLO admission BEFORE it may become `peer_b`.
  # Without this gate an attacker who learns an active half-open
  # SessionID could complete the handshake (HELLO, HELLO_ACK, or a
  # bare DATA packet via `forward_classic/6`) and have the relay record
  # them as peer_b and forward traffic to peer_a, bypassing the strict
  # IP/zone policy entirely.
  #
  # Known peers (peer_a retransmits, peer_b retransmits, gateway
  # migration updates) are never gated here — legitimate retransmits
  # keep working byte-for-byte. When strict mode is off (the default),
  # `HelloPrecheck.check_and_log/2` is a passthrough and every caller
  # below is a no-op check.
  #
  # ADM-143 CodeRabbit r30 + r34: second-peer admission gate.
  #
  # When strict mode is ON, a sender that is NOT a known peer of an
  # existing half-open session must pass the same `HelloPrecheck`
  # policy as a fresh-HELLO admission BEFORE it may become `peer_b`.
  # Without this gate an attacker who learns an active half-open
  # SessionID could complete the handshake (HELLO, HELLO_ACK, or a
  # bare DATA packet via `forward_classic/6`) and have the relay record
  # them as peer_b and forward traffic to peer_a, bypassing the strict
  # IP/zone policy entirely.
  #
  # Known peers (peer_a retransmits, peer_b retransmits, gateway
  # migration updates) are never gated here — legitimate retransmits
  # keep working byte-for-byte. When strict mode is off (the default),
  # `HelloPrecheck.check_and_log/2` is a passthrough and every caller
  # below is a no-op check.
  #
  # ADM-143 CodeRabbit r30: the zone claim resolution also consults the
  # GatewayForwarder's dynamic gateway registry. When a registered gateway
  # joins a half-open session (peer_b == nil), it installs no client-zone
  # claim in ETS, so `hello_precheck_zone/1` returns nil and the strict
  # pre-check would deny the gateway's HELLO/HELLO_ACK with
  # `:no_zone_claim`. `second_peer_zones/1` falls back to the live
  # registrations' service names (`gw:<zone>` / `gw-<zone>`) so the
  # gateway presents its own AUTHENTICATED zone(s). Unknown senders and
  # UNVERIFIED (dev/staging) registrations still fail closed.
  #
  # ADM-143 CodeRabbit r34: the fallback returns ALL authenticated zones
  # at the sender's address, and the gate admits when ANY of them is
  # allowed — never from the first address match. Registrations refresh
  # out of order (each refreshed entry is prepended), so a first-match
  # lookup would alternate between admission and rejection as
  # multi-zone registrations refresh, and an unauthenticated entry
  # shadowing an authenticated one would wrongly deny the join under
  # `require_known_zone`.
  defp admit_second_peer_with_gateway?(sender) do
    zones = second_peer_zones(sender)

    cond do
      zones == [] ->
        # No authenticated zone claim — run the pre-check with nil so
        # deny paths (:no_zone_claim under require_known_zone) still log
        # and count, exactly as before.
        case HelloPrecheck.check_and_log(nil, sender) do
          :allow -> true
          {:deny, _reason} -> false
        end

      true ->
        # ADM-143 CodeRabbit r34: admit when ANY authenticated zone at
        # this address is allowed. Evaluate the policy per zone and keep
        # the FIRST denial (if every zone is denied) so operators see the
        # most specific reason; a single allowed zone admits the join.
        Enum.reduce_while(zones, {:deny, :zone_not_allowed}, fn zone, _acc ->
          case HelloPrecheck.check(zone, sender) do
            :allow -> {:halt, :allow}
            {:deny, reason} -> {:cont, {:deny, reason}}
          end
        end)
        |> case do
          :allow ->
            true

          {:deny, _reason} ->
            # Log + count the denial once (check/2 above is silent by
            # design; check_and_log/2 is the counting wrapper).
            HelloPrecheck.check_and_log(List.first(zones), sender)
            false
        end
    end
  end

  # ADM-143 CodeRabbit r30: resolve the sender's zone claim(s) for a
  # second-peer join. Client-zone claim first (regular clients); then the
  # registered-gateway fallback. Only authenticated, live registrations
  # yield a zone claim; everyone else is unscoped ([]).
  #
  # ADM-143 CodeRabbit r34: returns a LIST. The client-zone claim path
  # yields at most one zone; the gateway-registry fallback yields every
  # live AUTHENTICATED zone at the sender's address (deduped, sorted),
  # so a second-peer join is admitted when ANY of them is allowed —
  # never from whichever registration happened to be refreshed last.
  defp second_peer_zones(sender) do
    case hello_precheck_zone(sender) do
      nil ->
        # Not a client — check if this is a registered gateway.
        case GatewayForwarder.lookup_by_sender(sender) do
          {:ok, %{zones: zones}} when is_list(zones) -> zones
          _ -> []
        end

      zone ->
        [zone]
    end
  end

  # ADM-143 review fix (Greptile #1 / CodeRabbit #4): top-of-`handle_info`
  # gate for fresh HELLOs. Returns true when the packet is a HELLO for a
  # SessionID the relay has NOT seen before AND the strict pre-check
  # denied it — i.e. the datagram must be silently dropped before ANY
  # fast-forward path (peer-table forward, QUIC client_map bypass,
  # reverse forward) or the transit/slow admission paths can act on it.
  #
  # "Fresh" means the SessionID is not in the SessionRegistry. A HELLO
  # retransmit on an already-registered session keeps its prior behavior
  # (it is a known-peer or second-peer handshake continuation, not a new
  # admission attempt), and the slow-path gate in
  # `handle_admitted_packet/4` remains the second line of defense for
  # anything that reaches it.
  #
  # When strict mode is off (the default) `HelloPrecheck.check_and_log/2`
  # is a passthrough, so this gate is inert and behavior is
  # byte-for-byte identical to before.
  defp fresh_hello_blocked?(sender, data) do
    case ZtlpRelay.Packet.parse(data) do
      {:ok, %{type: :handshake, msg_type: :hello, session_id: session_id}} ->
        case SessionRegistry.lookup_session(session_id) do
          {:ok, _} ->
            # Existing session — not a fresh admission attempt.
            false

          :error ->
            not admit_fresh_hello?(sender)
        end

      _ ->
        false
    end
  end

  # ADM-143: resolve the sender's zone claim for the HELLO pre-check.
  #
  # A fresh HELLO has no signed zone field. The only zone binding the
  # relay holds for the sender at this point is the zone checked at
  # CLIENT_ROUTE admission, recorded in `:ztlp_forwarded_quic_tuples`
  # as `{:client_zone, sender} -> {zone, inserted_at}` by
  # `do_install_client_route/6`. A sender with such a route presents
  # that zone as its claim; a sender without one is unscoped (nil).
  #
  # CodeRabbit re-review #1: only AUTHENTICATED zone claims reach this
  # store. The unverified dev/staging CLIENT_ROUTE_V2 branches pass nil
  # as `claim_zone`, so an unsigned route never populates `{:client_zone,
  # sender}` and can never satisfy the HELLO allowlist or
  # `require_known_zone`.
  #
  # CodeRabbit re-review #2: an unscoped replacement CLIENT_ROUTE (nil
  # `claim_zone`) DELETES any earlier claim instead of leaving it intact,
  # so the stored claim always matches the latest admission.
  #
  # A claim older than @client_route_ttl_ms is treated as EXPIRED and
  # yields nil: the sweeper deletes stale claims on the same TTL, but
  # until the next sweep tick fires a HELLO could otherwise satisfy
  # `require_known_zone` with a claim whose client_map route is already
  # gone (CodeRabbit review #3).
  defp hello_precheck_zone(sender) do
    if :ets.info(:ztlp_forwarded_quic_tuples, :name) != :undefined do
      case :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_zone, sender}) do
        [{{:client_zone, ^sender}, {zone, inserted_at}}]
            when is_binary(zone) and byte_size(zone) > 0 ->
          now_ms = System.monotonic_time(:millisecond)

          if is_integer(inserted_at) and now_ms - inserted_at <= @client_route_ttl_ms do
            zone
          else
            nil
          end

        _ ->
          nil
      end
    else
      nil
    end
  end

  # HELLO packets — first message of a new handshake.
  # If gateways are configured, forward the HELLO to a gateway and track
  # the session for bidirectional forwarding (client <-> relay <-> gateway).
  # Otherwise, creates a HALF_OPEN session with peer_a = sender (legacy).
  defp handle_admitted_packet(
         %{type: :handshake, msg_type: :hello} = parsed,
         data,
         sender,
         state
       ) do
    session_id = parsed.session_id

    case SessionRegistry.lookup_session(session_id) do
      {:ok, {peer_a, peer_b, pid}} ->
        cond do
          # Known peer retransmit on a half-open session with no gateway yet —
          # try to upgrade to gateway-forwarded session now (the gateway may have
          # registered since the first HELLO was received).
          sender == peer_a and peer_b == nil and GatewayForwarder.enabled?() ->
            Logger.info(
              "Upgrading half-open session #{Base.encode16(session_id)} to gateway-forwarded " <>
                "(HELLO retransmit from #{inspect(sender)})"
            )

            # Clean up the old half-open session
            if is_pid(pid), do: Session.close(pid)
            SessionRegistry.unregister_session(session_id)

            # Re-create as gateway-forwarded
            forward_hello_to_gateway(session_id, data, sender, parsed, state)

          # Known peer — forward normally
          sender == peer_a or sender == peer_b ->
            Logger.debug("Received HELLO from known peer #{inspect(sender)}")
            :ok

          # Half-open session, this is the second peer.
          # ADM-143 CodeRabbit security fix: run the strict admission
          # pre-check BEFORE recording the sender as peer_b. An attacker
          # who learns an active half-open SessionID must not be able to
          # complete the handshake (and have their packets forwarded to
          # peer_a) without passing the configured IP/zone policy.
          # ADM-143 CodeRabbit r30: also resolve the sender's zone from
          # the gateway registry when it is not a client (registered gateways
          # have no client-zone claim). Fail-closed for unknown senders.
          # See `admit_second_peer_with_gateway?/1` for the full rationale.
          peer_b == nil and is_pid(pid) ->
            if admit_second_peer_with_gateway?(sender) do
              case Session.set_peer_b(pid, sender) do
                :ok ->
                  Logger.debug(
                    "HELLO from second peer #{inspect(sender)} — session #{Base.encode16(session_id)} now ESTABLISHED"
                  )

                  # Forward this HELLO to peer_a
                  {dest_ip, dest_port} = peer_a
                  :gen_udp.send(state.socket, dest_ip, dest_port, data)
                  Stats.increment(:forwarded)

                {:error, _} ->
                  Logger.debug(
                    "Received HELLO from #{inspect(sender)} but session already established"
                  )
              end
            else
              # Rejected by the strict pre-check (already logged +
              # counted by HelloPrecheck.check_and_log/2): drop before
              # ANY session mutation or forwarding.
              :ok
            end

          true ->
            Logger.debug(
              "Received HELLO from unknown peer #{inspect(sender)} on existing session"
            )
        end

      :error ->
        # New session — apply transit admission policy when configured.
        #
        # SECURITY (SEC-209): When the relay role is :transit, do NOT register
        # or forward a new session unless the packet carries a valid Relay
        # Admission Token (RAT). Without this check, a tokenless HELLO from an
        # attacker-controlled UDP endpoint could establish relay forwarding.
        #
        # ADM-143 review fix (CodeRabbit #4): the strict sender/zone
        # pre-check runs BEFORE either role branch can create a session or
        # forward. RAT validation alone does NOT enforce the configured
        # sender blocklist or known-zone requirement, so without this gate
        # transit traffic could bypass strict admission entirely (and the
        # `hello_precheck_rejected_total` counter would never move). The
        # pre-check is a passthrough when strict mode is off (the default),
        # so transit behavior is unchanged for unconfigured relays.
        #
        # For other roles (:ingress, :service, :all), preserve existing
        # behavior: forward to gateway if enabled, else create half-open.
        if admit_fresh_hello?(sender) do
          if Config.relay_role() == :transit do
            case Transit.accept_packet?(parsed, sender) do
              {:accept, :new_session, _rat} ->
                # Transit.accept_packet? already registered the session; we just
                # need to forward the HELLO so peers can complete the handshake.
                maybe_forward_hello(session_id, data, sender, parsed, state)

              {:accept, :existing_session} ->
                :ok

              {:accept, :peer_b_learned} ->
                :ok

              :drop ->
                Logger.debug(
                  "Transit role: dropped HELLO from #{inspect(sender)} — no session, no valid RAT"
                )

                Stats.increment(:dropped_no_admission)
            end
          else
            # ADM-143: sender/zone pre-check for fresh HELLO admission.
            #
            # A fresh HELLO carries no authenticated zone claim of its own
            # (the zone binding is installed later, at CLIENT_ROUTE
            # admission). When the operator enables strict pre-check
            # (`ZTLP_RELAY_STRICT_ZONE_PRECHECK=true`), the relay consults
            # the sender-IP blocklist and the zone allowlist/blocklist
            # BEFORE spending any gateway-forwarding or session-creation
            # work on this packet. A HELLO from a sender with an
            # already-installed zone-scoped client_map route carries that
            # route's zone as its claim; otherwise the claim is nil.
            #
            # Rejections are SILENT (no reply packet — the sender sees a
            # timeout, same as every other relay refusal) and counted in
            # `hello_precheck_rejected_total` so operators can observe
            # flood drops. When strict mode is not configured (the
            # default), `HelloPrecheck.check_and_log/2` is a passthrough
            # and behavior is byte-for-byte identical to before.
            if GatewayForwarder.enabled?() do
              forward_hello_to_gateway(session_id, data, sender, parsed, state)
            else
              create_half_open_session(session_id, sender)
            end
          end
        else
          # Already logged + counted by HelloPrecheck.check_and_log/2
          # (via admit_fresh_hello?/1 above). Fail closed: no session,
          # no forwarding, no reply — for BOTH role branches.
          :ok
        end
    end
  end

  # HELLO_ACK packets — second message, completing the relay's view
  # of the session. If the session is HALF_OPEN, this learns peer_b
  # and transitions to ESTABLISHED.
  defp handle_admitted_packet(
         %{type: :handshake, msg_type: :hello_ack} = parsed,
         data,
         sender,
         state
       ) do
    session_id = parsed.session_id

    case SessionRegistry.lookup_session(session_id) do
      {:ok, {peer_a, peer_b, pid}} ->
        cond do
          # Known peer — forward to the other
          sender == peer_a ->
            if peer_b != nil do
              {dest_ip, dest_port} = peer_b
              :gen_udp.send(state.socket, dest_ip, dest_port, data)
              Stats.increment(:forwarded)

              if is_pid(pid), do: Session.forward(pid)
            end

          sender == peer_b ->
            {dest_ip, dest_port} = peer_a
            :gen_udp.send(state.socket, dest_ip, dest_port, data)
            Stats.increment(:forwarded)

            if is_pid(pid), do: Session.forward(pid)

          # Half-open session, this is the second peer.
          # ADM-143 CodeRabbit security fix: strict admission pre-check
          # BEFORE recording the sender as peer_b — see the HELLO branch
          # above for the full rationale.
          # ADM-143 CodeRabbit r30: also resolve the sender's zone from
          # the gateway registry when it is not a client (registered gateways
          # have no client-zone claim). Fail-closed for unknown senders.
          # See `admit_second_peer_with_gateway?/1` for the full rationale.
          peer_b == nil and is_pid(pid) ->
            if admit_second_peer_with_gateway?(sender) do
              case Session.set_peer_b(pid, sender) do
                :ok ->
                  Logger.debug(
                    "HELLO_ACK from second peer #{inspect(sender)} — session #{Base.encode16(session_id)} now ESTABLISHED"
                  )

                  # Forward HELLO_ACK to peer_a
                  {dest_ip, dest_port} = peer_a
                  :gen_udp.send(state.socket, dest_ip, dest_port, data)
                  Stats.increment(:forwarded)

                {:error, _} ->
                  Logger.debug(
                    "Received HELLO_ACK from #{inspect(sender)} but session not half-open"
                  )
              end
            else
              :ok
            end

          true ->
            Logger.debug("Received HELLO_ACK from unknown peer #{inspect(sender)}")
        end

      :error ->
        Logger.debug("Received HELLO_ACK for unknown session from #{inspect(sender)}")
    end
  end

  # All other packets (data, rekey, close, ping/pong, non-HELLO handshake).
  # The relay's core job: look up the SessionID in the registry to find the
  # OTHER peer's address, then forward the raw packet unchanged.  The relay
  # never decrypts, modifies, or inspects the payload — it's an opaque
  # forwarder keyed on SessionID.
  #
  # VIP intercept: if the session is from an iOS VIP client and the packet
  # targets a VIP-proxied service, the VIP TCP terminator handles it.
  defp handle_admitted_packet(parsed, data, sender, state) do
    session_id = parsed.session_id

    case SessionRegistry.lookup_session(session_id) do
      {:ok, {peer_a, peer_b, pid}} ->
        # VIP intercept: try VIP TCP termination first for data packets from peer_a.
        # PARKED: relay-side VIP termination is off by default (see
        # VipTcpTerminator.handle_vip_packet/4 and HANDOFF-2026-09-13). The
        # `vip_enabled?` check here keeps the packet hot path free of the
        # terminator entirely unless an operator turns it on.
        if parsed.type == :data_compact and sender == peer_a and ZtlpRelay.Config.vip_enabled?() do
          case VipTcpTerminator.handle_vip_packet(parsed, data, sender, state.socket) do
            :vip_handled ->
              Stats.increment(:vip_packets_processed)
              if is_pid(pid), do: Session.forward(pid)

            :not_vip_service ->
              forward_classic(data, sender, peer_a, peer_b, pid, state)

            :vip_error ->
              Logger.debug("VIP processing failed for session #{Base.encode16(session_id)}")
              forward_classic(data, sender, peer_a, peer_b, pid, state)
          end
        else
          forward_classic(data, sender, peer_a, peer_b, pid, state)
        end

      :error ->
        # Session not in SessionRegistry — try GatewayForwarder
        case GatewayForwarder.lookup(session_id) do
          {:ok, %{client: client_addr, gateway: gateway_addr}} ->
            cond do
              sender == client_addr ->
                {dest_ip, dest_port} = gateway_addr
                :gen_udp.send(state.socket, dest_ip, dest_port, data)
                Stats.increment(:forwarded)

              sender == gateway_addr ->
                {dest_ip, dest_port} = client_addr
                :gen_udp.send(state.socket, dest_ip, dest_port, data)
                Stats.increment(:forwarded)

              true ->
                {sender_ip, sender_port} = sender
                {_gw_ip, gw_port} = gateway_addr

                cond do
                  sender_ip in GatewayForwarder.known_gateway_ips() and sender_port == gw_port ->
                    {dest_ip, dest_port} = client_addr
                    :gen_udp.send(state.socket, dest_ip, dest_port, data)
                    Stats.increment(:forwarded)

                  sender_ip not in GatewayForwarder.known_gateway_ips() ->
                    Logger.debug(
                      "Session-ID routed (GW-fwd): #{Base.encode16(session_id)} " <>
                        "from #{inspect(sender)} -> forwarding to gateway"
                    )

                    {dest_ip, dest_port} = gateway_addr
                    :gen_udp.send(state.socket, dest_ip, dest_port, data)
                    Stats.increment(:forwarded)

                  true ->
                    Logger.debug(
                      "Unknown sender #{inspect(sender)} for GW-forwarded session #{Base.encode16(session_id)}"
                    )
                end
            end

          :error ->
            if state.mesh_enabled do
              mesh_route_packet(session_id, data, sender, state)
            else
              Logger.debug(
                "No session found for #{Base.encode16(session_id)} from #{inspect(sender)}"
              )

              :ok
            end
        end
    end
  end

  # Forward a HELLO packet to a gateway (when gateway forwarding is enabled)
  # or create a half-open session (when gateway forwarding is disabled).
  # Used by the transit admission path to avoid double-registration.
  #
  # SECURITY (SEC-201 double-session fix): When called from the transit path
  # (after Transit.accept_packet?/2 has already registered a half-open session),
  # we must NOT register a second session or start a second Session process for
  # the same SessionID. The old half-open Session's 30-second timer would then
  # expire and delete the registry entry, including the newer gateway session.
  #
  # Instead, reuse the existing session: update its peer_b to the gateway
  # address and forward the HELLO. The existing Session process remains the
  # owner of the registry entry.
  defp maybe_forward_hello(session_id, data, sender, parsed, state) do
    if GatewayForwarder.enabled?() do
      # Check if Transit already created a half-open session
      case SessionRegistry.lookup_session(session_id) do
        {:ok, {_peer_a, nil, pid}} when is_pid(pid) ->
          # Session exists and is half-open — upgrade it to gateway-forwarded
          Logger.debug(
            "Transit: upgrading half-open session #{Base.encode16(session_id)} to gateway-forwarded"
          )

          forward_hello_to_gateway_existing_session(session_id, data, sender, parsed, state, pid)

        _ ->
          # No existing session — create one via the normal path
          forward_hello_to_gateway(session_id, data, sender, parsed, state)
      end
    else
      # Session already registered by Transit.accept_packet?/2 — just log
      Logger.debug("Transit: session #{Base.encode16(session_id)} established via RAT")
    end
  end

  # Classic opaque relay forwarding — the path that never changes.
  defp forward_classic(data, sender, peer_a, peer_b, pid, state) do
    cond do
      # Known peer_a — forward to peer_b
      sender == peer_a and peer_b != nil ->
        send_forward(state.socket, peer_b, data, pid)

      # Known peer_b — forward to peer_a
      sender == peer_b ->
        send_forward(state.socket, peer_a, data, pid)

      # Unrecognized sender - drop the packet
      sender != peer_a and sender != peer_b and peer_b != nil ->
        Stats.increment(:layer2_drops)
        # We don't log this at info level to prevent log pollution from scanning
        Logger.debug("Dropped data packet from unknown peer: #{inspect(sender)}")
        :ok

      # Half-open session, new sender is peer_b.
      # ADM-143 CodeRabbit security fix: the strict admission pre-check
      # runs BEFORE `Session.set_peer_b/2` here as well — a non-HELLO
      # packet (bare DATA after out-of-band setup) from an unknown sender
      # must not be able to become peer_b and have the relay forward it
      # to peer_a without passing the configured IP/zone policy. The
      # known-peer branches above are untouched so legitimate retransmits
      # keep working byte-for-byte.
      #
      # ADM-143 CodeRabbit r30: also resolve the sender's zone from
      # the gateway registry when it is not a client (registered gateways
      # have no client-zone claim). Fail-closed for unknown senders.
      # See `admit_second_peer_with_gateway?/1` for the full rationale.
      peer_b == nil and sender != peer_a and is_pid(pid) ->
        if admit_second_peer_with_gateway?(sender) do
          case Session.set_peer_b(pid, sender) do
            :ok ->
              Logger.debug(
                "Learned peer_b #{inspect(sender)} from data packet — session now ESTABLISHED"
              )

              {dest_ip, dest_port} = peer_a
              :gen_udp.send(state.socket, dest_ip, dest_port, data)
              Stats.increment(:forwarded)

            {:error, _} ->
              :ok
          end
        else
          :ok
        end

      # peer_a sent but peer_b not yet known
      sender == peer_a and peer_b == nil ->
        Logger.debug("Packet from peer_a but peer_b unknown — dropping")

        :ok

      # Unknown sender on existing session — gateway migration or session-ID routing
      true ->
        handle_unknown_sender(data, sender, peer_a, peer_b, pid, state)
    end
  end

  defp handle_unknown_sender(data, sender, peer_a, peer_b, pid, state) do
    {sender_ip, sender_port} = sender
    {peer_b_ip, peer_b_port} = peer_b
    # used in gateway migration detection
    _ = peer_b_ip
    gateway_ips = GatewayForwarder.known_gateway_ips()
    same_port = sender_port == peer_b_port

    cond do
      sender_ip in gateway_ips and same_port ->
        Logger.info("Gateway address migration: peer_b #{inspect(peer_b)} -> #{inspect(sender)}")

        if is_pid(pid), do: Session.update_peer_b(pid, sender)
        SessionRegistry.update_peer_b(state.session_id, sender)

        {dest_ip, dest_port} = peer_a
        :gen_udp.send(state.socket, dest_ip, dest_port, data)
        Stats.increment(:forwarded)
        if is_pid(pid), do: Session.forward(pid)

      sender_ip not in gateway_ips ->
        Logger.debug("Session-ID routed: from #{inspect(sender)} -> forwarding to gateway")

        {dest_ip, dest_port} = peer_b
        :gen_udp.send(state.socket, dest_ip, dest_port, data)
        Stats.increment(:forwarded)
        if is_pid(pid), do: Session.forward(pid)

      state.mesh_enabled ->
        mesh_route_packet(state.session_id, data, sender, state)

      true ->
        Logger.debug(
          "Unknown sender #{inspect(sender)} for session (peer_a=#{inspect(peer_a)} peer_b=#{inspect(peer_b)})"
        )

        :ok
    end
  end

  defp send_forward(socket, {dest_ip, dest_port}, data, pid) do
    :gen_udp.send(socket, dest_ip, dest_port, data)
    Stats.increment(:forwarded)
    if is_pid(pid), do: Session.forward(pid)
  end

  # Forward a HELLO to a configured gateway.
  # Used when no session exists yet — creates a new session.
  defp forward_hello_to_gateway(session_id, data, client_addr, parsed, state) do
    # Wire-decoupling Option C: `dst_svc_id` is now a 16-byte truncated
    # SHA-256 of the canonicalised service name — NOT zero-padded ASCII.
    # We pass the raw 16 bytes through to `pick_gateway_for_service/1`,
    # which hashes each registered gateway's `service_name` and matches
    # by hash. The all-zero special case still means "no service preference,
    # round-robin any gateway" (back-compat with pre-Option-C clients and
    # the legacy CLI path that doesn't set the field).
    #
    # This was previously decoded as `bin_to_list |> take_while != 0 |> to_string`
    # which never matched a registered service NAME against a hashed value
    # — every HELLO fell through to the round-robin fallback and landed on
    # whichever gateway happened to be next in the list (~6/7 wrong with 7
    # tenants registered).
    dst_svc_id = Map.get(parsed, :dst_svc_id)

    pick_result =
      case dst_svc_id do
        nil -> GatewayForwarder.pick_gateway()
        <<0::128>> -> GatewayForwarder.pick_gateway()
        <<hash::binary-size(16)>> -> GatewayForwarder.pick_gateway_for_service(hash)
        _ -> GatewayForwarder.pick_gateway()
      end

    case pick_result do
      {:ok, gateway_addr} ->
        do_forward_hello(session_id, data, client_addr, gateway_addr, parsed, state)

      :error ->
        # No gateways available, fall back to half-open session
        create_half_open_session(session_id, client_addr)
    end
  end

  # Forward a HELLO to a gateway when the session already exists (half-open).
  # Used by the transit path to avoid double-registration: the existing Session
  # process is reused, its peer_b updated to the gateway, and the HELLO forwarded.
  #
  # This prevents the old half-open Session's 30-second timer from deleting the
  # registry entry after the replacement gateway session has been established.
  defp forward_hello_to_gateway_existing_session(session_id, data, client_addr, parsed, state, existing_pid) do
    dst_svc_id = Map.get(parsed, :dst_svc_id)

    pick_result =
      case dst_svc_id do
        nil -> GatewayForwarder.pick_gateway()
        <<0::128>> -> GatewayForwarder.pick_gateway()
        <<hash::binary-size(16)>> -> GatewayForwarder.pick_gateway_for_service(hash)
        _ -> GatewayForwarder.pick_gateway()
      end

    case pick_result do
      {:ok, gateway_addr} ->
        Logger.info(
          "[GatewayFwd] Forwarding HELLO for session #{Base.encode16(session_id)} " <>
            "from #{inspect(client_addr)} to gateway #{inspect(gateway_addr)} (existing session)"
        )

        # Register with GatewayForwarder for response routing
        GatewayForwarder.register_forwarded_session(session_id, client_addr, gateway_addr)

        # Update the existing session's peer_b to the gateway address
        SessionRegistry.update_peer_b(session_id, gateway_addr)

        # Update the existing Session process (transition from HALF_OPEN to ESTABLISHED)
        if is_pid(existing_pid) do
          Session.set_peer_b(existing_pid, gateway_addr)
        end

        # Forward the HELLO to the gateway
        {dest_ip, dest_port} = gateway_addr
        :gen_udp.send(state.socket, dest_ip, dest_port, data)
        Stats.increment(:forwarded)

      :error ->
        # No gateways available — keep the existing half-open session
        Logger.debug(
          "[GatewayFwd] No gateway available for session #{Base.encode16(session_id)}, keeping half-open"
        )
    end
  end

  # Actually forward a HELLO to the gateway and set up the relay-side
  # session bookkeeping.
  #
  # SEC-7 / M3 note: a *fresh* HELLO carries no authenticated zone claim, so
  # there is nothing zone-comparable here — cross-tenant isolation for
  # zone-scoped clients is enforced at CLIENT_ROUTE admission
  # (`do_install_client_route/6` + `ZtlpRelay.ZonePrecheck`), which installs
  # the `{:client_map, sender}` route that confines that client's subsequent
  # packets (HELLO included) to its own zone's gateway. A zone-A client's
  # HELLO therefore rides its zone-checked client_map and can never be
  # fast-forwarded onto a zone-B gateway. Unscoped legacy HELLOs (no
  # CLIENT_ROUTE, no zone) keep the pre-existing round-robin behaviour.
  defp do_forward_hello(session_id, data, client_addr, gateway_addr, _parsed, state) do
    Logger.info(
      "[GatewayFwd] Forwarding HELLO for session #{Base.encode16(session_id)} " <>
        "from #{inspect(client_addr)} to gateway #{inspect(gateway_addr)}"
    )

    # Register with GatewayForwarder for response routing
    GatewayForwarder.register_forwarded_session(session_id, client_addr, gateway_addr)

    # Create a normal session with client=peer_a, gateway=peer_b
    SessionRegistry.register_session(session_id, client_addr, gateway_addr)

    case Session.start_link(
           session_id: session_id,
           peer_a: client_addr,
           peer_b: gateway_addr,
           timeout_ms: Config.session_timeout_ms(),
           half_open_timeout_ms: 30_000
         ) do
      {:ok, pid} ->
        SessionRegistry.update_session_pid(session_id, pid)
        Session.set_peer_b(pid, gateway_addr)

      {:error, reason} ->
        Logger.error("[GatewayFwd] Failed to start session: #{inspect(reason)}")
    end

    # Forward the HELLO to the gateway
    {dest_ip, dest_port} = gateway_addr
    :gen_udp.send(state.socket, dest_ip, dest_port, data)
    Stats.increment(:forwarded)
  end

  # Create a standard half-open relay session (peer-to-peer, no gateway).
  defp create_half_open_session(session_id, sender) do
    Logger.debug("New session #{Base.encode16(session_id)} from #{inspect(sender)}")

    SessionRegistry.register_session(session_id, sender, nil)

    case Session.start_link(
           session_id: session_id,
           peer_a: sender,
           peer_b: nil,
           timeout_ms: Config.session_timeout_ms(),
           half_open_timeout_ms: 30_000
         ) do
      {:ok, pid} ->
        SessionRegistry.update_session_pid(session_id, pid)

      {:error, reason} ->
        Logger.error("Failed to start session: #{inspect(reason)}")
    end
  end

  # Mesh routing: hash the SessionID to find which relay owns it,
  # then forward via InterRelay (single-hop or multi-hop).
  defp mesh_route_packet(session_id, data, sender, state) do
    node_id = get_our_node_id()

    case MeshManager.route(session_id) do
      {:local, :self} ->
        Logger.debug(
          "Mesh: session #{inspect(session_id)} maps to us but not found, from #{inspect(sender)}"
        )

        :ok

      {:forward, next_hop, _full_path} ->
        forward_data =
          InterRelay.forward_packet(data, node_id, ttl: InterRelay.default_ttl(), path: [node_id])

        {dest_ip, dest_port} = next_hop.address
        :gen_udp.send(state.socket, dest_ip, dest_port, forward_data)
        :ok

      {:ok, relay} ->
        forward_data = InterRelay.forward_packet(data, node_id)
        {dest_ip, dest_port} = relay.address
        :gen_udp.send(state.socket, dest_ip, dest_port, forward_data)
        :ok

      :error ->
        Logger.debug("Mesh: no relay found for session #{inspect(session_id)}")
        :ok
    end
  end

  defp format_addr({a, b, c, d}), do: "#{a}.#{b}.#{c}.#{d}"
  defp format_addr(addr), do: inspect(addr)

  # SECURITY (SEC-208): Escape control characters in untrusted identifiers
  # before interpolation into log messages. Without this, an attacker can
  # inject line breaks (or other control characters) into zone_id or
  # service_name fields, forging apparent additional log records under the
  # default single-line text logger format.
  #
  # We escape:
  #   - newline (\n) → \\n
  #   - carriage return (\r) → \\r
  #   - tab (\t) → \\t
  #   - other control chars (0x00-0x1F, 0x7F) → \\xHH
  #
  # This keeps each log call to exactly one line regardless of attacker input.
  @doc false
  def escape_for_log(value) when is_binary(value) do
    for <<char <- value>>, into: <<>>, do: escape_char(char)
  end

  defp escape_char(char) when char in [?\n], do: "\\n"
  defp escape_char(char) when char in [?\r], do: "\\r"
  defp escape_char(char) when char in [?\t], do: "\\t"

  defp escape_char(char) when char <= 0x1F or char == 0x7F do
    "\\x" <> String.downcase(Base.encode16(<<char>>, case: :lower))
  end

  defp escape_char(char), do: <<char>>

  # ---------------------------------------------------------------------------
  # CLIENT_ROUTE Replay Protection Helpers (ADM-143 CodeRabbit Major Security)
  # ---------------------------------------------------------------------------

  defp ensure_replay_table do
    case :ets.whereis(@client_route_replay_table) do
      :undefined ->
        :ets.new(@client_route_replay_table, [:set, :public, :named_table])

      tid ->
        tid
    end
  end

  # Check if a CLIENT_ROUTE HMAC has been replayed. Returns {:ok, now_s} if
  # fresh (with the single clock sample the caller must reuse for its skew
  # check), {:error, :replay} if the frame's FULL acceptance window already
  # saw this HMAC, or {:error, :out_of_window, now_s} if the frame is outside
  # the acceptance window.
  #
  # Key: the HMAC itself. A bucketed key ({hmac, div(timestamp, 300)}) was
  # rejected (Greptile PR #225) because it makes replay detection
  # window-dependent: the same captured frame is acceptable again the
  # moment the clock crosses into the next bucket. The full-window rule
  # (handlers accept abs(now - ts) <= 300) also means a frame with a
  # future timestamp is acceptable for up to 600s of wall clock, so
  # expiry must be measured against the packet's timestamp, not the
  # receipt time — otherwise a clock-ahead client's accepted frame falls
  # out of the cache while still valid and can re-install a route/zone
  # claim for another sender.
  #
  # Retention: entry is kept until the packet's entire accepted timestamp
  # window has ended, i.e. until now > timestamp + @client_route_max_skew_s,
  # measured against the same relay clock (system seconds) the handlers
  # use for acceptance. Expired entries are swept lazily (1 in 20 calls)
  # to bound growth.
  defp check_client_route_replay(hmac, timestamp) do
    table = ensure_replay_table()
    now_s = System.system_time(:second)

    # ADM-143 CodeRabbit Major: return a single sampled clock value so both the
    # replay insertion and the caller's skew check use the exact same timestamp.
    # This prevents a clock-boundary bypass where a frame timestamped T+301 could
    # be accepted if the two checks read the clock on different sides of T+300.
    if abs(now_s - timestamp) <= @client_route_max_skew_s do
      # Sweep entries whose full acceptance window has ended. Lazy: 1 in 20
      # checks, so the amortized cost per admission is one :ets.select_delete
      # every ~20 admissions.
      if :rand.uniform(20) == 1 do
        sweep_deadline_s = now_s - @client_route_max_skew_s

        :ets.select_delete(table, [
          {{:"$1", :"$2"}, [{:<, :"$2", sweep_deadline_s}], [true]}
        ])
      end

      case :ets.insert_new(table, {hmac, timestamp}) do
        true -> {:ok, now_s}
        false -> {:error, :replay}
      end
    else
      # Out-of-window frame: rejected via the shared clock sample. Return the
      # rejection explicitly so the handlers can surface it.
      {:error, :out_of_window, now_s}
    end
  end

  # ---------------------------------------------------------------------------
  # GATEWAY_REGISTER Replay Protection Helpers (ADM-143 CodeRabbit r34 Major)
  # ---------------------------------------------------------------------------

  defp ensure_gateway_replay_table do
    case :ets.whereis(@gateway_replay_table) do
      :undefined ->
        opts =
          case Process.whereis(ZtlpRelay.Supervisor) do
            pid when is_pid(pid) ->
              [:set, :public, :named_table, {:heir, pid, :replay_heir}, read_concurrency: true]

            _ ->
              [:set, :public, :named_table, read_concurrency: true]
          end

        try do
          :ets.new(@gateway_replay_table, opts)
        rescue
          ArgumentError -> :ets.whereis(@gateway_replay_table)
        end

      tid ->
        tid
    end
  end

  # Check whether a gateway registration frame has already been accepted.
  # Returns {:ok, now_s} if fresh (with the single clock sample the caller
  # reuses for its skew check), {:error, :replay} if the frame's FULL
  # acceptance window already saw this exact signed material, or
  # {:error, :out_of_window, now_s} if the frame is outside the ±300 s
  # acceptance window.
  #
  # ADM-143 CodeRabbit r34: the V1 (0x0A), V2 (0x0E) and ADDR (0x0D)
  # registration signatures do NOT bind the UDP sender, and the handlers
  # accept repeated registrations within the timestamp window. Without
  # this cache, replaying a captured valid registration from another
  # endpoint stores the REPLAY sender as an authenticated gateway, and
  # the second-peer admission fallback then supplies its zone to strict
  # admission — an external sender with a captured registration and a
  # known half-open SessionID could join as peer_b without possessing
  # the zone secret.
  #
  # Key: the frame's full signed material (`signed_data`, which includes
  # the type byte — so a 0x0A frame cannot shadow a 0x0D frame with
  # otherwise identical fields). Same retention rule as the CLIENT_ROUTE
  # cache: kept until the packet's entire accepted timestamp window has
  # ended (timestamp + @client_route_max_skew_s), swept lazily (1 in 20
  # calls) to bound growth.
  #
  # Legitimate registration heartbeats are unaffected: each heartbeat
  # carries a fresh timestamp, so each is a new cache key. The only
  # frames this rejects are byte-identical replays of an already-accepted
  # frame within its window — exactly the captured-registration attack.
  defp check_gateway_replay(signed_data, timestamp) do
    table = ensure_gateway_replay_table()
    now_s = System.system_time(:second)

    if abs(now_s - timestamp) <= @client_route_max_skew_s do
      # Sweep entries whose full acceptance window has ended. Lazy: 1 in 20
      # checks, so the amortized cost per registration is one
      # :ets.select_delete every ~20 registrations.
      if :rand.uniform(20) == 1 do
        sweep_deadline_s = now_s - @client_route_max_skew_s

        :ets.select_delete(table, [
          {{:"$1", :"$2"}, [{:<, :"$2", sweep_deadline_s}], [true]}
        ])
      end

      case :ets.insert_new(table, {signed_data, timestamp}) do
        true -> {:ok, now_s}
        false -> {:error, :replay}
      end
    else
      # Out-of-window frame: rejected via the shared clock sample. Return
      # the rejection explicitly so the handlers can surface it.
      {:error, :out_of_window, now_s}
    end
  end
end
