defmodule ZtlpRelay.GatewayForwarder do
  @moduledoc """
  Forwards ZTLP handshake packets between clients and gateways.

  When a relay has configured gateways (`ZTLP_RELAY_GATEWAYS`), HELLO packets
  from clients are forwarded to the gateway. The gateway's response (HELLO_ACK)
  is forwarded back to the client through the relay. This enables clients behind
  UDP-hostile NATs to complete Noise_XX handshakes with gateways they can't
  reach directly.

  ## Session Lifecycle

  1. Client sends HELLO to relay
  2. Relay forwards HELLO to gateway (peer_a = client, peer_b = gateway)
  3. Gateway responds with HELLO_ACK to relay
  4. Relay forwards HELLO_ACK back to client
  5. Client sends HANDSHAKE_FINISH to relay → forwarded to gateway
  6. All subsequent data packets are relayed bidirectionally

  This is transparent to both client and gateway — the relay acts as a
  packet-level forwarder. The Noise_XX handshake and encrypted data are
  never decrypted by the relay (zero-trust property preserved).
  """

  use GenServer

  require Logger

  alias ZtlpRelay.Config

  @type gateway_session :: %{
          client: {:inet.ip_address(), non_neg_integer()},
          gateway: {:inet.ip_address(), non_neg_integer()},
          created_at: integer()
        }

  @type dynamic_gateway :: %{
          address: {:inet.ip_address(), non_neg_integer()},
          node_id: binary(),
          service_name: String.t(),
          expires_at: integer(),
          registered_at: integer(),
          authenticated: boolean()
        }

  @type state :: %{
          gateways: [{:inet.ip_address(), non_neg_integer()}],
          dynamic_gateways: [dynamic_gateway()],
          sessions: %{binary() => gateway_session()},
          gateway_index: non_neg_integer()
        }

  # ETS table name for peer→session lookups. Populated as a write-through
  # index from the in-memory `sessions` map. See `lookup_by_peer/1`.
  @peer_table :ztlp_gateway_peers

  # Client API

  @doc "Start the gateway forwarder."
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @doc """
  Check if gateway forwarding is enabled.
  Returns true if static gateways are configured OR if any dynamic gateways
  are registered (the forwarder process must be running).
  """
  @spec enabled?() :: boolean()
  def enabled? do
    case GenServer.whereis(__MODULE__) do
      nil ->
        Config.gateway_addresses() != []

      _pid ->
        GenServer.call(__MODULE__, :enabled?)
    end
  end

  @doc """
  Register a forwarded session. Called when a HELLO is forwarded to a gateway.
  Maps the session_id to {client_addr, gateway_addr}.
  """
  @spec register_forwarded_session(binary(), {atom(), integer()}, {atom(), integer()}) :: :ok
  def register_forwarded_session(session_id, client_addr, gateway_addr) do
    GenServer.cast(__MODULE__, {:register, session_id, client_addr, gateway_addr})
  end

  @doc """
  Look up a forwarded session by session_id.
  Returns {:ok, %{client: addr, gateway: addr}} or :error.
  """
  @spec lookup(binary()) :: {:ok, gateway_session()} | :error
  def lookup(session_id) do
    GenServer.call(__MODULE__, {:lookup, session_id})
  end

  @doc """
  Update the client address for a forwarded session (NAT rebinding).
  Called when a client's UDP source port changes mid-session.
  """
  @spec update_client_addr(binary(), {:inet.ip_address(), non_neg_integer()}) :: :ok
  def update_client_addr(session_id, new_client_addr) do
    GenServer.cast(__MODULE__, {:update_client, session_id, new_client_addr})
  end

  @doc """
  Pick a gateway address to forward to (round-robin).
  Returns {:ok, {ip, port}} or :error if no gateways configured.
  """
  @spec pick_gateway() :: {:ok, {:inet.ip_address(), non_neg_integer()}} | :error
  def pick_gateway do
    GenServer.call(__MODULE__, :pick_gateway)
  end

  @doc """
  Pick a gateway that handles the given service name.
  Prefers dynamic gateways registered for this service; falls back to
  static gateways if no dynamic match. Returns :error if none available.
  """
  @spec pick_gateway_for_service(String.t() | <<_::128>>) ::
          {:ok, {:inet.ip_address(), non_neg_integer()}} | :error
  def pick_gateway_for_service(service_name) do
    GenServer.call(__MODULE__, {:pick_gateway_for_service, service_name})
  end

  @doc """
  Like `pick_gateway_for_service/1`, but additionally returns the
  SELECTED registration's own `{address, service_name, node_id}` tuple.

  SECURITY (CWE-863): callers that feed a zone pre-check MUST use this
  instead of resolving the service name from the picked address with
  `lookup_service_name/1`. When two registrations share the same
  `{ip, port}` (e.g. two gateways behind one NAT address registering
  different zones), `lookup_service_name/1` returns the FIRST live
  registration at that address, which may not be the registration the
  round-robin actually selected — the pre-check would then evaluate the
  WRONG zone. Returning the registration's own `service_name` makes the
  pre-check input authoritative.

  SECURITY (CWE-863, different-address aliases): the returned
  `node_id` is the SELECTED registration's OWN NodeID. Callers must
  feed THAT `node_id` (never a caller-supplied one, never `nil`) into
  `has_v2_registration/1` when the selected registration is an
  unscoped/legacy alias: the same NodeID may hold a live `gw:<zone>`
  registration at a DIFFERENT `{ip, port}` (reconnects, dual-homed
  gateways), and the legacy alias at the picked address would otherwise
  slip past the V2 zone policy that the live V2 registration enforces.

  Returns `{:ok, {address, service_name, node_id}}` or `:error`.
  """
  @spec pick_gateway_with_service(String.t() | <<_::128>>) ::
          {:ok, {{:inet.ip_address(), non_neg_integer()}, String.t(), binary()}} | :error
  def pick_gateway_with_service(service_name) do
    GenServer.call(__MODULE__, {:pick_gateway_with_service, service_name})
  end

  @doc """
  Look up the registered service name (routing key) for a gateway
  address. Returns `{:ok, service_name}` when a live (non-expired)
  dynamic registration exists for the address, else `:error`.

  NOTE: when multiple live registrations share the same address this
  returns the FIRST match, which is not necessarily the registration a
  gateway selection round-robin picked. Callers that zone-pre-check a
  selected gateway must use `pick_gateway_with_service/1` instead,
  which returns the selected registration's own `{address,
  service_name}` tuple (CWE-863).
  """
  @spec lookup_service_name({:inet.ip_address(), non_neg_integer()}) ::
          {:ok, String.t()} | :error
  def lookup_service_name(address) do
    GenServer.call(__MODULE__, {:lookup_service_name, address})
  end

  @doc """
  Exact service-name lookup (V2 zone-keyed path).

  Matches ONLY by exact `service_name` equality — no NodeID tier, no
  service-hash tier, regardless of the input's byte length. This is the
  correct lookup for `"gw:" <> zone` keys: a 13-byte zone produces a
  16-byte key that would otherwise be indistinguishable from a raw
  NodeID/hash binary in `pick_gateway_with_service/1`'s 16-byte branch,
  where an unrelated NodeID pin could match first. By restricting the
  match to exact service_name only, a V2 zone key NEVER collides with
  an unrelated registration.

  Returns `{:ok, {address, service_name, node_id}}` or `:error`.
  """
  @spec pick_gateway_by_service_name(String.t()) ::
          {:ok, {{:inet.ip_address(), non_neg_integer()}, String.t(), binary()}} | :error
  def pick_gateway_by_service_name(service_name) do
    GenServer.call(__MODULE__, {:pick_gateway_by_service_name, service_name})
  end

  @doc """
  Check if an address or NodeID has an active V2 registration (`gw:<zone>` prefix).
  Returns `{:ok, zone_id}` when found, `:error` otherwise.

  Used by zone pre-check to enforce zone policy for dual-registered V1+V2 gateways.
  """
  @spec has_v2_registration({:inet.ip_address(), non_neg_integer()} | binary()) ::
          {:ok, String.t()} | :error
  def has_v2_registration(addr_or_node_id) do
    GenServer.call(__MODULE__, {:has_v2_registration, addr_or_node_id})
  end

  @doc """
  Return ALL live V2 (`"gw:" <> _`) service names matching the given
  address or NodeID. Returns a list (possibly empty) of distinct zone
  ids.

  Unlike `has_v2_registration/1` (which returns only the FIRST match),
  this returns EVERY live V2 registration — necessary for the CWE-863
  different-address alias check where the same NodeID may hold multiple
  `gw:<zone>` registrations at different `{ip, port}`s (reconnects,
  dual-homed gateways). The caller MUST run `ZonePrecheck.check/2`
  against EVERY returned zone and deny if ANY conflicts with the
  sender's zone.
  """
  @spec v2_service_names_for({:inet.ip_address(), non_neg_integer()} | binary()) :: [String.t()]
  def v2_service_names_for(addr_or_node_id) do
    GenServer.call(__MODULE__, {:v2_service_names_for, addr_or_node_id})
  end

  @doc """
  Register a dynamically-discovered gateway.
  Called when the relay receives a GATEWAY_REGISTER packet.
  The address is the source address of the UDP packet (works behind NAT).
  """
  @spec register_dynamic_gateway(
          {:inet.ip_address(), non_neg_integer()},
          binary(),
          String.t(),
          non_neg_integer(),
          boolean()
        ) :: :ok
  def register_dynamic_gateway(address, node_id, service_name, ttl, authenticated \\ false) do
    GenServer.cast(__MODULE__, {:register_dynamic, address, node_id, service_name, ttl, authenticated})
  end

  @doc "List currently registered dynamic gateways."
  @spec dynamic_gateways() :: [dynamic_gateway()]
  def dynamic_gateways do
    GenServer.call(__MODULE__, :dynamic_gateways)
  end

  @doc "Count of active forwarded sessions."
  @spec count() :: non_neg_integer()
  def count do
    GenServer.call(__MODULE__, :count)
  end

  @doc """
  Look up a dynamic gateway registration by its source address ({ip, port}
  as seen by the relay). Returns `{:ok, %{zone: zone | nil, zones: zones,
  service_name: name}}` when the address has a live (non-expired)
  registration, `:error` otherwise.

  ADM-143 CodeRabbit r30: the second-peer admission gate uses this to
  resolve a registered gateway's zone when it joins a half-open session —
  gateways install no client-zone claim, so the HELLO pre-check would
  otherwise deny them under `require_known_zone`.

  ADM-143 CodeRabbit r34: `:zones` lists the zones of EVERY live
  AUTHENTICATED registration at the address (deduped, sorted) — an
  endpoint holding authenticated `gw:zoneA` and `gw:zoneB`
  registrations resolves both. Zone admission for a second-peer join
  must come from this list (admit when ANY authenticated zone is
  allowed), never from the first address match: registrations refresh
  out of order, so a first-match lookup alternates between admission
  and rejection as entries are refreshed, and an unverified entry
  shadowing an authenticated one would wrongly deny the join under
  `require_known_zone`. `:zone` is kept for the single-registration
  common case: `List.first(zones)`. Unauthenticated (dev/staging
  unverified) registrations are excluded from BOTH fields — they stay
  usable for routing but can never supply a zone claim.
  """
  @spec lookup_by_sender({:inet.ip_address(), :inet.port_number()}) ::
          {:ok, %{zone: String.t() | nil, zones: [String.t()], service_name: String.t()}}
          | :error
  def lookup_by_sender(address) do
    GenServer.call(__MODULE__, {:lookup_by_sender, address})
  end

  @doc """
  Returns the set of all known gateway IP addresses (both static config
  and dynamically registered). Used by the relay to recognize packets from
  gateways whose source IP differs from the registered peer_b (e.g., AWS
  VPC internal IP vs public Elastic IP).
  """
  @spec known_gateway_ips() :: MapSet.t(:inet.ip_address())
  def known_gateway_ips do
    case GenServer.whereis(__MODULE__) do
      nil ->
        # Not started — fall back to static config
        Config.gateway_addresses()
        |> Enum.map(fn {ip, _port} -> ip end)
        |> MapSet.new()

      _pid ->
        GenServer.call(__MODULE__, :known_gateway_ips)
    end
  end

  @doc "Clear all dynamic gateways and forwarded sessions (for testing)."
  @spec clear_all() :: :ok
  def clear_all do
    GenServer.call(__MODULE__, :clear_all)
  end

  @doc """
  Look up a forwarded session by peer address (the {ip, port} of either
  the client or the gateway). Returns `{:ok, session_id, other_peer_addr}`
  if the sender is one of the two peers of an established forwarded
  session, otherwise `:error`.

  This is the fast-path used by the UDP listener to forward Noise transport
  packets (which lack ZTLP headers) between peers after the handshake has
  completed. The lookup is an O(1) ETS read with no GenServer hop, so it
  is safe to call on every inbound packet.

  The ETS table `@peer_table` is populated as a write-through index from
  `handle_cast({:register, ...})` and cleaned up alongside the session map.
  """
  @spec lookup_by_peer({:inet.ip_address(), :inet.port_number()}) ::
          {:ok, binary(), {:inet.ip_address(), :inet.port_number()}} | :error
  def lookup_by_peer(sender) do
    case :ets.lookup(@peer_table, sender) do
      [{^sender, session_id, other_peer}] -> {:ok, session_id, other_peer}
      [] -> :error
    end
  end

  # GenServer callbacks

  @doc """
  Compute the 16-byte truncated SHA-256 of a canonicalised service name.

  Mirrors `proto/src/tunnel.rs::encode_service_name` and
  `gateway/lib/ztlp_gateway/packet.ex::service_hash/1` so the relay can
  resolve incoming HELLO `dst_svc_hash` bytes back to the registered
  gateway's `service_name` string. Canonicalisation: ASCII lowercase +
  trailing-dot strip, then SHA-256, then take the first 16 bytes.

  Public so test code can pin the wire encoding without re-implementing it.
  """
  @spec service_hash(String.t()) :: <<_::128>>
  def service_hash(name) when is_binary(name) do
    canon = name |> String.downcase() |> String.trim_trailing(".")
    :crypto.hash(:sha256, canon) |> :binary.part(0, 16)
  end

  @impl true
  def init(_opts) do
    gateways = Config.gateway_addresses()

    if gateways != [] do
      Logger.info(
        "[GatewayForwarder] Gateway forwarding enabled for #{length(gateways)} static gateway(s): #{inspect(gateways)}"
      )
    end

    # Public ETS table for peer→session lookups. Used by the UDP listener
    # to forward post-handshake Noise transport packets (which have no
    # ZTLP header and thus fail the magic check in the pipeline).
    # Layout: {peer_addr, session_id, other_peer_addr}
    :ets.new(@peer_table, [
      :named_table,
      :set,
      :public,
      read_concurrency: true,
      write_concurrency: true
    ])

    # Always schedule cleanup (for sessions and dynamic gateway expiry)
    Process.send_after(self(), :cleanup, 60_000)

    {:ok, %{gateways: gateways, dynamic_gateways: [], sessions: %{}, gateway_index: 0}}
  end

  @impl true
  def handle_cast({:register_dynamic, address, node_id, service_name, ttl, authenticated}, state) do
    blocked = Config.blocked_gateway_addresses()

    if MapSet.member?(blocked, address) do
      Logger.info(
        "[GatewayForwarder] Blocked gateway registration from #{inspect(address)} " <>
          "(node #{Base.encode16(node_id)}, service=#{service_name}) — on block list"
      )

      # Remove any existing entry for this blocked gateway (decommission cleanup)
      dynamic =
        Enum.reject(state.dynamic_gateways, fn gw ->
          gw.address == address
        end)

      {:noreply, %{state | dynamic_gateways: dynamic}}
    else
      now = System.monotonic_time(:second)
      expires_at = now + ttl

      # Remove any existing entry for this node_id + service_name, then add fresh
      dynamic =
        Enum.reject(state.dynamic_gateways, fn gw ->
          gw.node_id == node_id and gw.service_name == service_name
        end)

      new_entry = %{
        address: address,
        node_id: node_id,
        service_name: service_name,
        expires_at: expires_at,
        registered_at: System.monotonic_time(:millisecond),
        authenticated: authenticated
      }

      # Setup NAT 5-tuple table for transparent 0.0.0.0 bypass via the Elixir relay.
      if :ets.info(:ztlp_forwarded_quic_tuples, :name) == :undefined do
        :ets.new(:ztlp_forwarded_quic_tuples, [
          :named_table,
          :public,
          :set,
          read_concurrency: true,
          write_concurrency: true
        ])
      end

      # Indexing tuples explicitly bound exclusively to registered gateways natively.
      :ets.insert(:ztlp_forwarded_quic_tuples, {:gateway_addr, address})

      Logger.info(
        "[GatewayForwarder] Registered dynamic gateway #{Base.encode16(node_id)} " <>
          "service=#{service_name} addr=#{inspect(address)} ttl=#{ttl}s"
      )

      {:noreply, %{state | dynamic_gateways: [new_entry | dynamic]}}
    end
  end

  def handle_cast({:register, session_id, client_addr, gateway_addr}, state) do
    session = %{
      client: client_addr,
      gateway: gateway_addr,
      created_at: System.monotonic_time(:millisecond)
    }

    sessions = Map.put(state.sessions, session_id, session)

    # Write-through to the public ETS peer index so the UDP listener can
    # forward post-handshake Noise transport packets without a GenServer hop.
    # Both directions are inserted so either peer can find the other.
    #
    # SECURITY (SEC-201): Each session gets its own entry in the peer table,
    # keyed by the actual client/gateway address tuple. Multiple sessions to
    # the same gateway no longer overwrite each other's client mappings —
    # each client maintains an independent route to its gateway.
    :ets.insert(@peer_table, {client_addr, session_id, gateway_addr})
    :ets.insert(@peer_table, {gateway_addr, session_id, client_addr})

    Logger.debug(
      "[GatewayForwarder] Registered forwarded session #{Base.encode16(session_id)}: " <>
        "client=#{inspect(client_addr)} gateway=#{inspect(gateway_addr)}"
    )

    {:noreply, %{state | sessions: sessions}}
  end

  def handle_cast({:update_client, session_id, new_client_addr}, state) do
    case Map.get(state.sessions, session_id) do
      nil ->
        {:noreply, state}

      session ->
        # Update both the in-memory map and the ETS peer index. Delete the
        # stale client_addr→session entry and write the new one. The gateway
        # side already points at the new client by virtue of the second
        # insert below.
        :ets.delete(@peer_table, session.client)
        :ets.insert(@peer_table, {new_client_addr, session_id, session.gateway})
        :ets.insert(@peer_table, {session.gateway, session_id, new_client_addr})

        updated = %{session | client: new_client_addr}
        {:noreply, %{state | sessions: Map.put(state.sessions, session_id, updated)}}
    end
  end

  @impl true
  def handle_call({:lookup, session_id}, _from, state) do
    case Map.get(state.sessions, session_id) do
      nil -> {:reply, :error, state}
      session -> {:reply, {:ok, session}, state}
    end
  end

  def handle_call(:pick_gateway, _from, state) do
    now = System.monotonic_time(:second)

    # No-preference fallback round-robin used by `forward_hello_to_gateway/5`
    # in `udp_listener.ex` when the client's HELLO carries no `dst_svc_hash`
    # (or the all-zero sentinel).
    #
    # SECURITY: filter dynamic registrations to **gateway-prefixed** service
    # names only — `"gw:<zone>"` (V2 zone-keyed form, since v0.30.5) and
    # `"gw-<slug>"` (V1 legacy slug form). Ad-hoc service registrations like
    # `"z2ls-desktop-lrc"` registered from developer desktops would otherwise
    # appear in the round-robin pool and silently misroute tenant traffic to
    # the wrong endpoint. Observed in production 2026-05-25 when a
    # `ztlp connect bootstrap.<zone>` with no --service flag landed on a
    # `z2ls-desktop-lrc` registration at a developer's home IP instead of
    # the tenant gateway.
    #
    # Non-gateway registrations are still reachable via EXPLICIT name/hash
    # through `pick_gateway_for_service/1` — only the no-preference fallback
    # excludes them.
    dynamic_addrs =
      state.dynamic_gateways
      |> Enum.filter(fn gw -> gw.expires_at > now and gateway_service?(gw.service_name) end)
      |> Enum.map(fn gw -> gw.address end)
      |> Enum.uniq()

    all_gateways = state.gateways ++ dynamic_addrs

    case all_gateways do
      [] ->
        {:reply, :error, state}

      _ ->
        index = rem(state.gateway_index, length(all_gateways))
        gateway = Enum.at(all_gateways, index)
        {:reply, {:ok, gateway}, %{state | gateway_index: index + 1}}
    end
  end

  def handle_call({:pick_gateway_for_service, service_name}, _from, state) do
    now = System.monotonic_time(:second)

    # Wire-decoupling Option C: callers may pass either
    #   * a String — the canonical service name (legacy, still supported), or
    #   * a 16-byte binary — the truncated SHA-256 hash of the canonical
    #     service name (the on-wire `dst_svc_hash`, what `forward_hello_to_gateway`
    #     receives directly from the HELLO packet).
    #
    # Match against registered gateways by re-hashing each registration's
    # `service_name` string and comparing 16-byte hashes when the caller
    # passed a hash, or by direct string comparison when the caller passed
    # a name.
    #
    # See `proto/src/tunnel.rs::encode_service_name` and
    # `gateway/lib/ztlp_gateway/packet.ex::service_hash/1`.
    #
    # v0.29.4 STRICT-ROUTING: when the caller passes an explicit non-zero
    # service intent (real hash OR real name) and NO registered gateway
    # matches, we return `:error` directly instead of round-robining over
    # all other registered tenants. The pre-v0.29.4 fallback was a silent
    # cross-tenant route footgun — a CLI asking for `gw-test-org-2` could
    # land on `gw-hermese2e-1779353410` and render the wrong tenant's
    # Bootstrap UI when the gateway-index happened to point that way.
    #
    # The all-zero 16-byte hash (no-service-preference sentinel) keeps the
    # legacy round-robin fallback. `forward_hello_to_gateway` in
    # `udp_listener.ex` already short-circuits nil/<<0::128>> through
    # `pick_gateway/0`, but we honor it here too for direct internal
    # callers that pass us the sentinel by mistake.
    all_zero_hash? = service_name == <<0::128>>

    # Wire-decoupling Option C + NodeID-pin path (v0.30.10+):
    #
    # The 16-byte `dst_svc_hash` from a HELLO can carry one of two
    # routing intents:
    #
    #   1. **NS-resolved NodeID (authoritative tenant pin).** When
    #      `cmd_connect` in the CLI resolves the target via ZTLP-NS
    #      and gets the gateway's NodeID back, it stamps that raw
    #      16-byte NodeID into `dst_svc_hash` (see
    #      `proto/src/bin/ztlp-cli.rs::cmd_connect`,
    #      `dst_routing_override`). This OVERRIDES the `--service`
    #      stamping because the NS NodeID is the canonical tenant pin.
    #
    #   2. **SHA-256(service_name)[:16].** Legacy / explicit-only-`--service`
    #      path used by clients that didn't resolve via NS or that
    #      pre-date the NodeID-pin code.
    #
    # We must match BOTH. NodeID match takes priority because it's the
    # authoritative pin — a coincidental SHA-256 collision with another
    # tenant's service_name (cryptographically improbable but pinned
    # by a regression test) must not steal the route.
    #
    # SEC-7 CodeRabbit re-review (16-byte zone names): a service name
    # that is EXACTLY 16 bytes long is indistinguishable from a raw
    # NodeID/hash binary in the wire format — e.g. a V2 zone key like
    # "gw:1234567890123" is 16 bytes, and legacy Z2LS names like
    # "z2ls-bill-008247" are 16 bytes. Matching ONLY by NodeID and
    # service-hash would silently miss those registrations (the hash of
    # a 16-byte name is NOT the name itself). So the name tier is ALSO
    # consulted for 16-byte inputs, strictly AFTER the NodeID and
    # service-hash tiers — a real NodeID pin still wins over a
    # coincidental name/hash match, and the exact-name match only fires
    # when neither higher tier hit.
    #
    # REMOVED: the exact-service-name fallback from the 16-byte branch.
    # A 16-byte NodeID pin must NEVER match an unrelated service by name.
    # For V2 zone-keyed lookups (caller passes `"gw:" <> zone`), use
    # `pick_gateway_by_service_name/1` which does exact service-name
    # match ONLY (no NodeID/hash tiers). This function handles arbitrary
    # 16-byte inputs (raw NodeID binaries, hash bytes) with the original
    # NodeID + service-hash tiers.
    {nodeid_match_fn, hash_match_fn, name_match_fn} =
      case service_name do
        <<bin::binary-size(16)>> when bit_size(bin) == 128 ->
          {
            fn gw -> gw.node_id == bin end,
            fn gw -> service_hash(gw.service_name) == bin end,
            fn _gw -> false end
          }

        name when is_binary(name) ->
          {
            fn _gw -> false end,
            fn _gw -> false end,
            fn gw -> gw.service_name == name end
          }

        _ ->
          {fn _gw -> false end, fn _gw -> false end, fn _gw -> false end}
      end

    live_gateways =
      state.dynamic_gateways
      |> Enum.filter(fn gw -> gw.expires_at > now end)

    # Priority-ordered lookup: NodeID match first (authoritative), then
    # service-name hash, then exact name string. Each tier returns its
    # unique addresses; we drop to the next tier only if the prior tier
    # found nothing. This ensures a NodeID match wins over a coincidental
    # service-name hash collision, and both win over a coincidental
    # 16-byte exact-name match.
    service_gateways =
      case Enum.filter(live_gateways, nodeid_match_fn) do
        [_ | _] = nodeid_hits ->
          nodeid_hits |> Enum.map(& &1.address) |> Enum.uniq()

        [] ->
          case Enum.filter(live_gateways, hash_match_fn) do
            [_ | _] = hash_hits ->
              hash_hits |> Enum.map(& &1.address) |> Enum.uniq()

            [] ->
              live_gateways
              |> Enum.filter(name_match_fn)
              |> Enum.map(& &1.address)
              |> Enum.uniq()
          end
      end

    # V2 zone-keyed lookups (`"gw:" <> zone`) MUST use
    # `pick_gateway_by_service_name/1` instead — it does an exact
    # service-name match ONLY, so a 13-byte zone (16-byte `"gw:" <> zone`
    # key) can never collide with an unrelated NodeID pin or service-hash.

    case service_gateways do
      [] ->
        # No live gateway registered for the requested service.
        #
        # If the caller passed the all-zero "no preference" sentinel, keep
        # the legacy round-robin fallback (back-compat for pre-Option-C
        # clients and any direct internal caller using the sentinel).
        #
        # Otherwise — explicit service hash or name with no match — we
        # return `:error` and let the call site surface the failure.
        # The QUIC CLIENT_ROUTE path in `udp_listener.ex` already logs
        # `"rejected: no gateway registered for service=..."` on `:error`;
        # the HELLO `forward_hello_to_gateway` path drops into a half-open
        # session that the client times out on.
        if all_zero_hash? do
          all_fallback =
            case state.gateways do
              [] ->
                state.dynamic_gateways
                |> Enum.filter(fn gw -> gw.expires_at > now end)
                |> Enum.map(fn gw -> gw.address end)
                |> Enum.uniq()

              static ->
                static
            end

          case all_fallback do
            [] ->
              {:reply, :error, state}

            _ ->
              index = rem(state.gateway_index, length(all_fallback))
              gateway = Enum.at(all_fallback, index)
              {:reply, {:ok, gateway}, %{state | gateway_index: index + 1}}
          end
        else
          # Strict path: explicit service requested, no match → :error.
          # Do NOT silently route to a different tenant.
          {:reply, :error, state}
        end

      _ ->
        index = rem(state.gateway_index, length(service_gateways))
        gateway = Enum.at(service_gateways, index)
        {:reply, {:ok, gateway}, %{state | gateway_index: index + 1}}
    end
  end

  def handle_call({:pick_gateway_with_service, service_name}, _from, state) do
    now = System.monotonic_time(:second)

    # Same match tiers as `pick_gateway_for_service/1` (NodeID first, then
    # service-hash), but this clause returns the SELECTED registration's
    # own `{address, service_name, node_id}` instead of a bare address.
    #
    # SECURITY (CWE-863): the SEC-7 zone pre-check in `ZtlpRelay.UdpListener`
    # must evaluate the zone of the registration that was actually SELECTED.
    # When several live registrations share one `{ip, port}` (two gateways
    # behind one NAT address, or a V2 `gw:<zone>` registration plus a legacy
    # alias at the same endpoint), resolving the service name back from the
    # address via `lookup_service_name/1` returns whichever registration
    # sorts first — not the selected one. The pre-check would then check the
    # WRONG zone: either admitting a cross-zone route (alias masks a
    # different-zone registration) or denying a legitimate same-zone one
    # (a more-recently-refreshed sibling registration wins the lookup).
    #
    # Candidate selection mirrors `pick_gateway_for_service/1` exactly:
    # priority-ordered tiers, round-robin within the winning tier. The
    # registration attached to the picked address is the pre-check input.
    #
    # Tier semantics (identical to pick_gateway_for_service/1):
    #   * 16-byte input → NodeID tier first (authoritative NS pin), then
    #     service-hash tier. The exact service_name tier is DISABLED for
    #     16-byte inputs: a 16-byte NodeID pin must NEVER match an
    #     unrelated service by name. For V2 zone-keyed lookups (caller
    #     passes `"gw:" <> zone`), use `pick_gateway_by_service_name/1`
    #     which does exact service-name match ONLY (no NodeID/hash tiers).
    #   * other strings → exact service_name match (name tier only).
    #
    # REMOVED: the exact-service-name fallback from the 16-byte branch.
    # A 16-byte NodeID pin must NEVER match an unrelated service by name.
    # For V2 zone-keyed lookups (caller passes `"gw:" <> zone`), use
    # `pick_gateway_by_service_name/1` which does exact service-name
    # match ONLY (no NodeID/hash tiers). This function handles arbitrary
    # 16-byte inputs (raw NodeID binaries, hash bytes) with the original
    # NodeID + service-hash tiers.
    {nodeid_match_fn, hash_match_fn, name_match_fn} =
      case service_name do
        <<bin::binary-size(16)>> when bit_size(bin) == 128 ->
          {
            fn gw -> gw.node_id == bin end,
            fn gw -> service_hash(gw.service_name) == bin end,
            fn _gw -> false end
          }

        name when is_binary(name) ->
          {
            fn _gw -> false end,
            fn _gw -> false end,
            fn gw -> gw.service_name == name end
          }

        _ ->
          {fn _gw -> false end, fn _gw -> false end, fn _gw -> false end}
      end

    live_gateways =
      state.dynamic_gateways
      |> Enum.filter(fn gw -> gw.expires_at > now end)

    # Carry the whole registration (not just the address) so the picked
    # entry's OWN service_name can be returned.
    candidates =
      case Enum.filter(live_gateways, nodeid_match_fn) do
        [_ | _] = nodeid_hits ->
          nodeid_hits

        [] ->
          case Enum.filter(live_gateways, hash_match_fn) do
            [_ | _] = hash_hits ->
              hash_hits

            [] ->
              Enum.filter(live_gateways, name_match_fn)
          end
      end

    case candidates do
      [] ->
        # No match for an explicit intent → strict :error (mirrors
        # pick_gateway_for_service/1). The all-zero sentinel never reaches
        # this function: callers that mean "any gateway" use pick_gateway/0.
        {:reply, :error, state}

      _ ->
        # Round-robin over distinct addresses, identical to
        # pick_gateway_for_service/1 so both functions pick the same
        # endpoint.
        #
        # When several registrations share the picked address (two zones
        # behind one NAT endpoint), return the MOST RECENTLY registered one
        # (`dynamic_gateways` is newest-first: `handle_cast(:register_dynamic)`
        # prepends, and `Enum.max_by/2` returns the first maximal element).
        # That is the registration the relay would forward toward — the same
        # one `lookup_service_name/1` would resolve for that address — so the
        # returned `{address, service_name, node_id}` triple is internally
        # consistent AND authoritative for the zone pre-check.
        #
        # The `node_id` is the SELECTED registration's OWN NodeID: callers
        # feeding `has_v2_registration/1` from the selected registration
        # (CWE-863 different-address aliases) must use it, not any
        # caller-supplied NodeID.
        #
        # NOTE: when the winning tier is the NodeID tier, the candidates are
        # exactly the registrations whose `node_id` matched the pin, so the
        # returned service_name is the NodeID-matched registration's OWN
        # name — never a sibling registration at the same address that did
        # NOT match the pin (CWE-863: the pre-check must see the SELECTED
        # registration's zone, not whichever registration happens to sort
        # first at that address).
        addresses = candidates |> Enum.map(& &1.address) |> Enum.uniq()

        index = rem(state.gateway_index, length(addresses))
        address = Enum.at(addresses, index)

        registration =
          candidates
          |> Enum.filter(fn gw -> gw.address == address end)
          |> Enum.max_by(& &1.registered_at)

        {:reply, {:ok, {registration.address, registration.service_name, registration.node_id}},
         %{state | gateway_index: index + 1}}
    end
  end

  def handle_call({:pick_gateway_by_service_name, service_name}, _from, state) do
    now = System.monotonic_time(:second)

    # Exact service-name match ONLY — no NodeID tier, no service-hash tier.
    #
    # This is the correct lookup for V2 zone-keyed paths (`"gw:" <> zone`).
    # A 13-byte zone produces a 16-byte key that `pick_gateway_with_service/1`
    # would treat as a raw NodeID/hash binary (16-byte branch), where an
    # unrelated NodeID pin could match first. By matching ONLY on exact
    # service_name, a V2 zone key NEVER collides with an unrelated
    # registration.
    #
    # Returns the SELECTED registration's own `{address, service_name,
    # node_id}` tuple (same contract as `pick_gateway_with_service/1`).
    candidates =
      state.dynamic_gateways
      |> Enum.filter(fn gw ->
        gw.expires_at > now and gw.service_name == service_name
      end)

    case candidates do
      [] ->
        {:reply, :error, state}

      _ ->
        # Round-robin over distinct addresses, identical to
        # pick_gateway_with_service/1.
        addresses = candidates |> Enum.map(& &1.address) |> Enum.uniq()
        index = rem(state.gateway_index, length(addresses))
        address = Enum.at(addresses, index)

        registration =
          candidates
          |> Enum.filter(fn gw -> gw.address == address end)
          |> Enum.max_by(& &1.registered_at)

        {:reply, {:ok, {registration.address, registration.service_name, registration.node_id}},
         %{state | gateway_index: index + 1}}
    end
  end

  def handle_call({:lookup_service_name, address}, _from, state) do
    now = System.monotonic_time(:second)

    hit =
      Enum.find(state.dynamic_gateways, fn gw ->
        gw.address == address and gw.expires_at > now
      end)

    case hit do
      nil -> {:reply, :error, state}
      gw -> {:reply, {:ok, gw.service_name}, state}
    end
  end

  def handle_call({:lookup_by_sender, address}, _from, state) do
    now = System.monotonic_time(:second)

    live =
      Enum.filter(state.dynamic_gateways, fn gw ->
        gw.address == address and gw.expires_at > now
      end)

    case live do
      [] ->
        {:reply, :error, state}

      _ ->
        # ADM-143 CodeRabbit r34: resolve the admission zone(s) from the
        # LIVE AUTHENTICATED registrations at this address — never from
        # the first address match. Registrations with different service
        # names coexist at one endpoint and each refreshed entry is
        # prepended, so a first-match lookup returns whichever live
        # registration was refreshed LAST: an allowlist containing only
        # zoneA would alternate between admit/reject as zoneA/zoneB
        # entries refresh, and an unauthenticated entry can shadow an
        # authenticated one (returning no zone and denying the join
        # under require_known_zone). Collect EVERY authenticated zone;
        # the caller admits when any is allowed. Unverified
        # (dev/staging) registrations stay usable for routing but are
        # excluded from the zone claim entirely.
        zones =
          live
          |> Enum.filter(& &1.authenticated)
          |> Enum.flat_map(fn gw ->
            case gw.service_name do
              "gw:" <> zone when zone != "" -> [zone]
              "gw-" <> zone when zone != "" -> [zone]
              _ -> []
            end
          end)
          |> Enum.uniq()
          |> Enum.sort()

        first =
          Enum.find(live, fn gw ->
            gw.authenticated and String.starts_with?(gw.service_name, "gw:")
          end) || hd(live)

        {:reply,
         {:ok,
          %{
            zone: List.first(zones),
            zones: zones,
            service_name: first.service_name
          }}, state}
    end
  end

  def handle_call(:dynamic_gateways, _from, state) do
    {:reply, state.dynamic_gateways, state}
  end

  def handle_call({:has_v2_registration, key}, _from, state) do
    now = System.monotonic_time(:second)

    hit =
      Enum.find(state.dynamic_gateways, fn gw ->
        gw.expires_at > now and
          if match?({_ip, _port}, key) do
            gw.address == key
          else
            gw.node_id == key
          end and
          String.starts_with?(gw.service_name, "gw:")
      end)

    case hit do
      nil ->
        {:reply, :error, state}

      gw ->
        zone_id = String.replace_prefix(gw.service_name, "gw:", "")
        {:reply, {:ok, zone_id}, state}
    end
  end

  def handle_call({:v2_service_names_for, key}, _from, state) do
    now = System.monotonic_time(:second)

    zones =
      state.dynamic_gateways
      |> Enum.filter(fn gw ->
        gw.expires_at > now and
          if match?({_ip, _port}, key) do
            gw.address == key
          else
            gw.node_id == key
          end and
          String.starts_with?(gw.service_name, "gw:")
      end)
      |> Enum.map(fn gw -> String.replace_prefix(gw.service_name, "gw:", "") end)
      |> Enum.uniq()

    {:reply, zones, state}
  end

  def handle_call(:enabled?, _from, state) do
    now = System.monotonic_time(:second)

    has_dynamic = Enum.any?(state.dynamic_gateways, fn gw -> gw.expires_at > now end)

    {:reply, state.gateways != [] or has_dynamic, state}
  end

  def handle_call(:count, _from, state) do
    {:reply, map_size(state.sessions), state}
  end

  def handle_call(:known_gateway_ips, _from, state) do
    now = System.monotonic_time(:second)

    # Static gateway IPs
    static_ips = Enum.map(state.gateways, fn {ip, _port} -> ip end)

    # Dynamic (non-expired) gateway IPs
    dynamic_ips =
      state.dynamic_gateways
      |> Enum.filter(fn gw -> gw.expires_at > now end)
      |> Enum.map(fn gw -> elem(gw.address, 0) end)

    {:reply, MapSet.new(static_ips ++ dynamic_ips), state}
  end

  def handle_call(:clear_all, _from, state) do
    :ets.delete_all_objects(@peer_table)
    {:reply, :ok, %{state | sessions: %{}, dynamic_gateways: []}}
  end

  @impl true
  def handle_info(:cleanup, state) do
    now_ms = System.monotonic_time(:millisecond)
    now_s = System.monotonic_time(:second)

    # Remove sessions older than 10 minutes
    max_age_ms = 600_000

    {sessions, stale} =
      state.sessions
      |> Enum.split_with(fn {_id, s} -> now_ms - s.created_at <= max_age_ms end)

    sessions = Map.new(sessions)

    # Purge stale entries from the ETS peer index too. Both directions
    # were inserted in handle_cast({:register, ...}) so both must be removed.
    Enum.each(stale, fn {_id, s} ->
      :ets.delete(@peer_table, s.client)
      :ets.delete(@peer_table, s.gateway)
    end)

    removed_sessions = length(stale)

    if removed_sessions > 0 do
      Logger.debug("[GatewayForwarder] Cleaned up #{removed_sessions} stale forwarded sessions")
    end

    # Remove expired dynamic gateways
    {active, expired} =
      Enum.split_with(state.dynamic_gateways, fn gw -> gw.expires_at > now_s end)

    if expired != [] do
      Logger.info("[GatewayForwarder] Expired #{length(expired)} dynamic gateway registration(s)")
    end

    Process.send_after(self(), :cleanup, 60_000)
    {:noreply, %{state | sessions: sessions, dynamic_gateways: active}}
  end

  # Returns true when the registered service_name looks like a gateway —
  # either the V2 zone-keyed form `"gw:<zone>"` or the V1 slug form
  # `"gw-<slug>"`. Used by `handle_call(:pick_gateway, ...)` (the
  # no-preference fallback) to exclude ad-hoc non-gateway service
  # registrations from the round-robin pool. See the SECURITY comment
  # in `handle_call(:pick_gateway, ...)`.
  defp gateway_service?("gw:" <> _), do: true
  defp gateway_service?("gw-" <> _), do: true
  defp gateway_service?(_), do: false
end
