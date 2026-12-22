defmodule ZtlpNs.Federation do
  @moduledoc """
  Cross-domain trust federation for ZTLP-NS (FED-3, Phase 2).

  Implements the Name Server side of the two-layer trust model from
  `docs/plans/2026-12-21-cross-domain-trust-federation.md`:

  - **Trusted peer store** — ETS-backed registry of foreign domains with
    their NS endpoints (plural, ordered for HA failover), pinned Ed25519
    `ns_pubkey`, optional `lookup_secret`, direction (`:inbound` /
    `:outbound` / `:mutual`) and status (`:active` / `:paused` / `:revoked`).

  - **Outbound lookup forwarding** — when a local lookup misses for a name
    under an `:active` `:outbound`/`:mutual` trusted domain,
    `resolve_federated/3` queries the peer's NS endpoints in order,
    failing over on timeout/error, and cryptographically verifies every
    answer against the PINNED `ns_pubkey` before returning it. A record
    signed by any other key is rejected with `:untrusted_signer` — an IP
    changing never changes who we trust.

  - **Bounded verified-record cache** — verified foreign records are cached
    in `:ztlp_ns_federation_cache` keyed by `{fqsn, record_type}` with an
    effective TTL of `min(record.ttl, 60)` seconds. Each entry is fenced on
    `{ns_pubkey, generation}` — a cache hit is only served while the pinned
    pubkey AND the trust generation both match the current trust, so a
    pause/resume cycle, key re-pin, or trust replacement can never serve a
    stale verified record. Pausing, revoking, or deleting a trust also
    PURGES that domain's cached entries immediately, so instant-revocation
    never waits out a stale cache entry.

  - **Inbound lookup authorization** — `authorize_inbound_secret/2`
    constant-time-compares a provided secret (via `:crypto.hash_equals/2`,
    OTP 25+) against the `lookup_secret` of `:active` `:inbound`/`:mutual`
    peers for authenticated peer-to-peer federation endpoints. Local
    home-NS clients resolving names under an active `:outbound`/`:mutual`
    trust trigger home-NS forwarding automatically without per-client
    re-enrollment.

  The store is ETS-only by design (like `ZtlpNs.TrustAnchor`): trust
  configuration is deployment state, re-applied by the operator/admin
  plane (FED-2) at startup, not replicated record data.
  """

  use GenServer

  alias ZtlpNs.{Crypto, NameValidator, Record, StructuredLog}

  @trust_table :ztlp_ns_federation_trusts
  @cache_table :ztlp_ns_federation_cache

  # Hard cap on how long ANY verified foreign record may be cached, in
  # seconds (design doc §3: "caches it up to TTL (capped at e.g. 60s)").
  @max_cache_ttl 60

  # Upper bound on cached entries; beyond this the oldest-expiring entry is
  # evicted (bounded memory — a hostile peer cannot grow our cache without
  # bound).
  @max_cache_entries 1024

  # Per-endpoint UDP query timeout for real (non-injected) transport.
  @default_query_timeout_ms 1_500

  defmodule PeerTrust do
    @moduledoc """
    One trusted foreign domain.

    - `domain` — the foreign zone name (canonical lowercase), e.g.
      `"company-a.example.ztlp"`. Unique key.
    - `ns_endpoints` — ordered list of `{host_or_ip, port}` tuples for the
      peer's name servers. Queried in order; failover on timeout/error.
    - `ns_pubkey` — 32-byte Ed25519 public key PINNED for this peer. Every
      federated answer must verify against this key, never against a key
      the answer itself carries.
    - `lookup_secret` — optional shared secret used to authorize inbound
      federated lookups from this peer (`nil` = no secret configured).
    - `direction` — `:inbound` (they may query us), `:outbound` (we may
      query them), or `:mutual`.
    - `status` — `:active`, `:paused`, or `:revoked`. Only `:active`
      trusts are usable; paused/revoked are inert and purge the cache.
    - `generation` — monotonic integer bumped on every `put_trust` and
      `set_status`. Cached records fence on it: an entry verified under a
      previous generation (pause+resume, key re-pin, replacement) is never
      served, closing the race where a paused-and-resumed trust would
      otherwise keep serving the pre-pause cached record after the purge.
      (`delete_trust` purges the cache instead — the row is gone, so no
      generation can be observed.)
    """
    @enforce_keys [:domain, :ns_endpoints, :ns_pubkey]
    defstruct [
      :domain,
      :ns_endpoints,
      :ns_pubkey,
      :lookup_secret,
      direction: :mutual,
      status: :active,
      generation: 0
    ]

    @type t :: %__MODULE__{
            domain: String.t(),
            ns_endpoints: [{String.t() | :inet.ip_address(), :inet.port_number()}],
            ns_pubkey: binary(),
            lookup_secret: binary() | nil,
            direction: :inbound | :outbound | :mutual,
            status: :active | :paused | :revoked,
            generation: pos_integer()
          }
  end

  @directions [:inbound, :outbound, :mutual]
  @statuses [:active, :paused, :revoked]

  # ── Lifecycle ────────────────────────────────────────────────────────

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @impl true
  def init(_opts) do
    # Public so the UDP Server (any process) can read/write directly without
    # a GenServer round-trip on the hot lookup path.
    :ets.new(@trust_table, [:named_table, :set, :public, read_concurrency: true])

    :ets.new(@cache_table, [
      :named_table,
      :set,
      :public,
      read_concurrency: true,
      write_concurrency: true
    ])

    {:ok, %{}}
  end

  @doc false
  def ensure_table do
    case :ets.whereis(@trust_table) do
      :undefined ->
        :ets.new(@trust_table, [:named_table, :set, :public, read_concurrency: true])
        :ok

      _tid ->
        :ok
    end
  end

  @doc false
  def ensure_cache_table do
    case :ets.whereis(@cache_table) do
      :undefined ->
        :ets.new(@cache_table, [
          :named_table,
          :set,
          :public,
          read_concurrency: true,
          write_concurrency: true
        ])

        :ok

      _tid ->
        :ok
    end
  end

  # ── Trust store API ──────────────────────────────────────────────────

  @doc """
  Store (or replace) a trusted peer domain.

  Validates the trust struct (32-byte pinned pubkey, known direction and
  status, canonical domain) and purges any cached entries for the domain —
  replacing a trust invalidates whatever was verified under the old
  configuration.
  """
  @spec put_trust(PeerTrust.t()) :: :ok | {:error, atom()}
  def put_trust(%PeerTrust{} = peer) do
    with :ok <- validate_peer(peer) do
      ensure_table()
      # Store under the CANONICAL domain so lookups are case-insensitive
      # (DNS-aligned, same convention as ZtlpNs.NameValidator.canonicalize/1).
      domain = canonical_domain(peer.domain)
      peer = %{peer | domain: domain}
      # Bump generation on every put_trust: any cached entry verified under
      # the old configuration (different pubkey, different endpoints, etc.)
      # is now stale and must not be served.
      peer = %{peer | generation: :erlang.unique_integer([:monotonic, :positive])}
      :ets.insert(@trust_table, {domain, peer})
      purge_cache_for_domain(domain)
      :ok
    end
  end

  @doc "Fetch a trusted peer by domain. Returns `{:ok, peer}` or `{:error, :not_found}`."
  @spec get_trust(String.t()) :: {:ok, PeerTrust.t()} | {:error, :not_found}
  def get_trust(domain) when is_binary(domain) do
    ensure_table()

    case :ets.lookup(@trust_table, canonical_domain(domain)) do
      [{_key, peer}] -> {:ok, peer}
      [] -> {:error, :not_found}
    end
  end

  @doc "List all trusted peers (as `PeerTrust` structs)."
  @spec list_trusts() :: [PeerTrust.t()]
  def list_trusts do
    ensure_table()
    :ets.tab2list(@trust_table) |> Enum.map(fn {_domain, peer} -> peer end)
  end

  @doc """
  Remove a trusted peer entirely. Purges the domain's cached entries so a
  deleted trust can never serve a stale verified answer.
  """
  @spec delete_trust(String.t()) :: :ok
  def delete_trust(domain) when is_binary(domain) do
    ensure_table()
    # No generation bump needed here: the row is removed immediately, so no
    # reader can observe the bumped value; the purge below plus the
    # :no_trusted_domain path in fetch_active_outbound_trust cover deletion.
    :ets.delete(@trust_table, canonical_domain(domain))
    purge_cache_for_domain(domain)
    :ok
  end

  @doc """
  Set a trust's status (`:active` / `:paused` / `:revoked`).

  Pausing or revoking PURGES the domain's cached entries immediately —
  instant revocation must not wait out a cached TTL (design doc §4.5).
  Resuming to `:active` bumps the generation so that any cached entry
  from before the pause is fenced out, even if the purge race misses it.
  """
  @spec set_status(String.t(), :active | :paused | :revoked) :: :ok | {:error, atom()}
  def set_status(domain, status) when is_binary(domain) and status in @statuses do
    ensure_table()

    case :ets.lookup(@trust_table, canonical_domain(domain)) do
      [{key, peer}] ->
        # Bump generation on every status change so cached entries from the
        # previous generation are fenced out (pause+resume race protection).
        peer = %{peer | status: status, generation: :erlang.unique_integer([:monotonic, :positive])}
        :ets.insert(@trust_table, {key, peer})

        if status != :active do
          purge_cache_for_domain(domain)
        end

        :ok

      [] ->
        {:error, :not_found}
    end
  end

  @doc """
  Rotate a peer's `lookup_secret` (revocable shared secret for inbound
  federated lookups). Pass `nil` to clear it.
  """
  @spec rotate_secret(String.t(), binary() | nil) :: :ok | {:error, atom()}
  def rotate_secret(domain, new_secret) when is_binary(domain) do
    ensure_table()

    case :ets.lookup(@trust_table, canonical_domain(domain)) do
      [{key, peer}] ->
        :ets.insert(@trust_table, {key, %{peer | lookup_secret: new_secret}})
        :ok

      [] ->
        {:error, :not_found}
    end
  end

  @doc "Drop every trust and every cached entry (testing / full reset)."
  @spec clear_all() :: :ok
  def clear_all do
    ensure_table()
    ensure_cache_table()
    :ets.delete_all_objects(@trust_table)
    :ets.delete_all_objects(@cache_table)
    :ok
  end

  # ── Outbound domain matching ─────────────────────────────────────────

  @doc """
  Find the longest-matching `:active` `:outbound` or `:mutual` trusted
  domain suffix for `fqsn`.

  Matching requires a full label boundary: `powerbooks.company-a.example.ztlp`
  matches trusted domain `company-a.example.ztlp`, but
  `notcompany-a.example.ztlp` and `company-a.example.ztlp.attacker.test`
  do NOT. `:paused`, `:revoked`, and `:inbound`-only trusts never match.
  Returns the matched domain string or `nil`.
  """
  @spec match_outbound_domain(String.t()) :: String.t() | nil
  def match_outbound_domain(fqsn) when is_binary(fqsn) do
    canonical = canonicalize_query_name(fqsn)

    list_trusts()
    |> Enum.filter(fn peer ->
      peer.status == :active and peer.direction in [:outbound, :mutual]
    end)
    |> Enum.filter(fn peer ->
      domain = canonical_domain(peer.domain)
      canonical == domain or String.ends_with?(canonical, "." <> domain)
    end)
    |> Enum.max_by(
      fn peer -> byte_size(canonical_domain(peer.domain)) end,
      fn -> nil end
    )
    |> case do
      nil -> nil
      peer -> canonical_domain(peer.domain)
    end
  end

  # ── Inbound lookup-secret authorization ──────────────────────────────

  @doc """
  Authorize an inbound federated lookup from `domain` presenting
  `provided_secret`.

  Constant-time (`:crypto.hash_equals/2`, OTP 25+) comparison against the
  `lookup_secret` of an `:active` `:inbound` or `:mutual` peer. Rejects
  wrong/missing secrets, paused/revoked peers, outbound-only peers, and
  unknown domains — all with `{:error, :unauthorized}` (one indistinguishable
  failure so the API does not leak which case fired).
  """
  @spec authorize_inbound_secret(String.t(), binary() | nil) :: :ok | {:error, :unauthorized}
  def authorize_inbound_secret(domain, provided_secret)
      when is_binary(domain) and (is_binary(provided_secret) or is_nil(provided_secret)) do
    case get_trust(domain) do
      {:ok, %PeerTrust{status: :active, direction: direction} = peer}
      when direction in [:inbound, :mutual] ->
        case {peer.lookup_secret, provided_secret} do
          {expected, provided} when is_binary(expected) and is_binary(provided) ->
            if constant_time_equals(expected, provided) do
              :ok
            else
              {:error, :unauthorized}
            end

          _ ->
            # Peer has no secret configured and/or caller presented none:
            # a secret-gated peer must present the exact secret.
            {:error, :unauthorized}
        end

      _ ->
        {:error, :unauthorized}
    end
  end

  # ── Federated resolution ─────────────────────────────────────────────

  @doc """
  Resolve `fqsn`/`record_type` through a trusted peer's name servers.

  Flow:
  1. `match_outbound_domain/1` must find an `:active` outbound/mutual trust
     for the name — otherwise `{:error, :no_trusted_domain}`.
  2. Bounded cache (`{fqsn, record_type}` -> record + expiry, effective TTL
     `min(record.ttl, #{@max_cache_ttl})`s) is checked first; a hit is only
     served while the trust is still `:active` and the record unexpired.
  3. Otherwise the peer's `ns_endpoints` are queried IN ORDER through
     `query_fn` (defaults to a real `:gen_udp` query, `#{@default_query_timeout_ms}`ms
     timeout per endpoint), failing over on `{:error, _}`.
  4. Every answer is verified BEFORE use:
     - signature verifies against the PINNED `peer.ns_pubkey`
       (`:crypto`-backed `ZtlpNs.Crypto.verify/3`) — otherwise
       `{:error, :untrusted_signer}`;
     - `record.name == fqsn` and `record.type == record_type` — otherwise
       `{:error, :name_mismatch}` / `{:error, :type_mismatch}`;
     - not expired (`record.created_at + record.ttl > now`) — otherwise
       `{:error, :expired}`.
  5. The verified record is cached (capped TTL) and returned `{:ok, record}`.

  Options:
  - `:query_fn` — `(&1_endpoint, &2_fqsn, &3_type -> {:ok, %Record{}} | {:error, term()})`.
    Injected for deterministic unit tests; the default performs a real
    UDP `0x01` query against `{host, port}` and decodes a `0x02` response.
  """
  @spec resolve_federated(String.t(), Record.record_type(), keyword()) ::
          {:ok, Record.t()} | {:error, atom()}
  def resolve_federated(fqsn, record_type, opts \\ []) when is_binary(fqsn) do
    # Canonicalize the query name (shorthand -> dotted form) before any
    # trust matching, caching, or peer query so all three use the same
    # canonical FQSN the peer's NS will recognize.
    fqsn = canonicalize_query_name(fqsn, record_type)

    query_fn =
      case Keyword.fetch(opts, :query_fn) do
        {:ok, fun} when is_function(fun, 3) -> fun
        :error -> fn endpoint, fqsn, type -> default_query_fn(endpoint, fqsn, type) end
      end

    with {:ok, peer} <- fetch_active_outbound_trust(fqsn),
         {:ok, record} <- cached_or_queried(fqsn, record_type, peer, query_fn) do
      {:ok, record}
    end
  end

  defp fetch_active_outbound_trust(fqsn) do
    case match_outbound_domain(fqsn) do
      nil ->
        {:error, :no_trusted_domain}

      domain ->
        case get_trust(domain) do
          {:ok, %PeerTrust{status: :active} = peer} -> {:ok, peer}
          _ -> {:error, :no_trusted_domain}
        end
    end
  end

  defp cached_or_queried(fqsn, record_type, peer, query_fn) do
    canonical_fqsn = NameValidator.canonicalize(fqsn)
    cache_key = {canonical_fqsn, record_type}

    case fetch_cached(cache_key, peer) do
      {:ok, record} ->
        {:ok, record}

      :miss ->
        case query_endpoints(peer.ns_endpoints, fqsn, record_type, query_fn) do
          {:ok, record} ->
            case verify_federated_record(record, fqsn, record_type, peer.ns_pubkey) do
              {:ok, verified} ->
                cache_verified_record(cache_key, verified, peer)
                {:ok, verified}

              {:error, reason} ->
                {:error, reason}
            end

          {:error, reason} ->
            {:error, reason}
        end
    end
  end

  # Cache read: only serve when the trust is STILL active (a pause/revoke
  # that raced the write is caught here even if the purge missed) and the
  # record itself has not expired.
  #
  # The cache entry's own expiry (expires_at) is INDEPENDENT of the record's
  # TTL-based expiry (created_at + ttl). A record with ttl=1 is cached with
  # effective_ttl=min(1,60)=1s, so the cache entry expires at insert_time+1.
  # The record itself expires at created_at+1 (which is the same moment if
  # the record was just signed). After both have expired, a re-query happens
  # and verification rejects the (now expired) record with :expired.
  #
  # Generation fence: the 4th tuple element is {ns_pubkey, generation} —
  # a cache entry is only served when BOTH the pinned pubkey AND the trust
  # generation match the current trust. This closes the pause+resume race
  # where a cached entry from before the pause could be served after the
  # resume (the purge may miss a concurrent in-flight write, but the
  # generation check always catches it).
  defp fetch_cached(cache_key, peer) do
    ensure_cache_table()

    case :ets.lookup(@cache_table, cache_key) do
      [{^cache_key, record, expires_at, {cached_pubkey, cached_gen}}] ->
        now = System.system_time(:second)

        cond do
          now >= expires_at ->
            :ets.delete(@cache_table, cache_key)
            :miss

          peer.status != :active ->
            :miss

          # CRITICAL: Only return cache hit if BOTH the verifying pubkey AND
          # the trust generation match the current trust. A generation bump
          # (put_trust or set_status) fences out every entry verified under
          # the previous configuration.
          cached_pubkey != peer.ns_pubkey or cached_gen != peer.generation ->
            :miss

          Record.expired?(record) ->
            :ets.delete(@cache_table, cache_key)
            :miss

          true ->
            {:ok, record}
        end

      [] ->
        :miss
    end
  end

  # Cache write with the bounded effective TTL and an entry cap. The 4th
  # element is {ns_pubkey, generation} — the fence pair that binds this
  # entry to the exact trust configuration that verified it.
  defp cache_verified_record(cache_key, %Record{} = record, peer) do
    ensure_cache_table()

    now = System.system_time(:second)

    effective_ttl =
      if record.ttl > 0, do: min(record.ttl, @max_cache_ttl), else: @max_cache_ttl

    # Bound the table: when at capacity, evict the entry closest to expiry
    # before inserting.
    if :ets.info(@cache_table, :size) >= @max_cache_entries do
      evict_one_cache_entry()
    end

    # Fence on BOTH the pinned pubkey and the trust generation: a cache hit
    # is only served when both match the current trust.
    fence = {peer.ns_pubkey, peer.generation}
    :ets.insert(@cache_table, {cache_key, record, now + effective_ttl, fence})
    :ok
  end

  defp evict_one_cache_entry do
    victim =
      @cache_table
      |> :ets.select([{{:"$1", :_, :"$2", :_}, [], [{{:"$1", :"$2"}}]}])
      |> Enum.min_by(fn {_key, expires_at} -> expires_at end, fn -> nil end)

    case victim do
      {key, _expires_at} -> :ets.delete(@cache_table, key)
      nil -> :ok
    end
  end

  # Purge every cached entry whose key belongs to a name under `domain`
  # (label-boundary aware — same matching rules as match_outbound_domain).
  # Cache entries are few (<= @max_cache_entries), so a fold + select_delete
  # is cheap and keeps the suffix logic in one readable place.
  defp purge_cache_for_domain(domain) do
    ensure_cache_table()
    domain = canonical_domain(domain)

    :ets.foldl(
      fn {{fqsn, _type}, _record, _expires, _pubkey}, acc ->
        if under_domain?(fqsn, domain), do: [fqsn | acc], else: acc
      end,
      [],
      @cache_table
    )
    |> Enum.uniq()
    |> Enum.each(fn fqsn ->
      # Delete every type entry cached for this fqsn under the domain.
      :ets.select_delete(@cache_table, [{{{fqsn, :"$1"}, :"$2", :"$3", :"$4"}, [], [true]}])
    end)

    :ok
  end

  defp under_domain?(fqsn, domain) do
    canonical = canonicalize_query_name(fqsn)
    canonical == domain or String.ends_with?(canonical, "." <> domain)
  end

  # ── Cryptographic verification ───────────────────────────────────────

  # Verify a foreign answer against the PINNED peer key. The record's own
  # embedded signer_public_key is IRRELEVANT for trust — it is attacker
  # controlled; only the pinned ns_pubkey decides.
  defp verify_federated_record(%Record{} = record, fqsn, record_type, pinned_pubkey) do
    # Compare canonical (lowercased) names - DNS-aligned, case-insensitive.
    # Both sides go through canonicalize_query_name so shorthand identity
    # names (user@domain, domain:group, group:group@domain) resolve to the
    # same dotted form the peer's NS stores the record under.
    canonical_record_name = canonicalize_query_name(record.name)
    canonical_fqsn = canonicalize_query_name(fqsn)

    cond do
      canonical_record_name != canonical_fqsn ->
        {:error, :name_mismatch}

      record.type != record_type ->
        {:error, :type_mismatch}

      is_nil(record.signature) or is_nil(record.signer_public_key) ->
        {:error, :untrusted_signer}

      record.signer_public_key != pinned_pubkey ->
        # The record claims a different signer than the pinned key.
        {:error, :untrusted_signer}

      not Crypto.verify(Record.serialize(record), record.signature, pinned_pubkey) ->
        {:error, :untrusted_signer}

      Record.expired?(record) ->
        {:error, :expired}

      true ->
        {:ok, record}
    end
  end

  defp verify_federated_record(_other, _fqsn, _record_type, _pinned_pubkey) do
    {:error, :invalid_record}
  end

  # ── Endpoint iteration / failover ────────────────────────────────────

  defp query_endpoints([], _fqsn, _record_type, _query_fn) do
    {:error, :peer_unreachable}
  end

  defp query_endpoints([endpoint | rest], fqsn, record_type, query_fn) do
    case safe_query(query_fn, endpoint, fqsn, record_type) do
      {:ok, %Record{}} = ok ->
        ok

      {:ok, _other} ->
        {:error, :invalid_record}

      # CRITICAL: Authoritative negative responses are TERMINAL, not transport failures.
      # Do NOT failover to another endpoint for these.
      {:error, :revoked} = terminal ->
        terminal

      {:error, :not_found} = terminal ->
        terminal

      {:error, _reason} ->
        # Fail over to the next endpoint for transport/timeout/unreachable errors.
        query_endpoints(rest, fqsn, record_type, query_fn)
    end
  end

  # A raising/injected query_fn must not take down the resolver.
  defp safe_query(query_fn, endpoint, fqsn, record_type) do
    try do
      query_fn.(endpoint, fqsn, record_type)
    rescue
      e ->
        StructuredLog.debug(:federation_query_failed,
          endpoint: inspect(endpoint),
          error: Exception.message(e)
        )

        {:error, :query_crashed}
    catch
      kind, reason ->
        StructuredLog.debug(:federation_query_failed,
          endpoint: inspect(endpoint),
          error: "#{kind}: #{inspect(reason)}"
        )

        {:error, :query_crashed}
    end
  end

  # ── Default real UDP transport ───────────────────────────────────────

  # Real transport: standard ZTLP-NS 0x01 query over UDP to {host, port},
  # decoding a 0x02 "record found" response. Short per-endpoint timeout so
  # a dead primary fails over quickly; errors fail over to the next
  # endpoint in resolve_federated/3.
  @doc false
  def default_query_fn({host, port}, fqsn, record_type) do
    default_query_fn(host, port, fqsn, record_type, @default_query_timeout_ms)
  end

  defp default_query_fn(host, port, fqsn, record_type, timeout_ms) do
    type_byte = Record.type_to_byte(record_type)
    name_len = byte_size(fqsn)

    # Pad outbound queries to at least 520 bytes so real peer NS instances
    # with the default 8x UDP amplification limiter (520 * 8 = 4160 bytes)
    # cover the maximum 4097-byte signed-record reply (1-byte 0x02 opcode +
    # 4096-byte encoded record) without truncation. Requires the peer's
    # amplification_threshold to stay >= 8.
    base_request = <<0x01, name_len::16, fqsn::binary, type_byte::8>>
    pad_len = max(0, 520 - byte_size(base_request))
    request = base_request <> :binary.copy(<<0>>, pad_len)

    case resolve_host(host) do
      {:ok, ip} ->
        do_udp_query(ip, port, request, timeout_ms)

      {:error, reason} ->
        {:error, reason}
    end
  end

  # Single attempt: open an ephemeral socket, send the query, wait up to
  # `timeout_ms` for the reply, decode it. Every exit path closes the
  # socket. A 0x03 (not found) or 0x04 (revoked) peer answer is a
  # TERMINAL result, not a transport failure — the caller must not fail
  # over to another endpoint for it.
  defp do_udp_query(ip, port, request, timeout_ms) do
    case open_query_socket(ip) do
      {:ok, socket} ->
        result =
          case :gen_udp.send(socket, ip, port, request) do
            :ok ->
              case :gen_udp.recv(socket, 0, timeout_ms) do
                # :gen_udp.recv/4 returns {:ok, {ip_address, port, data}}
                # where ip_address is a tuple like {127, 0, 0, 1}.
                {:ok, {src_ip, src_port, payload}} when is_tuple(src_ip) ->
                  cond do
                    src_ip == ip and src_port == port ->
                      decode_peer_response(payload)

                    src_ip == ip ->
                      # Reply from the peer's IP but an ephemeral source port
                      # (NAT / multi-homed peer). The IP is the trust anchor;
                      # the port is not — the pinned pubkey verifies the answer.
                      decode_peer_response(payload)

                    true ->
                      # Reply from a completely unexpected source.
                      {:error, :unexpected_source}
                  end

                {:error, reason} ->
                  {:error, reason}
              end

            {:error, reason} ->
              {:error, reason}
          end

        _ = :gen_udp.close(socket)
        result

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp decode_peer_response(<<0x02, record_bin::binary>>) do
    case Record.decode(record_bin) do
      {:ok, record} -> {:ok, record}
      {:error, _} -> {:error, :invalid_record}
    end
  end

  defp decode_peer_response(<<0x03, _::binary>>), do: {:error, :not_found}
  defp decode_peer_response(<<0x04, _::binary>>), do: {:error, :revoked}
  defp decode_peer_response(_), do: {:error, :unexpected_response}

  # resolve_host/1 accepts IP tuples and dotted-quad/IPv6 strings; hostnames
  # are resolved via :inet.getaddr/2.
  defp resolve_host(ip) when is_tuple(ip), do: {:ok, ip}

  defp resolve_host(host) when is_binary(host) do
    charlist = String.to_charlist(host)

    case :inet.parse_address(charlist) do
      {:ok, ip} ->
        {:ok, ip}

      {:error, _} ->
        case :inet.getaddr(charlist, :inet) do
          {:ok, ip} -> {:ok, ip}
          {:error, reason} -> {:error, {:dns_error, reason}}
        end
    end
  end

  defp open_query_socket(ip) do
    # Select address family based on IP tuple size: 8-tuple = IPv6, 4-tuple = IPv4
    family = if tuple_size(ip) == 8, do: :inet6, else: :inet
    :gen_udp.open(0, [:binary, {:active, false}, family])
  end

  # ── Helpers ──────────────────────────────────────────────────────────

  # Canonicalize a query name for trust matching and peer forwarding.
  #
  # ZTLP identity names have three interchangeable spellings (see
  # docs/admin-panel/specification.md F4): the dotted canonical form
  # `<group>.groups.<zone>` / `<user>.users.<zone>` (what the peer's NS
  # actually stores records under), plus two shorthand forms that appear in
  # policy files and client queries:
  #
  #   - `group:<group>@<domain>`  -> `<group>.groups.<domain>`
  #   - `<user>@<domain>`         -> `<user>.users.<domain>`
  #   - `<domain>:<group>`        -> `<group>.groups.<domain>`
  #
  # Normalizing here means trust matching, the peer UDP query, the cache
  # key, and record-name verification all operate on the SAME canonical
  # FQSN — a shorthand query can never miss a trust or a cache entry that
  # its dotted twin would hit. Anything that is not one of the shorthand
  # shapes falls through to plain `NameValidator.canonicalize/1`
  # (ASCII-lowercase), so ordinary FQSNs are untouched.
  @doc false
  def canonicalize_query_name(name, record_type \\ :user) when is_binary(name) do
    bare_at_segment = if record_type == :group, do: "groups", else: "users"
    cond do
      # `group:<group>@<domain>` — policy allowlist spelling.
      String.starts_with?(name, "group:") and String.contains?(name, "@") ->
        case String.split(name, ":", parts: 2) do
          ["group", rest] ->
            case String.split(rest, "@", parts: 2) do
              [group, domain] when group != "" and domain != "" ->
                NameValidator.canonicalize("#{group}.groups.#{domain}")

              _ ->
                NameValidator.canonicalize(name)
            end

          _ ->
            NameValidator.canonicalize(name)
        end

      # `<name>@<domain>` — bare identity shorthand (exactly one @, no
      # colon, both sides non-empty). Maps to `.groups.` when `record_type == :group`
      # (e.g. gateway stripped `group:` before querying 0x12) and `.users.` otherwise.
      not String.contains?(name, ":") and
          name != "" and
          length(String.split(name, "@")) == 2 ->
        case String.split(name, "@", parts: 2) do
          [local, domain] when local != "" and domain != "" ->
            NameValidator.canonicalize("#{local}.#{bare_at_segment}.#{domain}")

          _ ->
            NameValidator.canonicalize(name)
        end

      # `<domain>:<group>` — zone-qualified group shorthand (exactly one
      # colon, both sides non-empty).
      String.contains?(name, ":") and length(String.split(name, ":")) == 2 ->
        case String.split(name, ":", parts: 2) do
          [domain, group] when domain != "" and group != "" ->
            NameValidator.canonicalize("#{group}.groups.#{domain}")

          _ ->
            NameValidator.canonicalize(name)
        end

      # Plain FQSN (or anything unrecognized): lowercase only.
      true ->
        NameValidator.canonicalize(name)
    end
  end

  defp canonical_domain(domain) when is_binary(domain),
    do: NameValidator.canonicalize(domain)

  defp validate_peer(%PeerTrust{} = peer) do
    cond do
      not valid_domain?(peer.domain) ->
        {:error, :invalid_domain}

      byte_size(peer.ns_pubkey) != 32 ->
        {:error, :invalid_ns_pubkey}

      peer.ns_endpoints == [] or not Enum.all?(peer.ns_endpoints, &valid_endpoint?/1) ->
        {:error, :invalid_ns_endpoints}

      peer.direction not in @directions ->
        {:error, :invalid_direction}

      peer.status not in @statuses ->
        {:error, :invalid_status}

      not (is_binary(peer.lookup_secret) or is_nil(peer.lookup_secret)) ->
        {:error, :invalid_lookup_secret}

      true ->
        :ok
    end
  end

  defp valid_domain?(domain) when is_binary(domain) do
    case NameValidator.validate(domain) do
      :ok -> true
      _ -> false
    end
  end

  defp valid_domain?(_), do: false

  defp valid_endpoint?({host, port})
       when (is_binary(host) or tuple_size(host) == 4 or tuple_size(host) == 8) and
              is_integer(port) and
              port > 0 and
              port < 65_536,
       do: true

  defp valid_endpoint?(_), do: false

  # Constant-time comparison. :crypto.hash_equals/2 (OTP 25+) raises on
  # length mismatch, so guard on equal sizes first; unequal lengths are
  # already a definite mismatch and leak nothing sensitive.
  defp constant_time_equals(a, b) when byte_size(a) == byte_size(b) do
    :crypto.hash_equals(a, b)
  end

  defp constant_time_equals(_a, _b), do: false
end