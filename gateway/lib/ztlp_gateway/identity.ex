defmodule ZtlpGateway.Identity do
  require Logger

  @moduledoc """
  Client identity extraction and verification.

  After the Noise_XX handshake completes, the gateway knows the client's
  static X25519 public key (`rs` in Noise terminology). This module maps
  that key to a ZTLP identity for policy evaluation.

  ## Identity Flow

  1. Handshake completes → `rs` (client's static pubkey) is known
  2. `resolve/1` maps the pubkey to a zone name or identity string
  3. `PolicyEngine.authorize?/2` checks if that identity can access the service

  ## Identity Resolution

  Resolution checks the local ETS cache first. On a cache miss, if the
  `NsClient` GenServer is running, it queries ZTLP-NS for a ZTLP_KEY
  record whose `data.public_key` matches the hex-encoded X25519 pubkey.
  Successful NS lookups are cached locally for subsequent requests.

  Cache entries carry an absolute expiry (system time) and a per-pubkey
  invalidation generation. NS-backed registrations are capped by the NS
  cache entry's REMAINING lifetime (not its original TTL) and are dropped
  if an `invalidate/1` raced the lookup (review follow-up on SEC-50).
  The generation check and the cache insert are one atomic step under a
  per-pubkey write lock, so no `invalidate/1` can run between them.
  """

  @table :ztlp_gateway_identity_cache
  @generation_table :ztlp_gateway_identity_generation
  @default_ttl 3600  # 1 hour default TTL for cached identities

  # Per-pubkey serialization of cache writes vs. invalidation. The lock
  # rows live in a dedicated ETS table so concurrent writers to DIFFERENT
  # pubkeys never contend. The lock is a plain ETS row (no process
  # ownership) released in an `after` block; if a lock holder crashes
  # mid-critical-section the row would leak, so acquisition also reclaims
  # lock rows older than @lock_stale_ms (a crashed holder's row is
  # presumed stale — the critical sections are microseconds).
  @lock_table :ztlp_gateway_identity_lock
  @lock_stale_ms 60_000

  # ---------------------------------------------------------------------------
  # Client API
  # ---------------------------------------------------------------------------

  @doc """
  Initialize the identity cache.

  Called during application startup. Creates the ETS table used
  for local pubkey → identity mappings.
  """
  @spec init_cache() :: :ok
  def init_cache do
    if :ets.whereis(@table) == :undefined do
      :ets.new(@table, [:named_table, :set, :public, read_concurrency: true])
    end

    if :ets.whereis(@generation_table) == :undefined do
      :ets.new(@generation_table, [:named_table, :set, :public, read_concurrency: true])
    end

    # SEC-GW fix: Create the lock table during application startup under the
    # calling process (which is the application controller, a long-lived owner),
    # not lazily inside whichever session first writes an identity. This prevents
    # the table from being deleted when a transient connection closes, and avoids
    # the race where concurrent first-writers both pass `whereis/1` and one
    # `:ets.new/2` fails.
    if :ets.whereis(@lock_table) == :undefined do
      :ets.new(@lock_table, [:named_table, :set, :public, write_concurrency: true])
    end

    :ok
  end

  @doc """
  Register a pubkey → identity mapping in the local cache.

  ## Parameters
  - `pubkey` — X25519 static public key (32 bytes)
  - `identity` — zone name or identity string (e.g., "node1.example.ztlp")
  - `ttl_seconds` — time-to-live in seconds (default: 3600)
  """
  @spec register(binary(), String.t(), pos_integer()) :: :ok
  def register(pubkey, identity, ttl_seconds \\ @default_ttl) when byte_size(pubkey) == 32 do
    generation = current_generation(pubkey)
    insert_if_generation_current(pubkey, identity, ttl_seconds, generation)
    :ok
  end

  @doc """
  Invalidate a cached identity binding.

  Use this when a binding is revoked or removed. The next resolve/1 call
  will treat it as a cache miss and query NS again.

  Also invalidates the corresponding NsClient cache entry so that the next
  resolution checks the current NS binding (SEC-50 revocation fix), and
  bumps the pubkey's invalidation generation so an in-flight resolution
  cannot write the revoked identity back after the caches are cleared
  (review follow-up).

  Returns `{:error, reason}` when the NsClient eviction does not complete
  (crash, timeout, or NsClient not running). In that case the local cache
  row and generation are NOT cleared, so the binding stays blocked rather
  than being resolved again from a stale NS cache entry (CodeRabbit
  SEC-50 follow-up: `invalidate/1` must not return `:ok` when eviction
  fails).

  ## Parameters
  - `pubkey` — X25519 static public key (32 bytes)
  """
  @spec invalidate(binary()) :: :ok | {:error, term()}
  def invalidate(pubkey) when byte_size(pubkey) == 32 do
    init_cache()

    # SEC-50 fix: Evict the NsClient cache FIRST before bumping the generation.
    # Without this, the NsClient's separate cache (lifetime = record TTL,
    # up to 86400s) would restore the revoked identity immediately after
    # invalidate/1 removes it from the identity cache. NsClient needs no
    # generation check of its own — its cache writes and invalidations are
    # serialized by its GenServer.
    #
    # Order matters: if we bumped the generation first, a concurrent resolver
    # could capture the new generation, miss the local cache, read the old NS
    # binding through the direct ETS cache-hit path, and restore the revoked
    # identity after invalidation returns. Evicting NS first closes that race.
    #
    # CodeRabbit follow-up: a FAILED eviction must not be swallowed. If the
    # NsClient does not confirm the eviction (timeout/crash/not running),
    # return an error WITHOUT clearing the local row or bumping the
    # generation, so NS-based resolution for this key stays blocked until
    # eviction succeeds.
    ns_result =
      if Process.whereis(ZtlpGateway.NsClient) != nil do
        evict_ns_key(pubkey)
      else
        {:error, :ns_client_not_running}
      end

    case ns_result do
      :ok ->
        # Eviction confirmed. Now bump the generation and clear the local
        # identity cache ATOMICALLY under the per-pubkey write lock, so no
        # in-flight write-back can interleave between the generation bump
        # and the row delete. Any resolution that captured the previous
        # generation will have its write-back atomically rejected by
        # insert_until_if_generation_current/4, so the revoked identity
        # cannot be resurrected by a race between NS lookup and
        # invalidation.
        case with_lock(pubkey, fn ->
               :ets.insert(@generation_table, {pubkey, next_generation(pubkey)})
               :ets.delete(@table, pubkey)
             end) do
          {:error, :lock_timeout} ->
            # Lock acquisition timed out — do NOT return :ok. The generation
            # was NOT bumped and the row was NOT deleted, so NS-based resolution
            # stays blocked until eviction succeeds on a retry.
            {:error, {:lock_timeout, :invalidation_failed}}

          _ ->
            :ok
        end

      {:error, reason} ->
        {:error, {:ns_eviction_failed, reason}}
    end
  end

  # Ask the NsClient GenServer to evict the pubkey's cached NS entry,
  # bounded by a short timeout so a wedged GenServer cannot stall the
  # revocation caller forever. Returns :ok only when the GenServer
  # confirms the eviction; exits are caught so a crashed NsClient
  # surfaces as an error instead of crashing the revocation caller.
  defp evict_ns_key(pubkey) do
    try do
      ZtlpGateway.NsClient.invalidate_key_cache(Base.encode16(pubkey, case: :lower), 5_000)
    catch
      kind, reason -> {:error, {kind, reason}}
    end
  end

  @doc """
  Resolve a public key to an identity string.

  Returns `{:ok, identity}` if the key is known and not expired, `:unknown` otherwise.

  Resolution flow:
  1. Check local ETS cache (respecting expiration)
  2. On cache miss or expiration, query ZTLP-NS via `NsClient` (if running)
  3. On NS hit, cache the identity locally and return it
  4. If NS is unreachable or returns not-found, return `:unknown`
  """
  @spec resolve(binary()) :: {:ok, String.t()} | :unknown
  def resolve(pubkey) when byte_size(pubkey) == 32 do
    init_cache()
    # Capture the invalidation generation BEFORE any lookup so the NS
    # write-back below can be rejected atomically if invalidate/1 runs
    # concurrently (review follow-up on SEC-50).
    generation = current_generation(pubkey)

    case :ets.lookup(@table, pubkey) do
      [{^pubkey, identity, expires_at}] ->
        now = System.system_time(:second)

        if now < expires_at do
          {:ok, identity}
        else
          # Expired — remove and fall through to NS lookup
          :ets.delete(@table, pubkey)
          resolve_via_ns(pubkey, generation)
        end

      [] ->
        # Cache miss — try NS lookup
        resolve_via_ns(pubkey, generation)
    end
  end

  @doc """
  Resolve a public key, falling back to hex-encoding for unknown keys.

  This ensures the policy engine always gets a string to evaluate.
  Unknown keys get a hex representation like "unknown:aabbccdd..."
  which won't match any policy rule (fail-closed).
  """
  @spec resolve_or_hex(binary()) :: String.t()
  def resolve_or_hex(pubkey) when byte_size(pubkey) == 32 do
    case resolve(pubkey) do
      {:ok, identity} -> identity
      :unknown -> "unknown:" <> Base.encode16(pubkey, case: :lower)
    end
  end

  # ---------------------------------------------------------------------------
  # Private: NS-backed resolution
  # ---------------------------------------------------------------------------

  # `generation` is the pubkey's invalidation generation captured before the
  # NS lookup started. The write-back is only performed if the generation is
  # still current, so a concurrent invalidate/1 cannot be undone.
  defp resolve_via_ns(pubkey, generation) do
    # Only attempt NS lookup if NsClient is running
    case Process.whereis(ZtlpGateway.NsClient) do
      nil ->
        :unknown

      _pid ->
        # Use a short timeout (2s) to prevent session crashes when the NsClient
        # is overloaded by concurrent handshakes.  The default GenServer.call
        # timeout of 10s meant that 6+ simultaneous sessions would queue up in
        # the NsClient and later callers would crash with EXIT timeout,
        # killing the session before data exchange could begin.
        try do
          case ZtlpGateway.NsClient.query_key(pubkey, 2_000) do
            {:ok, record_map, ns_expires_at} ->
              identity = record_map.name
              now = System.system_time(:second)

              # SEC-50 review follow-up: cap the cached lifetime by the NS
              # cache entry's REMAINING lifetime, not the record's original
              # TTL. A cache hit returns the record TTL regardless of how
              # long the entry has been cached, so restarting that duration
              # here would let Identity outlive the NS cache deadline and
              # extend stale name-based authorization.
              #
              # CodeRabbit follow-up: compute the ABSOLUTE expiry once from
              # this single clock sample and hand it to the writer, so the
              # cached row can never outlive the NS deadline by a second
              # (the writer previously re-sampled the clock and added the
              # full TTL on top of ns_remaining).
              identity_expires_at = min(now + @default_ttl, ns_expires_at)

              # The identity is returned for this resolution either way.
              # The cache write-back goes through the atomic generation
              # guard: it is skipped when the NS entry has no remaining
              # lifetime (expires_at <= now) or when a concurrent
              # invalidate/1 bumped the generation while the NS lookup
              # was in flight.
              if identity_expires_at > now do
                insert_until_if_generation_current(
                  pubkey,
                  identity,
                  identity_expires_at,
                  generation
                )
              end

              {:ok, identity}

            {:error, _reason} ->
              :unknown
          end
        catch
          :exit, {:timeout, _} ->
            Logger.debug("[Identity] NS lookup timed out, falling back to hex identity")
            :unknown
        end
    end
  end

  # ---------------------------------------------------------------------------
  # Private: generation-guarded cache writes
  # ---------------------------------------------------------------------------

  defp current_generation(pubkey) do
    case :ets.lookup(@generation_table, pubkey) do
      [{^pubkey, generation}] -> generation
      [] -> 0
    end
  end

  defp next_generation(pubkey) do
    current_generation(pubkey) + 1
  end

  # Insert the cache row only if the captured invalidation generation is
  # still current. A concurrent invalidate/1 bumps the generation and deletes
  # the identity row, so a late write-back carrying a stale generation is
  # dropped here.
  #
  # CodeRabbit SEC-50 follow-up: the generation check and the cache insert
  # are performed under the per-pubkey write lock (@lock_table), so no
  # invalidate/1 can run between the check and the insert. Previously the
  # check-then-insert was not atomic at the ETS level: a concurrent
  # invalidate/1 could bump the generation and delete the row between the
  # two steps, and the late insert would then write the revoked binding
  # back with a full TTL — the revoked identity would persist for the
  # cached lifetime instead of one request. The lock closes that window
  # while keeping the generation guard's semantics.
  #
  # The generation row is ensured (insert_new — a no-op when the row
  # already exists) BEFORE the check, so a pubkey's first-ever registration
  # creates its generation row at the captured value.
  defp insert_if_generation_current(pubkey, identity, ttl_seconds, generation) do
    insert_until_if_generation_current(
      pubkey,
      identity,
      System.system_time(:second) + ttl_seconds,
      generation
    )
  end

  # Absolute-expiry variant (CodeRabbit SEC-50 follow-up). The caller
  # samples the clock and passes the final expires_at, so the row can
  # never outlive a deadline (e.g. the NS record's expiry) by a second
  # due to a clock tick between sampling and insert.
  defp insert_until_if_generation_current(pubkey, identity, expires_at, generation) do
    with_lock(pubkey, fn ->
      _ = :ets.insert_new(@generation_table, {pubkey, generation})

      if current_generation(pubkey) == generation do
        :ets.insert(@table, {pubkey, identity, expires_at})
        :ok
      else
        # A concurrent invalidate/1 bumped the generation; drop the write-back.
        :ok
      end
    end)
  end

  defp with_lock(pubkey, fun) do
    lock? = acquire_lock(pubkey, 5_000)

    if lock? do
      try do
        fun.()
      after
        :ets.delete(@lock_table, {pubkey, :lock})
      end
    else
      # Lock acquisition timed out after 5 seconds — do NOT run the protected
      # operation. For invalidation this means fail-closed (revoke stays blocked);
      # for cache insert this means a benign cache miss on next resolve.
      {:error, :lock_timeout}
    end
  end

  # Cooperative spin-lock with deadline. Returns true when the lock was
  # acquired (caller MUST release it), false when the deadline elapsed.
  # On deadline expiry the write is skipped — fail-closed for a revoked
  # key, benign (just a cache miss) for a fresh registration.
  defp acquire_lock(pubkey, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_acquire_lock(pubkey, deadline)
  end

  defp do_acquire_lock(pubkey, deadline) do
    key = {pubkey, :lock}

    case :ets.insert_new(@lock_table, {key, System.monotonic_time(:millisecond)}) do
      true ->
        true

      false ->
        reclaim_stale_lock(key)

        cond do
          System.monotonic_time(:millisecond) >= deadline -> false
          true ->
            Process.sleep(1)
            do_acquire_lock(pubkey, deadline)
        end
    end
  end

  # Reclaim a lock row whose holder has been silent longer than
  # @lock_stale_ms. Critical sections are microseconds, so a row older
  # than that means the holder died mid-section; dropping it lets the
  # next waiter proceed instead of blocking everyone until the deadline.
  defp reclaim_stale_lock(key) do
    now = System.monotonic_time(:millisecond)

    case :ets.lookup(@lock_table, key) do
      [{^key, acquired_at}] when now - acquired_at > @lock_stale_ms ->
        :ets.delete(@lock_table, key)
        :ok

      _ ->
        :ok
    end
  end

  # Test seam: exposed write-back guard (review follow-up on SEC-50).
  # Mirrors insert_if_generation_current/4 — the atomic generation-checked
  # cache insert used by the NS resolution path. Exposed so regression tests
  # can exercise the race (stale generation => write-back dropped) without a
  # live NS server. Not part of the stable API.
  @doc false
  def __test_insert_if_generation_current__(pubkey, identity, ttl_seconds, generation)
      when byte_size(pubkey) == 32 do
    insert_if_generation_current(pubkey, identity, ttl_seconds, generation)
  end

  @doc "Clear the identity cache."
  @spec clear() :: :ok
  def clear do
    if :ets.whereis(@table) != :undefined do
      :ets.delete_all_objects(@table)
    end

    if :ets.whereis(@generation_table) != :undefined do
      :ets.delete_all_objects(@generation_table)
    end

    :ok
  end
end