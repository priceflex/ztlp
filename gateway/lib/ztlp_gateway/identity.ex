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
  """

  @table :ztlp_gateway_identity_cache
  @default_ttl 3600  # 1 hour default TTL for cached identities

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
    expires_at = System.system_time(:second) + ttl_seconds
    :ets.insert(@table, {pubkey, identity, expires_at})
    :ok
  end

  @doc """
  Invalidate a cached identity binding.

  Use this when a binding is revoked or removed. The next resolve/1 call
  will treat it as a cache miss and query NS again.

  Also invalidates the corresponding NsClient cache entry so that the next
  resolution checks the current NS binding (SEC-50 revocation fix).

  ## Parameters
  - `pubkey` — X25519 static public key (32 bytes)
  """
  @spec invalidate(binary()) :: :ok
  def invalidate(pubkey) when byte_size(pubkey) == 32 do
    :ets.delete(@table, pubkey)
    # SEC-50 fix: also invalidate the NsClient cache entry for this key.
    # Without this, the NsClient's separate cache (lifetime = record TTL,
    # up to 86400s) would restore the revoked identity immediately after
    # invalidate/1 removes it from the identity cache.
    if Process.whereis(ZtlpGateway.NsClient) != nil do
      try do
        ZtlpGateway.NsClient.invalidate_key_cache(Base.encode16(pubkey, case: :lower))
      catch
        _, _ -> :ok
      end
    end
    :ok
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
    case :ets.lookup(@table, pubkey) do
      [{^pubkey, identity, expires_at}] ->
        now = System.system_time(:second)
        if now < expires_at do
          {:ok, identity}
        else
          # Expired — remove and fall through to NS lookup
          :ets.delete(@table, pubkey)
          resolve_via_ns(pubkey)
        end

      [] ->
        # Cache miss — try NS lookup
        resolve_via_ns(pubkey)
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

  defp resolve_via_ns(pubkey) do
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
            {:ok, record_map} ->
              identity = record_map.name
              # SEC-50 fix: cache with min(record_ttl, identity_ttl) so the
              # identity cache never outlives the NS record's own TTL.  This
              # prevents a revoked identity from being cached for an hour
              # after invalidation if the NS record has a long TTL (e.g. 86400s).
              identity_ttl = @default_ttl
              record_ttl = Map.get(record_map, :ttl, @default_ttl)
              effective_ttl = min(identity_ttl, record_ttl)
              register(pubkey, identity, effective_ttl)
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

  @doc "Clear the identity cache."
  @spec clear() :: :ok
  def clear do
    if :ets.whereis(@table) != :undefined do
      :ets.delete_all_objects(@table)
    end

    :ok
  end
end