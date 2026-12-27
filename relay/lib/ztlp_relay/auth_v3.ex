defmodule ZtlpRelay.AuthV3 do
  @moduledoc """
  Relay Authorization V3 — Identity-signed CLIENT_ROUTE and GATEWAY_REGISTER frames.

  This module implements the V3 wire format from
  `docs/plans/2026-09-19-relay-auth-v3-identity-signed.md`:

  ## V3 Frame Types

  - **CLIENT_ROUTE_V3** (type 0x12): Client route request signed with Ed25519
  - **GATEWAY_REGISTER_V3** (type 0x13): Gateway registration signed with Ed25519

  ## Wire Format

  CLIENT_ROUTE_V3:
    `[1 zone_len][zone][16 node_id][1 svc_len][svc][8 ts][32 pubkey][64 sig]`

    signed_data = `<<0x12, zone_len, zone, node_id, svc_len, svc, ts>>`

  GATEWAY_REGISTER_V3:
    `[1 zone_len][zone][16 node_id][16 svc][4 ttl][8 ts][32 pubkey][64 sig]`

    signed_data = `<<0x13, zone_len, zone, node_id, svc, ttl, ts>>`

  Signatures are Ed25519 over the signed_data using the node's identity signing key.

  ## Authorization

  Unlike V2 HMAC (which proves "sender knows the zone password"), V3 proves
  "sender holds the private key of an enrolled, non-revoked identity". The relay
  verifies the signature against the pubkey in the frame, then checks authorization
  via NS lookup or offline grants (see plan §2.3).

  ## Dual-Mode Dispatch

  During migration, the relay accepts both V2 HMAC and V3 identity frames.
  The mode is controlled by `ZTLP_RELAY_AUTH_MODE`:
    - `hmac` (default): V2 only
    - `both`: V2 + V3 (migration)
    - `identity`: V3 only (V2 rejected)

  See `docs/per_zone_hmac_design.md` for the V2 HMAC design.
  """

  require Logger

  # Replay-protection window (seconds). Matches the V2 timestamp window.
  @window_s 300
  # Extra seconds of replay protection beyond the timestamp validity window
  # (covers clock skew between relay and signer at the boundary).
  @expiry_margin_s 30
  # Minimum seconds between opportunistic purges of the replay cache.
  @purge_interval_s 60
  # Hard cap on replay-cache rows. When exceeded, the oldest entries
  # (closest to expiry) are evicted first. Sized for ~300s of traffic at
  # ~30 frames/s per identity without unbounded growth.
  @max_cache_rows 100_000

  @type frame_type :: :client_route_v3 | :gateway_register_v3
  @type verify_result ::
          {:ok, :identity}
          | {:error, :invalid_signature}
          | {:error, :expired_timestamp}
          | {:error, :replayed_nonce}
          | {:error, :unknown_pubkey}
          | {:error, :revoked_pubkey}
          | {:error, :malformed_frame}

  @doc """
  Check if a packet is a V3 identity-signed frame (CLIENT_ROUTE_V3 or GATEWAY_REGISTER_V3).

  Returns the frame type or `:error` if not a V3 frame.
  """
  @spec classify_v3_frame(binary()) :: frame_type() | :error
  def classify_v3_frame(<<0x5A, 0x37, 0x12, _::binary>>), do: :client_route_v3
  def classify_v3_frame(<<0x5A, 0x37, 0x13, _::binary>>), do: :gateway_register_v3
  def classify_v3_frame(_), do: :error

  @doc """
  Parse a CLIENT_ROUTE_V3 frame and extract its fields.

  Returns `{:ok, parsed}` or `{:error, reason}`.
  """
  @spec parse_client_route_v3(binary()) ::
          {:ok,
           %{
             node_id: binary(),
             zone_id: String.t(),
             service: String.t(),
             timestamp: integer(),
             pubkey: binary(),
             signature: binary()
           }}
          | {:error, atom()}
  def parse_client_route_v3(<<0x5A, 0x37, 0x12, zone_len::8, rest::binary>>)
      when zone_len >= 1 and zone_len <= 63 do
    case rest do
      <<zone_id::binary-size(zone_len), node_id::binary-size(16), svc_len::8, rest2::binary>>
      when svc_len >= 1 and svc_len <= 63 ->
        case rest2 do
          <<service::binary-size(svc_len), timestamp::64-signed, pubkey::binary-size(32),
            signature::binary-size(64)>> ->
            {:ok,
             %{
               node_id: node_id,
               zone_id: zone_id,
               service: service,
               timestamp: timestamp,
               pubkey: pubkey,
               signature: signature
             }}

          _ ->
            {:error, :malformed_frame}
        end

      _ ->
        {:error, :malformed_frame}
    end
  end

  def parse_client_route_v3(_), do: {:error, :malformed_frame}

  @doc """
  Parse a GATEWAY_REGISTER_V3 frame and extract its fields.

  Returns `{:ok, parsed}` or `{:error, reason}`.
  """
  @spec parse_gateway_register_v3(binary()) ::
          {:ok,
           %{
             node_id: binary(),
             zone_id: String.t(),
             service: binary(),
             ttl: integer(),
             timestamp: integer(),
             pubkey: binary(),
             signature: binary()
           }}
          | {:error, atom()}
  def parse_gateway_register_v3(<<0x5A, 0x37, 0x13, zone_len::8, rest::binary>>)
      when zone_len >= 1 and zone_len <= 63 do
    case rest do
      <<zone_id::binary-size(zone_len), node_id::binary-size(16), service::binary-size(16),
        ttl::32, timestamp::64-signed, pubkey::binary-size(32), signature::binary-size(64)>> ->
        {:ok,
         %{
           node_id: node_id,
           zone_id: zone_id,
           service: service,
           ttl: ttl,
           timestamp: timestamp,
           pubkey: pubkey,
           signature: signature
         }}

      _ ->
        {:error, :malformed_frame}
    end
  end

  def parse_gateway_register_v3(_), do: {:error, :malformed_frame}

  @doc """
  Reconstruct the signed material for a CLIENT_ROUTE_V3 frame.

  The signed material is what the Ed25519 signature is computed over.
  """
  @spec client_route_v3_signed_data(binary(), String.t(), String.t(), integer()) :: binary()
  def client_route_v3_signed_data(node_id, zone_id, service, timestamp) do
    zone_len = byte_size(zone_id)
    svc_len = byte_size(service)

    <<0x12, zone_len::8, zone_id::binary, node_id::binary, svc_len::8, service::binary,
      timestamp::64-signed>>
  end

  @doc """
  Reconstruct the signed material for a GATEWAY_REGISTER_V3 frame.

  The signed material is what the Ed25519 signature is computed over.
  """
  @spec gateway_register_v3_signed_data(binary(), String.t(), binary(), integer(), integer()) ::
          binary()
  def gateway_register_v3_signed_data(node_id, zone_id, service, ttl, timestamp) do
    zone_len = byte_size(zone_id)

    <<0x13, zone_len::8, zone_id::binary, node_id::binary, service::binary, ttl::32,
      timestamp::64-signed>>
  end

  @doc """
  Verify an Ed25519 signature over the signed material.

  Returns `true` if valid, `false` otherwise.
  """
  @spec verify_signature(binary(), binary(), binary()) :: boolean()
  def verify_signature(signed_data, signature, pubkey) do
    # Erlang's :crypto.verify expects the public key in raw 32-byte format
    try do
      :crypto.verify(:eddsa, :none, signed_data, signature, [pubkey, :ed25519])
    rescue
      _ -> false
    catch
      _, _ -> false
    end
  end

  @doc """
  Check if a timestamp is within the acceptable window (anti-replay).

  Default window is 300 seconds (5 minutes), matching V2.
  """
  @spec valid_timestamp?(integer(), integer()) :: boolean()
  def valid_timestamp?(timestamp, now \\ nil) do
    now = now || System.system_time(:second)
    abs(now - timestamp) <= 300
  end

  @doc """
  Check the current relay authorization mode.

  Returns `:hmac`, `:both`, or `:identity`.
  """
  @spec auth_mode() :: :hmac | :both | :identity
  def auth_mode do
    case System.get_env("ZTLP_RELAY_AUTH_MODE") do
      nil -> :hmac
      "both" -> :both
      "identity" -> :identity
      _ -> :hmac
    end
  end

  @doc """
  Verify a V3 frame (signature + timestamp).

  This does NOT check authorization (NS lookup) — that's done by the caller
  after this returns `{:ok, :identity}`.

  Returns `{:ok, :identity}` if the signature is valid and timestamp is fresh,
  or `{:error, reason}` otherwise.
  """
  @spec verify_v3_frame(frame_type(), map()) :: verify_result()
  def verify_v3_frame(frame_type, parsed) do
    with :ok <- check_timestamp(parsed.timestamp),
         :ok <- check_signature(frame_type, parsed),
         :ok <- check_authorization(frame_type, parsed) do
      {:ok, :identity}
    end
  end

  defp check_timestamp(timestamp) do
    if valid_timestamp?(timestamp) do
      :ok
    else
      {:error, :expired_timestamp}
    end
  end

  # ---------------------------------------------------------------------------
  # Authorization gate (review comment #15 — CWE-294/CWE-863)
  # ---------------------------------------------------------------------------
  #
  # Signature verification alone does NOT authorize a V3 operation: a
  # sender can generate a fresh keypair, claim another zone/node ID, and
  # submit a correctly signed frame. Before either side effect (route
  # installation, gateway registration) the relay must confirm the
  # signing key is enrolled and permitted to claim the zone.
  #
  # Trusted NS pubkey lookup (W4) does not exist yet, so the gate is
  # FAIL-CLOSED: every V3 frame is rejected with `:unknown_pubkey`
  # unless the operator has explicitly enrolled the pubkey for that
  # zone via `enroll_pubkey/2` (an offline-grant mechanism for
  # controlled migrations). Once W4 lands, `check_authorization/2`
  # will consult the NS and the offline grants become the interim path
  # only.
  #
  # Each enrolled key is bound to the zone it was granted (review
  # comment #3 — CWE-863): a key enrolled for zone A cannot act in
  # zone B, even though its signature verifies.
  defp check_authorization(_frame_type, parsed) do
    if enrolled_for_zone?(parsed.pubkey, parsed.zone_id) do
      :ok
    else
      {:error, :unknown_pubkey}
    end
  end

  @doc """
  Enroll an Ed25519 public key as permitted to submit V3 frames for a
  zone.

  This is the offline-grant path: operators run it out-of-band (admin
  console / provisioning hook) after verifying identity through a
  trusted channel. Keys are stored in the `:ztlp_relay_v3_enrolled` ETS
  table, which `ensure_tables/0` creates. When W4 (NS pubkey lookup)
  lands, this table remains as the offline-grant fallback.

  Rows are keyed by the SHA-256 hash of the pubkey (review comments
  #1/#4), so distinct keys — and the same key granted for two zones —
  coexist instead of overwriting each other. The granted zone is stored
  with the row and enforced by `enrolled_for_zone?/2` (review comment
  #3).

  Returns `:ok`.
  """
  @spec enroll_pubkey(binary(), String.t()) :: :ok
  def enroll_pubkey(pubkey, zone) when byte_size(pubkey) == 32 and is_binary(zone) do
    ensure_tables()
    :ets.insert(:ztlp_relay_v3_enrolled, {enroll_row_key(pubkey, zone), :enrolled})
    :ok
  end

  def enroll_pubkey(_pubkey, _zone), do: :ok

  @doc """
  Check whether a pubkey is enrolled and granted for `zone`.
  """
  @spec enrolled_for_zone?(binary(), String.t()) :: boolean()
  def enrolled_for_zone?(pubkey, zone) when byte_size(pubkey) == 32 and is_binary(zone) do
    ensure_tables()
    :ets.member(:ztlp_relay_v3_enrolled, enroll_row_key(pubkey, zone))
  end

  def enrolled_for_zone?(_pubkey, _zone), do: false

  # Enrollment row key: {sha256(pubkey), zone}. Using the hash as the
  # leading key component keeps distinct keys in distinct rows (review
  # comments #1/#4); the zone component binds each grant to its zone
  # (review comment #3 — CWE-863). The atom tag keeps the key shape
  # distinct from any other tuple that could appear in this table.
  defp enroll_row_key(pubkey, zone) do
    hash = :crypto.hash(:sha256, pubkey)
    {:crypto_hash, hash, zone}
  end

  defp check_signature(:client_route_v3, parsed) do
    signed_data =
      client_route_v3_signed_data(parsed.node_id, parsed.zone_id, parsed.service, parsed.timestamp)

    if verify_signature(signed_data, parsed.signature, parsed.pubkey) do
      :ok
    else
      {:error, :invalid_signature}
    end
  end

  defp check_signature(:gateway_register_v3, parsed) do
    signed_data =
      gateway_register_v3_signed_data(
        parsed.node_id,
        parsed.zone_id,
        parsed.service,
        parsed.ttl,
        parsed.timestamp
      )

    if verify_signature(signed_data, parsed.signature, parsed.pubkey) do
      :ok
    else
      {:error, :invalid_signature}
    end
  end

  @doc """
  Ensure the ETS table for V3 nonce/replay cache exists.

  Called by the application supervisor on startup.
  """
  @spec ensure_tables() :: :ok
  def ensure_tables do
    # Replay cache: stores the frame discriminator -> expiry.
    # The key is a hash of the fully authenticated frame (see
    # `frame_replay_key/2`), NOT the sender identity, so two fresh
    # operations from the same identity (different timestamp, service, or
    # signature) are both accepted (review comments #3/#14).
    if :ets.info(:ztlp_relay_v3_cache, :name) == :undefined do
      :ets.new(:ztlp_relay_v3_cache, [:named_table, :public, :set, read_concurrency: true])
    end

    # Enrollment table (offline grants — review comment #15). Keys are
    # SHA-256 hashes of enrolled Ed25519 pubkeys.
    if :ets.info(:ztlp_relay_v3_enrolled, :name) == :undefined do
      :ets.new(:ztlp_relay_v3_enrolled, [:named_table, :public, :set, read_concurrency: true])
    end

    :ok
  end

  @doc """
  Build the replay-cache key for an authenticated V3 frame.

  The key is derived from the SHA-256 hash of the frame's signed material
  (which covers every signed field: zone, node_id, service, ttl, timestamp,
  and the frame-type byte) combined with the sender's pubkey hash. Two
  byte-identical frames produce the same key and are rejected as replays;
  any freshly signed frame (new timestamp, service, or key) produces a
  different key and is accepted (review comments #3/#14).
  """
  @spec frame_replay_key(frame_type(), map()) :: binary()
  def frame_replay_key(frame_type, parsed) do
    signed_data =
      case frame_type do
        :client_route_v3 ->
          client_route_v3_signed_data(
            parsed.node_id,
            parsed.zone_id,
            parsed.service,
            parsed.timestamp
          )

        :gateway_register_v3 ->
          gateway_register_v3_signed_data(
            parsed.node_id,
            parsed.zone_id,
            parsed.service,
            parsed.ttl,
            parsed.timestamp
          )
      end

    :crypto.hash(:sha256, <<signed_data::binary, parsed.pubkey::binary>>)
  end

  @doc """
  Check if a frame has been replayed and record it.

  Returns:
    - `:ok` — the frame is fresh and has been recorded.
    - `{:error, :replayed_nonce}` — the exact frame was already seen
      while its replay protection was still active.
    - `{:error, :replay_cache_full}` — the replay cache is over capacity
      and could not be reduced by purging expired rows. The caller must
      REJECT the frame (fail closed) BEFORE any routing or registration
      side effect (review comment #5): unexpired replay records are
      never evicted, so evicting one would let a captured frame be
      accepted again.

  Replay protection covers the FULL validity period of the frame's
  timestamp: an entry expires at `max(timestamp, now) + @window_s +
  @expiry_margin_s`, so a frame whose timestamp is in the future (within
  the acceptance window) stays rejected for the whole time its timestamp
  would still validate (review comment #8 — CWE-294).

  The cache is keyed by the frame's own discriminator (see
  `frame_replay_key/2`), so fresh operations from the same identity are
  accepted while byte-identical replays are rejected (review comments
  #3/#14).

  Expired entries are purged opportunistically (once per
  `@purge_interval_s`) to keep memory bounded.
  """
  @spec check_and_record_nonce(binary(), integer()) ::
          :ok | {:error, :replayed_nonce} | {:error, :replay_cache_full}
  def check_and_record_nonce(replay_key, frame_timestamp) do
    ensure_tables()

    now = System.system_time(:second)
    # Expiry must outlive the timestamp's validity window: a frame with
    # timestamp T+300 accepted at T must stay rejected until T+600.
    expiry = max(frame_timestamp, now) + @window_s + @expiry_margin_s

    case :ets.lookup(:ztlp_relay_v3_cache, replay_key) do
      [{^replay_key, stored_expiry}] when now <= stored_expiry ->
        # Replayed within the protection window
        {:error, :replayed_nonce}

      _ ->
        # Opportunistic purge of expired rows (throttled), then record
        # the frame and enforce the cap on EVERY insert. If the cache is
        # still full afterwards, roll back the insert and fail closed so
        # the frame is rejected before any side effect.
        maybe_purge_expired()
        :ets.insert(:ztlp_relay_v3_cache, {replay_key, expiry})

        case enforce_row_cap() do
          {:error, :replay_cache_full} ->
            :ets.delete(:ztlp_relay_v3_cache, replay_key)
            {:error, :replay_cache_full}

          _ ->
            :ok
        end
    end
  end

  # Opportunistic purge of expired rows: runs at most once per
  # @purge_interval_s so the hot path stays cheap. Uses a select-delete
  # over the expiry column. Only *purging* is throttled — capacity is
  # checked on every insert (review comments greptile#1/coderabbit#2).
  @spec maybe_purge_expired() :: :ok
  defp maybe_purge_expired do
    now = System.system_time(:second)
    last_purge = :ets.whereis(:ztlp_relay_v3_purge_meta) |> safe_lookup_last_purge()

    if last_purge == nil || now - last_purge >= @purge_interval_s do
      store_last_purge(now)
      purge_expired(now)
    end
  end

  defp safe_lookup_last_purge(:undefined), do: nil

  defp safe_lookup_last_purge(tab) do
    case :ets.lookup(tab, :last_purge) do
      [{:last_purge, ts}] -> ts
      [] -> nil
    end
  end

  defp store_last_purge(now) do
    if :ets.info(:ztlp_relay_v3_purge_meta, :name) == :undefined do
      :ets.new(:ztlp_relay_v3_purge_meta, [:named_table, :public, :set, write_concurrency: true])
    end

    :ets.insert(:ztlp_relay_v3_purge_meta, {:last_purge, now})
    :ok
  end

  defp purge_expired(now) do
    if :ets.info(:ztlp_relay_v3_cache, :name) != :undefined do
      :ets.select_delete(:ztlp_relay_v3_cache, [{{:_, :"$1"}, [{:<, :"$1", now}], [true]}])
    end

    :ok
  end

  # Hard cap on replay-cache rows — checked on EVERY insert (review
  # comments greptile#1/coderabbit#2), not just on the purge tick.
  # Unexpired replay records are NEVER evicted (review comment #5):
  # evicting a live record would let the same still-valid signed frame
  # be accepted again as a replay. Capacity is enforced by rejecting new
  # inserts (caller fails closed with `{:error, :replay_cache_full}`
  # BEFORE any routing or registration side effect).
  defp enforce_row_cap do
    if :ets.info(:ztlp_relay_v3_cache, :name) != :undefined do
      count = :ets.info(:ztlp_relay_v3_cache, :size)

      if count > @max_cache_rows do
        # Best-effort one-pass purge of expired rows — but only if the
        # throttled purge window allows it (greptile#1). A full-table
        # scan on EVERY request at capacity would sit in the single
        # UdpListener callback and delay unrelated tunnel traffic, so
        # the cap check reuses the same @purge_interval_s throttle as
        # the opportunistic purge. If no purge runs, we fall through to
        # the fail-closed rejection below.
        maybe_purge_expired()

        if :ets.info(:ztlp_relay_v3_cache, :size) > @max_cache_rows do
          {:error, :replay_cache_full}
        else
          :ok
        end
      end
    end
  end

  @doc """
  Clear the V3 nonce/replay cache (for testing).
  """
  @spec clear_cache() :: :ok
  def clear_cache do
    if :ets.info(:ztlp_relay_v3_cache, :name) != :undefined do
      :ets.delete_all_objects(:ztlp_relay_v3_cache)
    end

    if :ets.info(:ztlp_relay_v3_purge_meta, :name) != :undefined do
      :ets.delete_all_objects(:ztlp_relay_v3_purge_meta)
    end

    :ok
  end
end