defmodule ZtlpRelay.AuthV3 do
  @moduledoc """
  Relay Authorization V3 — Identity-signed CLIENT_ROUTE and GATEWAY_REGISTER frames.

  This module implements the V3 wire format from
  `docs/plans/2026-09-19-relay-auth-v3-identity-signed.md`:

  ## V3 Frame Types

  - **CLIENT_ROUTE_V3** (type 0x10): Client route request signed with Ed25519
  - **GATEWAY_REGISTER_V3** (type 0x11): Gateway registration signed with Ed25519

  ## Wire Format

  CLIENT_ROUTE_V3:
    `[1 zone_len][zone][16 node_id][1 svc_len][svc][8 ts][32 pubkey][64 sig]`

    signed_data = `<<0x10, zone_len, zone, node_id, svc_len, svc, ts>>`

  GATEWAY_REGISTER_V3:
    `[1 zone_len][zone][16 node_id][16 svc][4 ttl][8 ts][32 pubkey][64 sig]`

    signed_data = `<<0x11, zone_len, zone, node_id, svc, ttl, ts>>`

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
  def classify_v3_frame(<<0x5A, 0x37, 0x10, _::binary>>), do: :client_route_v3
  def classify_v3_frame(<<0x5A, 0x37, 0x11, _::binary>>), do: :gateway_register_v3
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
  def parse_client_route_v3(<<0x5A, 0x37, 0x10, zone_len::8, rest::binary>>)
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
  def parse_gateway_register_v3(<<0x5A, 0x37, 0x11, zone_len::8, rest::binary>>)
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

    <<0x10, zone_len::8, zone_id::binary, node_id::binary, svc_len::8, service::binary,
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

    <<0x11, zone_len::8, zone_id::binary, node_id::binary, service::binary, ttl::32,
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
         :ok <- check_signature(frame_type, parsed) do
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
    # Nonce/replay cache: stores {zone, node_id, pubkey_hash} -> timestamp
    if :ets.info(:ztlp_relay_v3_cache, :name) == :undefined do
      :ets.new(:ztlp_relay_v3_cache, [:named_table, :public, :set, read_concurrency: true])
    end

    :ok
  end

  @doc """
  Check if a frame has been replayed (same pubkey + node_id + zone within TTL).

  Returns `true` if replayed, `false` otherwise. Also records the frame.
  """
  @spec check_and_record_nonce(String.t(), binary(), binary()) :: boolean()
  def check_and_record_nonce(zone_id, node_id, pubkey) do
    ensure_tables()

    # Create a hash of the tuple for compact storage
    key = {:v3_nonce, zone_id, node_id, :crypto.hash(:sha256, pubkey)}
    now = System.system_time(:second)

    case :ets.lookup(:ztlp_relay_v3_cache, key) do
      [{^key, last_seen}] when now - last_seen < 300 ->
        # Replayed within the window
        true

      _ ->
        # Not replayed (or expired) — record it
        :ets.insert(:ztlp_relay_v3_cache, {key, now})
        false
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

    :ok
  end
end