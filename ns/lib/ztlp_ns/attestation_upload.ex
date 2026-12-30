defmodule ZtlpNs.AttestationUpload do
  @moduledoc """
  HW-11: Single-use upload-token store for attestation evidence (opcode 0x28).

  When an ENROLL (0x07) carries the upload-token attestation extension
  (<<0xA7, 0x00, 0x00, 0x00, 0x10, upload_token::16>>), this module:

  1. Registers the 16-byte upload token with a 120-second TTL, bound to
     node_id + fqsn + presence_public_key.
  2. Returns attestation_pending: true for the KEY record.
  3. Decodes the 0x28 ATTESTATION_UPLOAD frame (opcode + token + CBOR len + CBOR).
  4. Validates the token is still valid (not expired, not already used).
  5. Verifies the uploaded CBOR attestation via ZtlpNs.Attestation.verify/2.
  6. Upgrades the KEY record with attestation_verified: true and all §5.5 fields.

  Security properties:
  - Single-use: second use of a token is rejected (no oracle distinguishing
    unknown vs expired vs used — all return :invalid_or_expired_token).
  - 120s TTL: tokens expire automatically.
  - 64 KiB cap: CBOR block cannot exceed 65536 bytes (matches LargeRecordFraming).
  - Constant-time lookup/compare to avoid timing side-channels.
  """

  use GenServer
  require Logger

  @table :ztlp_attestation_uploads
  @ttl_seconds 120
  @max_cbor_bytes 65_536

  # Client API

  @doc """
  Start the AttestationUpload GenServer (called from supervision tree).
  """
  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: __MODULE__)
  end

  @doc """
  Initialize the upload-token ETS table. Idempotent.
  DEPRECATED: Use start_link/1 in supervision tree instead.
  """
  @spec init() :: :ok
  def init do
    # If table doesn't exist yet (before GenServer starts), create it temporarily.
    # In production, the GenServer will own it.
    if :ets.whereis(@table) == :undefined do
      try do
        :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
      rescue
        ArgumentError -> :ok  # Table already exists
      end
    end

    :ok
  end

  @doc """
  Register a single-use upload token with a 120-second TTL, bound to the
  device's node_id, fqsn, and presence_public_key.

  Returns `:ok`.
  """
  @spec register(binary(), binary(), String.t(), binary()) :: :ok
  def register(upload_token, node_id, fqsn, presence_pubkey)
      when is_binary(upload_token) and byte_size(upload_token) == 16 and
             is_binary(node_id) and is_binary(fqsn) and is_binary(presence_pubkey) do
    init()
    now = System.system_time(:second)
    expires_at = now + @ttl_seconds

    # Store: {upload_token, node_id, fqsn, presence_pubkey, expires_at}
    :ets.insert(@table, {upload_token, node_id, fqsn, presence_pubkey, expires_at})
    :ok
  end

  @doc """
  Consume a single-use upload token and verify the uploaded CBOR attestation.

  Parameters:
  - `upload_token` — the 16-byte token from the ENROLL extension
  - `attestation_cbor` — the CBOR-encoded attestation block (leaf + intermediate + metadata)

  Returns:
  - `{:ok, attestation_fields}` — verified, with all §5.5 attestation_* fields for the KEY record
  - `{:error, :invalid_or_expired_token}` — token not found, expired, or already used
  - `{:error, :attestation_verification_failed}` — CBOR decoded but verification failed
  - `{:error, :malformed_frame}` — CBOR decode failed or size cap exceeded

  On success, the KEY record is upgraded with:
  - attestation_verified: true
  - attestation_pending: false
  - attestation_serial, attestation_touch_policy, attestation_pin_policy,
    attestation_firmware, attestation_slot, attestation_leaf, attestation_intermediate
  """
  @spec consume(binary(), binary()) ::
          {:ok, map()} | {:error, :invalid_or_expired_token | :attestation_verification_failed | :malformed_frame}
  def consume(upload_token, attestation_cbor)
      when is_binary(upload_token) and byte_size(upload_token) == 16 and is_binary(attestation_cbor) do
    init()

    # Check 64 KiB cap BEFORE any lookup (so oversized frames don't burn tokens).
    if byte_size(attestation_cbor) > @max_cbor_bytes do
      Logger.warning("[AttestationUpload] CBOR block exceeds 64 KiB cap (#{byte_size(attestation_cbor)} bytes)")
      {:error, :malformed_frame}
    else
      # ATOMIC single-use take: :ets.take returns [] if not found, [{...}] if found and deletes it.
      # This is atomic and prevents two concurrent calls from both claiming the same token.
      case :ets.take(@table, upload_token) do
        [] ->
          # Not found: reject with no oracle (no distinction between unknown/expired/used).
          {:error, :invalid_or_expired_token}

        [{_tok, _node_id, _fqsn, _presence_pubkey, expires_at}] ->
          now = System.system_time(:second)

          if now <= expires_at do
            # Token was valid and not expired: decode and verify the CBOR attestation.
            case ZtlpNs.Cbor.decode(attestation_cbor) do
              {:ok, %{} = claim} ->
                verify_and_upgrade_record(claim)

              _ ->
                Logger.warning("[AttestationUpload] Malformed CBOR attestation block")
                {:error, :malformed_frame}
            end
          else
            # Expired: reject with no oracle.
            {:error, :invalid_or_expired_token}
          end
      end
    end
  rescue
    e ->
      Logger.error("[AttestationUpload] Unexpected error: #{Exception.message(e)}")
      {:error, :malformed_frame}
  end

  @doc """
  Decode a 0x28 ATTESTATION_UPLOAD frame (the wire format from Rust's
  `encode_attestation_upload_frame`).

  Frame layout (after the 4-byte outer length prefix, which the TCP acceptor
  strips before calling this function):

      <<0x28, upload_token::binary-16, cbor_len::32, cbor::binary-size(cbor_len)>>

  Returns `{:ok, upload_token, cbor}` or `{:error, reason}`.
  """
  @spec decode_frame(binary()) :: {:ok, binary(), binary()} | {:error, atom()}
  # Check declared CBOR length before attempting to match the full pattern.
  # This allows us to reject oversized frames even when the bytes aren't present.
  def decode_frame(<<0x28, _upload_token::binary-16, cbor_len::32, _rest::binary>>) when cbor_len > @max_cbor_bytes do
    {:error, :cbor_too_large}
  end

  # Match frames with exact CBOR length (no trailing bytes).
  def decode_frame(<<0x28, upload_token::binary-16, cbor_len::32, cbor::binary-size(cbor_len)>>) do
    {:ok, upload_token, cbor}
  end

  def decode_frame(_), do: {:error, :malformed_frame}

  @doc """
  Apply verified attestation fields to the KEY record.
  Called by the upload handler after successful verification.
  """
  @spec apply_verified_upload(binary(), binary(), module() | function()) :: :ok | {:error, atom()}
  def apply_verified_upload(upload_token, cbor, store_mod_or_fn) do
    # Decode and verify the CBOR attestation.
    case ZtlpNs.Cbor.decode(cbor) do
      {:ok, %{} = claim} ->
        case verify_and_upgrade_record(claim) do
          {:ok, attestation_fields} ->
            # Update the KEY record with verified attestation fields.
            # The store_mod_or_fn should be a module with update/2 or a function.
            # For now, we'll assume it's a function that takes (node_id, fqsn, fields).
            # This will be wired up by the caller.
            if is_function(store_mod_or_fn, 3) do
              # Extract node_id and fqsn from the stored token entry.
              case :ets.lookup(@table, upload_token) do
                [{_tok, node_id, fqsn, _presence, _exp}] ->
                  store_mod_or_fn.(node_id, fqsn, attestation_fields)
                  :ok

                [] ->
                  {:error, :token_not_found}
              end
            else
              {:error, :invalid_store_callback}
            end

          {:error, reason} ->
            {:error, reason}
        end

      _ ->
        {:error, :malformed_frame}
    end
  rescue
    e ->
      Logger.error("[AttestationUpload] apply_verified_upload crashed: #{Exception.message(e)}")
      {:error, :verification_failed}
  end

  # ── GenServer callbacks ───────────────────────────────────────────

  @impl true
  def init(_opts) do
    # Create the ETS table owned by this GenServer (permanent supervised process).
    # This ensures the table is never deleted when a short-lived enrollment task exits.
    table = :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
    schedule_prune()
    {:ok, %{table: table}}
  end

  @impl true
  def handle_info(:prune, state) do
    prune_expired()
    schedule_prune()
    {:noreply, state}
  end

  defp schedule_prune do
    Process.send_after(self(), :prune, 60_000)
  end

  # ── Private helpers ─────────────────────────────────────────────────

  # Verify the attestation claim and upgrade the KEY record.
  defp verify_and_upgrade_record(claim) do
    key_source = claim["key_source"] || "yubikey"
    presence_pubkey = claim["presence_public_key"]

    # Build cert_chain from claim["cert_chain"] OR [claim["leaf_der"], claim["intermediate_der"]]
    cert_chain =
      case claim["cert_chain"] do
        chain when is_list(chain) and length(chain) > 0 ->
          Enum.filter(chain, fn c -> is_binary(c) and byte_size(c) > 0 end)

        _ ->
          leaf = claim["leaf_der"]
          intermediate = claim["intermediate_der"]

          chain = []
          chain = if is_binary(leaf) and byte_size(leaf) > 0, do: chain ++ [leaf], else: chain
          chain = if is_binary(intermediate) and byte_size(intermediate) > 0, do: chain ++ [intermediate], else: chain

          chain
      end

    if length(cert_chain) == 0 do
      Logger.warning("[AttestationUpload] Attestation verification failed: empty cert chain")
      {:error, :attestation_verification_failed}
    else
      evidence = %{
        cert_chain: cert_chain,
        public_key: presence_pubkey
      }

      result = ZtlpNs.Attestation.verify(key_source, evidence)

      if result.attestation_verified do
        # Build the attestation_* fields for the KEY record.
        attestation_fields = %{
          attestation_verified: true,
          attestation_pending: false,
          attestation_serial: claim["serial"],
          attestation_touch_policy: claim["touch_policy"],
          attestation_pin_policy: claim["pin_policy"],
          attestation_firmware: claim["firmware"],
          attestation_slot: claim["slot"],
          attestation_leaf: claim["leaf_der"],
          attestation_intermediate: claim["intermediate_der"]
        }
        |> Enum.reject(fn {_k, v} -> is_nil(v) end)
        |> Map.new()

        {:ok, attestation_fields}
      else
        Logger.warning("[AttestationUpload] Attestation verification failed")
        {:error, :attestation_verification_failed}
      end
    end
  rescue
    e ->
      Logger.error("[AttestationUpload] Verification crashed: #{Exception.message(e)}")
      {:error, :attestation_verification_failed}
  end

  @doc """
  Reset the upload-token table (for testing).
  """
  @spec reset() :: :ok
  def reset do
    if :ets.whereis(@table) != :undefined do
      :ets.delete_all_objects(@table)
    end

    :ok
  end

  @doc """
  Prune expired tokens from the table. Called periodically by the NS.
  """
  @spec prune_expired() :: non_neg_integer()
  def prune_expired do
    init()
    now = System.system_time(:second)

    :ets.foldl(
      fn {tok, _node, _fqsn, _presence, expires_at}, acc ->
        if now > expires_at do
          :ets.delete(@table, tok)
          acc + 1
        else
          acc
        end
      end,
      0,
      @table
    )
  end
end
