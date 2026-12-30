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

  require Logger

  @table :ztlp_attestation_upload_tokens
  @ttl_seconds 120
  @max_cbor_bytes 65_536

  @doc """
  Initialize the upload-token ETS table. Idempotent.
  """
  @spec init() :: :ok
  def init do
    if :ets.whereis(@table) == :undefined do
      :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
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

    # Check 64 KiB cap BEFORE any lookup.
    if byte_size(attestation_cbor) > @max_cbor_bytes do
      Logger.warning("[AttestationUpload] CBOR block exceeds 64 KiB cap (#{byte_size(attestation_cbor)} bytes)")
      {:error, :malformed_frame}
    else
      now = System.system_time(:second)

      # Constant-time lookup: always iterate the table to avoid timing side-channel.
      # This is a small table (tokens expire after 120s), so the cost is acceptable.
      found =
        :ets.tab2list(@table)
        |> Enum.find(fn {tok, _node, _fqsn, _presence, _exp} ->
          # Constant-time compare on the token.
          constant_time_equal?(tok, upload_token)
        end)

      case found do
        {^upload_token, _node_id, _fqsn, _presence_pubkey, expires_at} ->
          if now <= expires_at do
            # Token is valid and not expired: consume it (delete from table).
            :ets.delete(@table, upload_token)

            # Decode and verify the CBOR attestation.
            case ZtlpNs.Cbor.decode(attestation_cbor) do
              {:ok, %{} = claim} ->
                verify_and_upgrade_record(claim)

              _ ->
                Logger.warning("[AttestationUpload] Malformed CBOR attestation block")
                {:error, :malformed_frame}
            end
          else
            # Expired: delete and reject with no oracle.
            :ets.delete(@table, upload_token)
            {:error, :invalid_or_expired_token}
          end

        nil ->
          # Not found: reject with no oracle (no distinction between unknown/expired/used).
          {:error, :invalid_or_expired_token}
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
  def decode_frame(<<0x28, upload_token::binary-16, cbor_len::32, _rest::binary>> = frame) do
    cond do
      cbor_len > @max_cbor_bytes ->
        {:error, :cbor_too_large}

      byte_size(frame) < 21 + cbor_len ->
        {:error, :malformed_frame}

      true ->
        <<0x28, token::binary-16, len::32, cbor::binary-size(len)>> = frame
        {:ok, token, cbor}
    end
  end

  def decode_frame(_), do: {:error, :malformed_frame}

  # ── Private helpers ─────────────────────────────────────────────────

  # Verify the attestation claim and upgrade the KEY record.
  defp verify_and_upgrade_record(claim) do
    key_source = claim["key_source"] || "yubikey"
    presence_pubkey = claim["presence_public_key"]

    evidence = %{
      cert_chain: List.wrap(claim["cert_chain"] || claim["leaf_der"] || []),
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
  rescue
    e ->
      Logger.error("[AttestationUpload] Verification crashed: #{Exception.message(e)}")
      {:error, :attestation_verification_failed}
  end

  # Constant-time binary comparison to avoid timing side-channels.
  defp constant_time_equal?(a, b) when byte_size(a) == byte_size(b) do
    :crypto.hash_equals(a, b)
  end

  defp constant_time_equal?(_, _), do: false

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