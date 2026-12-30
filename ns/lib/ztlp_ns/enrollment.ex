defmodule ZtlpNs.Enrollment do
  @moduledoc """
  Enrollment token validation and device registration for ZTLP-NS.

  Handles the 0x07 ENROLL wire protocol message. When a device presents
  a valid enrollment token along with its public key and desired name,
  this module:

  1. Validates the token MAC (HMAC-BLAKE2s) against the zone secret
  2. Checks expiration
  3. Checks and decrements usage count
  4. Creates KEY and optional SVC records for the device (a gateway install
     token, flag 0x20, instead writes a permanent gateway reservation, see
     "Gateway install tokens" below)
  5. Returns network configuration (relay/gateway addresses)

  ## Token Store

  Enrollment tokens are tracked in an ETS table keyed by nonce (16 bytes),
  backed by a Mnesia table (`:ztlp_enrollment_token_usage`, using the same
  storage mode as `ZtlpNs.Store`) so remaining usage counts survive NS
  restarts. Expired nonces are pruned on load and periodically. Tokens with
  `max_uses=0` are unlimited.

  ## Wire Protocol

  ### ENROLL request (0x07): client → NS

      <<0x07,
        token_len::16, token_binary::binary-size(token_len),
        pubkey::binary-size(32),
        node_id::binary-size(16),
        name_len::16, name::binary-size(name_len),
        addr_len::16, addr::binary-size(addr_len),
        # optional (v0.35.19+): the device's Ed25519 signing pubkey
        sk_len::16, signing_pubkey::binary-size(sk_len)>>

  The optional trailing signing key (exactly 32 bytes) is stored in the KEY
  record as `signing_public_key`. It is what lets the device's agent check
  in later (a signed refresh, see `ZtlpNs.RegistrationAuth`), which restarts
  the record's one-year lifetime (`ZtlpNs.RecordDefaults.enrolled_device_ttl/0`).
  Enrollments without it still get the one-year TTL but cannot be refreshed.

  The request proves nothing about who owns an existing record (the tunnel
  `pubkey` is public). An ENROLL for a name already holding a KEY record is
  therefore refused (0x05, name already taken), even when the `pubkey`
  matches: a token holder who copied a public key must not be able to
  rewrite the record's `node_id`/SVC or downgrade a TTL-0 gateway
  reservation to a finite-TTL device record. Only an ENROLL for an
  unclaimed name writes a record.

  ### ENROLL response (0x08): NS → client

      <<0x08, status::8, config_data::binary>>

  Status codes:
  - 0x00 = success (config_data follows)
  - 0x01 = token expired
  - 0x02 = token uses exhausted
  - 0x03 = invalid MAC
  - 0x04 = zone mismatch
  - 0x05 = name already taken
  - 0x06 = invalid request format
  - 0x07 = the record could not be stored (e.g. store full); nothing was
    written and no token use was spent, so the same request can be retried

  ## Gateway install tokens (flag 0x20)

  A token carrying a bound name (`FLAG_BOUND_NAME = 0x20`) is a gateway
  install token. It is valid only for that exact name and registers a
  gateway reservation, never a device: the request must carry the 32-byte
  signing key (else 0x06), the requested name must equal the bound name and
  lie inside the token's zone (else 0x04), and a revoked name or a name held
  by another key gets 0x05. The NS then writes, signed with its own key, the
  same permanent (TTL 0) KEY record `ztlp-bootstrap --allow-gateway` writes:

      %{"algorithm" => "Ed25519", "public_key" => signing key hex,
        "node_id" => node id hex, "registered_by" => "gateway-token",
        "enrollment_ref" => enrollment_ref(nonce)}

  No SVC record is written (the gateway publishes its own). A name already
  holding this signing key with TTL 0 answers success without writing or
  spending a use; one holding it with a finite TTL (not a reservation, it
  would expire) is rewritten as the permanent record above, which spends a
  use like a fresh reservation. The use count is decremented only after every check passed, so a
  refused attempt never burns the token. The name check, the use count and
  the write run under a per-name lock, so concurrent ENROLLs for one name
  with different keys produce exactly one reservation. If the write fails
  the use is given back and the reply is 0x07, never success.

  Config data (on success):
      <<relay_count::8, relay_addrs..., gateway_count::8, gateway_addrs...,
        # optional (v0.36+): the zone's NS-signed NSSET
        nsset_len::16, nsset::binary-size(nsset_len)>>
  Where each addr is: <<addr_len::16, addr::binary-size(addr_len)>>
  """

  alias ZtlpNs.{Record, Store}

  @blake2s_block_size 64

  @table :ztlp_enrollment_tokens
  @persisted_table :ztlp_enrollment_token_usage
  @enrollments_table :ztlp_enrollment_log

  # ── Public API ─────────────────────────────────────────────────────

  @doc "Initialize the enrollment token tracking tables."
  @spec init() :: :ok
  def init do
    ensure_persisted_table()

    if :ets.whereis(@table) == :undefined do
      :ets.new(@table, [:named_table, :public, :set])
      :ok = :mnesia.wait_for_tables([@persisted_table], ZtlpNs.Store.mnesia_wait_timeout())
      load_and_prune_persisted()
    end

    if :ets.whereis(@enrollments_table) == :undefined do
      :ets.new(@enrollments_table, [:named_table, :public, :ordered_set])
    end

    :ok
  end

  @doc """
  Prune expired token usage entries from both the persistent Mnesia table and
  the in-memory ETS cache. Coordinated with the per-nonce lock so pruning
  cannot race with an in-flight usage check.
  """
  @spec prune_expired() :: non_neg_integer()
  def prune_expired do
    ensure_persisted_table()
    now = System.system_time(:second)
    ets_exists? = :ets.whereis(@table) != :undefined

    :mnesia.dirty_match_object({@persisted_table, :_, :_, :_})
    |> Enum.reduce(0, fn {@persisted_table, nonce, _remaining, expires_at}, count ->
      if expired_ts?(expires_at, now) do
        with_token_lock(nonce, fn ->
          case :mnesia.dirty_read(@persisted_table, nonce) do
            [{@persisted_table, ^nonce, _rem, current_exp}] ->
              if expired_ts?(current_exp, System.system_time(:second)) do
                :mnesia.dirty_delete(@persisted_table, nonce)
                if ets_exists?, do: :ets.delete(@table, nonce)
                count + 1
              else
                count
              end

            [] ->
              if ets_exists?, do: :ets.delete(@table, nonce)
              count
          end
        end)
      else
        count
      end
    end)
  end

  @doc false
  @spec snapshot_persisted_usage() :: {:ok, [{binary(), non_neg_integer(), non_neg_integer()}]} | {:error, term()}
  def snapshot_persisted_usage do
    now = System.system_time(:second)

    try do
      if :mnesia.system_info(:is_running) == :yes and @persisted_table in :mnesia.system_info(:tables) do
        case :mnesia.wait_for_tables([@persisted_table], ZtlpNs.Store.mnesia_wait_timeout()) do
          :ok ->
            # Take a table-level write lock inside a transaction so any in-flight
            # usage_commit_tx that passed the pause check before pause_enrollments/0
            # finishes committing before we read the snapshot.
            case :mnesia.transaction(fn ->
                   :mnesia.write_lock_table(@persisted_table)
                   :mnesia.match_object({@persisted_table, :_, :_, :_})
                 end) do
              {:atomic, objects} ->
                rows =
                  Enum.reduce(objects, [], fn {@persisted_table, nonce, remaining, expires_at}, acc ->
                    if expired_ts?(expires_at, now) do
                      acc
                    else
                      [{nonce, remaining, expires_at} | acc]
                    end
                  end)

                {:ok, rows}

              {:aborted, reason} ->
                {:error, {:snapshot_tx_aborted, reason}}
            end

          {:timeout, _} = err ->
            {:error, err}

          {:error, reason} ->
            {:error, reason}
        end
      else
        {:ok, []}
      end
    rescue
      e -> {:error, {:snapshot_crashed, e}}
    catch
      kind, reason -> {:error, {:snapshot_exit, kind, reason}}
    end
  end

  @doc false
  @spec reconcile_persisted_usage([{binary(), non_neg_integer(), non_neg_integer()}]) :: :ok | {:error, term()}
  def reconcile_persisted_usage([]), do: :ok

  def reconcile_persisted_usage(rows) when is_list(rows) do
    try do
      ensure_persisted_table()
      now = System.system_time(:second)
      ets_exists? = :ets.whereis(@table) != :undefined

      Enum.reduce_while(rows, :ok, fn row, :ok ->
        case reconcile_one_row(row, now, ets_exists?) do
          :ok -> {:cont, :ok}
          {:error, _} = err -> {:halt, err}
        end
      end)
    rescue
      e -> {:error, {:reconcile_crashed, e}}
    catch
      kind, reason -> {:error, {:reconcile_exit, kind, reason}}
    end
  end

  defp reconcile_one_row({{:node_spent, nonce} = ledger_key, saved_ledger, saved_expires_at}, now, ets_exists?)
       when is_binary(nonce) and is_map(saved_ledger) do
    if expired_ts?(saved_expires_at, now) do
      :ok
    else
      with_token_lock(nonce, fn ->
        case :mnesia.transaction(fn ->
               merged_ledger =
                 case :mnesia.read(@persisted_table, ledger_key, :write) do
                   [{@persisted_table, ^ledger_key, existing_ledger, existing_exp}]
                   when is_map(existing_ledger) ->
                     exp = max(existing_exp, saved_expires_at)
                     merged = merge_spent_ledgers(existing_ledger, saved_ledger)
                     :mnesia.write({@persisted_table, ledger_key, merged, exp})
                     {merged, exp}

                   _ ->
                     :mnesia.write({@persisted_table, ledger_key, saved_ledger, saved_expires_at})
                     {saved_ledger, saved_expires_at}
                 end

               {%{max_uses: max_uses, by_node: by_node}, exp} = merged_ledger
               total_spent = by_node |> Map.values() |> Enum.sum()
               crdt_remaining = max(max_uses - total_spent, 0)

               final_remaining =
                 case :mnesia.read(@persisted_table, nonce, :write) do
                   [{@persisted_table, ^nonce, existing_rem, existing_exp}]
                   when is_integer(existing_rem) ->
                     merged_rem = min(existing_rem, crdt_remaining)
                     final_exp = if existing_exp > 0, do: existing_exp, else: exp
                     :mnesia.write({@persisted_table, nonce, merged_rem, final_exp})
                     merged_rem

                   _ ->
                     :mnesia.write({@persisted_table, nonce, crdt_remaining, exp})
                     crdt_remaining
                 end

               final_remaining
             end) do
          {:atomic, merged_remaining} ->
            tighten_ets_remaining(ets_exists?, nonce, merged_remaining)
            :ok

          {:aborted, reason} ->
            {:error, reason}
        end
      end)
    end
  end

  defp reconcile_one_row({nonce, saved_remaining, saved_expires_at}, now, ets_exists?)
       when is_binary(nonce) and is_integer(saved_remaining) do
    if expired_ts?(saved_expires_at, now) do
      :ok
    else
      with_token_lock(nonce, fn ->
        case :mnesia.transaction(fn ->
               case :mnesia.read(@persisted_table, nonce, :write) do
                 [{@persisted_table, ^nonce, existing_remaining, existing_expires_at}]
                 when is_integer(existing_remaining) ->
                   merged = min(existing_remaining, saved_remaining)
                   exp = if existing_expires_at > 0, do: existing_expires_at, else: saved_expires_at
                   :mnesia.write({@persisted_table, nonce, merged, exp})
                   merged

                 [] ->
                   :mnesia.write({@persisted_table, nonce, saved_remaining, saved_expires_at})
                   saved_remaining
               end
             end) do
          {:atomic, merged_remaining} ->
            tighten_ets_remaining(ets_exists?, nonce, merged_remaining)
            :ok

          {:aborted, reason} ->
            {:error, reason}
        end
      end)
    end
  end

  defp reconcile_one_row(_other, _now, _ets_exists?), do: :ok

  defp tighten_ets_remaining(true, nonce, merged_remaining) do
    case :ets.lookup(@table, nonce) do
      [{^nonce, ets_rem}] ->
        :ets.insert(@table, {nonce, min(ets_rem, merged_remaining)})

      [] ->
        :ets.insert(@table, {nonce, merged_remaining})
    end
  end

  defp tighten_ets_remaining(false, _nonce, _merged_remaining), do: :ok

  @doc false
  def merge_spent_ledgers(a, b) when is_map(a) and is_map(b) do
    max_uses = max(Map.get(a, :max_uses, 0), Map.get(b, :max_uses, 0))
    by_node_a = normalize_by_node(Map.get(a, :by_node, %{}))
    by_node_b = normalize_by_node(Map.get(b, :by_node, %{}))
    by_node = Map.merge(by_node_a, by_node_b, fn _node, x, y -> max(x, y) end)
    %{max_uses: max_uses, by_node: by_node}
  end

  @doc false
  def normalize_spent_ledger(%{by_node: by_node} = ledger) when is_map(by_node) do
    %{ledger | by_node: normalize_by_node(by_node)}
  end

  def normalize_spent_ledger(other), do: other

  defp normalize_by_node(map) when is_map(map) do
    Enum.reduce(map, %{}, fn {k, v}, acc ->
      key = if is_binary(k), do: k, else: to_string(k)
      Map.update(acc, key, v, &max(&1, v))
    end)
  end

  @doc """
  Process an ENROLL request (0x07 message body, after the 0x07 type byte).

  Returns the response binary (0x08 + status + optional config).
  """
  @spec process_enroll(binary()) :: binary()
  # HW-11 (v0.43+): full format with attestation extension (0xA7 marker)
  # Upload-token variant: <<0xA7, 0x00, 0x00, 0x00, 0x10, upload_token::16>>
  # MUST come before HW-5 clause: Elixir tries clauses in order, and HW-5 would
  # match the prefix and succeed even with trailing 0xA7 bytes.
  def process_enroll(
        <<token_len::16, token_bin::binary-size(token_len), pubkey::binary-size(32),
          node_id::binary-size(16), name_len::16, name::binary-size(name_len), addr_len::16,
          addr::binary-size(addr_len), 32::16, signing_pubkey::binary-size(32),
          ass_len::16, assurance::binary-size(ass_len),
          ks_len::16, key_source::binary-size(ks_len),
          65::16, 0x04, presence_rest::binary-size(64),
          0xA7, 0x00, 0x00, 0x00, 0x10, upload_token::binary-size(16)>>
      ) do
    presence_pubkey = <<0x04, presence_rest::binary>>
    # HW-11: Register attestation upload token (120s TTL) and enroll with attestation_pending.
    # Greptile fix: normalize key_source before storing (trim + downcase, default "yubikey").
    normalized_key_source = normalize_key_source_for_attestation(key_source)
    ZtlpNs.AttestationUpload.register(upload_token, node_id, name, presence_pubkey, normalized_key_source)
    do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, presence_pubkey, %{attestation_pending: true, attestation_verified: false})
  end

  # HW-11: Inline CBOR attestation variant: <<0xA7, att_len::16, att_cbor::binary-size(att_len)>>
  def process_enroll(
        <<token_len::16, token_bin::binary-size(token_len), pubkey::binary-size(32),
          node_id::binary-size(16), name_len::16, name::binary-size(name_len), addr_len::16,
          addr::binary-size(addr_len), 32::16, signing_pubkey::binary-size(32),
          ass_len::16, assurance::binary-size(ass_len),
          ks_len::16, key_source::binary-size(ks_len),
          65::16, 0x04, presence_rest::binary-size(64),
          0xA7, att_len::16, att_cbor::binary-size(att_len)>>
      )
      when att_len > 0 do
    presence_pubkey = <<0x04, presence_rest::binary>>
    # HW-11: Verify inline CBOR attestation and extract fields for KEY record.
    # SECURITY: key_source comes from the enrolled packet (wire protocol), NOT from the CBOR claim.
    # Greptile fix: normalize key_source before passing to attestation verification.
    normalized_key_source = normalize_key_source_for_attestation(key_source)
    attestation_fields = parse_inline_attestation(att_cbor, presence_pubkey, normalized_key_source)
    do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, presence_pubkey, attestation_fields)
  end

  # HW-5 (v0.42+): full format with signing key + assurance + key_source + 65-byte SEC1 P-256 presence key
  def process_enroll(
        <<token_len::16, token_bin::binary-size(token_len), pubkey::binary-size(32),
          node_id::binary-size(16), name_len::16, name::binary-size(name_len), addr_len::16,
          addr::binary-size(addr_len), 32::16, signing_pubkey::binary-size(32),
          ass_len::16, assurance::binary-size(ass_len),
          ks_len::16, key_source::binary-size(ks_len),
          65::16, 0x04, presence_rest::binary-size(64)>>
      ) do
    presence_pubkey = <<0x04, presence_rest::binary>>
    do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, presence_pubkey)
  end

  # B-4 (v0.42+): full format with signing key + assurance + key_source
  def process_enroll(
        <<token_len::16, token_bin::binary-size(token_len), pubkey::binary-size(32),
          node_id::binary-size(16), name_len::16, name::binary-size(name_len), addr_len::16,
          addr::binary-size(addr_len), 32::16, signing_pubkey::binary-size(32),
          ass_len::16, assurance::binary-size(ass_len),
          ks_len::16, key_source::binary-size(ks_len)>>
      ) do
    do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, nil)
  end

  # B-4: signing key + assurance only (no key_source)
  def process_enroll(
        <<token_len::16, token_bin::binary-size(token_len), pubkey::binary-size(32),
          node_id::binary-size(16), name_len::16, name::binary-size(name_len), addr_len::16,
          addr::binary-size(addr_len), 32::16, signing_pubkey::binary-size(32),
          ass_len::16, assurance::binary-size(ass_len)>>
      ) do
    do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, nil, nil)
  end

  # v0.35.19: signing key only (no assurance/key_source)
  def process_enroll(
        <<token_len::16, token_bin::binary-size(token_len), pubkey::binary-size(32),
          node_id::binary-size(16), name_len::16, name::binary-size(name_len), addr_len::16,
          addr::binary-size(addr_len), 32::16, signing_pubkey::binary-size(32)>>
      ) do
    do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, nil, nil, nil)
  end

  # Pre-v0.35.19: no signing key, no assurance/key_source
  def process_enroll(
        <<token_len::16, token_bin::binary-size(token_len), pubkey::binary-size(32),
          node_id::binary-size(16), name_len::16, name::binary-size(name_len), addr_len::16,
          addr::binary-size(addr_len)>>
      ) do
    do_process_enroll(token_bin, pubkey, node_id, name, addr, nil, nil, nil, nil)
  end

  # Catch-all for malformed requests (including a signing-key extension that
  # is not exactly 32 bytes). Parsing fails before the token is validated, so
  # a malformed request never consumes a single-use token.
  def process_enroll(_), do: <<0x08, 0x06>>

  @pause_key {__MODULE__, :enrollments_paused}

  @doc false
  @spec pause_enrollments() :: :ok
  def pause_enrollments do
    :persistent_term.put(@pause_key, true)
    :ok
  end

  @doc false
  @spec resume_enrollments() :: :ok
  def resume_enrollments do
    :persistent_term.put(@pause_key, false)
    :ok
  end

  @doc false
  @spec enrollments_paused?() :: boolean()
  def enrollments_paused? do
    :persistent_term.get(@pause_key, false) == true or ZtlpNs.Cluster.has_pending_usage?()
  end

  defp do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, presence_pubkey) do
    do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, presence_pubkey, %{})
  end

  # HW-11: `attestation_fields` carries server-verified attestation_* KEY-record
  # fields (from the inline tier) or %{attestation_pending: true} (upload tier).
  # Client-supplied attestation_* keys never reach here: the wire parser only
  # binds fixed fields, and register_device/3 strips them defensively.
  defp do_process_enroll(token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, presence_pubkey, attestation_fields) do
    if enrollments_paused?() do
      <<0x08, 0x07>>
    else
      # Get zone enrollment secret
      case get_zone_secret() do
        nil ->
          # No enrollment secret configured — enrollment disabled
          <<0x08, 0x06>>

        secret ->
          do_process_enroll_with_secret(secret, token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, presence_pubkey, attestation_fields)
      end
    end
  end

  defp do_process_enroll_with_secret(secret, token_bin, pubkey, node_id, name, addr, signing_pubkey, assurance, key_source, presence_pubkey, attestation_fields) do
    case secret do

      secret ->
        case authenticate_token(token_bin, secret) do
          # Gateway install token (0x20): the use count is checked only after
          # the gateway-specific checks, inside register_gateway.
          {:ok, %{bound_name: bound} = token} when is_binary(bound) ->
            register_gateway(token, node_id, name, signing_pubkey)

          {:ok, token} ->
            addr_str = if byte_size(addr) > 0, do: addr, else: nil
            # B-4: normalize assurance/key_source to allowed vocabulary before storing
            assurance_str = if assurance, do: normalize_assurance(assurance), else: nil
            key_source_str = if key_source, do: normalize_key_source(key_source), else: nil
            register_device(token, pubkey, node_id, name, addr_str, signing_pubkey, assurance_str, key_source_str, presence_pubkey, attestation_fields)

          {:error, :expired} ->
            <<0x08, 0x01>>

          {:error, :invalid_mac} ->
            <<0x08, 0x03>>

          {:error, :invalid_format} ->
            <<0x08, 0x06>>
        end
    end
  end

  @doc "Set the zone enrollment secret (32 bytes)."
  @spec set_zone_secret(binary()) :: :ok
  def set_zone_secret(secret) when byte_size(secret) == 32 do
    Application.put_env(:ztlp_ns, :enrollment_secret, secret)
    :ok
  end

  @doc "Get the zone enrollment secret."
  @spec get_zone_secret() :: binary() | nil
  def get_zone_secret do
    Application.get_env(:ztlp_ns, :enrollment_secret)
  end

  @doc "Reset the token tracking tables (for testing)."
  @spec reset() :: :ok
  def reset do
    if :ets.whereis(@table) != :undefined do
      :ets.delete_all_objects(@table)
    end

    if :ets.whereis(@enrollments_table) != :undefined do
      :ets.delete_all_objects(@enrollments_table)
    end

    try do
      {:atomic, :ok} = :mnesia.clear_table(@persisted_table)
    rescue
      _ -> :ok
    catch
      :exit, _ -> :ok
    end

    :ok
  end



  # ── Token Validation ───────────────────────────────────────────────

  # Parse the token and verify its MAC and expiry. Does NOT touch the use
  # count: callers run check_usage/1 right before they register.
  defp authenticate_token(token_bin, secret) do
    case parse_token(token_bin) do
      {:ok, token} ->
        # 1. Verify MAC (skip when registration auth is disabled — allows
        #    Bootstrap-generated query-param tokens with zeroed MAC/nonce)
        require_auth = ZtlpNs.Config.require_registration_auth?()

        mac_ok =
          if require_auth do
            {data, mac} = split_mac(token_bin)
            expected_mac = hmac_blake2s(secret, data)
            constant_time_equal(mac, expected_mac)
          else
            true
          end

        if not mac_ok do
          {:error, :invalid_mac}
        else
          # 2. Check expiration
          now = System.system_time(:second)

          if token.expires_at > 0 and now > token.expires_at do
            {:error, :expired}
          else
            {:ok, token}
          end
        end

      {:error, _} ->
        {:error, :invalid_format}
    end
  end

  # Reserve a token use in memory (ETS) under the per-nonce lock, rechecking
  # token expiry inside the critical section (CWE-367). Does NOT write to
  # Mnesia yet — the durable debit commits atomically with the registration
  # records inside Store.insert_atomic/2 via usage_commit_tx/1.
  @doc false
  @spec reserve_usage(map()) :: :ok | {:error, :exhausted | :expired}
  def reserve_usage(%{max_uses: 0} = token) do
    if expired_ts?(Map.get(token, :expires_at, 0), System.system_time(:second)),
      do: {:error, :expired},
      else: :ok
  end

  # Skip usage tracking for zero-nonce tokens (Bootstrap query-param format).
  # Bootstrap manages token validity server-side; the NS shouldn't reject
  # subsequent enrollments just because an earlier zero-nonce token was used.
  def reserve_usage(%{nonce: <<0::128>>, max_uses: _} = token) do
    if expired_ts?(Map.get(token, :expires_at, 0), System.system_time(:second)),
      do: {:error, :expired},
      else: :ok
  end

  def reserve_usage(%{nonce: nonce, max_uses: max_uses} = token) do
    init()
    expires_at = Map.get(token, :expires_at, 0)

    with_token_lock(nonce, fn ->
      if expired_ts?(expires_at, System.system_time(:second)) do
        {:error, :expired}
      else
        # The 4th arg to ets:update_counter/4 is the default entry to insert
        # when the nonce is not yet in the table. For a :set table it must be a
        # {object, counter} TUPLE — passing a bare integer raises
        # "4th argument: not a tuple".
        case :ets.update_counter(@table, nonce, -1, {nonce, max_uses}) do
          remaining when is_integer(remaining) and remaining >= 0 ->
            :ok

          # Counter dropped below zero — all max_uses already consumed.
          # The atomically-negative value must be reset to 0 so subsequent
          # calls don't keep drifting further negative.
          remaining when is_integer(remaining) and remaining < 0 ->
            :ets.update_counter(@table, nonce, -remaining)
            {:error, :exhausted}

          :undefined ->
            :ok
        end
      end
    end)
  end

  # Undo an in-memory reserve_usage/1 when nothing committed. Mnesia was not
  # written until commit, so only ETS needs to be restored.
  @doc false
  @spec release_usage(map()) :: :ok
  def release_usage(%{max_uses: 0}), do: :ok
  def release_usage(%{nonce: <<0::128>>}), do: :ok

  def release_usage(%{nonce: nonce}) do
    with_token_lock(nonce, fn ->
      if :ets.whereis(@table) != :undefined and :ets.member(@table, nonce) do
        :ets.update_counter(@table, nonce, 1)
      end

      :ok
    end)
  end

  # Transaction callback passed to Store.insert_atomic/2 so the durable Mnesia
  # debit commits atomically with the registration record(s).
  defp usage_commit_tx(%{max_uses: 0} = token) do
    expires_at = Map.get(token, :expires_at, 0)

    fn ->
      if expired_ts?(expires_at, System.system_time(:second)), do: {:error, :token_expired}, else: :ok
    end
  end

  defp usage_commit_tx(%{nonce: <<0::128>>} = token) do
    expires_at = Map.get(token, :expires_at, 0)

    fn ->
      if expired_ts?(expires_at, System.system_time(:second)), do: {:error, :token_expired}, else: :ok
    end
  end

  defp usage_commit_tx(%{nonce: nonce, max_uses: max_uses} = token) do
    expires_at = Map.get(token, :expires_at, 0)

    fn ->
      # 1. Acquire durable write lock FIRST (blocks while another tx holds it).
      read_result = :mnesia.read(@persisted_table, nonce, :write)

      # 1b. Reject if enrollments were paused for a cluster join/leave transition
      #     so no debit commits after the transition snapshot was taken.
      cond do
        enrollments_paused?() ->
          {:error, :enrollments_paused}

        # 2. Recheck expiry AFTER the lock is acquired (CWE-367 fix: clock may
        #    have crossed expires_at while we were blocked on the lock above).
        expired_ts?(expires_at, System.system_time(:second)) ->
          {:error, :token_expired}

        true ->
          # 3. Authoritative remaining check (CWE-863 fix: never write 0 and
          #    return :ok for an exhausted token — abort the transaction).
          #    Also record a per-node G-Counter spend entry so independent
          #    standalone ledgers combine additively across distinct nodes on join.
          case read_result do
            [{@persisted_table, ^nonce, persisted_remaining, _}] when persisted_remaining <= 0 ->
              :mnesia.abort(:token_exhausted)

            [{@persisted_table, ^nonce, persisted_remaining, _}] ->
              :mnesia.write({@persisted_table, nonce, persisted_remaining - 1, expires_at})
              record_node_spend_tx(nonce, max_uses, expires_at)
              :ok

            [] ->
              if max_uses <= 0 do
                :mnesia.abort(:token_exhausted)
              else
                :mnesia.write({@persisted_table, nonce, max_uses - 1, expires_at})
                record_node_spend_tx(nonce, max_uses, expires_at)
                :ok
              end
          end
      end
    end
  end

  defp record_node_spend_tx(nonce, max_uses, expires_at) do
    ledger_key = {:node_spent, nonce}
    # Store writer ID as a binary string (not an Erlang atom) so snapshots can
    # always be decoded with :erlang.binary_to_term(bin, [:safe]) after a cold
    # BEAM restart even if a former peer's node-name atom is not loaded.
    local_node = Atom.to_string(node())

    updated_ledger =
      case :mnesia.read(@persisted_table, ledger_key, :write) do
        [{@persisted_table, ^ledger_key, %{by_node: by_node} = existing, _}] ->
          normalized = normalize_by_node(by_node)

          %{
            max_uses: max(Map.get(existing, :max_uses, max_uses), max_uses),
            by_node: Map.update(normalized, local_node, 1, &(&1 + 1))
          }

        _ ->
          %{max_uses: max_uses, by_node: %{local_node => 1}}
      end

    :mnesia.write({@persisted_table, ledger_key, updated_ledger, expires_at})
  end

  # Sync ETS to 0 when Mnesia reports a token exhausted (CWE-863). A running
  # replica can hold a stale positive ETS count; on :token_exhausted we must
  # NOT restore it — pin the cache to 0 so reserve_usage/1 rejects too.
  defp sync_ets_exhausted(%{nonce: nonce}) when is_binary(nonce) do
    with_token_lock(nonce, fn ->
      if :ets.whereis(@table) != :undefined do
        :ets.insert(@table, {nonce, 0})
      end

      :ok
    end)
  end

  defp sync_ets_exhausted(_token), do: :ok

  defp with_token_lock(nonce, fun) do
    :global.trans({{__MODULE__, :token_usage, nonce}, self()}, fun, [node()])
  end

  defp ensure_persisted_table do
    try do
      :mnesia.table_info(@persisted_table, :type)
      ensure_local_copy()
    catch
      :exit, {:aborted, {:no_exists, @persisted_table, _}} ->
        create_persisted_table()

      :exit, {:aborted, {:node_not_running, _}} ->
        :mnesia.start()
        create_persisted_table()
    end
  end

  defp ensure_local_copy do
    storage_mode = ZtlpNs.Config.storage_mode()
    copies = :mnesia.table_info(@persisted_table, storage_mode)

    if node() in copies do
      :ok
    else
      case :mnesia.add_table_copy(@persisted_table, node(), storage_mode) do
        {:atomic, :ok} ->
          :ok

        {:aborted, {:already_exists, @persisted_table, _}} ->
          case :mnesia.change_table_copy_type(@persisted_table, node(), storage_mode) do
            {:atomic, :ok} ->
              :ok

            {:aborted, {:already_exists, @persisted_table, _, _}} ->
              :ok

            {:aborted, reason} ->
              raise "Failed to change Mnesia copy type for #{@persisted_table}: #{inspect(reason)}"
          end

        {:aborted, reason} ->
          raise "Failed to add local Mnesia copy for #{@persisted_table}: #{inspect(reason)}"
      end
    end
  end

  defp create_persisted_table do
    storage_mode = ZtlpNs.Config.storage_mode()

    opts = [
      {:attributes, [:nonce, :remaining, :expires_at]},
      {:type, :set},
      {storage_mode, [node()]}
    ]

    case :mnesia.create_table(@persisted_table, opts) do
      {:atomic, :ok} ->
        :ok

      {:aborted, {:already_exists, @persisted_table}} ->
        :ok

      {:aborted, {:node_not_running, _}} ->
        :mnesia.start()
        create_persisted_table()

      {:aborted, reason} ->
        raise "Failed to create Mnesia table #{@persisted_table}: #{inspect(reason)}"
    end

    :ok = :mnesia.wait_for_tables([@persisted_table], ZtlpNs.Store.mnesia_wait_timeout())
  end

  defp load_and_prune_persisted do
    now = System.system_time(:second)

    :mnesia.dirty_match_object({@persisted_table, :_, :_, :_})
    |> Enum.each(fn {@persisted_table, key, value, expires_at} ->
      if expired_ts?(expires_at, now) do
        :mnesia.dirty_delete(@persisted_table, key)
      else
        if is_binary(key) and is_integer(value) do
          :ets.insert(@table, {key, value})
        end
      end
    end)
  end

  @doc """
  Pure inclusive-expiry check: a token with `expires_at == now` is NOT yet
  expired (acceptance at the boundary is intentional). Exposed for tests so
  the boundary can be asserted against a fixed clock instead of wall time.
  """
  @spec expired_ts?(integer(), integer()) :: boolean()
  def expired_ts?(expires_at, now) when is_integer(expires_at) and expires_at > 0,
    do: now > expires_at

  def expired_ts?(_, _), do: false

  # ── Token Parsing ──────────────────────────────────────────────────

  @doc false
  defp parse_token(data) when byte_size(data) < 52 do
    # Minimum: version(1) + flags(1) + zone_len(2) + ns_len(2) + relay_count(1)
    #        + max_uses(2) + expires(8) + nonce(16) + mac(32) = 65 minimum
    {:error, :too_short}
  end

  defp parse_token(data) do
    try do
      <<version::8, flags::8, rest::binary>> = data

      if version != 0x01 do
        throw({:error, :bad_version})
      end

      # Known flags: 0x01 gateway, 0x02 callback, 0x08 relay secret, 0x10 NS key,
      # 0x20 bound name (gateway install token). A token with any other bit set
      # is from a newer format; reading it anyway would misparse the unknown
      # field as max_uses/expires_at, so refuse it.
      if Bitwise.band(flags, Bitwise.bnot(0x3B)) != 0 do
        throw({:error, :bad_version})
      end

      # Zone
      <<zone_len::16, zone::binary-size(zone_len), rest2::binary>> = rest

      # NS addr
      <<ns_len::16, ns_addr::binary-size(ns_len), rest3::binary>> = rest2

      # Relay addrs
      <<relay_count::8, rest4::binary>> = rest3
      {relay_addrs, rest5} = parse_relay_addrs(rest4, relay_count, [])

      # Gateway addr (if flag set — FLAG_HAS_GATEWAY = 0x01)
      {gateway_addr, rest6} =
        if Bitwise.band(flags, 0x01) != 0 do
          <<gw_len::16, gw::binary-size(gw_len), r::binary>> = rest5
          {gw, r}
        else
          {nil, rest5}
        end

      # Callback URL (if flag set — FLAG_HAS_CALLBACK = 0x02). Added on the
      # Rust CLI side (proto/src/enrollment.rs) for the Bootstrap-callback
      # enrollment-confirmation feature; this Elixir parser previously had
      # no knowledge of the flag bit at all, so any token with a callback
      # URL baked into its signed binary form silently misparsed max_uses/
      # expires_at/nonce/mac as garbage and was rejected as :invalid_format
      # (wire response 0x08 0x06). We don't need the callback value here —
      # NS never calls back anyone, only the CLI/app does after a
      # successful enrollment — we just need to skip over the right number
      # of bytes so nonce/mac land in the correct position.
      rest7 =
        if Bitwise.band(flags, 0x02) != 0 do
          <<cb_len::16, _cb::binary-size(cb_len), r::binary>> = rest6
          r
        else
          rest6
        end

      # Relay registration secret (if flag set — FLAG_HAS_RELAY_SECRET = 0x08,
      # ZT-01). The Rust CLI embeds it so a device that only enrolls gets a
      # working relay path. NS has no use for it, we only skip the bytes so
      # max_uses/expires_at/nonce/mac land in the right place. Without this,
      # every token carrying a secret would be rejected as malformed. The
      # secret stays covered by the MAC (split_mac signs everything before it).
      rest8 =
        if Bitwise.band(flags, 0x08) != 0 do
          <<rs_len::16, _rs::binary-size(rs_len), r::binary>> = rest7
          r
        else
          rest7
        end

      # Home NS public key (if flag set — FLAG_HAS_NS_KEY = 0x10, NS-anchored
      # gateway trust). 32 raw bytes, covered by the MAC. The client uses it
      # as its trust root for NS answers; the NS only skips the bytes so the
      # fields after it parse (the same skew the 0x02 / 0x08 flags caused).
      rest9 =
        if Bitwise.band(flags, 0x10) != 0 do
          <<_ns_key::binary-size(32), r::binary>> = rest8
          r
        else
          rest8
        end

      # Bound name (if flag set — FLAG_BOUND_NAME = 0x20, gateway install
      # token): the only name this token may register, as a gateway
      # reservation. Covered by the MAC.
      {bound_name, rest10} =
        if Bitwise.band(flags, 0x20) != 0 do
          <<bn_len::16, bn::binary-size(bn_len), r::binary>> = rest9

          if bn_len == 0 or bn_len > 253 or not String.valid?(bn) do
            throw({:error, :bad_bound_name})
          end

          {bn, r}
        else
          {nil, rest9}
        end

      # max_uses, expires_at, nonce, mac
      <<max_uses::16, expires_at::64, nonce::binary-size(16), _mac::binary-size(32)>> = rest10

      {:ok,
       %{
         version: version,
         zone: zone,
         ns_addr: ns_addr,
         relay_addrs: relay_addrs,
         gateway_addr: gateway_addr,
         bound_name: bound_name,
         max_uses: max_uses,
         expires_at: expires_at,
         nonce: nonce
       }}
    rescue
      MatchError -> {:error, :malformed}
    catch
      {:error, reason} -> {:error, reason}
    end
  end

  defp parse_relay_addrs(rest, 0, acc), do: {Enum.reverse(acc), rest}

  defp parse_relay_addrs(<<len::16, addr::binary-size(len), rest::binary>>, count, acc) do
    parse_relay_addrs(rest, count - 1, [addr | acc])
  end

  defp split_mac(token_bin) do
    mac_start = byte_size(token_bin) - 32
    <<data::binary-size(mac_start), mac::binary-size(32)>> = token_bin
    {data, mac}
  end

  # ── Device Registration ────────────────────────────────────────────

  # MAC and expiry were already checked by authenticate_token/2. Name/zone
  # validation and the taken-name check happen before reserve_usage/1 under the
  # per-name lock, mirroring register_gateway/4 so refused attempts never burn
  # a token use and concurrent ENROLLs for the same name cannot race.
  # HW-11: `attestation_fields` are server-derived only (inline-verified or
  # %{attestation_pending: true}); client-supplied attestation_* keys are
  # stripped defensively before anything is stored.
  defp register_device(token, pubkey, node_id, name, addr_str, signing_pubkey, assurance, key_source, presence_pubkey, attestation_fields) do
    attestation_fields = strip_client_attestation_fields(attestation_fields)

    cond do
      not String.valid?(name) or ZtlpNs.NameValidator.validate(name) != :ok ->
        <<0x08, 0x06>>

      not name_in_zone?(name, token.zone) ->
        return_error(0x04)

      true ->
        with_reservation_lock(name, fn ->
          reserve_device(token, pubkey, node_id, name, addr_str, signing_pubkey, assurance, key_source, presence_pubkey, attestation_fields)
        end)
    end
  end

  # HW-11 §5.5: only these attestation_* keys may ever be written to a KEY
  # record, and only with server-verified values (ZtlpNs.Attestation.verify/2
  # or the pending-attestation marker). Any other attestation_* key the
  # client tried to smuggle through is deleted.
  @server_attestation_fields ~w(attestation_verified attestation_pending attestation_serial
                                attestation_touch_policy attestation_pin_policy attestation_firmware
                                attestation_slot attestation_leaf attestation_intermediate)a

  defp strip_client_attestation_fields(fields) when is_map(fields) do
    Map.take(fields, @server_attestation_fields)
  end

  defp strip_client_attestation_fields(_), do: %{}

  # HW-11: Decode the inline 0xA7 CBOR attestation block and verify it with
  # ZtlpNs.Attestation.verify/2 (pinned Yubico roots + D-5 policy). Returns
  # the server-verified attestation_* fields for the KEY record; on ANY
  # decode/verification failure the enrollment still succeeds unattested
  # (attestation_verified: false) — attestation transport never fails enrollment.
  #
  # SECURITY: key_source comes from the enrolled 0x07 packet (wire protocol),
  # NEVER from the CBOR claim. The claim's key_source field is untrusted.
  @doc false
  @spec parse_inline_attestation(binary(), binary(), binary() | nil) :: map()
  def parse_inline_attestation(att_cbor, enrolled_presence_pubkey, enrolled_key_source)
      when is_binary(att_cbor) and byte_size(att_cbor) > 0 do
    case ZtlpNs.Cbor.decode(att_cbor) do
      {:ok, %{} = claim} ->
        verify_attestation_claim(claim, enrolled_presence_pubkey, enrolled_key_source)

      _ ->
        # Malformed CBOR: enroll unattested, never fail the enrollment.
        %{attestation_verified: false}
    end
  rescue
    _ -> %{attestation_verified: false}
  end

  defp verify_attestation_claim(claim, enrolled_presence_pubkey, enrolled_key_source) do
    # SECURITY (CodeRabbit finding): key_source MUST come from the enrolled
    # 0x07 packet, NEVER from claim["key_source"] (the CBOR claim is untrusted).
    key_source = if is_binary(enrolled_key_source) and byte_size(enrolled_key_source) > 0,
      do: enrolled_key_source,
      else: "yubikey"
    
    # Build cert_chain from claim["cert_chain"] OR [claim["leaf_der"], claim["intermediate_der"]]
    # Reject empty/missing entries.
    cert_chain = 
      case claim["cert_chain"] do
        chain when is_list(chain) and length(chain) > 0 ->
          # Filter out nil/empty entries
          Enum.filter(chain, fn c -> is_binary(c) and byte_size(c) > 0 end)
        
        _ ->
          # Try leaf_der + intermediate_der
          leaf = claim["leaf_der"]
          intermediate = claim["intermediate_der"]
          
          chain = []
          chain = if is_binary(leaf) and byte_size(leaf) > 0, do: chain ++ [leaf], else: chain
          chain = if is_binary(intermediate) and byte_size(intermediate) > 0, do: chain ++ [intermediate], else: chain
          
          chain
      end
    
    # Reject if cert_chain is empty
    if length(cert_chain) == 0 do
      # Failed verification: enrollment still succeeds, marked unattested.
      %{attestation_verified: false, attestation_pending: false}
    else
      evidence = %{
        cert_chain: cert_chain,
        public_key: enrolled_presence_pubkey
      }

      result = ZtlpNs.Attestation.verify(key_source, evidence)

      if result.attestation_verified do
        # Populate fields EXCLUSIVELY from verified result, NEVER from unchecked client claim!
        # CodeRabbit fix: verified metadata (serial, touch_policy, pin_policy, firmware, slot,
        # leaf_der, intermediate_der) must come from the verify/2 return map, not claim.
        %{
          attestation_verified: true,
          attestation_pending: false,
          attestation_serial: result[:serial],
          attestation_touch_policy: result[:touch_policy],
          attestation_pin_policy: result[:pin_policy],
          attestation_firmware: result[:firmware],
          attestation_slot: result[:slot],
          attestation_leaf: result[:leaf_der],
          attestation_intermediate: result[:intermediate_der]
        }
        |> Enum.reject(fn {_k, v} -> is_nil(v) end)
        |> Map.new()
      else
        # Failed verification: enrollment still succeeds, marked unattested.
        %{attestation_verified: false, attestation_pending: false}
      end
    end
  rescue
    _ -> %{attestation_verified: false, attestation_pending: false}
  end

  defp name_in_zone?(name, zone) do
    canonical_name = ZtlpNs.NameValidator.canonicalize(name)
    canonical_zone = ZtlpNs.NameValidator.canonicalize(zone)
    String.ends_with?(canonical_name, ".#{canonical_zone}") or canonical_name == canonical_zone
  end

  defp reserve_device(token, pubkey, node_id, name, addr_str, signing_pubkey, assurance, key_source, presence_pubkey, attestation_fields) do
    # Check if name is already taken
    case Store.lookup(name, :key) do
      {:ok, existing_record} ->
        # Name exists — check if it's the same device (same pubkey)
        existing_pubkey = existing_public_key(existing_record.data)
        pubkey_hex = Base.encode16(pubkey, case: :lower)

        if existing_pubkey == pubkey_hex do
          # T-2 fix: Same tunnel key re-enrolling — REFUSE. The tunnel key
          # is public and ENROLL carries no proof of the existing owner's keys,
          # so a token holder who copied the key must not be able to rewrite
          # node_id/SVC or downgrade a TTL-0 gateway reservation to a finite-TTL
          # device record. Refuse without spending a token use.
          <<0x08, 0x05>>
        else
          # Different device — name taken (do not spend a token use)
          <<0x08, 0x05>>
        end

      :not_found ->
        case reserve_usage(token) do
          :ok ->
            do_register(token, pubkey, node_id, name, addr_str, signing_pubkey, nil, assurance, key_source, presence_pubkey, attestation_fields)

          {:error, :expired} ->
            <<0x08, 0x01>>

          {:error, :exhausted} ->
            <<0x08, 0x02>>
        end

      {:error, :revoked} ->
        # Name was revoked — allow re-registration
        case reserve_usage(token) do
          :ok ->
            do_register(token, pubkey, node_id, name, addr_str, signing_pubkey, nil, assurance, key_source, presence_pubkey, attestation_fields)

          {:error, :expired} ->
            <<0x08, 0x01>>

          {:error, :exhausted} ->
            <<0x08, 0x02>>
        end
    end
  end

  # Fields only a fresh claim of the name sets; a re-enroll of an already
  # claimed name carries over the existing record's values (or their absence).
  @owner_fields ["enrollment_ref", "signing_public_key", "assurance", "key_source", "presence_public_key"]

  defp do_register(token, pubkey, node_id, name, addr_str, signing_pubkey, existing, assurance, key_source, presence_pubkey, attestation_fields) do
    pubkey_hex = Base.encode16(pubkey, case: :lower)
    node_id_hex = Base.encode16(node_id, case: :lower)

    # Get or generate the NS signing key
    priv = get_registration_key()

    key_data = %{
      "algorithm" => "Ed25519",
      "node_id" => node_id_hex,
      "public_key" => pubkey_hex
    }

    # v0.35.19: remember the device's Ed25519 signing key so its agent's
    # hourly check-in (a signed refresh) can be authorized later.
    key_data =
      if signing_pubkey,
        do: Map.put(key_data, "signing_public_key", Base.encode16(signing_pubkey, case: :lower)),
        else: key_data

    # B-4 (v0.42+): store the device's assurance level and key source so
    # admin/whoami can read them back and enforce hardware-backed gates.
    key_data =
      if assurance,
        do: Map.put(key_data, "assurance", assurance),
        else: key_data

    key_data =
      if key_source,
        do: Map.put(key_data, "key_source", key_source),
        else: key_data

    # HW-5 (v0.42+): store the device's hardware user-presence P-256 SEC1
    # public key (65 bytes) ONLY when the device's enrolled assurance is
    # hardware-backed and the point lies on NIST P-256.
    # Software / device-bound enrollments never receive a presence_public_key.
    key_data =
      if hardware_assurance?(assurance) and valid_p256_sec1_point?(presence_pubkey),
        do: Map.put(key_data, "presence_public_key", Base.encode16(presence_pubkey, case: :lower)),
        else: key_data

    # HW-11 (v0.43+): store server-verified attestation fields on the KEY record.
    # These are written ONLY by the NS verifier (inline CBOR or upload-token path),
    # never by client-supplied data. The register_device/4 entry point strips any
    # client-supplied attestation_* keys defensively before they reach here.
    key_data = Enum.reduce(attestation_fields, key_data, fn {k, v}, acc ->
      # Convert atom keys to string for CBOR/JSON storage consistency.
      str_key = if is_atom(k), do: Atom.to_string(k), else: k
      Map.put(acc, str_key, v)
    end)

    # Which token this enrollment used, as a fingerprint of the token's nonce. The admin panel
    # stores the same fingerprint when it mints the token, so it can find the device whatever
    # name the client chose (clients often append the computer's user name). Not a secret: the
    # nonce alone cannot mint or replay a token (the HMAC needs the zone enrollment secret).
    key_data =
      case token do
        %{nonce: nonce} when is_binary(nonce) and byte_size(nonce) == 16 and nonce != <<0::128>> ->
          Map.put(key_data, "enrollment_ref", enrollment_ref(nonce))

        _ ->
          key_data
      end

    key_data =
      case existing do
        %Record{data: old} ->
          Enum.reduce(@owner_fields, Map.drop(key_data, @owner_fields), fn field, acc ->
            case Map.get(old, field) do
              nil -> acc
              value -> Map.put(acc, field, value)
            end
          end)

        nil ->
          key_data
      end

    now = System.system_time(:second)

    serial =
      case existing do
        %Record{serial: existing_serial} -> max(now, existing_serial + 1)
        nil -> now
      end

    # Create KEY record. Enrolled devices live for a sliding year
    # (RecordDefaults.enrolled_device_ttl/0); every check-in restarts it.
    key_record = %Record{
      name: name,
      type: :key,
      data: key_data,
      created_at: now,
      ttl: ZtlpNs.RecordDefaults.enrolled_device_ttl(),
      serial: serial,
      signature: nil,
      signer_public_key: nil
    }

    signed_key = Record.sign(key_record, priv)

    records =
      case addr_str do
        nil ->
          [signed_key]

        addr ->
          svc_serial =
            case Store.lookup(name, :svc) do
              {:ok, %Record{serial: existing_svc_serial}} -> max(now, existing_svc_serial + 1)
              _ -> now
            end

          svc_record = %Record{
            name: name,
            type: :svc,
            data: %{
              "address" => addr,
              "node_id" => node_id_hex,
              "zone" => token.zone
            },
            created_at: now,
            ttl: ZtlpNs.RecordDefaults.default_ttl(:svc),
            serial: svc_serial,
            signature: nil,
            signer_public_key: nil
          }

          [signed_key, Record.sign(svc_record, priv)]
      end

    case insert_reservations(records, priv, token) do
      :ok ->
        # Log the enrollment for status tracking
        log_enrollment(name, node_id_hex, pubkey_hex, token, :device)

        # Build success response with network config
        config = build_config_response(token)
        <<0x08, 0x00, config::binary>>

      {:error, reason} when reason in [:expired, :token_expired] ->
        release_usage(token)
        <<0x08, 0x01>>

      {:error, reason} when reason in [:exhausted, :token_exhausted] ->
        # ETS may hold a stale positive count on a replica; sync it to 0 so
        # subsequent reserve_usage/1 calls also reject this nonce.
        sync_ets_exhausted(token)
        <<0x08, 0x02>>

      {:error, reason} ->
        release_usage(token)

        ZtlpNs.StructuredLog.warn(:registration_rejected,
          name: name,
          type: :key,
          via: :device_token,
          reason: reason
        )

        <<0x08, 0x07>>
    end
  end

  # ── Gateway Reservation (token flag 0x20) ──────────────────────────

  # MAC and expiry were already checked by authenticate_token/2. Every refusal
  # below happens before check_usage/1, so a refused attempt never spends a use.
  defp register_gateway(_token, _node_id, _name, nil), do: <<0x08, 0x06>>

  defp register_gateway(token, node_id, name, signing_pubkey) do
    name = ZtlpNs.NameValidator.canonicalize(name)
    bound = ZtlpNs.NameValidator.canonicalize(token.bound_name)
    zone = ZtlpNs.NameValidator.canonicalize(token.zone)
    signing_hex = Base.encode16(signing_pubkey, case: :lower)

    cond do
      name != bound or not String.ends_with?(name, "." <> zone) ->
        <<0x08, 0x04>>

      Store.revoked?(name) ->
        <<0x08, 0x05>>

      true ->
        # Check-then-write under a per-name lock: two install scripts for the
        # same name (different nonces, different keys) both see :not_found
        # otherwise, and the loser's stale-serial retry overwrites the
        # winner's key while both report success.
        with_reservation_lock(name, fn -> reserve_gateway(token, node_id, name, signing_hex) end)
    end
  end

  @doc """
  Run `fun` under the per-name lock that serializes the gateway reservation
  (ENROLL) with the gateway's own KEY refreshes (`ZtlpNs.Server`), so a refresh
  never writes a TTL it read before a concurrent TTL 0 promotion. Local node
  only; reentrant for the same process.
  """
  @spec with_reservation_lock(String.t(), (-> result)) :: result when result: term()
  def with_reservation_lock(name, fun) do
    name = ZtlpNs.NameValidator.canonicalize(name)
    :global.trans({{__MODULE__, :gateway_reservation, name}, self()}, fun, [node()])
  end

  defp reserve_gateway(token, node_id, name, signing_hex) do
    case Store.lookup(name, :key) do
      {:ok, %Record{data: data} = existing} ->
        # Already registered. Same key with TTL 0 (the reservation):
        # idempotent success (nothing written, no use spent). Same key with a
        # finite TTL (e.g. a self-registration) would expire, so it is
        # rewritten as the permanent reservation. Another key: taken, never
        # overwrite.
        cond do
          existing_public_key(data) != signing_hex ->
            <<0x08, 0x05>>

          existing.ttl == 0 ->
            <<0x08, 0x00, build_config_response(token)::binary>>

          true ->
            case reserve_usage(token) do
              :ok -> do_register_gateway(token, node_id, name, signing_hex, existing.serial)
              {:error, :expired} -> <<0x08, 0x01>>
              {:error, :exhausted} -> <<0x08, 0x02>>
            end
        end

      {:error, :revoked} ->
        <<0x08, 0x05>>

      :not_found ->
        case reserve_usage(token) do
          :ok -> do_register_gateway(token, node_id, name, signing_hex, nil)
          {:error, :expired} -> <<0x08, 0x01>>
          {:error, :exhausted} -> <<0x08, 0x02>>
        end
    end
  end

  defp existing_public_key(data) do
    case Map.get(data, "public_key") || Map.get(data, :public_key) do
      pk when is_binary(pk) -> String.downcase(pk)
      _ -> nil
    end
  end

  defp do_register_gateway(token, node_id, name, signing_hex, existing_serial) do
    node_id_hex = Base.encode16(node_id, case: :lower)
    priv = get_registration_key()
    now = System.system_time(:second)
    # Replacing a finite same-key record: its serial may be ahead of the clock.
    serial = if existing_serial, do: max(now, existing_serial + 1), else: now

    # The same record `ztlp-bootstrap --allow-gateway` writes: permanent
    # (TTL 0), signed by the NS. Deliberately no "signing_public_key": that
    # field marks enrolled DEVICES and would route the gateway's own refreshes
    # through the device sliding-TTL path.
    key_record = %Record{
      name: name,
      type: :key,
      data: %{
        "algorithm" => "Ed25519",
        "public_key" => signing_hex,
        "node_id" => node_id_hex,
        "registered_by" => "gateway-token",
        "enrollment_ref" => enrollment_ref(token.nonce)
      },
      created_at: now,
      ttl: 0,
      serial: serial,
      signature: nil,
      signer_public_key: nil
    }

    signed_key = Record.sign(key_record, priv)

    case insert_reservations([signed_key], priv, token) do
      :ok ->
        ZtlpNs.StructuredLog.info(:registration_accepted, name: name, type: :key, via: :gateway_token)
        log_enrollment(name, node_id_hex, signing_hex, token, :gateway)
        <<0x08, 0x00, build_config_response(token)::binary>>

      {:error, reason} when reason in [:expired, :token_expired] ->
        release_usage(token)
        <<0x08, 0x01>>

      {:error, reason} when reason in [:exhausted, :token_exhausted] ->
        # ETS may hold a stale positive count on a replica; sync it to 0 so
        # subsequent reserve_usage/1 calls also reject this nonce.
        sync_ets_exhausted(token)
        <<0x08, 0x02>>

      {:error, reason} ->
        # Nothing committed (e.g. :store_full): give the use back so the same
        # install script can reserve the name once the store accepts writes,
        # and do not report success (the CLI would start without a reservation).
        release_usage(token)

        ZtlpNs.StructuredLog.warn(:registration_rejected,
          name: name,
          type: :key,
          via: :gateway_token,
          reason: reason
        )

        <<0x08, 0x07>>
    end
  end

  # A leftover record (e.g. expired, not yet purged) can hold a serial >= now:
  # bump once. Commits all records + token usage debit in one atomic Mnesia
  # transaction. Any other failure, or a failed retry, is returned.
  defp insert_reservations(records, priv, token) do
    extra_tx = usage_commit_tx(token)

    case Store.insert_atomic(records, extra_tx: extra_tx) do
      {:error, :stale_serial} ->
        bumped =
          Enum.map(records, fn rec ->
            Record.sign(%{rec | serial: rec.serial + 1}, priv)
          end)

        Store.insert_atomic(bumped, extra_tx: extra_tx)

      other ->
        other
    end
  end

  defp build_config_response(token) do
    # Relay addresses
    relay_count = length(token.relay_addrs)
    relay_bin = Enum.reduce(token.relay_addrs, <<relay_count::8>>, fn addr, acc ->
      addr_bin = addr
      <<acc::binary, byte_size(addr_bin)::16, addr_bin::binary>>
    end)

    # Gateway addresses
    gw_addrs =
      if token.gateway_addr do
        [token.gateway_addr]
      else
        []
      end

    gw_count = length(gw_addrs)
    gw_bin = Enum.reduce(gw_addrs, <<gw_count::8>>, fn addr, acc ->
      addr_bin = addr
      <<acc::binary, byte_size(addr_bin)::16, addr_bin::binary>>
    end)

    <<relay_bin::binary, gw_bin::binary, nsset_trailer(token.zone)::binary>>
  end

  # NS-anchored gateway trust: when this NS publishes an NSSET for the zone
  # (ZtlpNs.NssetSeeder), append it as <<len::16, Record.encode(nsset)>> so
  # the enrolling device can verify it with the key from its token and learn
  # the peer name servers immediately. Old clients stop parsing after the
  # gateway list and ignore it.
  defp nsset_trailer(zone) do
    case Store.lookup(zone, :operator) do
      {:ok, %Record{data: %{"kind" => "nsset"}} = rec} ->
        enc = Record.encode(rec)
        <<byte_size(enc)::16, enc::binary>>

      _ ->
        <<>>
    end
  end

  # kind: :device (0x07 device enrollment) or :gateway (0x20 gateway
  # reservation), so consumers such as the panel's device pickup can tell them
  # apart.
  defp log_enrollment(name, node_id_hex, pubkey_hex, token, kind) do
    init()
    ts = System.system_time(:second)
    zone = token.zone

    entry = %{
      name: name,
      node_id: node_id_hex,
      pubkey: pubkey_hex,
      zone: zone,
      enrolled_at: ts,
      kind: kind
    }

    # Key by {timestamp, name} for ordered retrieval
    :ets.insert(@enrollments_table, {{ts, name}, entry})
  end

  @doc """
  Fingerprint of an enrollment token's 16-byte nonce: the first 16 bytes of its SHA-256, as 32
  lowercase hex characters. Written to the enrolled device's KEY record as `enrollment_ref`.
  """
  @spec enrollment_ref(binary()) :: String.t()
  def enrollment_ref(nonce) when is_binary(nonce) do
    :crypto.hash(:sha256, nonce) |> binary_part(0, 16) |> Base.encode16(case: :lower)
  end

  @hardware_assurances ~w(hardware tpm secure_enclave yubikey fido2 hardware-attested)

  defp hardware_assurance?(ass) when is_binary(ass), do: ass in @hardware_assurances
  defp hardware_assurance?(_), do: false

  @p256_p 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
  @p256_b 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B

  defp valid_p256_sec1_point?(<<0x04, x_bin::binary-size(32), y_bin::binary-size(32)>>) do
    x = :binary.decode_unsigned(x_bin, :big)
    y = :binary.decode_unsigned(y_bin, :big)

    if x > 0 and x < @p256_p and y > 0 and y < @p256_p do
      lhs = rem(y * y, @p256_p)
      rhs_raw = rem(x * x * x - 3 * x + @p256_b, @p256_p)
      rhs = if rhs_raw < 0, do: rhs_raw + @p256_p, else: rhs_raw
      lhs == rhs
    else
      false
    end
  end

  defp valid_p256_sec1_point?(_), do: false

  # B-4: normalize assurance wire string to the canonical vocabulary.
  # Canonical: "software", "tpm", "secure_enclave", "yubikey", "fido2"
  # Legacy aliases: "secure-enclave" -> "secure_enclave"
  # Numeric: "1" -> "software", "2"|"3" -> "tpm", "4" -> "yubikey"
  # Coarse legacy: "hardware", "unknown" pass through
  # Anything else: "unknown"
  defp normalize_assurance(raw) when is_binary(raw) do
    case String.trim(raw) do
      v when v in ["software", "tpm", "secure_enclave", "yubikey", "fido2"] -> v
      "secure-enclave" -> "secure_enclave"
      "1" -> "software"
      v when v in ["2", "3"] -> "tpm"
      "4" -> "yubikey"
      # B-4: "device-bound" is the admin Ztlp::Assurance wire string for level 3
      # (published by Records.device_data); pass it through so hardware-enrolled
      # devices don't collapse to "unknown" in gateway normalization.
      v when v in ["hardware", "unknown", "device-bound"] -> v
      _ -> "unknown"
    end
  end

  # B-4: normalize key_source to the allowed vocabulary.
  # Allowed: "yubikey", "tpm", "secure-enclave", "strongbox", "file", "unknown"
  # Anything else: "unknown"
  defp normalize_key_source(raw) when is_binary(raw) do
    case String.trim(raw) do
      v when v in ["yubikey", "tpm", "secure-enclave", "strongbox", "file", "unknown"] -> v
      _ -> "unknown"
    end
  end

  # Greptile fix: normalize key_source for attestation verification and upload registration.
  # Per finding: String.trim(to_string(key_source || "")) |> String.downcase(), defaulting to
  # "yubikey" if empty. Vocabulary check after downcasing so "YubiKey"/"YUBIKEY" both work.
  defp normalize_key_source_for_attestation(nil), do: "yubikey"

  defp normalize_key_source_for_attestation(raw) do
    case raw |> to_string() |> String.trim() |> String.downcase() do
      "" -> "yubikey"
      v -> normalize_key_source(v)
    end
  end

  @doc """
  Return all enrollment log entries.
  Used by the metrics server's `/token_status` endpoint.
  """
  @spec enrollment_log() :: [map()]
  def enrollment_log do
    init()

    if :ets.whereis(@enrollments_table) != :undefined do
      :ets.tab2list(@enrollments_table)
      |> Enum.map(fn {_key, entry} -> entry end)
      |> Enum.sort_by(& &1.enrolled_at)
    else
      []
    end
  end

  defp return_error(code), do: <<0x08, code>>

  defp get_registration_key do
    case Application.get_env(:ztlp_ns, :registration_private_key) do
      nil ->
        {_pub, priv} = ZtlpNs.Crypto.generate_keypair()
        Application.put_env(:ztlp_ns, :registration_private_key, priv)
        priv

      priv ->
        priv
    end
  end

  # ── HMAC-BLAKE2s ───────────────────────────────────────────────────

  @doc "HMAC-BLAKE2s-256 matching the Rust enrollment token implementation."
  @spec hmac_blake2s(binary(), binary()) :: binary()
  def hmac_blake2s(key, data) when byte_size(key) <= @blake2s_block_size do
    key_padded = pad_key(key)
    ipad = :crypto.exor(key_padded, :binary.copy(<<0x36>>, @blake2s_block_size))
    opad = :crypto.exor(key_padded, :binary.copy(<<0x5C>>, @blake2s_block_size))

    inner_hash = :crypto.hash(:blake2s, <<ipad::binary, data::binary>>)
    :crypto.hash(:blake2s, <<opad::binary, inner_hash::binary>>)
  end

  def hmac_blake2s(key, data) when byte_size(key) > @blake2s_block_size do
    hashed_key = :crypto.hash(:blake2s, key)
    hmac_blake2s(hashed_key, data)
  end

  defp pad_key(key) when byte_size(key) == @blake2s_block_size, do: key

  defp pad_key(key) do
    padding_size = @blake2s_block_size - byte_size(key)
    padding_bits = padding_size * 8
    <<key::binary, 0::size(padding_bits)>>
  end

  defp constant_time_equal(a, b) when byte_size(a) == byte_size(b) do
    # XOR all bytes and check if result is zero — constant time
    a_bytes = :binary.bin_to_list(a)
    b_bytes = :binary.bin_to_list(b)

    xor_sum =
      Enum.zip(a_bytes, b_bytes)
      |> Enum.reduce(0, fn {x, y}, acc -> Bitwise.bor(acc, Bitwise.bxor(x, y)) end)

    xor_sum == 0
  end

  defp constant_time_equal(_, _), do: false
end
