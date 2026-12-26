defmodule ZtlpNs.Store do
  @moduledoc """
  Mnesia-backed record store for ZTLP-NS.

  The store enforces ZTLP-NS's core invariants:

  1. **All records must be signed** — unsigned records are rejected on insert.
  2. **Revocation takes priority** — every lookup checks the revocation set
     first. If a node ID appears in any ZTLP_REVOKE record, lookups for
     that node's records return `{:error, :revoked}`.
  3. **Serial numbers are monotonic** — a record with a lower serial number
     than an existing record for the same name+type is rejected.
  4. **TTL expiration** — expired records are not returned by lookups.

  ## Mnesia Table Layout

  The main records table uses `{name, type}` as the key:

      :ztlp_ns_records  — {key :: {name, type}, record :: %Record{}}

  The revocation table uses node_id as the key:

      :ztlp_ns_revoked  — {id :: String.t(), record :: %Record{}}

  Both tables use the configured storage mode (`:disc_copies` for
  production persistence, `:ram_copies` for fast tests). With
  `:disc_copies`, records survive process crashes and node restarts.
  """

  use GenServer

  require Logger

  alias ZtlpNs.{NameValidator, Record}

  @records_table :ztlp_ns_records
  @revoked_table :ztlp_ns_revoked
  @pubkey_index_table :ztlp_ns_pubkey_index
  @device_index_table :ztlp_ns_device_index
  @group_index_table :ztlp_ns_group_index
  @node_id_index_table :ztlp_ns_node_id_index

  # Mnesia `wait_for_tables` timeout used during cold restart with
  # disc_copies storage. The previous 10s value crash-looped the NS on
  # the v0.30.4 production deploy when SaaS-host disc IO took longer
  # than 10s to surface the table replicas. 60s is a generous floor that
  # covers the worst observed disc stall by a wide margin while still
  # failing fast enough to surface a genuinely broken volume.
  #
  # Tested by `test/ztlp_ns/store_test.exs` (`mnesia_wait_timeout/0` is
  # asserted to be ≥ 60_000ms so a future careless edit cannot regress
  # below the documented floor).
  @mnesia_wait_timeout_ms 60_000
  @enrollment_prune_interval_ms 600_000

  # ── Public API ─────────────────────────────────────────────────────

  @doc """
  Returns the Mnesia `wait_for_tables` timeout in milliseconds, used on
  cold restart with disc_copies storage. Floor: 60_000ms (60s). See
  module-level docs and `test/ztlp_ns/store_test.exs` for the rationale.
  """
  @spec mnesia_wait_timeout() :: pos_integer()
  def mnesia_wait_timeout, do: @mnesia_wait_timeout_ms

  @doc """
  Rebuild the pubkey and node_id indexes from the records table.

  Called after cluster transitions (join/leave) that replace the local
  schema, since the index tables are not part of the cluster's replicated
  tables and must be re-derived from the records. See Greptile #4.
  """
  @spec rebuild_indexes() :: :ok
  def rebuild_indexes do
    backfill_pubkey_index()
    backfill_node_id_index()
  end

  @spec start_link(any()) :: GenServer.on_start()
  def start_link(_args) do
    GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
  end

  @doc """
  Insert a signed record into the store.

  Returns `:ok` on success or `{:error, reason}` if:
  - The record's signature is invalid (`:invalid_signature`)
  - The record has a lower serial than the existing record (`:stale_serial`)
  - The store is at capacity (`:store_full`)

  For ZTLP_REVOKE records, the revoked IDs are also added to the
  revocation set so future lookups are blocked.
  """
  @spec insert(Record.t()) :: :ok | {:error, atom()}
  def insert(%Record{} = record) do
    insert(record, [])
  end

  @doc """
  Insert a signed record with options.

  Accepts the same record as `insert/1`. Options:
  - `:replicated` — when `true`, skip eager replication to peers
    (the record was received from a peer and should not loop back).
  """
  @spec insert(Record.t(), keyword()) :: :ok | {:error, atom()}
  def insert(%Record{} = record, opts) when is_list(opts) do
    # Invariant 1: All records must be signed
    if not Record.verify(record) do
      {:error, :invalid_signature}
    else
      # Invariant 5: Record encoding must not exceed max_record_size
      wire_size = byte_size(Record.encode(record))

      if wire_size > ZtlpNs.Config.max_record_size() do
        {:error, :record_too_large}
      else
        case do_insert(record) do
          :ok ->
            # Maintain pubkey index for KEY records
            index_pubkey(record)

            # Maintain device-owner index for DEVICE records
            index_device_owner(record)

            # Maintain group membership index for GROUP records
            index_group_members(record)

            # Maintain node_id index for KEY/DEVICE records (O(1) endpoint
            # auth ownership check; see lookup_by_node_id/1)
            index_node_id(record)

            # Trigger eager replication unless this record came from a peer
            unless opts[:replicated] do
              ZtlpNs.Replication.replicate_async(record)
            end

            :ok

          error ->
            error
        end
      end
    end
  end

  @doc """
  Atomically validate and insert a list of signed records in a single Mnesia
  transaction. Either every record in `records` (plus optional `:extra_tx`
  writes) commits, or none do.

  Capacity is checked for the entire batch (counting only distinct keys not
  already present in the store), so multi-record enrollments (e.g. KEY+SVC)
  never leave partial records behind when capacity is insufficient.

  Secondary indexes and eager replication run only after the transaction
  commits.

  Options:
  - `:replicated` — when `true`, skip eager replication to peers.
  - `:extra_tx` — optional 0-arity function executed inside the same Mnesia
    transaction; returning `:ok` commits, `{:error, reason}` aborts the whole
    transaction.
  """
  @spec insert_atomic([Record.t()], keyword()) :: :ok | {:error, atom()}
  def insert_atomic(records, opts \\ []) when is_list(records) and is_list(opts) do
    with :ok <- validate_records(records),
         :ok <- do_insert_atomic(records, Keyword.get(opts, :extra_tx)) do
      Enum.each(records, fn record ->
        index_pubkey(record)
        index_device_owner(record)
        index_group_members(record)
        index_node_id(record)

        unless opts[:replicated] do
          ZtlpNs.Replication.replicate_async(record)
        end
      end)

      :ok
    end
  end

  defp validate_records([]), do: :ok

  defp validate_records(records) when is_list(records) do
    with :ok <- check_unique_keys(records) do
      validate_each(records)
    end
  end

  # Finding #6: reject duplicate {canonical_name, type} keys before writing.
  # A batch containing e.g. serial 12 for "Lab.office.acme.ztlp" and serial 11
  # for "lab.office.acme.ztlp" would check both against the stored serial 10,
  # pass both, then silently collapse to the final write — breaking the
  # monotonic-serial contract that sequential Store.insert/2 calls enforce.
  # A :key and a :svc with the same name remain legal (different types).
  defp check_unique_keys(records) do
    keys =
      Enum.map(records, fn record ->
        {NameValidator.canonicalize(record.name), record.type}
      end)

    if length(keys) == MapSet.size(MapSet.new(keys)) do
      :ok
    else
      {:error, :duplicate_key}
    end
  end

  defp validate_each([]), do: :ok

  defp validate_each([%Record{} = record | rest]) do
    cond do
      not Record.verify(record) ->
        {:error, :invalid_signature}

      byte_size(Record.encode(record)) > ZtlpNs.Config.max_record_size() ->
        {:error, :record_too_large}

      true ->
        validate_each(rest)
    end
  end

  defp do_insert_atomic(records, extra_tx) do
    max_records = ZtlpNs.Config.max_records()

    tx_result =
      :mnesia.transaction(fn ->
        keyed =
          Enum.map(records, fn record ->
            key = {NameValidator.canonicalize(record.name), record.type}
            {key, record}
          end)

        new_keys =
          Enum.reduce(keyed, MapSet.new(), fn {key, record}, acc ->
            case :mnesia.read(@records_table, key, :write) do
              [{@records_table, _key, existing}] when existing.serial >= record.serial ->
                :mnesia.abort(:stale_serial)

              [{@records_table, _key, existing}] ->
                # SEC-56: Check ownership before allowing replacement
                # If existing record has a different public key, reject the write
                existing_pubkey = Map.get(existing.data, :public_key) || Map.get(existing.data, "public_key")
                new_pubkey = Map.get(record.data, :public_key) || Map.get(record.data, "public_key")
                
                if existing_pubkey && new_pubkey && existing_pubkey != new_pubkey do
                  # Different keys trying to claim the same name - reject
                  :mnesia.abort(:ownership_conflict)
                else
                  acc
                end

              [] ->
                MapSet.put(acc, key)
            end
          end)

        current_size = :mnesia.table_info(@records_table, :size)

        if current_size + MapSet.size(new_keys) > max_records do
          :mnesia.abort(:store_full)
        end

        Enum.each(keyed, fn {key, record} ->
          :mnesia.write({@records_table, key, record})

          if record.type == :revoke do
            ids = Map.get(record.data, :revoked_ids) || Map.get(record.data, "revoked_ids") || []

            Enum.each(ids, fn id ->
              :mnesia.write({@revoked_table, id, record})
            end)
          end
        end)

        case extra_tx do
          nil ->
            :ok

          fun when is_function(fun, 0) ->
            case fun.() do
              :ok -> :ok
              {:error, reason} -> :mnesia.abort(reason)
            end
        end
      end)

    case tx_result do
      {:atomic, :ok} -> :ok
      {:aborted, reason} -> {:error, reason}
    end
  end

  # Separated from insert/1 to avoid deep nesting.
  # Checks serial monotonicity and capacity before inserting.
  defp do_insert(%Record{} = record) do
    # Mnesia key is the canonical (lowercase) form of the name. The record's
    # .name field is preserved as-is — the signature was computed over those
    # bytes, so the stored payload must match for Record.verify to keep
    # passing. ZTLP names are DNS-style case-insensitive (v0.34.3+).
    canonical_name = NameValidator.canonicalize(record.name)
    key = {canonical_name, record.type}

    # Invariant 3: Serial numbers must be monotonic
    case :mnesia.dirty_read(@records_table, key) do
      [{@records_table, _key, existing}] when existing.serial >= record.serial ->
        {:error, :stale_serial}

      _ ->
        # Check capacity
        if :mnesia.table_info(@records_table, :size) >= ZtlpNs.Config.max_records() do
          {:error, :store_full}
        else
          # Insert the record
          :mnesia.dirty_write({@records_table, key, record})

          # If this is a revocation record, update the revocation set
          if record.type == :revoke do
            index_revocations(record)
          end

          :ok
        end
    end
  end

  @doc """
  Look up a record by name and type.

  Returns `{:ok, record}`, `:not_found`, or `{:error, :revoked}`.

  The revocation check happens FIRST — if the requested name matches
  a revoked node ID, the lookup is blocked even if the record exists.
  Expired records (TTL exceeded) are treated as not found.

  Names are matched case-insensitively (v0.34.3+ DNS-aligned semantics):
  `Foo.ztlp`, `foo.ztlp`, and `FOO.ZTLP` all resolve to the same record.
  """
  @spec lookup(String.t(), Record.record_type()) ::
          {:ok, Record.t()} | :not_found | {:error, :revoked}
  def lookup(name, type) when is_binary(name) and is_atom(type) do
    canonical_name = NameValidator.canonicalize(name)
    key = {canonical_name, type}

    # Invariant 2: Revocation takes priority
    if revoked?(canonical_name) do
      {:error, :revoked}
    else
      case :mnesia.dirty_read(@records_table, key) do
        [{@records_table, _key, record}] ->
          # Invariant 4: Check TTL expiration
          if Record.expired?(record) do
            # Clean up expired record
            :mnesia.dirty_delete(@records_table, key)
            :not_found
          else
            # SEC-64: Check NodeID revocation for KEY and DEVICE records
            node_id = Map.get(record.data, :node_id) || Map.get(record.data, "node_id")
            if node_id && type in [:key, :device] && revoked?(node_id) do
              {:error, :revoked}
            else
              {:ok, record}
            end
          end

        [] ->
          :not_found
      end
    end
  end

  @doc """
  Check if a node ID (hex string) has been revoked.

  Checks the revocation table for any ZTLP_REVOKE record that includes
  this ID in its `revoked_ids` list.

  Revocation lookup is case-insensitive (v0.34.3+).
  """
  @spec revoked?(String.t()) :: boolean()
  def revoked?(name_or_id) when is_binary(name_or_id) do
    canonical = NameValidator.canonicalize(name_or_id)

    case :mnesia.dirty_read(@revoked_table, canonical) do
      [{@revoked_table, _id, _record}] -> true
      [] -> false
    end
  end

  @doc "List all records in the store as `{name, type, record}` tuples."
  @spec list() :: [{String.t(), Record.record_type(), Record.t()}]
  def list do
    :mnesia.dirty_match_object({@records_table, :_, :_})
    |> Enum.map(fn {@records_table, {name, type}, rec} -> {name, type, rec} end)
  end

  @doc """
  List all records filtered by type.

  Returns `{name, type, record}` tuples for the given record type.
  Excludes expired records.
  """
  @spec list_by_type(Record.record_type()) :: [{String.t(), Record.record_type(), Record.t()}]
  def list_by_type(type) when is_atom(type) do
    list()
    |> Enum.filter(fn {_name, t, record} ->
      t == type and not Record.expired?(record)
    end)
  end

  @doc """
  List all records filtered by zone suffix.

  Returns `{name, type, record}` tuples for names ending with the given zone.
  Excludes expired records.
  """
  @spec list_by_zone(String.t()) :: [{String.t(), Record.record_type(), Record.t()}]
  def list_by_zone(zone) when is_binary(zone) do
    dot_suffix = if String.starts_with?(zone, "."), do: zone, else: "." <> zone
    at_suffix = "@" <> zone

    list()
    |> Enum.filter(fn {name, _type, record} ->
      (String.ends_with?(name, dot_suffix) or
       String.ends_with?(name, at_suffix) or
       name == zone) and not Record.expired?(record)
    end)
  end

  @doc """
  List all records, optionally filtered by type and/or zone.

  This combines type and zone filtering in a single pass.
  Excludes expired records.
  """
  @spec list_filtered(keyword()) :: [{String.t(), Record.record_type(), Record.t()}]
  def list_filtered(opts \\ []) do
    type_filter = Keyword.get(opts, :type)
    zone_filter = Keyword.get(opts, :zone)

    {dot_suffix, at_suffix} =
      case zone_filter do
        nil -> {nil, nil}
        zone ->
          dot = if String.starts_with?(zone, "."), do: zone, else: "." <> zone
          at = "@" <> zone
          {dot, at}
      end

    list()
    |> Enum.filter(fn {name, type, record} ->
      type_ok = is_nil(type_filter) or type == type_filter
      zone_ok = is_nil(dot_suffix) or
                String.ends_with?(name, dot_suffix) or
                String.ends_with?(name, at_suffix) or
                name == zone_filter
      not_expired = not Record.expired?(record)
      type_ok and zone_ok and not_expired
    end)
  end

  @doc """
  Look up a record name by public key hex string.

  Uses the pubkey index table for O(1) lookups instead of scanning
  all records. Returns `{:ok, record}`, `:not_found`, or `{:error, :revoked}`.
  """
  @spec lookup_by_pubkey(String.t()) :: {:ok, Record.t()} | :not_found | {:error, :revoked}
  def lookup_by_pubkey(pubkey_hex) when is_binary(pubkey_hex) do
    pk_lower = String.downcase(pubkey_hex)

    try do
      case :mnesia.dirty_read(@pubkey_index_table, pk_lower) do
        [{@pubkey_index_table, _pk, name}] ->
          # Found in index — now look up the actual record
          lookup(name, :key)

        [] ->
          :not_found
      end
    rescue
      # Table may not exist yet if Store hasn't fully initialized
      ArgumentError -> :not_found
    catch
      :exit, {:aborted, {:no_exists, _}} -> :not_found
    end
  end

  @doc """
  Look up the record that a node_id is registered under.

  Uses the node_id index table for an O(1) lookup instead of scanning the
  whole record table. The index maps the 32-char lowercase hex node_id to
  the record name, and the record is then read by (name, type).

  Returns `{:ok, type, record}` where type is `:key` or `:device`,
  `:not_found`, or `{:error, :revoked}`.
  """
  @spec lookup_by_node_id(String.t()) ::
          {:ok, Record.record_type(), Record.t()} | :not_found | {:error, :revoked}
  def lookup_by_node_id(node_id_hex) when is_binary(node_id_hex) do
    node_id_lower = String.downcase(node_id_hex)

    # A node_id can be revoked directly (a REVOKE record lists node_ids).
    # Check that before the index read so a revoked identity is rejected
    # rather than routed to the TOFU pin path by a stale index entry.
    if revoked?(node_id_lower) do
      {:error, :revoked}
    else
      try do
        case :mnesia.dirty_read(@node_id_index_table, node_id_lower) do
          [{@node_id_index_table, _node_id, name}] ->
            # A name can hold both a KEY and a DEVICE record; a node_id binds
            # to at most one of them (registration enforces this), so probe
            # :key first and fall back to :device. In BOTH cases the returned
            # record's node_id must match the requested one — otherwise a
            # record whose node_id was rewritten at the same name (or a
            # KEY/DEVICE pair with different node_ids) would be served for a
            # different identity, letting B's key claim A (TOFU bypass).
            key_probe = lookup(name, :key)

            case key_probe do
              {:ok, record} ->
                if record_node_id_matches?(record, node_id_lower) do
                  {:ok, :key, record}
                else
                  # KEY record's node_id doesn't match — try DEVICE.
                  case lookup(name, :device) do
                    {:ok, drecord} ->
                      if record_node_id_matches?(drecord, node_id_lower) do
                        {:ok, :device, drecord}
                      else
                        :not_found
                      end
                    other -> other
                  end
                end

              {:error, :revoked} -> {:error, :revoked}
              :not_found ->
                case lookup(name, :device) do
                  {:ok, drecord} ->
                    if record_node_id_matches?(drecord, node_id_lower) do
                      {:ok, :device, drecord}
                    else
                      :not_found
                    end
                  other -> other
                end
            end

          [] ->
            :not_found
        end
      rescue
        # Table may not exist yet if Store hasn't fully initialized
        ArgumentError -> :not_found
      catch
        :exit, {:aborted, {:no_exists, _}} -> :not_found
      end
    end
  end

  # A record's node_id data field must equal the requested node_id (lowercase
  # hex). Handles both atom and string keys (Record constructors use atoms;
  # CBOR-decoded records may use strings).
  defp record_node_id_matches?(%Record{data: data}, node_id_lower) do
    value = Map.get(data, :node_id) || Map.get(data, "node_id")

    is_binary(value) and String.downcase(value) == node_id_lower
  end

  @doc """
  Look up all devices owned by a user.

  Returns a list of device names linked to the given user name.
  Uses the device-by-owner index for O(1) lookups.
  """
  @spec lookup_devices_for_user(String.t()) :: [String.t()]
  def lookup_devices_for_user(user_name) when is_binary(user_name) do
    try do
      :mnesia.dirty_read(@device_index_table, user_name)
      |> Enum.map(fn {@device_index_table, _owner, device_name} -> device_name end)
    rescue
      _ -> []
    catch
      :exit, _ -> []
    end
  end

  @doc """
  Look up the user (owner) for a device.

  Returns `{:ok, user_name}` or `:not_found`.
  Reads the owner field from the device's record data.
  """
  @spec lookup_user_for_device(String.t()) :: {:ok, String.t()} | :not_found
  def lookup_user_for_device(device_name) when is_binary(device_name) do
    case lookup(device_name, :device) do
      {:ok, record} ->
        owner = Map.get(record.data, :owner) || Map.get(record.data, "owner")
        if owner && owner != "" do
          {:ok, owner}
        else
          :not_found
        end
      _ ->
        :not_found
    end
  end

  @doc """
  Look up all groups that a user is a member of.

  Returns a list of group names.
  Uses the group membership index for O(1) lookups.
  """
  @spec groups_for_user(String.t()) :: [String.t()]
  def groups_for_user(user_name) when is_binary(user_name) do
    case :mnesia.transaction(fn ->
      :mnesia.read(@group_index_table, user_name)
      |> Enum.map(fn {@group_index_table, _user, group_name} -> group_name end)
    end) do
      {:atomic, groups} -> groups
      {:aborted, _} -> []
    end
  end

  @doc """
  Look up all members of a group.

  Returns a list of user/member names from the group record's data.
  """
  @spec members_of_group(String.t()) :: [String.t()]
  def members_of_group(group_name) when is_binary(group_name) do
    case lookup(group_name, :group) do
      {:ok, record} ->
        Map.get(record.data, :members) || Map.get(record.data, "members") || []

      _ ->
        []
    end
  end

  @doc """
  Check if a user is a member of a group.

  Returns `true` if the user is listed in the group's members.
  """
  @spec is_member?(String.t(), String.t()) :: boolean()
  def is_member?(group_name, user_name) when is_binary(group_name) and is_binary(user_name) do
    user_name in members_of_group(group_name)
  end

  @doc "List all revoked IDs."
  @spec list_revoked() :: [String.t()]
  def list_revoked do
    :mnesia.dirty_match_object({@revoked_table, :_, :_})
    |> Enum.map(fn {@revoked_table, id, _rec} -> id end)
  end

  @doc "Get the number of records in the store."
  @spec count() :: non_neg_integer()
  def count do
    :mnesia.table_info(@records_table, :size)
  end

  @doc "Remove all records, revocations, pubkey index, and device index (useful for testing)."
  @spec clear() :: :ok
  def clear do
    # Ensure all tables exist before clearing (handles test ordering where
    # clear() is called before the Store GenServer has started or before
    # ensure_tables() ran for this node).
    ensure_tables()

    {:atomic, :ok} = :mnesia.clear_table(@records_table)
    {:atomic, :ok} = :mnesia.clear_table(@revoked_table)
    # Clear pubkey index if it exists
    try do
      {:atomic, :ok} = :mnesia.clear_table(@pubkey_index_table)
    rescue
      _ -> :ok
    end
    # Clear device-owner index if it exists
    try do
      {:atomic, :ok} = :mnesia.clear_table(@device_index_table)
    rescue
      _ -> :ok
    end
    # Clear group membership index if it exists
    try do
      {:atomic, :ok} = :mnesia.clear_table(@group_index_table)
    rescue
      _ -> :ok
    end
    # Clear node_id index if it exists
    try do
      {:atomic, :ok} = :mnesia.clear_table(@node_id_index_table)
    rescue
      _ -> :ok
    end
    :ok
  end

  # ── GenServer callbacks ────────────────────────────────────────────

  @impl true
  def init(:ok) do
    ensure_tables()

    # Backfill the node_id index from any persisted KEY/DEVICE records. On a
    # restart with disc_copies storage the records table survives but the new
    # index table starts empty — without this, a registered identity would be
    # reported as :not_found (→ TOFU) by lookup_by_node_id/1 after an upgrade.
    # The insert path maintains the index going forward; this covers
    # pre-existing records. Only at real startup (not from clear/0, which
    # wipes tables immediately after).
    backfill_node_id_index()

    # SEC-63: Backfill the pubkey index from any persisted KEY records. Same
    # rationale as the node_id backfill: the records table survives restarts
    # but a newly-added index table starts empty. The pubkey query path
    # (0x05) is served entirely from this index — there is no full-table
    # fallback scan anymore — so the index must be complete before the first
    # query is served.
    backfill_pubkey_index()

    Process.send_after(self(), :prune_enrollment_tokens, @enrollment_prune_interval_ms)

    {:ok, %{}}
  end

  @impl true
  def handle_info(:prune_enrollment_tokens, state) do
    try do
      ZtlpNs.Enrollment.prune_expired()
    rescue
      e ->
        Logger.warning("[ztlp-ns] Enrollment token pruning failed: #{inspect(e)}")
    catch
      kind, reason ->
        Logger.warning("[ztlp-ns] Enrollment token pruning exited (#{kind}): #{inspect(reason)}")
    end

    # [SEC-165][CR-156] Expire endpoint-auth replay entries whose timestamps
    # can no longer pass EndpointAuth's check_timestamp/1 window. Without this
    # the replay ETS table grows with the entire request history (a memory
    # leak under normal keepalive traffic AND under invalid-claim floods).
    #
    # Size bound: if the table still exceeds @replay_table_max_entries after
    # time-based pruning, delete the oldest-timestamp half — entries beyond
    # the accepted window are dead weight anyway (CR-156 review).
    try do
      ZtlpNs.EndpointAuth.prune_replay_entries()
    rescue
      e ->
        Logger.warning("[ztlp-ns] Replay-entry pruning failed: #{inspect(e)}")
    catch
      kind, reason ->
        Logger.warning("[ztlp-ns] Replay-entry pruning exited (#{kind}): #{inspect(reason)}")
    end

    Process.send_after(self(), :prune_enrollment_tokens, @enrollment_prune_interval_ms)
    {:noreply, state}
  end

  # ── Private helpers ────────────────────────────────────────────────

  # Ensure Mnesia tables exist. If they already exist (e.g., after restart),
  # this is a no-op — existing data is preserved on disk.
  defp ensure_tables do
    storage_mode = ZtlpNs.Config.storage_mode()

    create_table(
      @records_table,
      [{:attributes, [:key, :record]}, {:type, :set}, {storage_mode, [node()]}]
    )

    create_table(
      @revoked_table,
      [{:attributes, [:id, :record]}, {:type, :set}, {storage_mode, [node()]}]
    )

    # Pubkey index: maps pubkey_hex (lowercase) → name for O(1) lookups
    create_table(
      @pubkey_index_table,
      [{:attributes, [:pubkey_hex, :name]}, {:type, :set}, {storage_mode, [node()]}]
    )

    # Device-owner index: maps owner_name → device_name for device-by-user lookups
    # Uses :bag type because one owner can have multiple devices
    create_table(
      @device_index_table,
      [{:attributes, [:owner, :device_name]}, {:type, :bag}, {storage_mode, [node()]}]
    )

    # Group membership index: maps user_name → group_name for group-by-user lookups
    # Uses :bag type because one user can be in multiple groups
    create_table(
      @group_index_table,
      [{:attributes, [:user, :group_name]}, {:type, :bag}, {storage_mode, [node()]}]
    )

    # node_id index: maps node_id_hex (lowercase) → name for O(1) endpoint-auth
    # ownership lookups (replaces the full record-table scan in EndpointAuth)
    create_table(
      @node_id_index_table,
      [{:attributes, [:node_id_hex, :name]}, {:type, :set}, {storage_mode, [node()]}]
    )

    # Wait for tables to be loaded (important on restart with disc_copies)
    # Timeout sourced from @mnesia_wait_timeout_ms (60s, see module head).
    # Hard-floored at 60s after the v0.30.4 deploy crash-loop where the
    # previous 10s value timed out under disc IO pressure. Tested by
    # `test/ztlp_ns/store_test.exs`.
    :ok =
      :mnesia.wait_for_tables(
        [
          @records_table,
          @revoked_table,
          @pubkey_index_table,
          @device_index_table,
          @group_index_table,
          @node_id_index_table
        ],
        @mnesia_wait_timeout_ms
      )
  end

  # Rebuild the node_id → name index from every persisted KEY/DEVICE record.
  # Called once at Store startup (after wait_for_tables) so the index is
  # complete before any endpoint-auth lookup is served.
  #
  # [SEC-169][CR-160][LOW] When multiple records claim the same NodeID, detect the conflict
  # and keep only the first deterministic owner rather than selecting an arbitrary one.
  defp backfill_node_id_index do
    records =
      :mnesia.dirty_match_object({@records_table, :_, :_})
      |> Enum.map(fn {@records_table, {_name, _type}, rec} -> rec end)
      # Only KEY and DEVICE records carry a node_id to index.
      |> Enum.filter(fn %Record{type: t} -> t in [:key, :device] end)

    # Group by node_id, then for each node_id pick the first deterministic owner (by name sort order)
    records
    |> Enum.group_by(fn %Record{data: data} ->
      node_id = Map.get(data, :node_id) || Map.get(data, "node_id")
      is_binary(node_id) && node_id != "" && String.downcase(node_id)
    end)
    |> Enum.each(fn {node_id_lower, node_records} ->
      if node_id_lower do
        # Deterministic selection: sort by name, pick first
        record_to_index = Enum.min_by(node_records, fn %Record{name: name} -> name end)

        try do
          # [SEC-169] Use the same atomic ownership check as index_node_id_entry to prevent
          # a conflict if this NodeID was already indexed by an earlier record in the batch.
          #
          # [CR-160 review] Same stale-owner lifecycle check as index_node_id_entry/2:
          # only a LIVE owner blocks replacement; an expired/replaced owner's stale
          # index entry is safely overwritten.
          :mnesia.transaction(fn ->
            case :mnesia.read(@node_id_index_table, node_id_lower, :write) do
              [] ->
                :mnesia.write({@node_id_index_table, node_id_lower, record_to_index.name})
                :ok

              [{@node_id_index_table, _node_id, existing_name}] ->
                cond do
                  existing_name == record_to_index.name ->
                    :ok

                  node_id_owner_alive?(existing_name, node_id_lower) ->
                    Logger.warning(
                      "[ztlp-ns] NodeID conflict during rebuild: #{node_id_lower} " <>
                        "already belongs to #{existing_name}; ignoring claim for #{record_to_index.name}"
                    )

                  true ->
                    # Stale reservation (old owner expired/replaced) — take over.
                    :mnesia.write({@node_id_index_table, node_id_lower, record_to_index.name})
                    :ok
                end
            end
          end)
        rescue
          _ -> :ok
        catch
          :exit, _ -> :ok
        end
      end
    end)
  end

  # SEC-63: Rebuild the pubkey → name index from every persisted KEY record.
  # Called once at Store startup (after wait_for_tables) so the index is
  # complete before any pubkey query (0x05) is served. The query path has no
  # full-table fallback scan anymore, so a missing index entry would be a
  # false :not_found.
  #
  # When multiple records share a pubkey, prefer non-expired records to ensure
  # lookups don't accidentally point at stale/expired data.
  defp backfill_pubkey_index do
    records =
      :mnesia.dirty_match_object({@records_table, :_, :_})
      |> Enum.map(fn {@records_table, {_name, _type}, rec} -> rec end)
      # Only KEY records carry a public_key to index.
      |> Enum.filter(fn %Record{type: t} -> t == :key end)

    # Group by pubkey, then for each pubkey pick a non-expired record if available
    records
    |> Enum.group_by(fn %Record{data: data} ->
      pubkey = Map.get(data, :public_key) || Map.get(data, "public_key")
      is_binary(pubkey) && pubkey != "" && String.downcase(pubkey)
    end)
    |> Enum.each(fn {pk_lower, pk_records} ->
      if pk_lower do
        # Prefer non-expired; fall back to first record if all expired
        record_to_index =
          Enum.find(pk_records, fn %Record{} = r -> not Record.expired?(r) end) ||
            hd(pk_records)

        name = record_to_index.name

        try do
          :mnesia.dirty_write({@pubkey_index_table, pk_lower, name})
        rescue
          _ -> :ok
        catch
          :exit, _ -> :ok
        end
      end
    end)
  end

  defp create_table(name, opts) do
    case :mnesia.create_table(name, opts) do
      {:atomic, :ok} -> :ok
      {:aborted, {:already_exists, ^name}} -> :ok

      # In parallel async tests, some test processes run before Mnesia is
      # started in their context (the app-boot ensure_mnesia_started/0 runs in
      # the boot process, but a concurrent test's Store.clear/0 → ensure_tables/0
      # can hit :node_not_running). Start Mnesia and retry — the node is the
      # same local node, so a fresh :mnesia.start() is idempotent and safe.
      {:aborted, {:node_not_running, _node}} ->
        :mnesia.start()
        create_table(name, opts)

      {:aborted, reason} -> raise "Failed to create Mnesia table #{name}: #{inspect(reason)}"
    end
  end

  # Maintain pubkey index on insert of KEY records.
  # Maps pubkey_hex (lowercase) → name for O(1) pubkey lookups.
  # Defensive: if the index table doesn't exist yet (e.g., in tests
  # that bypass full app startup), silently skip indexing.
  defp index_pubkey(%Record{type: :key, name: name, data: data}) do
    pubkey = Map.get(data, :public_key) || Map.get(data, "public_key")

    if pubkey do
      pk_lower = String.downcase(pubkey)

      try do
        :mnesia.dirty_write({@pubkey_index_table, pk_lower, name})
      rescue
        _ -> :ok
      catch
        :exit, _ -> :ok
      end
    end
  end

  defp index_pubkey(_), do: :ok

  # Maintain node_id index on insert of KEY/DEVICE records.
  # Maps node_id_hex (lowercase) → name for O(1) endpoint-auth ownership
  # lookups. Both KEY and DEVICE records carry a node_id; a given node_id is
  # registered under at most one name, so a plain :set overwrite is correct.
  # Defensive: if the index table doesn't exist yet (e.g., in tests that
  # bypass full app startup), silently skip indexing — lookup_by_node_id/1
  # falls back to :not_found in that case, which routes to the TOFU path.
  defp index_node_id(%Record{type: :key, name: name, data: data}) do
    index_node_id_entry(name, data)
  end

  defp index_node_id(%Record{type: :device, name: name, data: data}) do
    index_node_id_entry(name, data)
  end

  defp index_node_id(_), do: :ok

  defp index_node_id_entry(name, data) do
    node_id = Map.get(data, :node_id) || Map.get(data, "node_id")

    if is_binary(node_id) and node_id != "" do
      node_id_lower = String.downcase(node_id)

      try do
        # [SEC-169][CR-160][LOW] Reserve each NodeID for its authorized owner atomically.
        # Reject conflicting claims from a different name instead of silently replacing the
        # existing association, which would let endpoint authorization trust the wrong key.
        #
        # [CR-160 review] A stale index entry (its owning record expired or was
        # replaced) must NOT permanently reserve the NodeID: verify the existing
        # owner still has a live (non-expired) KEY/DEVICE record for this NodeID
        # before honoring the reservation. If the old owner is gone, safely
        # replace the stale entry so the new registrant can be found by NodeID.
        case :mnesia.transaction(fn ->
          case :mnesia.read(@node_id_index_table, node_id_lower, :write) do
            [] ->
              :mnesia.write({@node_id_index_table, node_id_lower, name})
              :ok

            [{@node_id_index_table, _node_id, existing_name}] when existing_name == name ->
              :ok

            [{@node_id_index_table, _node_id, existing_name}] ->
              if node_id_owner_alive?(existing_name, node_id_lower) do
                :mnesia.abort({:node_id_ownership_conflict, existing_name, name})
              else
                # Stale reservation — the old owner has no live record for
                # this NodeID (expired or replaced). Release it and take over.
                :mnesia.write({@node_id_index_table, node_id_lower, name})
                :ok
              end
          end
        end) do
          {:atomic, :ok} -> :ok
          {:aborted, {:node_id_ownership_conflict, existing_name, claimed_name}} ->
            Logger.warning(
              "[ztlp-ns] NodeID ownership conflict rejected: " <>
                "#{node_id_lower} already belongs to #{existing_name}; " <>
                "cannot claim for #{claimed_name}"
            )
            :ok
          {:aborted, reason} ->
            Logger.warning("[ztlp-ns] Failed to index NodeID #{node_id_lower}: #{inspect(reason)}")
            :ok
        end
      rescue
        e ->
          Logger.warning("[ztlp-ns] NodeID index write failed for #{node_id_lower}: #{inspect(e)}")
          :ok
      catch
        kind, reason ->
          Logger.warning("[ztlp-ns] NodeID index write exited (#{kind}): #{inspect(reason)}")
          :ok
      end
    end
  end

  # [CR-160 review] Does `name` still hold a LIVE (non-expired) KEY or DEVICE
  # record whose node_id equals `node_id_lower`? Used to decide whether an
  # existing index reservation is a live owner (keep) or a stale entry from an
  # expired/replaced record (safely replaceable).
  defp node_id_owner_alive?(name, node_id_lower) do
    not_expired = fn
      %Record{} = record -> not Record.expired?(record)
      _ -> false
    end

    Enum.any?([:key, :device], fn type ->
      case lookup(name, type) do
        {:ok, record} ->
          not_expired.(record) and record_node_id_matches?(record, node_id_lower)

        _ ->
          false
      end
    end)
  end

  # When a ZTLP_REVOKE record is inserted, extract all revoked IDs
  # and add them to the revocation table for O(1) lookup.
  # Handles both atom keys (from constructors) and string keys (from CBOR decode).
  defp index_revocations(%Record{type: :revoke, data: data} = record) do
    ids = Map.get(data, :revoked_ids) || Map.get(data, "revoked_ids") || []

    Enum.each(ids, fn id ->
      :mnesia.dirty_write({@revoked_table, id, record})
    end)
  end

  defp index_revocations(_), do: :ok

  # Maintain device-owner index on insert of DEVICE records.
  # Maps owner → device_name for device-by-user lookups.
  # If the device has no owner (empty string), skip indexing.
  defp index_device_owner(%Record{type: :device, name: device_name, data: data}) do
    owner = Map.get(data, :owner) || Map.get(data, "owner")

    if owner && owner != "" do
      try do
        # Remove any stale index entries for this device
        # (in case the owner changed)
        existing = :mnesia.dirty_match_object({@device_index_table, :_, device_name})

        Enum.each(existing, fn entry ->
          :mnesia.dirty_delete_object(entry)
        end)

        :mnesia.dirty_write({@device_index_table, owner, device_name})
      rescue
        _ -> :ok
      catch
        :exit, _ -> :ok
      end
    end
  end

  defp index_device_owner(_), do: :ok

  # Maintain group membership index on insert of GROUP records.
  # Maps user → group_name for group-by-user lookups.
  # Rebuilds the index for this group on each update (handles member changes).
  defp index_group_members(%Record{type: :group, name: group_name, data: data}) do
    members = Map.get(data, :members) || Map.get(data, "members") || []

    # Remove stale index entries for this group
    # (in case members changed on update)
    case :mnesia.transaction(fn ->
      all_entries = :mnesia.match_object({@group_index_table, :_, group_name})

      Enum.each(all_entries, fn entry ->
        :mnesia.delete_object(@group_index_table, entry, :write)
      end)

      # Add new index entries for each member
      Enum.each(members, fn member ->
        :mnesia.write({@group_index_table, member, group_name})
      end)
    end) do
      {:atomic, :ok} -> :ok
      {:aborted, reason} ->
        require Logger
        Logger.warning("[ztlp-ns] Failed to index group members for #{group_name}: #{inspect(reason)}")
        :ok
    end
  end

  defp index_group_members(_), do: :ok
end
