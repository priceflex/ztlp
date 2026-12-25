defmodule ZtlpNs.Cluster do
  @moduledoc """
  Multi-node Mnesia cluster management for ZTLP-NS federation.

  Provides functions to join/leave a cluster of NS nodes,
  with automatic table replication. Uses pure OTP/Mnesia —
  no external dependencies.

  ## Joining a Cluster

      ZtlpNs.Cluster.join(:"ns1@192.168.1.10")

  This stops local Mnesia, connects to the remote node, adds this
  node to the cluster schema, and replicates all NS tables.

  ## Leaving a Cluster

      ZtlpNs.Cluster.leave()

  Removes this node's table copies, detaches from the cluster schema,
  and re-creates local standalone tables so the node can continue
  operating independently.

  ## Automatic Clustering on Startup

      ZtlpNs.Cluster.ensure_replicated()

  Called during application startup. If `seed_nodes` are configured,
  attempts to join the first reachable seed node. If none are configured
  or reachable, operates standalone.
  """

  require Logger

  @ns_tables [
      :ztlp_ns_records,
      :ztlp_ns_revoked,
      :ztlp_ns_pubkey_index,
      :ztlp_enrollment_token_usage
    ]

  # ── Public API ─────────────────────────────────────────────────────

  @doc """
  Join an existing NS cluster by connecting to `node_name`.

  Stops local Mnesia, deletes the local schema, connects to the remote
  node, and replicates all NS tables to this node.

  Returns `{:ok, members}` on success or `{:error, reason}`.
  """
  @spec join(node()) :: {:ok, [node()]} | {:error, term()}
  def join(node_name) when is_atom(node_name) do
    if node_name == node() do
      {:error, :cannot_join_self}
    else
      do_join(node_name)
    end
  end

  @doc """
  Leave the cluster gracefully.

  Removes this node's copies of all NS tables, detaches from the
  Mnesia cluster schema, and re-creates local standalone tables.

  Returns `:ok` or `{:error, reason}`.
  """
  @spec leave() :: :ok | {:error, term()}
  def leave do
    if not clustered?() do
      {:error, :not_clustered}
    else
      do_leave()
    end
  end

  @doc "List all running nodes in the current Mnesia cluster."
  @spec members() :: [node()]
  def members do
    :mnesia.system_info(:running_db_nodes)
  end

  @doc "Check if this node is part of a multi-node cluster."
  @spec clustered?() :: boolean()
  def clustered? do
    length(members()) > 1
  end

  @doc """
  Cluster health and status information.

  Returns a map with node info, membership, and table copy details.
  """
  @spec status() :: map()
  def status do
    running = :mnesia.system_info(:running_db_nodes)
    all = :mnesia.system_info(:db_nodes)
    stopped = all -- running

    table_copies =
      Enum.reduce(@ns_tables, %{}, fn table, acc ->
        copies = table_copy_info(table)
        Map.put(acc, table, copies)
      end)

    %{
      node: node(),
      members: all,
      running: running,
      stopped: stopped,
      table_copies: table_copies
    }
  end

  @doc """
  Ensure tables are replicated on startup.

  If seed nodes are configured, attempts to join the first reachable one.
  If no seed nodes are configured or none are reachable, operates standalone.

  This is safe to call multiple times — if already clustered, it's a no-op.
  """
  @spec ensure_replicated() :: :ok | {:error, term()}
  def ensure_replicated do
    seeds = ZtlpNs.Config.seed_nodes()

    if seeds == [] do
      Logger.debug("[ztlp-ns] No seed nodes configured, operating standalone")
      :ok
    else
      if clustered?() do
        Logger.debug("[ztlp-ns] Already clustered with #{inspect(members())}")
        :ok
      else
        initial_saved =
          case pending_usage() do
            {:ok, _} = ok -> ok
            :none -> nil
            {:error, _} = err -> err
          end

        try_join_seeds(seeds, initial_saved)
      end
    end
  end

  # ── Private: join ──────────────────────────────────────────────────

  @doc """
  Join an existing NS cluster, preserving a previously-captured usage snapshot.

  Same contract as `join/1` but takes `saved_usage` (the tagged result of
  `Enrollment.snapshot_persisted_usage/0`, or `nil`) instead of taking a fresh
  snapshot. Used by `try_join_seeds/2` so the snapshot survives across seed
  retries and is never re-read from an already-replaced schema.
  """
  @spec join(node(), {:ok, [tuple()]} | {:error, term()} | nil) ::
          {:ok, [node()]} | {:error, term()}
  def join(node_name, saved_usage)
      when is_atom(node_name) and
             (is_nil(saved_usage) or
                (is_tuple(saved_usage) and tuple_size(saved_usage) == 2 and
                   elem(saved_usage, 0) in [:ok, :error])) do
    if node_name == node() do
      {:error, :cannot_join_self}
    else
      do_join(node_name, saved_usage)
    end
  end

  defp do_join(node_name), do: do_join(node_name, nil)

  defp do_join(node_name, saved_usage) do
    storage_mode = ZtlpNs.Config.storage_mode()

    # Pause enrollments across snapshot + transition so no debit commits in
    # the window between snapshot_persisted_usage/0 and local schema removal.
    ZtlpNs.Enrollment.pause_enrollments()

    try do
      # Always capture current local durable usage BEFORE any destructive step
      # and merge it with any previously-saved/pending snapshot by minimum
      # remaining count so newer local debits are never rolled back on restart.
      with {:ok, prior_rows} <- extract_saved_rows(saved_usage),
           {:ok, local_rows} <- ZtlpNs.Enrollment.snapshot_persisted_usage() do
        merged_rows = merge_usage_rows(prior_rows, local_rows)
        run_join(node_name, storage_mode, merged_rows)
      else
        {:error, reason} ->
          Logger.error(
            "[ztlp-ns] Aborting join via #{node_name}: could not read durable token usage: #{inspect(reason)}"
          )
          {:error, {:usage_snapshot_failed, reason}}
      end
    after
      ZtlpNs.Enrollment.resume_enrollments()
    end
  end

  defp extract_saved_rows(nil) do
    case pending_usage() do
      {:ok, rows} -> {:ok, rows}
      :none -> {:ok, []}
      {:error, _} = err -> err
    end
  end

  defp extract_saved_rows({:ok, rows}) when is_list(rows), do: {:ok, rows}
  defp extract_saved_rows({:error, _} = err), do: err

  defp run_join(node_name, storage_mode, rows) do
    # Connect, persist the snapshot durably, and push local spends into the
    # seed's Mnesia table BEFORE touching the local schema. Because the
    # per-node G-Counter reconciliation is idempotent and transactional across
    # the seed's Mnesia cluster, the seed and all its replicas immediately see
    # this node's spends before attachment — without needing remote pause RPCs
    # that could strand peers paused on crash or timeout (CWE-863).
    with :ok <- connect_to_node(node_name),
         :ok <- persist_pending_usage_if_nonempty(rows),
         :ok <- reconcile_usage_on_seed(node_name, rows) do
      do_destructive_join(node_name, storage_mode, rows)
    else
      {:error, reason} = err ->
        Logger.error("[ztlp-ns] Failed to join cluster via #{node_name}: #{inspect(reason)}")
        err
    end
  end

  defp reconcile_usage_on_seed(_node_name, []), do: :ok

  defp reconcile_usage_on_seed(node_name, rows) do
    case :rpc.call(node_name, ZtlpNs.Enrollment, :reconcile_persisted_usage, [rows], 10_000) do
      :ok -> :ok
      {:error, reason} -> {:error, {:seed_usage_reconcile_failed, reason}}
      {:badrpc, reason} -> {:error, {:seed_usage_reconcile_badrpc, reason}}
      other -> {:error, {:seed_usage_reconcile_unexpected, other}}
    end
  end

  defp do_destructive_join(node_name, storage_mode, rows) do
    with :ok <- stop_and_reset_mnesia(storage_mode),
         :ok <- start_mnesia(),
         :ok <- add_to_cluster(node_name),
         :ok <- copy_schema(storage_mode),
         :ok <- replicate_tables(storage_mode),
         :ok <- wait_for_tables() do
      # Greptile #4: the pubkey/node_id indexes are not replicated across the
      # cluster; rebuild them from the (now-joined) records table before any
      # query is served, or pubkey lookups would return not-found.
      :ok = rebuild_indexes()

      # Finding #3: reconciliation failure must not crash the join. Keep the
      # snapshot pending so a later join/leave retries restoration from it
      # instead of an (empty) re-snapshot of the replaced schema.
      with :ok <- ZtlpNs.Enrollment.reconcile_persisted_usage(rows),
           :ok <- clear_pending_usage() do
        Logger.info("[ztlp-ns] Joined cluster via #{node_name}, members: #{inspect(members())}")
        {:ok, members()}
      else
        {:error, {:snapshot_cleanup_failed, _} = reason} ->
          Logger.error(
            "[ztlp-ns] Joined cluster via #{node_name} and restored token usage, but failed to clear snapshot: #{inspect(reason)}"
          )

          {:error, {:usage_reconcile_failed, reason}}

        {:error, reason} ->
          stash_pending_usage(rows)

          Logger.error(
            "[ztlp-ns] Joined cluster via #{node_name} but failed to restore token usage: #{inspect(reason)}"
          )

          {:error, {:usage_reconcile_failed, reason}}
      end
    else
      {:error, reason} = err ->
        Logger.error("[ztlp-ns] Failed to join cluster via #{node_name}: #{inspect(reason)}")
        # Recover to standalone mode and restore any standalone token usage
        # counts from the in-memory snapshot (never re-snapshot — the schema
        # may already be replaced/empty).
        case recover_standalone(storage_mode) do
          :ok ->
            case ZtlpNs.Enrollment.reconcile_persisted_usage(rows) do
              :ok ->
                clear_pending_usage()

              {:error, rreason} ->
                stash_pending_usage(rows)

                Logger.error(
                  "[ztlp-ns] Failed to restore token usage after failed join: #{inspect(rreason)}"
                )
            end

          {:error, rerr} ->
            # Could not even recover standalone — keep the snapshot pending so
            # a subsequent join/leave can still restore the counts.
            stash_pending_usage(rows)

            Logger.error(
              "[ztlp-ns] Failed to recover standalone mode after failed join: #{inspect(rerr)}"
            )
        end

        err
    end
  end

  defp connect_to_node(node_name) do
    case Node.connect(node_name) do
      true -> :ok
      false -> {:error, {:cannot_connect, node_name}}
      :ignored -> {:error, {:node_not_alive, node()}}
    end
  end

  defp stop_and_reset_mnesia(storage_mode) do
    :mnesia.stop()

    if storage_mode == :disc_copies do
      case :mnesia.delete_schema([node()]) do
        :ok -> :ok
        {:error, reason} -> {:error, {:delete_schema_failed, reason}}
      end
    else
      :ok
    end
  end

  defp start_mnesia do
    case :mnesia.start() do
      :ok -> :ok
      {:error, reason} -> {:error, {:mnesia_start_failed, reason}}
    end
  end

  defp add_to_cluster(node_name) do
    case :mnesia.change_config(:extra_db_nodes, [node_name]) do
      {:ok, [_ | _]} -> :ok
      {:ok, []} -> {:error, {:extra_db_nodes_failed, node_name}}
      {:error, reason} -> {:error, {:change_config_failed, reason}}
    end
  end

  defp copy_schema(storage_mode) do
    case :mnesia.change_table_copy_type(:schema, node(), storage_mode) do
      {:atomic, :ok} -> :ok
      {:aborted, {:already_exists, :schema, _, _}} -> :ok
      {:aborted, reason} -> {:error, {:schema_copy_failed, reason}}
    end
  end

  defp replicate_tables(storage_mode) do
    Enum.reduce_while(@ns_tables, :ok, fn table, :ok ->
      case :mnesia.add_table_copy(table, node(), storage_mode) do
        {:atomic, :ok} ->
          {:cont, :ok}

        {:aborted, {:already_exists, ^table, _}} ->
          {:cont, :ok}

        {:aborted, {:no_exists, _}} when table == :ztlp_enrollment_token_usage ->
          case :mnesia.create_table(table, table_opts(table, storage_mode)) do
            {:atomic, :ok} -> {:cont, :ok}
            {:aborted, {:already_exists, ^table}} -> {:cont, :ok}
            {:aborted, reason} -> {:halt, {:error, {:replicate_failed, table, reason}}}
          end

        {:aborted, reason} ->
          {:halt, {:error, {:replicate_failed, table, reason}}}
      end
    end)
  end

  defp wait_for_tables do
    case :mnesia.wait_for_tables(@ns_tables, 30_000) do
      :ok -> :ok
      {:timeout, tables} -> {:error, {:table_load_timeout, tables}}
      {:error, reason} -> {:error, {:table_wait_failed, reason}}
    end
  end

  # ── Private: leave ─────────────────────────────────────────────────

  defp do_leave do
    storage_mode = ZtlpNs.Config.storage_mode()

    ZtlpNs.Enrollment.pause_enrollments()

    try do
      # Merge any prior pending snapshot with the current table snapshot BEFORE
      # removing local copies so spent nonces from a previously-failed join are
      # restored alongside current counts before clearing pending state.
      with {:ok, prior_rows} <- extract_saved_rows(nil),
           {:ok, local_rows} <- ZtlpNs.Enrollment.snapshot_persisted_usage() do
        merged_rows = merge_usage_rows(prior_rows, local_rows)
        do_leave_steps(storage_mode, merged_rows)
      else
        {:error, reason} ->
          Logger.error(
            "[ztlp-ns] Aborting leave: could not read durable token usage: #{inspect(reason)}"
          )
          {:error, {:usage_snapshot_failed, reason}}
      end
    after
      ZtlpNs.Enrollment.resume_enrollments()
    end
  end

  defp do_leave_steps(storage_mode, rows) do
    # Persist durable snapshot outside the removable Mnesia schema before
    # deleting any local copies; abort leave if persistence fails.
    case persist_pending_usage_if_nonempty(rows) do
      {:error, reason} ->
        Logger.error("[ztlp-ns] Aborting leave: could not persist usage snapshot: #{inspect(reason)}")
        {:error, {:usage_snapshot_persist_failed, reason}}

      :ok ->
        do_leave_remove_copies(storage_mode, rows)
    end
  end

  defp do_leave_remove_copies(storage_mode, rows) do
    # Step 1: Remove table copies from this node
    Enum.each(@ns_tables, fn table ->
      :mnesia.del_table_copy(table, node())
    end)

    # Step 2: Tell the cluster to forget this node
    # Run on a remote node so the schema change is accepted
    remote_nodes = members() -- [node()]

    if remote_nodes != [] do
      remote = hd(remote_nodes)
      :rpc.call(remote, :mnesia, :del_table_copy, [:schema, node()])
    end

    # Step 3: Stop Mnesia and clean up local schema
    :mnesia.stop()

    if storage_mode == :disc_copies do
      :mnesia.delete_schema([node()])
    end

    # Step 4: Restart standalone
    case recover_standalone(storage_mode) do
      :ok ->
        # Finding #1: restore the snapshot into the fresh standalone table
        # BEFORE reporting success. If restoration fails, report the error —
        # a leave that lost the durable counts is not completed.
        with :ok <- ZtlpNs.Enrollment.reconcile_persisted_usage(rows),
             :ok <- clear_pending_usage() do
          Logger.info("[ztlp-ns] Left cluster, now operating standalone")
          :ok
        else
          {:error, {:snapshot_cleanup_failed, _} = reason} ->
            Logger.error("[ztlp-ns] Left cluster and restored token usage, but failed to clear snapshot: #{inspect(reason)}")
            {:error, {:usage_reconcile_failed, reason}}

          {:error, reason} ->
            stash_pending_usage(rows)
            Logger.error("[ztlp-ns] Left cluster but failed to restore token usage: #{inspect(reason)}")
            {:error, {:usage_reconcile_failed, reason}}
        end

      {:error, reason} ->
        stash_pending_usage(rows)
        Logger.error("[ztlp-ns] Failed to restart standalone after leave: #{inspect(reason)}")
        {:error, {:leave_recovery_failed, reason}}
    end
  rescue
    e ->
      Logger.error("[ztlp-ns] Error during leave: #{inspect(e)}")
      {:error, {:leave_failed, e}}
  end

  # ── Private: recovery/standalone ───────────────────────────────────

  @spec recover_standalone(atom()) :: :ok | {:error, term()}
  defp recover_standalone(storage_mode) do
    # Ensure Mnesia is stopped first
    :mnesia.stop()

    if storage_mode == :disc_copies do
      case :mnesia.create_schema([node()]) do
        :ok -> :ok
        {:error, {_, {:already_exists, _}}} -> :ok
        _ -> :ok
      end
    end

    case :mnesia.start() do
      :ok ->
        # Re-create tables for standalone operation
        Enum.each(@ns_tables, fn table ->
          opts = table_opts(table, storage_mode)

          case :mnesia.create_table(table, opts) do
            {:atomic, :ok} -> :ok
            {:aborted, {:already_exists, ^table}} -> :ok
            _ -> :ok
          end
        end)

        # Use the same 60s floor as ZtlpNs.Store. See store.ex
        # @mnesia_wait_timeout_ms and test/ztlp_ns/store_test.exs for the
        # rationale (cold-restart disc-IO crash-loop on v0.30.4 deploy).
        case :mnesia.wait_for_tables(@ns_tables, ZtlpNs.Store.mnesia_wait_timeout()) do
          :ok ->
            # Greptile #4: rebuild the pubkey/node_id indexes from the records
            # table after the standalone schema is recreated, so pubkey lookups
            # work immediately after leaving a cluster.
            _ = rebuild_indexes()
            :ok

          {:timeout, tables} ->
            {:error, {:table_load_timeout, tables}}

          {:error, reason} ->
            {:error, {:table_wait_failed, reason}}
        end

      {:error, reason} ->
        {:error, {:mnesia_start_failed, reason}}
    end
  end

  defp table_opts(:ztlp_ns_records, storage_mode) do
    [{:attributes, [:key, :record]}, {:type, :set}, {storage_mode, [node()]}]
  end

  defp table_opts(:ztlp_ns_revoked, storage_mode) do
    [{:attributes, [:id, :record]}, {:type, :set}, {storage_mode, [node()]}]
  end

  defp table_opts(:ztlp_ns_pubkey_index, storage_mode) do
    [{:attributes, [:pubkey_hex, :name]}, {:type, :set}, {storage_mode, [node()]}]
  end

  defp table_opts(:ztlp_enrollment_token_usage, storage_mode) do
    [{:attributes, [:nonce, :remaining, :expires_at]}, {:type, :set}, {storage_mode, [node()]}]
  end

  # ── Private: seed node joining ─────────────────────────────────────

  defp try_join_seeds([], saved_usage) do
    # Finding #3: if a previous seed's reconciliation failed, the snapshot is
    # still pending — keep it stashed so the next startup/join retries it.
    case saved_usage do
      {:ok, rows} when rows != [] -> stash_pending_usage(rows)
      _ -> :ok
    end

    Logger.warning("[ztlp-ns] No seed nodes reachable, operating standalone")
    :ok
  end

  defp try_join_seeds([seed | rest], saved_usage) do
    seed_atom = if is_binary(seed), do: String.to_atom(seed), else: seed

    Logger.info("[ztlp-ns] Attempting to join cluster via #{seed_atom}")

    # Finding #3: pass the SAME snapshot (or pending rows) into every seed
    # attempt. A failed seed's recovery path may have replaced the schema, so
    # re-snapshotting would export an empty table and lose the counts.
    case join(seed_atom, saved_usage) do
      {:ok, _members} ->
        :ok

      {:error, {:usage_reconcile_failed, reason}} = err ->
        # The node actually joined; only usage restoration failed and the
        # snapshot is kept durably pending. Do NOT try the next seed — return
        # the error so Application.start/2 retries replay before enabling
        # enrollment.
        Logger.error("[ztlp-ns] Joined #{seed_atom} but usage restore failed: #{inspect(reason)}")
        err

      {:error, reason} ->
        Logger.warning("[ztlp-ns] Failed to join #{seed_atom}: #{inspect(reason)}, trying next seed")
        # Carry the pending snapshot (if any) into the next seed attempt.
        next_saved =
          case saved_usage do
            {:ok, _} = ok ->
              ok

            _ ->
              case pending_usage() do
                {:ok, _} = ok -> ok
                :none -> nil
                {:error, _} = err -> err
              end
          end

        try_join_seeds(rest, next_saved)
    end
  end

  @pending_usage_key :pending_usage_snapshot

  @doc false
  @spec has_pending_usage?() :: boolean()
  def has_pending_usage? do
    case Application.get_env(:ztlp_ns, @pending_usage_key) do
      {:ok, [_ | _]} -> true
      _ -> File.exists?(pending_usage_file())
    end
  end

  @doc """
  Replay any durable pending enrollment token usage snapshot left behind by an
  interrupted or failed cluster join/leave. Returns `:ok` when no pending
  snapshot exists or reconciliation succeeded and cleared it. Propagates read,
  decode, or reconciliation errors so startup refuses to serve with missing
  usage counts.
  """
  @spec replay_pending_usage() :: :ok | {:error, term()}
  def replay_pending_usage do
    case pending_usage() do
      {:ok, rows} when is_list(rows) and rows != [] ->
        with :ok <- ZtlpNs.Enrollment.reconcile_persisted_usage(rows),
             :ok <- clear_pending_usage() do
          :ok
        else
          {:error, reason} ->
            {:error, {:usage_reconcile_failed, reason}}
        end

      {:ok, []} ->
        case clear_pending_usage() do
          :ok -> :ok
          {:error, reason} -> {:error, {:usage_reconcile_failed, reason}}
        end

      :none ->
        :ok

      {:error, reason} ->
        {:error, {:usage_snapshot_unreadable, reason}}
    end
  end

  # ── Private: pending usage stash ───────────────────────────────────
  # A usage snapshot that has not yet been reconciled into the target schema.
  # Stored both in application env and atomically on disk inside a dedicated
  # `.ztlp_snapshots` subdirectory of the persistent Mnesia directory (or
  # configured `:usage_snapshot_dir` / `ZTLP_NS_SNAPSHOT_DIR`) so it lives on
  # the same persistent volume as Mnesia and survives `:mnesia.delete_schema/1`
  # as well as container restarts.

  defp pending_usage_file do
    base_dir =
      Application.get_env(:ztlp_ns, :usage_snapshot_dir) ||
        System.get_env("ZTLP_NS_SNAPSHOT_DIR") ||
        try do
          Path.join(:mnesia.system_info(:directory) |> to_string(), ".ztlp_snapshots")
        rescue
          _ -> Path.join(System.tmp_dir!(), ".ztlp_snapshots")
        catch
          _, _ -> Path.join(System.tmp_dir!(), ".ztlp_snapshots")
        end

    node_tag = node() |> Atom.to_string() |> String.replace(~r/[^a-zA-Z0-9_.-]/, "_")
    Path.join(base_dir, "ztlp_enrollment_usage_snapshot_#{node_tag}.etf")
  end

  defp persist_pending_usage_if_nonempty([]), do: :ok
  defp persist_pending_usage_if_nonempty(rows), do: stash_pending_usage(rows)

  defp merge_usage_rows(left, right) when is_list(left) and is_list(right) do
    merged =
      Enum.reduce(right, Map.new(Enum.map(left, fn {k, v, e} -> {k, {v, e}} end)),
        fn {k, v, e}, acc ->
          case Map.get(acc, k) do
            nil ->
              Map.put(acc, k, {v, e})

            {pv, pe} when is_map(pv) and is_map(v) ->
              Map.put(acc, k, {ZtlpNs.Enrollment.merge_spent_ledgers(pv, v), max(pe, e)})

            {pr, pe} when is_integer(pr) and is_integer(v) ->
              Map.put(acc, k, {min(pr, v), max(pe, e)})

            _ ->
              Map.put(acc, k, {v, e})
          end
        end)

    Enum.map(merged, fn {k, {v, e}} -> {k, v, e} end)
  end

  defp stash_pending_usage(rows) when is_list(rows) do
    existing =
      case pending_usage() do
        {:ok, prev} -> prev
        _ -> []
      end

    rows_out =
      merge_usage_rows(existing, rows)
      |> Enum.map(fn
        {{:node_spent, nonce}, ledger, exp} when is_map(ledger) ->
          {{:node_spent, nonce}, ZtlpNs.Enrollment.normalize_spent_ledger(ledger), exp}

        other ->
          other
      end)

    path = pending_usage_file()
    tmp = path <> ".tmp.#{System.unique_integer([:positive])}"

    try do
      File.mkdir_p!(Path.dirname(path))
      File.write!(tmp, :erlang.term_to_binary(rows_out))
      File.rename!(tmp, path)
      Application.put_env(:ztlp_ns, @pending_usage_key, {:ok, rows_out})
      :ok
    rescue
      e ->
        _ = File.rm(tmp)
        Logger.error("[ztlp-ns] Failed to persist pending usage snapshot to #{path}: #{inspect(e)}")
        {:error, {:snapshot_persist_failed, e}}
    end
  end

  defp pending_usage do
    case Application.get_env(:ztlp_ns, @pending_usage_key) do
      {:ok, _} = cached ->
        cached

      _ ->
        path = pending_usage_file()

        case File.read(path) do
          {:ok, bin} ->
            try do
              case :erlang.binary_to_term(bin, [:safe]) do
                rows when is_list(rows) -> {:ok, rows}
                other -> {:error, {:invalid_snapshot_format, other}}
              end
            rescue
              e -> {:error, {:snapshot_decode_failed, e}}
            end

          {:error, :enoent} ->
            :none

          {:error, reason} ->
            Logger.error("[ztlp-ns] Failed to read pending usage snapshot #{path}: #{inspect(reason)}")
            {:error, {:snapshot_read_failed, reason}}
        end
    end
  end

  defp clear_pending_usage do
    path = pending_usage_file()

    case File.rm(path) do
      res when res in [:ok, {:error, :enoent}] ->
        Application.delete_env(:ztlp_ns, @pending_usage_key)
        :ok

      {:error, reason} ->
        Logger.error("[ztlp-ns] Failed to remove pending usage snapshot #{path}: #{inspect(reason)}")
        {:error, {:snapshot_cleanup_failed, reason}}
    end
  end

  # ── Private: table info helper ─────────────────────────────────────

  defp table_copy_info(table) do
    try do
      %{
        disc_copies: :mnesia.table_info(table, :disc_copies),
        ram_copies: :mnesia.table_info(table, :ram_copies),
        disc_only_copies: :mnesia.table_info(table, :disc_only_copies),
        size: :mnesia.table_info(table, :size)
      }
    rescue
      _ -> %{error: :table_not_found}
    end
  end

  # SEC-63 (Greptile #4): after a running node joins a cluster, the local
  # schema is replaced and @ns_tables copies are restored — but the pubkey
  # and node_id index tables (created lazily by Store at startup) are NOT
  # part of @ns_tables, so a joining node loses them and pubkey/NodeID
  # queries would return not-found for records the cluster still holds.
  # Rebuild both indexes from the (now-replicated) records table.
  defp rebuild_indexes do
    ZtlpNs.Store.rebuild_indexes()
  end
end
