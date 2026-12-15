defmodule ZtlpNs.ClusterTest do
  use ExUnit.Case, async: false

  alias ZtlpNs.{Cluster, Config, Crypto, Record, Store}

  # Cluster tests run sequentially — they interact with global Mnesia state.

  setup do
    Application.stop(:ztlp_ns)
    try do
      :mnesia.stop()
    rescue
      _ -> :ok
    end

    mnesia_dir = Path.join(System.tmp_dir!(), "mnesia_cluster_test_#{:rand.uniform(1_000_000)}")
    Application.put_env(:mnesia, :dir, to_charlist(mnesia_dir))

    try do
      :mnesia.create_schema([node()])
    catch
      :exit, _ -> :ok
    end

    Application.ensure_all_started(:mnesia) # Restart mnesia without the app
    
    test_dir = Path.join(System.tmp_dir!(), "ztlp_ca_test_#{:rand.uniform(1_000_000)}")
    File.mkdir_p!(test_dir)

    Application.put_env(:ztlp_ns, :ca_dir, test_dir)
    Application.ensure_all_started(:ztlp_ns)

    on_exit(fn ->
      # Clean up the temp dirs, then restore Mnesia + the NS app so
      # subsequent tests (which share the Mnesia tables and the ZtlpNs.Server)
      # don't hit 'no process' / missing-table errors. Stopping Mnesia here
      # would drop the tables that other async/serial tests depend on.
      Application.stop(:ztlp_ns)
      File.rm_rf!(test_dir)
      File.rm_rf!(mnesia_dir)
      # Restore Mnesia + NS app for the rest of the suite.
      Application.ensure_all_started(:mnesia)
      Application.ensure_all_started(:ztlp_ns)
    end)
    :ok
  end

  defp make_signed_key(name, opts \\ []) do
    {_pub, priv} = Crypto.generate_keypair()
    node_id = :crypto.strong_rand_bytes(16)
    {node_pub, _} = Crypto.generate_keypair()
    serial = opts[:serial] || 1

    record =
      Record.new_key(name, node_id, node_pub,
        created_at: System.system_time(:second),
        ttl: opts[:ttl] || 86400,
        serial: serial
      )

    Record.sign(record, priv)
  end

  describe "members/0" do
    test "returns a list containing at least the current node" do
      members = Cluster.members()
      assert is_list(members)
      assert node() in members
    end
  end

  describe "clustered?/0" do
    test "returns false for a single node" do
      refute Cluster.clustered?()
    end

    test "returns a boolean" do
      assert is_boolean(Cluster.clustered?())
    end
  end

  describe "status/0" do
    test "returns a map with expected keys" do
      status = Cluster.status()
      assert is_map(status)
      assert Map.has_key?(status, :node)
      assert Map.has_key?(status, :members)
      assert Map.has_key?(status, :running)
      assert Map.has_key?(status, :stopped)
      assert Map.has_key?(status, :table_copies)
    end

    test "node field matches current node" do
      assert Cluster.status().node == node()
    end

    test "current node is in running list" do
      assert node() in Cluster.status().running
    end

    test "current node is in members list" do
      assert node() in Cluster.status().members
    end

    test "stopped list is empty for a healthy single node" do
      assert Cluster.status().stopped == []
    end

    test "table_copies includes both NS tables" do
      copies = Cluster.status().table_copies
      assert Map.has_key?(copies, :ztlp_ns_records)
      assert Map.has_key?(copies, :ztlp_ns_revoked)
    end

    test "table_copies includes enrollment token usage table with local copy" do
      copies = Cluster.status().table_copies
      assert Map.has_key?(copies, :ztlp_enrollment_token_usage)
      usage_info = copies[:ztlp_enrollment_token_usage]
      storage_mode = Config.storage_mode()
      assert node() in usage_info[storage_mode]
    end

    test "table_copies contain copy type info" do
      copies = Cluster.status().table_copies
      records_info = copies[:ztlp_ns_records]
      assert Map.has_key?(records_info, :ram_copies)
      assert Map.has_key?(records_info, :disc_copies)
      assert Map.has_key?(records_info, :size)
    end
  end

  describe "join/1" do
    test "returns error when trying to join self" do
      assert {:error, :cannot_join_self} = Cluster.join(node())
    end

    test "returns error for non-existent node" do
      result = Cluster.join(:"nonexistent@nowhere.invalid")
      assert {:error, reason} = result
      # Should fail at connection step — node is not alive in non-distributed mode
      # or can't connect to a non-existent node
      assert reason != nil
    end

    test "returns error tuple (not crash) for invalid atom node" do
      result = Cluster.join(:"fake_node@127.0.0.1")
      assert {:error, _reason} = result
    end
  end

  describe "leave/0" do
    test "returns error when not clustered" do
      refute Cluster.clustered?()
      assert {:error, :not_clustered} = Cluster.leave()
    end
  end

  describe "seed_nodes config" do
    test "returns empty list by default" do
      # Clean up any test overrides
      Application.delete_env(:ztlp_ns, :seed_nodes)
      assert Config.seed_nodes() == []
    end

    test "reads from application env" do
      original = Application.get_env(:ztlp_ns, :seed_nodes)

      try do
        Application.put_env(:ztlp_ns, :seed_nodes, [:"ns1@host1", :"ns2@host2"])
        assert Config.seed_nodes() == [:"ns1@host1", :"ns2@host2"]
      after
        case original do
          nil -> Application.delete_env(:ztlp_ns, :seed_nodes)
          val -> Application.put_env(:ztlp_ns, :seed_nodes, val)
        end
      end
    end

    test "returns atoms from application env" do
      original = Application.get_env(:ztlp_ns, :seed_nodes)

      try do
        Application.put_env(:ztlp_ns, :seed_nodes, [:"node@example.com"])
        seeds = Config.seed_nodes()
        assert Enum.all?(seeds, &is_atom/1)
      after
        case original do
          nil -> Application.delete_env(:ztlp_ns, :seed_nodes)
          val -> Application.put_env(:ztlp_ns, :seed_nodes, val)
        end
      end
    end
  end

  describe "ensure_replicated/0" do
    test "succeeds when no seed nodes configured (standalone)" do
      original = Application.get_env(:ztlp_ns, :seed_nodes)

      try do
        Application.delete_env(:ztlp_ns, :seed_nodes)
        assert :ok = Cluster.ensure_replicated()
      after
        case original do
          nil -> Application.delete_env(:ztlp_ns, :seed_nodes)
          val -> Application.put_env(:ztlp_ns, :seed_nodes, val)
        end
      end
    end

    test "handles unreachable seed nodes gracefully (doesn't crash)" do
      original = Application.get_env(:ztlp_ns, :seed_nodes)

      try do
        Application.put_env(:ztlp_ns, :seed_nodes, [
          :"unreachable1@nowhere.invalid",
          :"unreachable2@nowhere.invalid"
        ])

        # Should not raise — gracefully falls back to standalone
        assert :ok = Cluster.ensure_replicated()
      after
        case original do
          nil -> Application.delete_env(:ztlp_ns, :seed_nodes)
          val -> Application.put_env(:ztlp_ns, :seed_nodes, val)
        end
      end
    end

    test "is idempotent when called multiple times" do
      Application.delete_env(:ztlp_ns, :seed_nodes)
      assert :ok = Cluster.ensure_replicated()
      assert :ok = Cluster.ensure_replicated()
    end
  end

  describe "standalone operation after failed join" do
    test "store still works after a failed join attempt" do
      Store.clear()

      # Attempt to join a non-existent node (will fail)
      {:error, _} = Cluster.join(:"phantom@nowhere.invalid")

      # Store should still be functional
      rec = make_signed_key("after-failed-join.ztlp")
      assert :ok = Store.insert(rec)
      assert {:ok, found} = Store.lookup("after-failed-join.ztlp", :key)
      assert found.name == "after-failed-join.ztlp"

      Store.clear()
    end

    test "failed join preserves standalone enrollment token usage counts" do
      ZtlpNs.Enrollment.reset()
      now = System.system_time(:second)
      nonce = :crypto.strong_rand_bytes(16)
      :mnesia.dirty_write({:ztlp_enrollment_token_usage, nonce, 0, now + 3600})

      # Attempt to join a non-existent node (will fail and recover standalone)
      {:error, _} = Cluster.join(:"phantom@nowhere.invalid")

      assert [{:ztlp_enrollment_token_usage, ^nonce, 0, _}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)

      ZtlpNs.Enrollment.reset()
    end

    test "snapshot_persisted_usage and reconcile_persisted_usage preserve spent counts and take min remaining" do
      ZtlpNs.Enrollment.reset()
      now = System.system_time(:second)
      spent_nonce = :crypto.strong_rand_bytes(16)
      partial_nonce = :crypto.strong_rand_bytes(16)
      expired_nonce = :crypto.strong_rand_bytes(16)

      :mnesia.dirty_write({:ztlp_enrollment_token_usage, spent_nonce, 0, now + 3600})
      :mnesia.dirty_write({:ztlp_enrollment_token_usage, partial_nonce, 1, now + 3600})
      :mnesia.dirty_write({:ztlp_enrollment_token_usage, expired_nonce, 0, now - 10})

      assert {:ok, snapshot} = ZtlpNs.Enrollment.snapshot_persisted_usage()
      assert Enum.any?(snapshot, fn {n, rem, _} -> n == spent_nonce and rem == 0 end)
      assert Enum.any?(snapshot, fn {n, rem, _} -> n == partial_nonce and rem == 1 end)
      refute Enum.any?(snapshot, fn {n, _, _} -> n == expired_nonce end)

      # Simulate schema reset + joined seed table with higher remaining count on partial_nonce
      ZtlpNs.Enrollment.reset()
      :mnesia.dirty_write({:ztlp_enrollment_token_usage, partial_nonce, 2, now + 3600})

      assert :ok = ZtlpNs.Enrollment.reconcile_persisted_usage(snapshot)

      assert [{:ztlp_enrollment_token_usage, ^spent_nonce, 0, _}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, spent_nonce)

      assert [{:ztlp_enrollment_token_usage, ^partial_nonce, 1, _}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, partial_nonce)

      assert [] = :mnesia.dirty_read(:ztlp_enrollment_token_usage, expired_nonce)

      ZtlpNs.Enrollment.reset()
    end
  end

  describe "YAML config cluster.seed_nodes" do
    test "validates seed_nodes as list of strings" do
      raw = %{"cluster" => %{"seed_nodes" => ["ns1@host1", "ns2@host2"]}}
      assert {:ok, config} = ZtlpNs.YamlConfig.validate(raw)
      assert config[:seed_nodes] == [:"ns1@host1", :"ns2@host2"]
    end

    test "defaults to empty list when cluster section missing" do
      raw = %{"port" => 5000}
      assert {:ok, config} = ZtlpNs.YamlConfig.validate(raw)
      # Defaults to empty list even when cluster section is absent
      assert config[:seed_nodes] == []
    end

    test "defaults to empty list when seed_nodes not specified" do
      raw = %{"cluster" => %{}}
      assert {:ok, config} = ZtlpNs.YamlConfig.validate(raw)
      assert config[:seed_nodes] == []
    end

    test "rejects non-list seed_nodes" do
      raw = %{"cluster" => %{"seed_nodes" => "not-a-list"}}
      assert {:error, errors} = ZtlpNs.YamlConfig.validate(raw)
      assert Enum.any?(errors, &String.contains?(&1, "seed_nodes"))
    end

    test "rejects non-string items in seed_nodes" do
      raw = %{"cluster" => %{"seed_nodes" => [123, 456]}}
      assert {:error, errors} = ZtlpNs.YamlConfig.validate(raw)
      assert Enum.any?(errors, &String.contains?(&1, "seed_nodes"))
    end

    test "rejects non-map cluster section" do
      raw = %{"cluster" => "invalid"}
      assert {:error, errors} = ZtlpNs.YamlConfig.validate(raw)
      assert Enum.any?(errors, &String.contains?(&1, "cluster"))
    end
  end

  describe "durable usage snapshot replay & enrollment pause (PR #153 r3/r4)" do
    test "replay_pending_usage/0 restores a snapshot persisted under Mnesia .ztlp_snapshots and deletes the file" do
      nonce = :crypto.strong_rand_bytes(16)
      exp = System.system_time(:second) + 3600
      dir = Path.join(:mnesia.system_info(:directory) |> to_string(), ".ztlp_snapshots")
      node_tag = node() |> Atom.to_string() |> String.replace(~r/[^a-zA-Z0-9_.-]/, "_")
      path = Path.join(dir, "ztlp_enrollment_usage_snapshot_#{node_tag}.etf")

      Application.delete_env(:ztlp_ns, :pending_usage_snapshot)
      File.mkdir_p!(dir)
      File.write!(path, :erlang.term_to_binary([{nonce, 0, exp}]))

      on_exit(fn ->
        _ = File.rm(path)
        Application.delete_env(:ztlp_ns, :pending_usage_snapshot)
      end)

      # While pending snapshot exists, enrollment stays gated
      assert ZtlpNs.Enrollment.enrollments_paused?()

      assert :ok = Cluster.replay_pending_usage()
      refute File.exists?(path)
      refute ZtlpNs.Enrollment.enrollments_paused?()
      assert [{:ztlp_enrollment_token_usage, ^nonce, 0, ^exp}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)
    end

    test "replay_pending_usage/0 propagates corrupt snapshot decode errors instead of returning :ok" do
      dir = Path.join(:mnesia.system_info(:directory) |> to_string(), ".ztlp_snapshots")
      node_tag = node() |> Atom.to_string() |> String.replace(~r/[^a-zA-Z0-9_.-]/, "_")
      path = Path.join(dir, "ztlp_enrollment_usage_snapshot_#{node_tag}.etf")

      Application.delete_env(:ztlp_ns, :pending_usage_snapshot)
      File.mkdir_p!(dir)
      File.write!(path, <<0, 1, 2, 3, 255>>)

      on_exit(fn ->
        _ = File.rm(path)
        Application.delete_env(:ztlp_ns, :pending_usage_snapshot)
      end)

      assert {:error, {:usage_snapshot_unreadable, {:snapshot_decode_failed, _}}} =
               Cluster.replay_pending_usage()
    end

    test "pause_enrollments/0 rejects enrollments transiently with 0x07 and resumes cleanly" do
      secret = :crypto.strong_rand_bytes(32)
      ZtlpNs.Enrollment.set_zone_secret(secret)
      ZtlpNs.Enrollment.pause_enrollments()

      on_exit(fn -> ZtlpNs.Enrollment.resume_enrollments() end)

      assert ZtlpNs.Enrollment.enrollments_paused?()
      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      name = "paused-node.acme.ztlp"
      addr = "203.0.113.10:5000"
      token = :crypto.strong_rand_bytes(48)

      req =
        <<byte_size(token)::16, token::binary, pk::binary, nid::binary,
          byte_size(name)::16, name::binary, byte_size(addr)::16, addr::binary>>

      assert <<0x08, 0x07>> = ZtlpNs.Enrollment.process_enroll(req)

      ZtlpNs.Enrollment.resume_enrollments()
      refute ZtlpNs.Enrollment.enrollments_paused?()
    end

    test "Store survives :prune_enrollment_tokens even if pruning fails" do
      pid = Process.whereis(ZtlpNs.Store)
      assert is_pid(pid) and Process.alive?(pid)

      send(pid, :prune_enrollment_tokens)
      # Synchronize with Store GenServer mailbox to ensure handle_info completed
      _ = :sys.get_state(pid)
      assert Process.alive?(pid)
    end

    test "reconcile_persisted_usage/1 combines real local spend with independent remote spend via G-Counter CRDT" do
      secret = :crypto.strong_rand_bytes(32)
      ZtlpNs.Enrollment.set_zone_secret(secret)
      exp = System.system_time(:second) + 3600
      nonce = :crypto.strong_rand_bytes(16)

      zone = "acme.ztlp"
      ns_addr = "203.0.113.10:5000"
      relay = "203.0.113.11:51820"

      data =
        <<0x01, 0x00, byte_size(zone)::16, zone::binary, byte_size(ns_addr)::16, ns_addr::binary,
          1::8, byte_size(relay)::16, relay::binary, 2::16, exp::64, nonce::binary>>

      token_bin = data <> ZtlpNs.Enrollment.hmac_blake2s(secret, data)

      pk = :crypto.strong_rand_bytes(32)
      nid = :crypto.strong_rand_bytes(16)
      name = "crdt-local-#{System.unique_integer([:positive])}.#{zone}"
      addr = "203.0.113.20:5000"

      req =
        <<byte_size(token_bin)::16, token_bin::binary, pk::binary, nid::binary,
          byte_size(name)::16, name::binary, byte_size(addr)::16, addr::binary>>

      # Real local enrollment spends 1 of 2 uses and writes the string-keyed per-node ledger
      assert <<0x08, 0x00, _::binary>> = ZtlpNs.Enrollment.process_enroll(req)

      local_id = Atom.to_string(node())
      assert [{:ztlp_enrollment_token_usage, ^nonce, 1, ^exp}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)

      assert [{:ztlp_enrollment_token_usage, {:node_spent, ^nonce}, %{max_uses: 2, by_node: %{^local_id => 1}}, ^exp}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, {:node_spent, nonce})

      # Joining node ns2 ALSO spent 1 of 2 uses independently during standalone fallback
      saved_from_ns2 = [
        {nonce, 1, exp},
        {{:node_spent, nonce}, %{max_uses: 2, by_node: %{"ns2@host2" => 1}}, exp}
      ]

      assert :ok = ZtlpNs.Enrollment.reconcile_persisted_usage(saved_from_ns2)

      # Combined spend is 1 + 1 = 2 == max_uses -> remaining MUST be 0 (exhausted)
      assert [{:ztlp_enrollment_token_usage, ^nonce, 0, ^exp}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)

      # Re-reconciling the same ns2 snapshot is idempotent (does not double-count)
      assert :ok = ZtlpNs.Enrollment.reconcile_persisted_usage(saved_from_ns2)

      assert [{:ztlp_enrollment_token_usage, ^nonce, 0, ^exp}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce)

      # Snapshot binary decodes safely under [:safe] without creating new atoms
      {:ok, snap_rows} = ZtlpNs.Enrollment.snapshot_persisted_usage()
      bin = :erlang.term_to_binary(snap_rows)
      assert is_list(:erlang.binary_to_term(bin, [:safe]))

      # Distinct case: same node re-reconciling 1 of 2 uses keeps remaining = 1
      nonce2 = :crypto.strong_rand_bytes(16)
      :mnesia.dirty_write({:ztlp_enrollment_token_usage, nonce2, 1, exp})

      :mnesia.dirty_write(
        {:ztlp_enrollment_token_usage, {:node_spent, nonce2},
         %{max_uses: 2, by_node: %{"ns1@host1" => 1}}, exp}
      )

      assert :ok =
               ZtlpNs.Enrollment.reconcile_persisted_usage([
                 {nonce2, 1, exp},
                 {{:node_spent, nonce2}, %{max_uses: 2, by_node: %{"ns1@host1" => 1}}, exp}
               ])

      assert [{:ztlp_enrollment_token_usage, ^nonce2, 1, ^exp}] =
               :mnesia.dirty_read(:ztlp_enrollment_token_usage, nonce2)
    end
  end
end
