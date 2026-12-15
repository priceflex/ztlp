defmodule ZtlpNs.StoreTest do
  use ExUnit.Case, async: false

  alias ZtlpNs.{Crypto, Record, Store}

  # Store uses ETS tables owned by the Store GenServer, so tests
  # must run sequentially (not async) and clean up after themselves.

  setup do
    Store.clear()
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

  describe "insert/1" do
    test "accepts a valid signed record" do
      rec = make_signed_key("node1.acme.ztlp")
      assert :ok = Store.insert(rec)
    end

    test "rejects unsigned record" do
      node_id = :crypto.strong_rand_bytes(16)
      {pub, _} = Crypto.generate_keypair()
      record = Record.new_key("test.ztlp", node_id, pub)
      assert {:error, :invalid_signature} = Store.insert(record)
    end

    test "rejects record with tampered data" do
      rec = make_signed_key("node1.ztlp")
      tampered = %{rec | name: "hacked.ztlp"}
      assert {:error, :invalid_signature} = Store.insert(tampered)
    end

    test "rejects stale serial number" do
      rec1 = make_signed_key("node.ztlp", serial: 5)
      rec2 = make_signed_key("node.ztlp", serial: 3)
      assert :ok = Store.insert(rec1)
      assert {:error, :stale_serial} = Store.insert(rec2)
    end

    test "accepts higher serial number (record update)" do
      rec1 = make_signed_key("node.ztlp", serial: 1)
      assert :ok = Store.insert(rec1)

      {_pub, priv} = Crypto.generate_keypair()
      node_id = :crypto.strong_rand_bytes(16)
      {node_pub, _} = Crypto.generate_keypair()

      rec2 =
        Record.new_key("node.ztlp", node_id, node_pub,
          created_at: System.system_time(:second),
          ttl: 86400,
          serial: 2
        )

      rec2 = Record.sign(rec2, priv)
      assert :ok = Store.insert(rec2)
    end
  end

  describe "lookup/2" do
    test "finds an inserted record" do
      rec = make_signed_key("found.ztlp")
      Store.insert(rec)
      assert {:ok, found} = Store.lookup("found.ztlp", :key)
      assert found.name == "found.ztlp"
    end

    test "returns :not_found for missing record" do
      assert :not_found = Store.lookup("missing.ztlp", :key)
    end

    test "returns :not_found for wrong type" do
      rec = make_signed_key("node.ztlp")
      Store.insert(rec)
      assert :not_found = Store.lookup("node.ztlp", :relay)
    end

    test "returns {:error, :revoked} for revoked node" do
      # Insert a key record
      rec = make_signed_key("victim.ztlp")
      Store.insert(rec)

      # Insert a revocation for the same name
      {_pub, priv} = Crypto.generate_keypair()

      revoke =
        Record.new_revoke("revoke.ztlp", [], "compromised", "2026-03-10T00:00:00Z",
          created_at: System.system_time(:second),
          ttl: 0,
          serial: 1
        )

      revoke = %{revoke | data: Map.put(revoke.data, :revoked_ids, ["victim.ztlp"])}
      revoke = Record.sign(revoke, priv)
      Store.insert(revoke)

      # Lookup should be blocked
      assert {:error, :revoked} = Store.lookup("victim.ztlp", :key)
    end

    test "does not return expired records" do
      _rec = make_signed_key("expired.ztlp", ttl: 1)
      # Can't backdate an already-signed record (would break signature).
      # Instead create a fresh record with created_at: 0 and ttl: 1.
      {_pub, priv} = Crypto.generate_keypair()
      node_id = :crypto.strong_rand_bytes(16)
      {node_pub, _} = Crypto.generate_keypair()

      expired =
        Record.new_key("expired.ztlp", node_id, node_pub, created_at: 0, ttl: 1, serial: 1)

      expired = Record.sign(expired, priv)
      Store.insert(expired)
      assert :not_found = Store.lookup("expired.ztlp", :key)
    end
  end

  describe "list/0 and count/0" do
    test "empty store" do
      assert Store.list() == []
      assert Store.count() == 0
    end

    test "lists inserted records" do
      rec1 = make_signed_key("a.ztlp")
      rec2 = make_signed_key("b.ztlp")
      Store.insert(rec1)
      Store.insert(rec2)
      assert Store.count() == 2
      assert length(Store.list()) == 2
    end
  end

  describe "revocation" do
    test "revoked? returns false for unknown ID" do
      refute Store.revoked?("unknown")
    end

    test "revoked? returns true after inserting ZTLP_REVOKE" do
      {_pub, priv} = Crypto.generate_keypair()

      revoke =
        Record.new_revoke("revoke.ztlp", [], "test", "2026-01-01T00:00:00Z",
          created_at: System.system_time(:second),
          ttl: 0,
          serial: 1
        )

      revoke = %{revoke | data: Map.put(revoke.data, :revoked_ids, ["bad-node-1234"])}
      revoke = Record.sign(revoke, priv)
      Store.insert(revoke)
      assert Store.revoked?("bad-node-1234")
    end

    test "list_revoked returns revoked IDs" do
      {_pub, priv} = Crypto.generate_keypair()

      revoke =
        Record.new_revoke("revoke.ztlp", [], "test", "2026-01-01T00:00:00Z",
          created_at: System.system_time(:second),
          ttl: 0,
          serial: 1
        )

      revoke = %{revoke | data: Map.put(revoke.data, :revoked_ids, ["id-a", "id-b"])}
      revoke = Record.sign(revoke, priv)
      Store.insert(revoke)
      revoked = Store.list_revoked()
      assert "id-a" in revoked
      assert "id-b" in revoked
    end
  end

  describe "clear/0" do
    test "removes all records and revocations" do
      rec = make_signed_key("test.ztlp")
      Store.insert(rec)
      assert Store.count() > 0
      Store.clear()
      assert Store.count() == 0
      assert Store.list_revoked() == []
    end
  end

  describe "mnesia_wait_timeout/0" do
    # Tier 1A fix from the v0.30.4 → v0.30.5 deploy retro: Mnesia
    # `wait_for_tables` with a 10s timeout crash-looped the NS on a
    # production restart because disc IO took longer than 10s on the
    # SaaS host. Bumped to 60s, with this floor guard so a future edit
    # cannot silently regress it back below safe. See:
    #   docs/skills/ztlp-prod-deployment/references/
    #     env-redaction-and-mnesia-restart-pitfalls.md
    test "is at least 60_000ms (60s) to survive cold-restart disc IO stalls" do
      assert Store.mnesia_wait_timeout() >= 60_000,
             """
             ZtlpNs.Store.mnesia_wait_timeout/0 returned a value below the
             60_000ms floor. This timeout is consulted on cold restart with
             disc_copies storage — a value too low can crash-loop the NS
             when disc IO is slow.
             """
    end

    test "returns a positive integer (no nil/string regression)" do
      # Type guard: any future refactor that swaps the constant for a
      # config lookup must still return an integer the Mnesia BIF can
      # consume directly.
      timeout = Store.mnesia_wait_timeout()
      assert is_integer(timeout), "timeout must be an integer"
      assert timeout > 0, "timeout must be positive"
    end
  end

  # ──────────────────────────────────────────────────────────────────
  # Case-insensitive storage / lookup (v0.34.3 — DNS-aligned semantics)
  #
  # ZTLP names are case-insensitive. Mnesia keys MUST be the canonical
  # lowercase form so that records inserted as "Foo.ztlp" can be looked
  # up as "foo.ztlp" or "FOO.ztlp" and vice versa.
  #
  # The signed record's .name field is preserved as the caller supplied
  # it — the signature was computed over those bytes, so storing the
  # signed payload unchanged keeps Record.verify happy. Only the Mnesia
  # KEY is canonicalized.
  # ──────────────────────────────────────────────────────────────────

  describe "case-insensitive Mnesia key canonicalization (v0.34.3)" do
    test "insert with mixed-case name → lookup by lowercase finds it" do
      rec = make_signed_key("TRSDC.tech-rockstars.trs.ztlp")
      assert :ok = Store.insert(rec)
      # Lookup by canonical lowercase should find the record.
      assert {:ok, found} = Store.lookup("trsdc.tech-rockstars.trs.ztlp", :key)
      # The record's .name preserves the original case (it's signed).
      assert found.name == "TRSDC.tech-rockstars.trs.ztlp"
    end

    test "insert with lowercase name → lookup by uppercase finds it" do
      rec = make_signed_key("acme.ztlp")
      assert :ok = Store.insert(rec)
      assert {:ok, found} = Store.lookup("ACME.ZTLP", :key)
      assert found.name == "acme.ztlp"
    end

    test "insert with mixed-case → lookup with arbitrary-case both succeed" do
      rec = make_signed_key("Mixed.Case.ZTLP")
      assert :ok = Store.insert(rec)
      assert {:ok, _} = Store.lookup("Mixed.Case.ZTLP", :key)
      assert {:ok, _} = Store.lookup("mixed.case.ztlp", :key)
      assert {:ok, _} = Store.lookup("MIXED.CASE.ZTLP", :key)
    end

    test "two records differing only in case collide (same canonical key)" do
      # Pre-v0.34.3 these would be two separate Mnesia entries.
      # v0.34.3+: the second insert is a serial-bump update of the first
      # (or :stale_serial if older). They share one canonical Mnesia key.
      rec1 = make_signed_key("ACME.ztlp", serial: 1)
      rec2 = make_signed_key("acme.ztlp", serial: 2)
      assert :ok = Store.insert(rec1)
      assert :ok = Store.insert(rec2)
      # Only ONE record at the canonical key (newer serial wins).
      assert {:ok, found} = Store.lookup("acme.ztlp", :key)
      assert found.serial == 2
    end
  end

  # ──────────────────────────────────────────────────────────────────
  # insert_atomic/2 duplicate-key guard (CodeRabbit #153 round-2, finding #6)
  #
  # A batch with two records collapsing to the SAME {canonical_name, type}
  # key must be rejected BEFORE writing. Without the guard, a batch of
  # serial 12 for "Lab.office.acme.ztlp" followed by serial 11 for
  # "lab.office.acme.ztlp" checks both against the stored serial 10, passes
  # both, and silently commits serial 11 — breaking the monotonic-serial
  # contract that sequential insert/2 calls enforce.
  # ──────────────────────────────────────────────────────────────────
  describe "insert_atomic/2 duplicate canonical key rejection" do
    test "batch with same-name different-case KEY records is rejected :duplicate_key" do
      stored = make_signed_key("Lab.office.acme.ztlp", serial: 10)
      assert :ok = Store.insert(stored)

      rec_hi = make_signed_key("Lab.office.acme.ztlp", serial: 12)
      rec_lo = make_signed_key("lab.office.acme.ztlp", serial: 11)

      assert {:error, :duplicate_key} = Store.insert_atomic([rec_hi, rec_lo])

      # Nothing was written — the stored record is untouched at serial 10.
      assert {:ok, found} = Store.lookup("lab.office.acme.ztlp", :key)
      assert found.serial == 10
    end

    test "batch with exact duplicate KEY names is rejected :duplicate_key" do
      a = make_signed_key("dup.acme.ztlp", serial: 5)
      b = make_signed_key("dup.acme.ztlp", serial: 6)
      assert {:error, :duplicate_key} = Store.insert_atomic([a, b])
      assert :not_found = Store.lookup("dup.acme.ztlp", :key)
    end

    test "KEY and SVC with the same name in one batch remain legal" do
      {_pub, priv} = Crypto.generate_keypair()
      node_id = :crypto.strong_rand_bytes(16)
      {node_pub, _} = Crypto.generate_keypair()
      now = System.system_time(:second)

      key_rec =
        Record.new_key("svcname.acme.ztlp", node_id, node_pub,
          created_at: now,
          ttl: 86400,
          serial: 1
        )
        |> Record.sign(priv)

      svc_rec =
        Record.new_svc(
          "svcname.acme.ztlp",
          :crypto.strong_rand_bytes(16),
          [],
          "policy-ref",
          created_at: now,
          ttl: 86400,
          serial: 1
        )
        |> Record.sign(priv)

      assert :ok = Store.insert_atomic([key_rec, svc_rec])
      assert {:ok, _} = Store.lookup("svcname.acme.ztlp", :key)
      assert {:ok, _} = Store.lookup("svcname.acme.ztlp", :svc)
    end

    test "sequential inserts still enforce monotonic serial after rejection" do
      # The guard preserves the sequential contract: 12 then 11 for the same
      # canonical key must end with 11 rejected, not silently stored.
      rec12 = make_signed_key("Lab.office.acme.ztlp", serial: 12)
      rec11 = make_signed_key("lab.office.acme.ztlp", serial: 11)

      assert {:error, :duplicate_key} = Store.insert_atomic([rec12, rec11])

      assert :ok = Store.insert(rec12)
      assert {:error, :stale_serial} = Store.insert(rec11)
    end
  end
end
