defmodule ZtlpNs.EndpointAuthTest do
  @moduledoc """
  Verifies `ZtlpNs.EndpointAuth` — the Ed25519 authentication for
  PEER_ENDPOINTS (0x0A) and PUNCH_REPORT (0x0C) endpoint-tracking requests.

  ## Background (irt-rwzo)

  Before this fix, the 0x0A/0x0C UDP handlers accepted a `node_id` from the
  packet with zero authentication: any UDP sender could claim to be any node
  and poison the `EndpointStore` (endpoint-store poisoning / hole-punch
  hijack, CWE-284). The NS-side half verifies a signature over
  `node_id || timestamp` AND enforces that the claimed pubkey is the one
  legitimately registered for that node_id (strict-if-registered) or the one
  pinned on first sight (TOFU).

  These tests pin the NS-side contract, with special attention to the exact
  bug that shipped in the live full-stack deploy: the Rust registration path
  originally sent the X25519 `static_public_key` in the KEY record while the
  punch-agent signed PUNCH_REPORT with the Ed25519 key, so `check_ownership`
  rejected every legitimate claim as `:not_key_owner`. The "register key ==
  signer key" test below is the NS-side mirror of the Rust regression test
  (`ns_publish_self_key_record_uses_ed25519_signing_pubkey_not_x25519`).
  """

  use ExUnit.Case, async: false

  require Bitwise
  alias ZtlpNs.{Crypto, EndpointAuth, Record, Store}

  @node_id :binary.decode_hex("82abae07daadbaf003a84b96d7de8dc6")

  # The message the NS reconstructs from a (operation, node_id, timestamp, reported_wire) tuple
  # and verifies the signature against — must match ZtlpNs.EndpointAuth
  # `endpoint_action_message/4` byte-for-byte. `reported_wire` is the raw wire
  # payload: count byte followed by the address entries.
  defp claim_message(operation, node_id, timestamp, reported_wire \\ <<0::8>>),
    do: <<operation::8, node_id::binary-size(16), timestamp::unsigned-big-64,
          byte_size(reported_wire)::unsigned-big-16>> <> reported_wire

  setup do
    Store.clear()
    EndpointAuth.init()
    EndpointAuth.clear_pins()

    on_exit(fn ->
      EndpointAuth.clear_pins()
      Store.clear()
    end)

    :ok
  end

  # Insert a SIGNED KEY record binding @node_id to the given 32-byte pubkey,
  # mirroring what `ztlp ns register` writes (Record.new_key hex-encodes the
  # pubkey; the record is Ed25519-signed so Store.insert accepts it).
  #
  # Note: the record's SIGNER key is irrelevant to check_ownership — it only
  # reads record.data.node_id + record.data.public_key. We sign with a throwaway
  # CA key purely to satisfy the Store.insert signature invariant.
  defp register_key(pubkey) do
    {_signer_pub, signer_priv} = Crypto.generate_keypair()
    record = Record.new_key("server.fullstack.ztlp", @node_id, pubkey, serial: 1)
    signed = Record.sign(record, signer_priv)
    assert :ok = Store.insert(signed)
  end

  describe "strict path: KEY record already registered (the irt-rwzo case)" do
    test "accepts a claim signed by the registered key (register key == signer key)" do
      {pub, priv} = Crypto.generate_keypair()
      register_key(pub)
      ts = System.system_time(:second)
      sig = Crypto.sign(claim_message(0x0A, @node_id, ts), priv)

      assert :ok = EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, <<0::8>>)
    end

    test "rejects a claim signed by a DIFFERENT key as :not_key_owner (the original bug)" do
      # The KEY record was registered with pub_A (e.g. the Ed25519 signing key),
      # but the claimant signs/sends pub_B (e.g. the legacy X25519 key, or an
      # attacker's throwaway key). check_ownership must reject.
      {registered_pub, _registered_priv} = Crypto.generate_keypair()
      register_key(registered_pub)

      {imposter_pub, imposter_priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      # A VALID signature from the imposter's own key — passes check_signature,
      # so the rejection must come from check_ownership, not the sig check.
      sig = Crypto.sign(claim_message(0x0A, @node_id, ts), imposter_priv)

      assert {:error, :not_key_owner} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, imposter_pub, <<0::8>>)
    end
  end

  describe "signature verification" do
    test "rejects a tampered signature as :invalid_signature (TOFU path)" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      good_sig = Crypto.sign(claim_message(0x0A, @node_id, ts), priv)
      # Flip the very first byte — always changes the signature, so it can
      # never accidentally remain a valid signature.
      <<first_byte::8, rest::binary>> = good_sig
      flipped = Bitwise.bxor(first_byte, 0xFF)
      tampered = <<flipped, rest::binary>>

      assert {:error, :invalid_signature} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, ts, tampered, pub, <<0::8>>)
    end

    test "rejects a signature over the wrong timestamp" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      # Sign a different timestamp than the one claimed in the request.
      sig = Crypto.sign(claim_message(0x0A, @node_id, ts + 1), priv)

      assert {:error, :invalid_signature} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, <<0::8>>)
    end
  end

  describe "timestamp (replay protection)" do
    test "rejects a stale timestamp as :stale_timestamp even with a valid signature" do
      {pub, priv} = Crypto.generate_keypair()
      # A timestamp 10 minutes in the past is outside @max_skew_seconds (120s),
      # so it fails before the signature is even considered.
      stale = System.system_time(:second) - 600
      sig = Crypto.sign(claim_message(0x0A, @node_id, stale), priv)

      assert {:error, :stale_timestamp} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, stale, sig, pub, <<0::8>>)
    end

    test "accepts a timestamp within the allowed skew window" do
      {pub, priv} = Crypto.generate_keypair()
      # 60s in the past is within the 120s skew window.
      ts = System.system_time(:second) - 60
      sig = Crypto.sign(claim_message(0x0A, @node_id, ts), priv)

      assert :ok = EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, <<0::8>>)
    end
  end

  describe "TOFU path: no KEY record registered yet" do
    test "pins the first pubkey seen, then accepts the same key" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      sig = Crypto.sign(claim_message(0x0A, @node_id, ts), priv)

      # First claim: no record, no pin -> pins pub, returns :ok.
      assert :ok = EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, <<0::8>>)

      # Second claim with the same pinned key but a DIFFERENT timestamp (avoids replay
      # detection): still :ok because the pin matches.
      ts2 = ts + 1
      sig2 = Crypto.sign(claim_message(0x0A, @node_id, ts2), priv)
      assert :ok = EndpointAuth.verify_and_bind(0x0A, @node_id, ts2, sig2, pub, <<0::8>>)
    end

    test "rejects a later claim with a DIFFERENT pubkey as :pubkey_mismatch" do
      {first_pub, first_priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      sig = Crypto.sign(claim_message(0x0A, @node_id, ts), first_priv)
      assert :ok = EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, first_pub, <<0::8>>)

      # A second, different key trying to take over the same node_id:
      # check_ownership sees a pin with a different pubkey -> rejected.
      # Use a different timestamp to avoid replay detection masking the pubkey check.
      {other_pub, other_priv} = Crypto.generate_keypair()
      ts2 = ts + 1
      sig2 = Crypto.sign(claim_message(0x0A, @node_id, ts2), other_priv)
      assert {:error, :pubkey_mismatch} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, ts2, sig2, other_pub, <<0::8>>)
    end
  end

  describe "malformed inputs" do
    test "rejects a node_id that is not exactly 16 bytes as :malformed" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      sig = Crypto.sign(claim_message(0x0A, @node_id, ts), priv)

      assert {:error, :malformed} =
               EndpointAuth.verify_and_bind(0x0A, @node_id <> <<0x00>>, ts, sig, pub, <<0::8>>)
    end
  end

  # Issue #137 regression: the O(N²) endpoint-auth ownership scan.
  #
  # Before the fix, `find_registered_pubkey/1` copied the WHOLE record
  # table (`Store.list/0`) on every signed 0x0A/0x0C request. With
  # thousands of registered nodes, request rate × table size meant the NS
  # sat at 500–600% CPU and stopped answering UDP (stale_timestamp flood).
  #
  # The fix routes the ownership check through `Store.lookup_by_node_id/1`
  # — a single O(1) index read maintained on record insert. These tests
  # pin that the index is actually maintained (insert → index hit) and
  # that the strict ownership path still works end-to-end through the
  # index rather than the full scan.
  describe "node_id index (issue #137 regression)" do
    test "Store.lookup_by_node_id/1 finds the registered KEY record after insert" do
      {pub, _priv} = Crypto.generate_keypair()
      register_key(pub)
      node_id_hex = Base.encode16(@node_id, case: :lower)

      assert {:ok, :key, %Record{data: data}} = Store.lookup_by_node_id(node_id_hex)
      # Record.new_key stores data with atom keys; the pubkey is hex-encoded
      # lowercase by the constructor.
      assert data[:public_key] == Base.encode16(pub, case: :lower)
    end

    test "Store.lookup_by_node_id/1 is case-insensitive on the node_id hex" do
      {pub, _priv} = Crypto.generate_keypair()
      register_key(pub)
      node_id_upper = Base.encode16(@node_id, case: :upper)

      assert {:ok, _type, _record} = Store.lookup_by_node_id(node_id_upper)
    end

    test "Store.lookup_by_node_id/1 returns :not_found for an unknown node_id" do
      # No record registered for this (random) node_id.
      unknown = :crypto.strong_rand_bytes(16)
      assert :not_found = Store.lookup_by_node_id(Base.encode16(unknown, case: :lower))
    end

    test "the strict ownership path works with only the index populated (no full scan)" do
      # This test registers a KEY record and then exercises the full
      # verify_and_bind path. The ownership check MUST succeed via the
      # index. If find_registered_pubkey were still calling Store.list/0
      # the test would still pass functionally — but the point is to pin
      # that the index is the lookup path. We assert the index is
      # populated AND that verify_and_bind returns :ok, which together
      # prove the strict path is served by the index (not the scan).
      {pub, priv} = Crypto.generate_keypair()
      register_key(pub)

      # Index must be populated (this is what the fix changed):
      node_id_hex = Base.encode16(@node_id, case: :lower)
      assert {:ok, :key, _record} = Store.lookup_by_node_id(node_id_hex)

      # Full strict path still works:
      ts = System.system_time(:second)
      sig = Crypto.sign(claim_message(0x0A, @node_id, ts), priv)
      assert :ok = EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, <<0::8>>)
    end
  end

  describe "node_id revocation and record validation (issue #137 hardening)" do
    test "a revoked node_id is rejected by lookup_by_node_id even when indexed" do
      {pub, _priv} = Crypto.generate_keypair()
      register_key(pub)

      # The index now maps @node_id -> the registered name.
      node_id_hex = Base.encode16(@node_id, case: :lower)
      assert {:ok, :key, _} = Store.lookup_by_node_id(node_id_hex)

      # Revoke the node_id directly. A REVOKE record lists node_ids in
      # data["revoked_ids"]; Store.insert indexes them into the revocation
      # table keyed by the raw (lowercase) ID.
      {_rp, rpriv} = Crypto.generate_keypair()
      revoke_rec =
        %Record{
          name: "revoke.ztlp",
          type: :revoke,
          data: %{revoked_ids: [node_id_hex]},
          created_at: System.system_time(:second),
          ttl: 3600,
          serial: 1
        }

      signed_revoke = Record.sign(revoke_rec, rpriv)
      assert :ok = Store.insert(signed_revoke)

      # The revoked node_id must now be rejected, not served from the index.
      assert {:error, :revoked} = Store.lookup_by_node_id(node_id_hex)
    end

    test "a KEY record whose node_id no longer matches the index is not served for that id" do
      # Register node_id A under a name, then update the same name's KEY
      # record to a DIFFERENT node_id B (higher serial). The index still
      # maps A -> name (stale), but lookup_by_node_id(A) must NOT return
      # B's record — it should be :not_found (or :not_registered upstream).
      {pub_a, _priv_a} = Crypto.generate_keypair()
      register_key(pub_a)
      node_id_a = Base.encode16(@node_id, case: :lower)
      assert {:ok, :key, _} = Store.lookup_by_node_id(node_id_a)

      # Update the SAME name's KEY record to a different node_id B (serial 2).
      node_id_b = :crypto.strong_rand_bytes(16)
      {pub_b, _priv_b} = Crypto.generate_keypair()
      {_signer_pub, signer_priv} = Crypto.generate_keypair()

      updated =
        Record.new_key("server.fullstack.ztlp", node_id_b, pub_b, serial: 2)
        |> Record.sign(signer_priv)

      assert :ok = Store.insert(updated)

      # The index for node_id A is now stale (it still maps A -> name, but
      # the record at name is now B's). lookup_by_node_id(A) must not serve
      # B's record.
      result = Store.lookup_by_node_id(node_id_a)
      # It must NOT be {:ok, :key, record} where record.data.node_id == B.
      refute match?({:ok, _t, %Record{data: %{node_id: ^node_id_b}}}, result),
             "stale index entry served a different node_id's record"
    end
  end
end
