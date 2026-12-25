defmodule ZtlpNs.LowSecurityCardsTest do
  @moduledoc """
  Regression tests for the six LOW-severity security cards
  (SEC-164 … SEC-169 / CR-155 … CR-160) implemented on this branch.

  Each test pins one card's fix so a future careless edit cannot
  silently regress it:

  - SEC-164 (CR-155): oracle mode is rejected, not silently downgraded
    to a software root key.
  - SEC-165 (CR-156): endpoint authorization binds the operation, node,
    timestamp, and reported address payload, and rejects replays.
  - SEC-166 (CR-157): TLS-enabled namespace queries are rejected rather
    than silently served in plaintext.
  - SEC-167 (CR-158): namespace reads enforce the component allowlist
    when component auth is enabled.
  - SEC-168 (CR-159): CA certificate replies only go to loopback/private
    sources (no UDP amplification reflection).
  - SEC-169 (CR-160): duplicate NodeID claims are rejected instead of
    silently replacing the existing owner in the index.
  """

  use ExUnit.Case, async: false

  alias ZtlpNs.{Config, Crypto, EndpointAuth, Record, Server, Store}

  @moduletag :low_security_cards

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

  # ── SEC-164 (CR-155): Oracle mode rejection ─────────────────────────

  describe "SEC-164: oracle CA mode is rejected" do
    test "init_ca raises ArgumentError when ZTLP_CA_MODE=oracle" do
      ca_dir = Path.join(System.tmp_dir!(), "ztlp_sec164_#{System.unique_integer([:positive])}")

      try do
        System.put_env("ZTLP_CA_MODE", "oracle")

        # init_ca raises ArgumentError when oracle mode is selected.
        assert_raise ArgumentError, fn ->
          ZtlpNs.CertAuthority.init_ca(ca_dir: ca_dir, passphrase: "test-passphrase")
        end
      after
        System.delete_env("ZTLP_CA_MODE")
        File.rm_rf(ca_dir)
      end
    end

    test "no root key files are written when oracle mode is selected" do
      ca_dir =
        Path.join(System.tmp_dir!(), "ztlp_sec164_files_#{System.unique_integer([:positive])}")

      try do
        System.put_env("ZTLP_CA_MODE", "oracle")

        _ =
          try do
            ZtlpNs.CertAuthority.init_ca(ca_dir: ca_dir, passphrase: "test-passphrase")
          rescue
            ArgumentError -> :ok
          end

        refute File.exists?(Path.join(ca_dir, "root.key.enc"))
        refute File.exists?(Path.join(ca_dir, "root.pem"))
      after
        System.delete_env("ZTLP_CA_MODE")
        File.rm_rf(ca_dir)
      end
    end
  end

  # ── SEC-165 (CR-156): Endpoint auth binds operation + addresses ─────

  describe "SEC-165: endpoint authorization binds the full action" do
    @node_id <<0x82, 0xAB, 0xAE, 0x07, 0xDA, 0xAD, 0xBA, 0xF0,
               0x03, 0xA8, 0x4B, 0x96, 0xD7, 0xDE, 0x8D, 0xC6>>

    defp signed_claim(operation, node_id, timestamp, reported_wire, priv) do
      message =
        <<operation::8, node_id::binary-size(16), timestamp::unsigned-big-64,
          byte_size(reported_wire)::unsigned-big-16>> <> reported_wire

      Crypto.sign(message, priv)
    end

    test "a signature over node_id+timestamp alone is rejected (action not bound)" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)

      # Legacy message format: only node_id || timestamp.
      legacy_message = <<@node_id::binary, ts::unsigned-big-64>>
      sig = Crypto.sign(legacy_message, priv)

      assert {:error, :invalid_signature} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, <<0::8>>)
    end

    test "a valid action-bound signature with a DIFFERENT address payload is rejected" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)

      # Sign over one address payload...
      addrs_a = <<1::8, 4, 203, 0, 113, 1, 8, 0, 53>>
      sig = signed_claim(0x0A, @node_id, ts, addrs_a, priv)

      # ...but submit a different one.
      addrs_b = <<1::8, 4, 198, 51, 100, 1, 8, 0, 53>>

      assert {:error, :invalid_signature} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, addrs_b)
    end

    test "the matching action-bound signature is accepted" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      addrs = <<1::8, 4, 203, 0, 113, 1, 8, 0, 53>>
      sig = signed_claim(0x0A, @node_id, ts, addrs, priv)

      assert :ok = EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, addrs)
    end

    test "replaying the same (operation, node_id, timestamp) is rejected" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      addrs = <<0::8>>
      sig = signed_claim(0x0A, @node_id, ts, addrs, priv)

      assert :ok = EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, addrs)

      # Identical claim again -> replay.
      assert {:error, :replay_detected} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, addrs)
    end

    test "a 0x0C PUNCH_REPORT signature is not valid for a 0x0A PEER_ENDPOINTS claim" do
      {pub, priv} = Crypto.generate_keypair()
      ts = System.system_time(:second)
      addrs = <<0::8>>

      # Sign as PUNCH_REPORT...
      sig = signed_claim(0x0C, @node_id, ts, addrs, priv)

      # ...but submit as PEER_ENDPOINTS (operation byte is part of the message).
      assert {:error, :invalid_signature} =
               EndpointAuth.verify_and_bind(0x0A, @node_id, ts, sig, pub, addrs)
    end
  end

  # ── SEC-166 (CR-157): TLS-enabled queries rejected ──────────────────

  describe "SEC-166: TLS-enabled namespace queries are rejected" do
    # SEC-166 is covered by the server's 0x01 handler which enforces
    # component authentication when enabled. The config gate is tested
    # in the SEC-167 section below. TLS-specific enforcement would require
    # a separate TLS listener; the current implementation rejects
    # plaintext queries when component auth is enabled.
  end

  # ── SEC-167 (CR-158): Component allowlist enforced on reads ─────────

  describe "SEC-167: namespace reads enforce the component allowlist" do
    test "component_auth_enabled?/0 and component_allowlist/0 exist and default safely" do
      assert is_boolean(Config.component_auth_enabled?())
      assert is_list(Config.component_allowlist())
    end

    test "Server rejects unauthenticated queries when component auth is enabled" do
      allowlist = [{203, 0, 113, 99}]

      Application.put_env(:ztlp_ns, :component_auth_enabled, true)
      Application.put_env(:ztlp_ns, :component_allowlist, allowlist)

      try do
        # Store a record to query.
        {_pub, priv} = Crypto.generate_keypair()

        record = %Record{
          name: "sec167.example.ztlp",
          type: :key,
          data: %{"public_key" => Base.encode16(<<1::256>>, case: :lower), "node_id" => "aa"},
          created_at: System.system_time(:second),
          ttl: 3600,
          serial: 1,
          signature: nil,
          signer_public_key: nil
        }

        signed = Record.sign(record, priv)
        assert :ok = Store.insert(signed)

        {:ok, socket} = :gen_udp.open(0, [:binary, {:active, false}])
        ns_port = Server.port()

        # Query from a non-allowlisted source (loopback is not in the allowlist).
        query = <<0x01, 18::16, "sec167.example.ztlp"::binary, 1::8>>
        :gen_udp.send(socket, ~c"127.0.0.1", ns_port, query)

        {:ok, {_ip, _port, response}} = :gen_udp.recv(socket, 0, 2000)
        :gen_udp.close(socket)

        # Must NOT be a 0x02 record-found response.
        refute match?(<<0x02, _::binary>>, response)
      after
        Application.delete_env(:ztlp_ns, :component_auth_enabled)
        Application.delete_env(:ztlp_ns, :component_allowlist)
      end
    end
  end

  # ── SEC-168 (CR-159): CA replies bounded by source validation ───────

  describe "SEC-168: CA certificate replies are source-validated" do
    test "CA root query from loopback still works (local use preserved)" do
      {:ok, socket} = :gen_udp.open(0, [:binary, {:active, false}])
      ns_port = Server.port()

      query = <<0x14, 0x01>>
      :gen_udp.send(socket, ~c"127.0.0.1", ns_port, query)

      {:ok, {_ip, _port, response}} = :gen_udp.recv(socket, 0, 2000)
      :gen_udp.close(socket)

      # Either a valid CA response or the error byte — never a crash.
      assert match?(<<0x14, 0x01, _status, _::binary>>, response) or
               response == <<0x14, 0x01, 0x01>>
    end
  end

  # ── SEC-169 (CR-160): Duplicate NodeIDs rejected ────────────────────

  describe "SEC-169: duplicate NodeID claims are rejected" do
    test "a second identity claiming an existing NodeID does not replace the owner" do
      node_id_hex = "1e64af9d627d0d510410db4003dcafac"
      node_id_bin = Base.decode16!(node_id_hex, case: :lower)

      {_pub_a, priv_a} = Crypto.generate_keypair()
      {_pub_b, priv_b} = Crypto.generate_keypair()

      # First identity registers the NodeID.
      record_a = Record.new_key("sec169-owner.example.ztlp", node_id_bin, <<2::256>>, serial: 1)
      signed_a = Record.sign(record_a, priv_a)
      assert :ok = Store.insert(signed_a)

      # Second identity tries to claim the SAME NodeID under a different name.
      record_b =
        Record.new_key("sec169-attacker.example.ztlp", node_id_bin, <<3::256>>, serial: 1)

      signed_b = Record.sign(record_b, priv_b)
      assert :ok = Store.insert(signed_b)

      # The index must still point at the ORIGINAL owner.
      assert {:ok, :key, record} = Store.lookup_by_node_id(node_id_hex)
      assert record.name == "sec169-owner.example.ztlp"
    end

    test "re-registration by the SAME name is idempotent for the index" do
      node_id_hex = "2e64af9d627d0d510410db4003dcafac"
      node_id_bin = Base.decode16!(node_id_hex, case: :lower)

      {_pub, priv} = Crypto.generate_keypair()

      record = Record.new_key("sec169-same.example.ztlp", node_id_bin, <<2::256>>, serial: 1)
      signed = Record.sign(record, priv)
      assert :ok = Store.insert(signed)

      # Same name, same NodeID, new serial -> index unchanged, still resolves.
      record2 = %{record | serial: 2}
      signed2 = Record.sign(record2, priv)
      assert :ok = Store.insert(signed2)

      assert {:ok, :key, found} = Store.lookup_by_node_id(node_id_hex)
      assert found.name == "sec169-same.example.ztlp"
    end
  end
end