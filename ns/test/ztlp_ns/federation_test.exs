defmodule ZtlpNs.FederationTest do
  @moduledoc """
  Tests for ZtlpNs.Federation — the Name Server cross-domain trust store,
  inbound lookup-secret authorization, bounded verified-record cache, and
  multi-NS forwarding resolver (FED-3, Phase 2 of the cross-domain trust
  federation design in docs/plans/2026-12-21-cross-domain-trust-federation.md).
  """

  use ExUnit.Case, async: false

  alias ZtlpNs.{Crypto, Federation, Record}

  @company_a "company-a.example.ztlp"
  @company_b "company-b.example.ztlp"

  setup do
    Federation.clear_all()
    :ok
  end

  # ── Helpers ──────────────────────────────────────────────────────────

  # Install a peer trust with per-test overrides. Raises on validation
  # failure so a bad fixture cannot silently pass.
  defp put_trust(overrides) do
    peer = %Federation.PeerTrust{
      domain: @company_a,
      ns_endpoints: [{"203.0.113.10", 23096}],
      ns_pubkey: :crypto.strong_rand_bytes(32),
      lookup_secret: "shared-secret",
      direction: :mutual,
      status: :active
    }

    peer = struct!(peer, Map.new(overrides))

    case Federation.put_trust(peer) do
      :ok -> peer
      other -> flunk("put_trust failed: #{inspect(other)}")
    end
  end

  defp sign_record(name, type, priv, opts \\ []) do
    record = %Record{
      name: name,
      type: type,
      data: %{"endpoint" => "203.0.113.50:23097"},
      created_at: opts[:created_at] || System.system_time(:second),
      ttl: opts[:ttl] || 30,
      serial: opts[:serial] || 1
    }

    Record.sign(record, priv)
  end

  # A query_fn that fails every endpoint with :timeout.
  defp dead_query_fn, do: fn _endpoint, _fqsn, _type -> {:error, :timeout} end

  # ── put_trust / get_trust / list_trusts / delete_trust ──────────────

  describe "put_trust/1 and get_trust/1" do
    test "stores and retrieves a peer trust by domain" do
      peer = put_trust([])

      assert {:ok, fetched} = Federation.get_trust(@company_a)
      assert fetched.domain == @company_a
      assert fetched.ns_endpoints == [{"203.0.113.10", 23096}]
      assert fetched.ns_pubkey == peer.ns_pubkey
      assert fetched.lookup_secret == "shared-secret"
      assert fetched.direction == :mutual
      assert fetched.status == :active
    end

    test "get_trust returns :error for unknown domain" do
      assert {:error, :not_found} = Federation.get_trust("nope.example.ztlp")
    end

    test "list_trusts returns all stored trusts" do
      put_trust(domain: @company_a)
      put_trust(domain: @company_b)

      domains = Federation.list_trusts() |> Enum.map(& &1.domain) |> Enum.sort()
      assert domains == [@company_a, @company_b]
    end

    test "put_trust replaces an existing trust for the same domain" do
      put_trust(lookup_secret: "old")
      put_trust(lookup_secret: "new")

      assert {:ok, peer} = Federation.get_trust(@company_a)
      assert peer.lookup_secret == "new"
      # Replacement must not leave a stale cached entry behind.
      assert :ztlp_ns_federation_cache |> :ets.info(:size) == 0
    end

    test "put_trust rejects a malformed trust" do
      # ns_pubkey must be exactly 32 bytes
      assert {:error, _} =
               Federation.put_trust(%Federation.PeerTrust{
                 domain: @company_a,
                 ns_endpoints: [{"203.0.113.10", 23096}],
                 ns_pubkey: <<1, 2, 3>>,
                 lookup_secret: "s",
                 direction: :mutual,
                 status: :active
               })

      # direction must be a known atom
      assert {:error, _} =
               Federation.put_trust(%Federation.PeerTrust{
                 domain: @company_a,
                 ns_endpoints: [{"203.0.113.10", 23096}],
                 ns_pubkey: :crypto.strong_rand_bytes(32),
                 lookup_secret: "s",
                 direction: :sideways,
                 status: :active
               })

      # status must be a known atom
      assert {:error, _} =
               Federation.put_trust(%Federation.PeerTrust{
                 domain: @company_a,
                 ns_endpoints: [{"203.0.113.10", 23096}],
                 ns_pubkey: :crypto.strong_rand_bytes(32),
                 lookup_secret: "s",
                 direction: :mutual,
                 status: :maybe
               })
    end

    test "delete_trust removes the trust and returns :ok" do
      put_trust([])
      assert :ok = Federation.delete_trust(@company_a)
      assert {:error, :not_found} = Federation.get_trust(@company_a)
    end

    test "delete_trust on unknown domain is a no-op :ok" do
      assert :ok = Federation.delete_trust("ghost.example.ztlp")
    end
  end

  # ── set_status ───────────────────────────────────────────────────────

  describe "set_status/2" do
    test "pauses and resumes a trust" do
      put_trust([])

      assert :ok = Federation.set_status(@company_a, :paused)
      assert {:ok, peer} = Federation.get_trust(@company_a)
      assert peer.status == :paused

      assert :ok = Federation.set_status(@company_a, :active)
      assert {:ok, peer} = Federation.get_trust(@company_a)
      assert peer.status == :active
    end

    test "revokes a trust" do
      put_trust([])
      assert :ok = Federation.set_status(@company_a, :revoked)
      assert {:ok, peer} = Federation.get_trust(@company_a)
      assert peer.status == :revoked
    end

    test "set_status on unknown domain returns :error" do
      assert {:error, :not_found} = Federation.set_status("ghost.example.ztlp", :active)
    end
  end

  # ── rotate_secret ────────────────────────────────────────────────────

  describe "rotate_secret/2" do
    test "replaces the lookup secret" do
      put_trust(lookup_secret: "old-secret")

      assert :ok = Federation.rotate_secret(@company_a, "rotated-secret")
      assert {:ok, peer} = Federation.get_trust(@company_a)
      assert peer.lookup_secret == "rotated-secret"
    end

    test "rotate_secret on unknown domain returns :error" do
      assert {:error, :not_found} = Federation.rotate_secret("ghost.example.ztlp", "x")
    end
  end

  # ── match_outbound_domain ────────────────────────────────────────────

  describe "match_outbound_domain/1" do
    test "matches a trusted-domain suffix for active mutual trusts" do
      put_trust(domain: "example.ztlp", direction: :outbound)
      put_trust(domain: @company_a, direction: :mutual)

      assert Federation.match_outbound_domain("powerbooks.company-a.example.ztlp") == @company_a
    end

    test "matches the longest suffix among overlapping active trusts" do
      put_trust(domain: @company_a, direction: :mutual)
      put_trust(domain: "corp." <> @company_a, direction: :outbound)

      assert Federation.match_outbound_domain("app.corp.company-a.example.ztlp") ==
               "corp." <> @company_a
    end

    test "requires a label boundary — sibling and super domains do not match" do
      put_trust(domain: @company_a, direction: :mutual)

      # "company-a.example.ztlp.attacker.test" has the trusted domain as a
      # PREFIX, not a suffix — no match.
      assert Federation.match_outbound_domain("company-a.example.ztlp.attacker.test") == nil

      # "notcompany-a.example.ztlp" shares the tail bytes but not a label
      # boundary — no match.
      assert Federation.match_outbound_domain("notcompany-a.example.ztlp") == nil

      # The trusted domain itself is a match.
      assert Federation.match_outbound_domain(@company_a) == @company_a
    end

    test "ignores paused trusts" do
      put_trust(direction: :mutual, status: :paused)
      assert Federation.match_outbound_domain("app.company-a.example.ztlp") == nil
    end

    test "ignores revoked trusts" do
      put_trust(direction: :mutual, status: :revoked)
      assert Federation.match_outbound_domain("app.company-a.example.ztlp") == nil
    end

    test "ignores inbound-only trusts" do
      put_trust(direction: :inbound)
      assert Federation.match_outbound_domain("app.company-a.example.ztlp") == nil
    end

    test "matches outbound-only trusts" do
      put_trust(direction: :outbound)
      assert Federation.match_outbound_domain("app.company-a.example.ztlp") == @company_a
    end

    test "returns nil with no trusts configured" do
      assert Federation.match_outbound_domain("app.company-a.example.ztlp") == nil
    end
  end

  # ── authorize_inbound_secret ─────────────────────────────────────────

  describe "authorize_inbound_secret/2" do
    test "accepts the correct secret for an active mutual peer" do
      put_trust(lookup_secret: "s3cret", direction: :mutual)
      assert :ok = Federation.authorize_inbound_secret(@company_a, "s3cret")
    end

    test "accepts the correct secret for an active inbound peer" do
      put_trust(lookup_secret: "s3cret", direction: :inbound)
      assert :ok = Federation.authorize_inbound_secret(@company_a, "s3cret")
    end

    test "rejects a wrong secret" do
      put_trust(lookup_secret: "s3cret", direction: :mutual)
      assert {:error, :unauthorized} = Federation.authorize_inbound_secret(@company_a, "wrong")
    end

    test "rejects when the peer has no lookup secret configured" do
      put_trust(lookup_secret: nil, direction: :mutual)
      assert {:error, :unauthorized} = Federation.authorize_inbound_secret(@company_a, "anything")
    end

    test "rejects for a paused peer" do
      put_trust(lookup_secret: "s3cret", direction: :mutual, status: :paused)
      assert {:error, :unauthorized} = Federation.authorize_inbound_secret(@company_a, "s3cret")
    end

    test "rejects for a revoked peer" do
      put_trust(lookup_secret: "s3cret", direction: :mutual, status: :revoked)
      assert {:error, :unauthorized} = Federation.authorize_inbound_secret(@company_a, "s3cret")
    end

    test "rejects for an outbound-only peer" do
      put_trust(lookup_secret: "s3cret", direction: :outbound)
      assert {:error, :unauthorized} = Federation.authorize_inbound_secret(@company_a, "s3cret")
    end

    test "rejects for an unknown domain" do
      assert {:error, :unauthorized} =
               Federation.authorize_inbound_secret("ghost.example.ztlp", "x")
    end
  end

  # ── resolve_federated: verification ─────────────────────────────────

  describe "resolve_federated/3 verification" do
    test "returns the verified record when the peer signs with the pinned pubkey" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv)

      assert {:ok, resolved} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )

      assert resolved.name == "powerbooks.company-a.example.ztlp"
      assert resolved.type == :svc
    end

    test "rejects a reply signed by a different key (:untrusted_signer)" do
      {_pub, _priv} = Crypto.generate_keypair()
      {_other_pub, other_priv} = Crypto.generate_keypair()
      put_trust([])

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, other_priv)

      assert {:error, :untrusted_signer} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )
    end

    test "rejects a tampered record (:untrusted_signer)" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv)
      tampered = %{record | data: %{"endpoint" => "evil:9999"}}

      assert {:error, :untrusted_signer} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, tampered} end
               )
    end

    test "rejects a record whose embedded signer key differs from the pinned pubkey" do
      {_pub, priv} = Crypto.generate_keypair()
      {_other_pub, other_priv} = Crypto.generate_keypair()

      # The record verifies against its OWN embedded key, but pinned
      # verification against the trust's ns_pubkey must fail.
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, other_priv)

      assert {:error, :untrusted_signer} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )
    end

    test "rejects a record whose name does not match the queried fqsn" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("other-host.company-a.example.ztlp", :svc, priv)

      assert {:error, :name_mismatch} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )
    end

    test "rejects a record whose type does not match the queried type" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("powerbooks.company-a.example.ztlp", :key, priv)

      assert {:error, :type_mismatch} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )
    end

    test "rejects an expired record (:expired)" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      now = System.system_time(:second)

      record =
        sign_record("powerbooks.company-a.example.ztlp", :svc, priv,
          created_at: now - 120,
          ttl: 60
        )

      assert {:error, :expired} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )
    end

    test "returns {:error, :no_trusted_domain} when no outbound trust matches" do
      assert {:error, :no_trusted_domain} =
               Federation.resolve_federated("app.unknown.example.ztlp", :svc)
    end

    test "returns {:error, :peer_unreachable} when every endpoint fails" do
      put_trust([])

      assert {:error, :peer_unreachable} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: dead_query_fn()
               )
    end

    test "returns {:error, :invalid_record} when query_fn returns a non-record" do
      put_trust([])

      assert {:error, :invalid_record} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, "not a record"} end
               )
    end
  end

  # ── resolve_federated: multi-NS failover ─────────────────────────────

  describe "resolve_federated/3 multi-NS failover" do
    test "fails over from a dead primary endpoint to the live secondary" do
      {_pub, priv} = Crypto.generate_keypair()

      put_trust(
        ns_pubkey: Crypto.public_key_from_private(priv),
        ns_endpoints: [{"203.0.113.10", 23096}, {"203.0.113.11", 23096}]
      )

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv)

      assert {:ok, resolved} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn
                   {"203.0.113.10", 23096}, _fqsn, _type -> {:error, :timeout}
                   {"203.0.113.11", 23096}, _fqsn, _type -> {:ok, record}
                 end
               )

      assert resolved.name == "powerbooks.company-a.example.ztlp"
    end

    test "tries endpoints in configured order" do
      {_pub, _priv} = Crypto.generate_keypair()

      put_trust(
        ns_endpoints: [{"198.51.100.1", 23096}, {"198.51.100.2", 23096}, {"198.51.100.3", 23096}]
      )

      test_pid = self()

      assert {:error, :peer_unreachable} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn endpoint, _fqsn, _type ->
                   send(test_pid, {:tried, endpoint})
                   {:error, :timeout}
                 end
               )

      assert_received {:tried, {"198.51.100.1", 23096}}
      assert_received {:tried, {"198.51.100.2", 23096}}
      assert_received {:tried, {"198.51.100.3", 23096}}
    end
  end

  # ── resolve_federated: bounded cache ─────────────────────────────────

  describe "resolve_federated/3 bounded cache" do
    test "serves a second lookup from cache within TTL without re-querying" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv, ttl: 30)
      test_pid = self()

      query_fn = fn endpoint, _fqsn, _type ->
        send(test_pid, {:queried, endpoint})
        {:ok, record}
      end

      assert {:ok, _} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc,
                 query_fn: query_fn
               )

      assert_received {:queried, _}

      # Second call within TTL: must come from cache — no new query.
      assert {:ok, _} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc,
                 query_fn: query_fn
               )

      refute_received {:queried, _}
    end

    test "does not serve a cached record after the trust is paused" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv, ttl: 30)

      assert {:ok, _} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )

      # Pause the trust: cached entries for the domain must be purged and
      # the domain no longer matches for outbound forwarding.
      :ok = Federation.set_status(@company_a, :paused)

      assert {:error, :no_trusted_domain} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )
    end

    test "purges cached entries for the domain when the trust is revoked" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv, ttl: 30)

      assert {:ok, _} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )

      :ok = Federation.set_status(@company_a, :revoked)

      assert {:error, :no_trusted_domain} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )
    end

    test "purges cached entries for the domain when the trust is deleted" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv, ttl: 30)

      assert {:ok, _} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )

      :ok = Federation.delete_trust(@company_a)

      assert {:error, :no_trusted_domain} =
               Federation.resolve_federated(
                 "powerbooks.company-a.example.ztlp",
                 :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )
    end

    test "expired cache entries are not served and trigger a re-query" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      # Use a record with a LONG TTL (30s) but manipulate the cache entry's
      # expires_at directly to simulate cache expiry without waiting. This
      # tests that an expired CACHE entry is not served (re-query happens),
      # even though the RECORD itself is still valid.
      now = System.system_time(:second)

      record =
        sign_record("powerbooks.company-a.example.ztlp", :svc, priv,
          created_at: now,
          ttl: 30
        )

      test_pid = self()

      query_fn = fn endpoint, _fqsn, _type ->
        send(test_pid, {:queried, endpoint})
        {:ok, record}
      end

      # First query: populate cache.
      assert {:ok, _} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc,
                 query_fn: query_fn
               )

      assert_received {:queried, _}

      # Manually expire the cache entry by setting expires_at to a past timestamp.
      # Keep the row in ETS (don't delete it) to test the expires_at check.
      cache_key = {"powerbooks.company-a.example.ztlp", :svc}
      [{^cache_key, cached_record, _old_expires_at, fence}] =
        :ets.lookup(:ztlp_ns_federation_cache, cache_key)

      # Update with a past expires_at (1 second ago), keeping the fence pair
      # ({ns_pubkey, generation}) so the entry is still generation-valid.
      past_expires_at = System.system_time(:second) - 1
      :ets.insert(:ztlp_ns_federation_cache, {cache_key, cached_record, past_expires_at, fence})

      # Second query: cache entry is expired, so re-query happens; the record is
      # still valid (ttl=30, created just now), so it succeeds and re-caches.
      assert {:ok, _} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc,
                 query_fn: query_fn
               )

      assert_received {:queried, _}
    end

    test "cache is bounded and evicts beyond the cap" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      query_fn = fn _endpoint, fqsn, type ->
        {:ok, sign_record(fqsn, type, priv, ttl: 30)}
      end

      # Fill beyond the cap (1024 entries).
      for i <- 1..1100 do
        assert {:ok, _} =
                 Federation.resolve_federated("host#{i}.company-a.example.ztlp", :svc,
                   query_fn: query_fn
                 )
      end

      assert :ztlp_ns_federation_cache |> :ets.info(:size) <= 1024
    end

    test "cache purge for one domain leaves other domains' entries intact" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(domain: @company_a, ns_pubkey: Crypto.public_key_from_private(priv))
      put_trust(domain: @company_b, ns_pubkey: Crypto.public_key_from_private(priv))

      query_fn = fn _endpoint, fqsn, type ->
        {:ok, sign_record(fqsn, type, priv, ttl: 30)}
      end

      assert {:ok, _} = Federation.resolve_federated("a.company-a.example.ztlp", :svc, query_fn: query_fn)
      assert {:ok, _} = Federation.resolve_federated("b.company-b.example.ztlp", :svc, query_fn: query_fn)

      test_pid = self()

      counting_fn = fn endpoint, fqsn, type ->
        send(test_pid, {:queried, {fqsn, endpoint}})
        {:ok, sign_record(fqsn, type, priv, ttl: 30)}
      end

      :ok = Federation.set_status(@company_a, :paused)

      # company-b cache still intact — no re-query for it.
      assert {:ok, _} =
               Federation.resolve_federated("b.company-b.example.ztlp", :svc, query_fn: counting_fn)

      refute_received {:queried, _}

      # company-a cache was purged — and the paused domain no longer matches.
      assert {:error, :no_trusted_domain} =
               Federation.resolve_federated("a.company-a.example.ztlp", :svc, query_fn: counting_fn)
    end
  end

  # ── Shorthand identity name canonicalization ────────────────────────

  describe "shorthand identity name canonicalization" do
    test "resolves <user>@<domain> via <user>.users.<domain>" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      # The peer's NS stores the record under the dotted canonical form.
      record = sign_record("alice.users.company-a.example.ztlp", :user, priv, ttl: 30)

      test_pid = self()

      query_fn = fn _endpoint, fqsn, type ->
        send(test_pid, {:queried, {fqsn, type}})
        {:ok, record}
      end

      # Query with the shorthand spelling.
      assert {:ok, resolved} =
               Federation.resolve_federated("alice@company-a.example.ztlp", :user,
                 query_fn: query_fn
               )

      assert resolved.name == "alice.users.company-a.example.ztlp"

      # The peer query must carry the CANONICAL dotted name, not the shorthand.
      assert_received {:queried, {"alice.users.company-a.example.ztlp", :user}}
    end

    test "resolves <domain>:<group> via <group>.groups.<domain>" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("bookkeepers.groups.company-a.example.ztlp", :group, priv, ttl: 30)

      test_pid = self()

      query_fn = fn _endpoint, fqsn, type ->
        send(test_pid, {:queried, {fqsn, type}})
        {:ok, record}
      end

      # Query with the zone-qualified group shorthand.
      assert {:ok, resolved} =
               Federation.resolve_federated("company-a.example.ztlp:bookkeepers", :group,
                 query_fn: query_fn
               )

      assert resolved.name == "bookkeepers.groups.company-a.example.ztlp"
      assert_received {:queried, {"bookkeepers.groups.company-a.example.ztlp", :group}}
    end

    test "resolves group:<group>@<domain> via <group>.groups.<domain>" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("bookkeepers.groups.company-a.example.ztlp", :group, priv, ttl: 30)

      test_pid = self()

      query_fn = fn _endpoint, fqsn, type ->
        send(test_pid, {:queried, {fqsn, type}})
        {:ok, record}
      end

      # Query with the policy-allowlist group shorthand.
      assert {:ok, resolved} =
               Federation.resolve_federated("group:bookkeepers@company-a.example.ztlp", :group,
                 query_fn: query_fn
               )

      assert resolved.name == "bookkeepers.groups.company-a.example.ztlp"
      assert_received {:queried, {"bookkeepers.groups.company-a.example.ztlp", :group}}
    end

    test "shorthand and dotted spellings share one cache entry" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      record = sign_record("alice.users.company-a.example.ztlp", :user, priv, ttl: 30)
      test_pid = self()

      query_fn = fn _endpoint, fqsn, type ->
        send(test_pid, {:queried, {fqsn, type}})
        {:ok, record}
      end

      # First query via shorthand populates the cache under the canonical key.
      assert {:ok, _} =
               Federation.resolve_federated("alice@company-a.example.ztlp", :user,
                 query_fn: query_fn
               )

      assert_received {:queried, _}

      # Second query via the dotted form must hit the SAME cache entry —
      # no re-query, because both canonicalize to the same FQSN.
      assert {:ok, _} =
               Federation.resolve_federated("alice.users.company-a.example.ztlp", :user,
                 query_fn: query_fn
               )

      refute_received {:queried, _}
    end

    test "match_outbound_domain matches shorthand identity names" do
      put_trust(direction: :outbound)

      assert Federation.match_outbound_domain("alice@company-a.example.ztlp") == @company_a
      assert Federation.match_outbound_domain("company-a.example.ztlp:bookkeepers") == @company_a

      assert Federation.match_outbound_domain(
               "group:bookkeepers@company-a.example.ztlp"
             ) == @company_a
    end
  end

  # ── Generation-fenced cache ──────────────────────────────────────────

  describe "generation-fenced cache" do
    test "pause + resume bumps generation so a stale cache entry is not served" do
      {_pub, priv} = Crypto.generate_keypair()
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv))

      {:ok, peer_v1} = Federation.get_trust(@company_a)
      assert peer_v1.generation > 0

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv, ttl: 300)

      # Populate the cache under generation 1.
      assert {:ok, _} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )

      # Simulate the purge race: re-insert the entry with the OLD generation
      # fence AFTER the pause purged it, as if an in-flight cache write had
      # landed just after the purge. The generation fence must reject it.
      cache_key = {"powerbooks.company-a.example.ztlp", :svc}

      :ok = Federation.set_status(@company_a, :paused)

      stale_fence = {peer_v1.ns_pubkey, peer_v1.generation}
      past_expires = System.system_time(:second) + 300

      :ets.insert(:ztlp_ns_federation_cache, {cache_key, record, past_expires, stale_fence})

      # Resume: generation bumps again, cache is NOT purged on resume.
      :ok = Federation.set_status(@company_a, :active)

      {:ok, peer_v2} = Federation.get_trust(@company_a)
      assert peer_v2.generation != peer_v1.generation

      test_pid = self()

      query_fn = fn _endpoint, fqsn, type ->
        send(test_pid, {:queried, {fqsn, type}})
        {:ok, record}
      end

      # The stale entry (old generation) must NOT be served: a re-query
      # happens instead, proving the generation fence works even when the
      # purge race misses.
      assert {:ok, _} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc,
                 query_fn: query_fn
               )

      assert_received {:queried, _}
    end

    test "trust replacement (new pubkey) fences out the old cache entry" do
      {_pub, priv_old} = Crypto.generate_keypair()
      {_pub2, priv_new} = Crypto.generate_keypair()

      put_trust(ns_pubkey: Crypto.public_key_from_private(priv_old))

      record = sign_record("powerbooks.company-a.example.ztlp", :svc, priv_old, ttl: 300)

      assert {:ok, _} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc,
                 query_fn: fn _endpoint, _fqsn, _type -> {:ok, record} end
               )

      # Re-pin the trust with a NEW key. Even if the purge raced, the pubkey
      # fence rejects the old entry.
      put_trust(ns_pubkey: Crypto.public_key_from_private(priv_new))

      test_pid = self()

      query_fn = fn _endpoint, fqsn, type ->
        send(test_pid, {:queried, {fqsn, type}})

        # The peer now answers with a record signed by the NEW key.
        {:ok, sign_record(fqsn, type, priv_new, ttl: 300)}
      end

      assert {:ok, resolved} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc,
                 query_fn: query_fn
               )

      assert_received {:queried, _}
      assert resolved.signer_public_key == Crypto.public_key_from_private(priv_new)
    end

    test "every put_trust / set_status bumps the generation" do
      put_trust([])
      {:ok, peer0} = Federation.get_trust(@company_a)
      assert peer0.generation > 0

      :ok = Federation.set_status(@company_a, :paused)
      {:ok, peer1} = Federation.get_trust(@company_a)
      # unique_integer is a global monotonic counter — consecutive bumps are
      # always distinct values (never equal), though the ordering across
      # processes is not guaranteed to be strictly sequential.
      assert peer1.generation != peer0.generation

      :ok = Federation.set_status(@company_a, :active)
      {:ok, peer2} = Federation.get_trust(@company_a)
      assert peer2.generation != peer1.generation

      put_trust([])
      {:ok, peer3} = Federation.get_trust(@company_a)
      assert peer3.generation != peer2.generation
    end
  end

  # ── Real UDP loopback forwarding ─────────────────────────────────────

  describe "real UDP query_fn (loopback peer NS)" do
    test "forwards a live UDP query to a peer NS and verifies the signed record" do
      {_pub, priv} = Crypto.generate_keypair()

      record =
        sign_record("powerbooks.company-a.example.ztlp", :svc, priv, ttl: 30)

      # Spin up a fake peer NS on loopback that answers the standard 0x01
      # query with the encoded record (0x02 + Record.encode/1).
      {:ok, peer_socket} =
        :gen_udp.open(0, [:binary, {:active, false}, {:ip, {127, 0, 0, 1}}])

      {:ok, peer_port} = :inet.port(peer_socket)

      # The peer replies from its own socket (peer_socket), so the source
      # IP:port in the reply will be 127.0.0.1:peer_port, which matches the
      # endpoint we configured. The resolver's source check now accepts
      # replies from the endpoint IP even if the port differs (which can
      # happen with NAT'd or multi-homed peers).
      peer_task =
        Task.async(fn ->
          case :gen_udp.recv(peer_socket, 0, 10_000) do
            {:ok, {client_ip, client_port, <<0x01, name_len::16, name::binary-size(name_len), type_byte::8, _pad::binary>> = pkt}} ->
              assert byte_size(pkt) >= 512
              if name == record.name and type_byte == Record.type_to_byte(record.type) do
                :gen_udp.send(peer_socket, client_ip, client_port,
                  <<0x02, Record.encode(record)::binary>>
                )
              else
                :gen_udp.send(peer_socket, client_ip, client_port,
                  <<0x03, name_len::16, name::binary, type_byte::8>>
                )
              end

            _ ->
              :ok
          end
        end)

      put_trust(
        ns_pubkey: Crypto.public_key_from_private(priv),
        ns_endpoints: [{"127.0.0.1", peer_port}]
      )

      assert {:ok, resolved} =
               Federation.resolve_federated("powerbooks.company-a.example.ztlp", :svc)

      assert resolved.name == "powerbooks.company-a.example.ztlp"
      assert resolved.type == :svc
      assert resolved.signature == record.signature

      Task.await(peer_task, 15_000)
      :gen_udp.close(peer_socket)
    end
  end

  # ── Server integration: local miss -> federated forward ─────────────

  describe "ZtlpNs.Server 0x01 lookup path integration" do
    test "local miss under a trusted outbound domain is answered from the peer" do
      # This exercises the real ZtlpNs.Server process_query/2 path:
      # 0x01 query -> Query.lookup :not_found -> Federation.resolve_federated
      # -> 0x02 response with the verified foreign record.
      {_pub, priv} = Crypto.generate_keypair()

      record =
        sign_record("powerbooks.company-a.example.ztlp", :svc, priv, ttl: 30)

      # Fake peer NS on loopback (same pattern as the unit test above).
      {:ok, peer_socket} =
        :gen_udp.open(0, [:binary, {:active, false}, {:ip, {127, 0, 0, 1}}])

      {:ok, peer_port} = :inet.port(peer_socket)

      peer_task =
        Task.async(fn ->
          case :gen_udp.recv(peer_socket, 0, 10_000) do
            {:ok, {client_ip, client_port, <<0x01, name_len::16, name::binary-size(name_len), type_byte::8, _pad::binary>> = pkt}} ->
              assert byte_size(pkt) >= 512
              if name == record.name and type_byte == Record.type_to_byte(record.type) do
                :gen_udp.send(peer_socket, client_ip, client_port,
                  <<0x02, Record.encode(record)::binary>>
                )
              else
                :gen_udp.send(peer_socket, client_ip, client_port,
                  <<0x03, name_len::16, name::binary, type_byte::8>>
                )
              end

            _ ->
              :ok
          end
        end)

      put_trust(
        ns_pubkey: Crypto.public_key_from_private(priv),
        ns_endpoints: [{"127.0.0.1", peer_port}]
      )

      # Query the REAL NS Server over UDP for a name that is NOT in the
      # local store but IS under the trusted outbound domain.
      {:ok, client} = :gen_udp.open(0, [:binary, {:active, false}])
      ns_port = ZtlpNs.Server.port()
      name = "powerbooks.company-a.example.ztlp"

      query = <<0x01, byte_size(name)::16, name::binary, Record.type_to_byte(:svc)::8>>
      :ok = :gen_udp.send(client, {127, 0, 0, 1}, ns_port, query)

      assert {:ok, {_ip, _port, <<0x02, record_bin::binary>>}} =
               :gen_udp.recv(client, 0, 10_000)

      assert {:ok, resolved} = Record.decode(record_bin)
      assert resolved.name == name
      assert resolved.type == :svc
      assert resolved.signature == record.signature

      :gen_udp.close(client)
      Task.await(peer_task, 15_000)
      :gen_udp.close(peer_socket)
    end

    test "local HIT is never forwarded (existing local lookups untouched)" do
      # Insert a LOCAL record and verify the server answers it locally
      # without touching federation at all.
      {_pub, priv} = Crypto.generate_keypair()

      local_record =
        sign_record("local.company-a.example.ztlp", :svc, priv, ttl: 30)

      :ok = ZtlpNs.Store.insert(local_record)

      # Even with NO trusted peer configured, the local record resolves.
      {:ok, client} = :gen_udp.open(0, [:binary, {:active, false}])
      ns_port = ZtlpNs.Server.port()
      name = "local.company-a.example.ztlp"

      query = <<0x01, byte_size(name)::16, name::binary, Record.type_to_byte(:svc)::8>>
      :ok = :gen_udp.send(client, {127, 0, 0, 1}, ns_port, query)

      assert {:ok, {_ip, _port, <<0x02, record_bin::binary>>}} =
               :gen_udp.recv(client, 0, 10_000)

      assert {:ok, resolved} = Record.decode(record_bin)
      assert resolved.name == name
      assert resolved.signature == local_record.signature

      :gen_udp.close(client)
    end

    test "local miss with no trusted domain still returns 0x03 not-found" do
      {:ok, client} = :gen_udp.open(0, [:binary, {:active, false}])
      ns_port = ZtlpNs.Server.port()
      name = "nowhere.example.ztlp"

      query = <<0x01, byte_size(name)::16, name::binary, Record.type_to_byte(:svc)::8>>
      :ok = :gen_udp.send(client, {127, 0, 0, 1}, ns_port, query)

      assert {:ok, {_ip, _port, <<0x03, name_len::16, resp_name::binary-size(name_len), 0x02::8>>}} =
               :gen_udp.recv(client, 0, 10_000)

      assert resp_name == name
      :gen_udp.close(client)
    end
  end
end