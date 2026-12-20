# frozen_string_literal: true

require "test_helper"

# B-1: GatewayStatusJob must batch its NS admin-API lookups per zone. One zone with N
# gateways costs TWO list calls (one SVC + one KEY) instead of 2*N: with the old per-gateway
# lookups, 13 gateways fired 26 requests at the NS metrics accept loop, whose per-IP burst cap
# (20 / 10s) rejected gateways 11-13 — they were never status-checked (v0.39.3 regression).
#
# mocha 3.1 block stubs do not run in this harness (see reconciler_test.rb), so the NS client
# is the injectable `ns_client:` seam driven by the FakeNsClient below.
class GatewayStatusBatchTest < ActiveSupport::TestCase
  # Swap the job's NS client seam per test and always restore the real client afterwards.
  def with_ns_client(client)
    previous = GatewayStatusJob.ns_client
    GatewayStatusJob.ns_client = client
    yield
  ensure
    GatewayStatusJob.ns_client = previous
  end

  # Counts every admin-API list call so the tests can assert O(zones), not O(gateways).
  class FakeNsClient
    attr_reader :calls

    def initialize(svc: [], key: [])
      @svc = svc
      @key = key
      @calls = []
    end

    def list(_port, _secret, type: nil, zone: nil, **_kw)
      @calls << { type: type, zone: zone }
      case type
      when "svc" then @svc
      when "key" then @key
      else raise ArgumentError, "unexpected list type: #{type.inspect}"
      end
    end
  end

  def setup
    @zone = Zone.primary
    @zone.update!(ns_addr: "203.0.113.10:23096", ns_admin_api_secret_ct: "01" * 32)
  end

  def svc_record(gateway, node_id: "aa" * 16)
    { name: gateway.ns_name, type: "svc", data: { "node_id" => node_id } }
  end

  def key_record(gateway, public_key: "bb" * 32)
    { name: gateway.ns_name, type: "key", data: { "public_key" => public_key } }
  end

  test "15 gateways in one zone trigger exactly one svc list and one key list" do
    gateways = Array.new(15) do |i|
      @zone.gateways.create!(name: format("gw%02d", i + 1), kind: "rust_listen", status: "planned")
    end
    client = FakeNsClient.new(svc: gateways.map { |gw| svc_record(gw) },
                              key: gateways.map { |gw| key_record(gw) })

    results = Ztlp::GatewayStatus.refresh_zone!(@zone, ns_client: client)

    assert_equal 2, client.calls.size, "expected exactly 2 NS list calls, got #{client.calls.size}"
    assert_equal %w[svc key], client.calls.map { |c| c[:type] }
    assert_equal [ @zone.name, @zone.name ], client.calls.map { |c| c[:zone] }

    assert_equal gateways.map(&:ns_name).sort, results.keys.sort
    assert_equal Array.new(15, :online), results.values
    gateways.each do |gw|
      gw.reload
      assert_equal "online", gw.status
      assert_equal "aa" * 16, gw.node_id_hex
      assert_equal "bb" * 32, gw.reservation_key_hex
      assert_not_nil gw.last_svc_seen_at
      assert_not_nil gw.reservation_checked_at
    end
  end

  test "gateways 11 through 15 are updated too, not dropped by a burst cap" do
    # The regression shape: only the first 10 of 15 gateways used to get checked.
    gateways = Array.new(15) do |i|
      @zone.gateways.create!(name: format("gw%02d", i + 1), kind: "rust_listen", status: "planned")
    end
    client = FakeNsClient.new(svc: gateways.map { |gw| svc_record(gw) },
                              key: gateways.map { |gw| key_record(gw) })

    Ztlp::GatewayStatus.refresh_zone!(@zone, ns_client: client)

    (10..14).each do |i|
      gw = gateways[i].reload
      assert_equal "online", gw.status, "gateway #{i + 1} was never status-checked"
      assert_equal "bb" * 32, gw.reservation_key_hex
    end
  end

  test "the job uses the batched path for every zone" do
    other = Zone.create!(name: "batch-other.example.ztlp", ns_addr: "203.0.113.11:23096",
                         ns_admin_api_secret_ct: "02" * 32)
    a = @zone.gateways.create!(name: "alpha", kind: "rust_listen", status: "planned")
    b = other.gateways.create!(name: "beta", kind: "rust_listen", status: "planned")

    client = FakeNsClient.new(svc: [ svc_record(a), svc_record(b) ],
                              key: [ key_record(a), key_record(b) ])
    with_ns_client(client) do
      results = GatewayStatusJob.perform_now

      assert_equal 4, client.calls.size, "2 zones x (1 svc + 1 key) = 4 list calls"
      assert_equal [ @zone.name, @zone.name, other.name, other.name ], client.calls.map { |c| c[:zone] }
      assert_equal "online", a.reload.status
      assert_equal "online", b.reload.status
    end
  end

  test "a zone whose list fails marks only its gateways :error and the job still fails visibly" do
    good = @zone
    bad = Zone.create!(name: "batch-bad.example.ztlp", ns_addr: "203.0.113.12:23096",
                       ns_admin_api_secret_ct: "03" * 32)
    good_gws = Array.new(3) { |i| good.gateways.create!(name: "good#{i}", kind: "rust_listen", status: "planned") }
    bad_gws = Array.new(2) { |i| bad.gateways.create!(name: "bad#{i}", kind: "rust_listen", status: "planned") }

    # A fake that raises for the bad zone, returns records for the good zone.
    helper = self
    failing_client = Object.new
    failing_client.define_singleton_method(:list) do |_port, _secret, type:, zone:, **|
      raise Ztlp::NsClient::NsError.new(0x0C, "timeout") if zone == bad.name

      case type
      when "svc" then good_gws.map { |gw| helper.svc_record(gw, node_id: "cc" * 16) }
      when "key" then good_gws.map { |gw| helper.key_record(gw, public_key: "dd" * 32) }
      end
    end

    with_ns_client(failing_client) do
      error = assert_raises(Ztlp::NsClient::NsError) { GatewayStatusJob.perform_now }
      assert_equal "timeout", error.reason

      assert_equal Array.new(3, "online"), good_gws.map { |gw| gw.reload.status }
      assert_equal Array.new(2, "planned"), bad_gws.map { |gw| gw.reload.status },
                   "a failed zone list must not touch the zone's gateways"
    end
  end

  test "a zone without an admin secret is never listed and its gateways are :not_configured" do
    # Zone.primary's own secret was set above; clear it so the zone (and any zone inheriting
    # the home secret) has none.
    Zone.update_all(ns_admin_api_secret_ct: nil)
    bare = Zone.create!(name: "batch-bare.example.ztlp", ns_addr: "203.0.113.13:23096")
    gw = bare.gateways.create!(name: "bare", kind: "rust_listen", status: "planned")
    client = FakeNsClient.new

    with_ns_client(client) do
      results = GatewayStatusJob.perform_now

      assert_empty client.calls, "a zone without an NS admin secret must not be listed"
      assert_equal :not_configured, results[gw.ns_name]
      assert_equal "planned", gw.reload.status
    end
  end

  test "SocketError on the batched KEY list marks that zone :error, later zones still run, and the job re-raises" do
    # CodeRabbit PR #166: the batched KEY list runs OUTSIDE record_reservation!'s
    # rescue, which includes SocketError (GatewayStatus::NS_ERRORS). A DNS failure on
    # the KEY request must not stop later zones. Zone.primary is always the FIRST
    # zone (lowest id), so the healthy zone BEFORE the failing one is @zone itself;
    # the healthy zone AFTER it proves the job kept going past the failure.
    before = @zone # Zone.primary: lowest id, processed first
    failing = Zone.create!(name: "batch-dns-fail.example.ztlp", ns_addr: "203.0.113.15:23096",
                           ns_admin_api_secret_ct: "05" * 32)
    after = Zone.create!(name: "batch-dns-after.example.ztlp", ns_addr: "203.0.113.16:23096",
                         ns_admin_api_secret_ct: "06" * 32)

    before_gws = Array.new(2) { |i| before.gateways.create!(name: "before#{i}", kind: "rust_listen", status: "planned") }
    failing_gws = Array.new(2) { |i| failing.gateways.create!(name: "failing#{i}", kind: "rust_listen", status: "planned") }
    after_gws = Array.new(2) { |i| after.gateways.create!(name: "after#{i}", kind: "rust_listen", status: "planned") }

    helper = self
    dns_client = Object.new
    dns_client.define_singleton_method(:list) do |_port, _secret, type:, zone:, **|
      raise SocketError, "getaddrinfo: nodename nor servname provided" if zone == failing.name && type == "key"

      case type
      when "svc" then [ before, after ].flat_map { |z| z.gateways.where(kind: "rust_listen").map { |gw| helper.svc_record(gw, node_id: "ee" * 16) } }
      when "key" then [ before, after ].flat_map { |z| z.gateways.where(kind: "rust_listen").map { |gw| helper.key_record(gw, public_key: "ff" * 32) } }
      end
    end

    with_ns_client(dns_client) do
      error = assert_raises(SocketError) { GatewayStatusJob.perform_now }
      assert_match(/getaddrinfo/, error.message)

      # The zone whose KEY list failed is :error and its gateways untouched...
      assert_equal Array.new(2, "planned"), failing_gws.map { |gw| gw.reload.status },
                   "a SocketError on the KEY list must not touch the failed zone's gateways"
      # ...the zone BEFORE it was checked normally...
      assert_equal Array.new(2, "online"), before_gws.map { |gw| gw.reload.status }
      # ...and the zone AFTER it still ran (the actual containment regression).
      assert_equal Array.new(2, "online"), after_gws.map { |gw| gw.reload.status },
                   "zones after the SocketError zone must still be checked"
    end
  end

  test "single-gateway check! still looks records up per call when no pre-fetched records are given" do
    gw = @zone.gateways.create!(name: "solo", kind: "rust_listen", status: "planned")
    client = FakeNsClient.new(svc: [ svc_record(gw) ], key: [ key_record(gw) ])

    assert_equal :online, Ztlp::GatewayStatus.check!(gw, ns_client: client)

    assert_equal [ { type: "svc", zone: @zone.name }, { type: "key", zone: @zone.name } ], client.calls
    assert_equal "online", gw.reload.status
    assert_equal "bb" * 32, gw.reservation_key_hex
  end
end
