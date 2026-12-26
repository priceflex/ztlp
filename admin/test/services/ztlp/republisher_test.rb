# frozen_string_literal: true

require "test_helper"

# Slice 5b-ii: Ztlp::Republisher — the 6-hourly re-publish (spec Slice 5).
# Publishes the zone's NS records in a fixed order — authority KEY first,
# then active users, groups, enrolled devices — spaced ~1.1 s between writes
# (NS rate-limit headroom). Every write flows through Ztlp::Publisher (the
# injectable `publisher:` seam; the real one writes `ns.publish` audit rows,
# never the record data). The `sleep:` seam keeps the suite from really
# sleeping 1.1 s per write.
#
# NOTE: mocha BLOCK stubs do not run in this harness (mocha 3.1.0 block form
# returns nil / block body not invoked — probed 2026-10-22); expectations
# (.times/.ordered) and .returns chains DO work, so this test drives the
# service through a hand-written FakePublisher (plain objects, no mocha) and
# a recorder lambda for sleep.
class RepublisherTest < ActiveSupport::TestCase
  class FakePublisher
    attr_reader :calls

    def initialize
      @calls = []
      @fails = {}
    end

    def fail_with!(key, err)
      @fails[key] = err
    end

    def publish_user!(user, ns_client: nil, admin: nil, **kw)
      maybe_raise(:user, user.ns_name)
      @calls << [ user.ns_name, "user" ]
      :ok
    end

    def publish_group!(group, ns_client: nil, admin: nil, **kw)
      maybe_raise(:group, group.ns_name)
      @calls << [ group.ns_name, "group" ]
      :ok
    end

    def publish_device!(device, ns_client: nil, admin: nil, **kw)
      maybe_raise(:device, device.ns_name)
      @calls << [ device.ns_name, "device" ]
      :ok
    end

    def publish_gateway_key!(gateway, ns_client: nil, admin: nil, **kw)
      maybe_raise(:gateway_key, gateway.ns_name)
      @calls << [ gateway.ns_name, "gateway_key" ]
      :ok
    end

    def authority!(zone, ns_client: nil, admin: nil, **kw)
      maybe_raise(:key, zone.name)
      @calls << [ zone.name, "key" ]
      :ok
    end

    def maybe_raise(key, name)
      raise @fails[key] if @fails[key]
    end
  end

  def setup
    seed, pub = Ztlp::Ed25519.generate
    @zone = Zone.create!(name: "test.ztlp", ns_addr: "127.0.0.1:23096", authority_seed_ct: seed)
    @active = @zone.users.create!(username: "alice", ns_name: "alice.users.test.ztlp",
                                  role: "user", status: "active", signing_pubkey_hex: "00" * 32)
    @invited = @zone.users.create!(username: "bob", ns_name: "bob.users.test.ztlp",
                                   role: "user", status: "invited", signing_pubkey_hex: "11" * 32)
    @group = @zone.groups.create!(name: "staff", ns_name: "staff.groups.test.ztlp")
    @device = @zone.devices.create!(name: "alice-mbp", ns_name: "alice-mbp.test.ztlp",
                                    node_id_hex: "ab" * 16, noise_pubkey_hex: "cd" * 32,
                                    assurance: 2, key_source: "file", status: "enrolled",
                                    user: @active)
    @pending = @zone.devices.create!(name: "bob-laptop", ns_name: "bob-laptop.test.ztlp",
                                     node_id_hex: "bb" * 16, noise_pubkey_hex: "cc" * 32,
                                     assurance: 1, key_source: "file", status: "pending")
    @admin = Admin.create!(username: "steve", display_name: "Steve", pubkey_hex: pub,
                           role: "super_admin")
  end

  def test_publishes_key_then_active_users_then_groups_then_enrolled_devices_in_order
    publisher = FakePublisher.new
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher,
                          sleep: ->(_s) { nil })

    assert_equal [
      [ "test.ztlp", "key" ],
      [ "alice.users.test.ztlp", "user" ],
      [ "staff.groups.test.ztlp", "group" ],
      [ "alice-mbp.test.ztlp", "device" ]
    ], publisher.calls
  end

  def test_excludes_invited_users_and_pending_devices
    publisher = FakePublisher.new
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher,
                          sleep: ->(_s) { nil })

    refute_includes publisher.calls.map(&:first), "bob.users.test.ztlp"
    refute_includes publisher.calls.map(&:first), "bob-laptop.test.ztlp"
  end

  def test_spaces_every_record_write_1_1_seconds_apart
    @zone.users.create!(username: "carol", ns_name: "carol.users.test.ztlp",
                        role: "user", status: "active", signing_pubkey_hex: "22" * 32)
    publisher = FakePublisher.new
    events = []
    publisher.define_singleton_method(:publish_user!) do |user, **_kw|
      events << [ :write, user.ns_name ]
      @calls << [ user.ns_name, "user" ]
      :ok
    end
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher,
                          sleep: ->(s) { events << [ :sleep, s ] })

    # 5 records (key, alice, carol, staff, device) → 4 sleeps, one between EVERY pair of
    # writes, including between the two users.
    assert_equal 5, publisher.calls.size
    assert_equal [ 1.1 ] * 4, events.select { |e| e[0] == :sleep }.map(&:last)
    i_alice = events.index([ :write, "alice.users.test.ztlp" ])
    assert_equal [ :sleep, 1.1 ], events[i_alice + 1], "a sleep must follow alice before carol"
  end

  def test_no_sleeps_when_fewer_than_two_writes
    @group.destroy
    @device.destroy
    @active.update!(status: "invited") # only the KEY write remains
    publisher = FakePublisher.new
    sleeps = []
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher,
                          sleep: ->(s) { sleeps << s })

    assert_equal [ [ "test.ztlp", "key" ] ], publisher.calls
    assert_equal [], sleeps
  end

  def test_real_publisher_proxy_routes_through_ztlp_publisher
    # The default publisher (NsClientPublisherProxy) must delegate to
    # Ztlp::Publisher's class methods so the real `ns.publish` audit rows
    # are written. We prove the routing by stubbing Ztlp::Publisher's four
    # class methods (mocha EXPECTATIONS — block stubs don't work here) and
    # asserting the proxy calls each one with the right args.
    # The proxy passes its own `ns_client:` default (Ztlp::NsClient) through
    # to the real publisher — the expectation must match that kwarg.
    Ztlp::Publisher.expects(:publish_user!).with(@active, ns_client: Ztlp::NsClient, admin: @admin).returns(:ok)
    Ztlp::Publisher.expects(:publish_group!).with(@group, ns_client: Ztlp::NsClient, admin: @admin).returns(:ok)
    Ztlp::Publisher.expects(:publish_device!).with(@device, ns_client: Ztlp::NsClient, admin: @admin).returns(:ok)
    Ztlp::Publisher.expects(:publish_authority!).with(@zone, ns_client: Ztlp::NsClient, admin: @admin).returns(:ok)

    Ztlp::Republisher.run(@zone, admin: @admin)
  end

  def test_one_failed_write_does_not_stop_the_rest_and_is_reported
    publisher = FakePublisher.new
    publisher.fail_with!(:user, Ztlp::NsClient::NsError.new(0x09, "rate_limited"))

    result = Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher, sleep: ->(_s) { nil })

    assert_equal [ [ "test.ztlp", "key" ], [ "staff.groups.test.ztlp", "group" ],
                   [ "alice-mbp.test.ztlp", "device" ] ], publisher.calls
    assert_equal({ ok: 3, failed: [ "alice.users.test.ztlp" ] }, result)
  end

  def test_skips_entirely_when_no_authority_is_imported
    @zone.update!(authority_seed_ct: nil)
    publisher = FakePublisher.new
    assert_equal :no_authority, Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher, sleep: ->(_s) { nil })
    assert_equal [], publisher.calls
  end

  # ── GW-KEY-1 fix: reserved gateway KEY renewal ───────────────────
  # A wire-register KEY carries the NS default TTL (24 h for KEY) and an offline
  # gateway never re-publishes its own; without renewal the reserved name lapses.

  def test_renews_the_gateway_key_of_a_reserved_offline_gateway
    @zone.gateways.create!(name: "edge", kind: "rust_listen", status: "planned",
                           reservation_key_hex: "ab" * 32) # never online: the offline case
    Ztlp::ServiceRegistrar.stubs(:key_records).with(@zone).returns(
      { "edge.test.ztlp" => { data: { "public_key" => "ab" * 32 } } }
    )
    publisher = FakePublisher.new
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher, sleep: ->(_s) { nil })

    assert_includes publisher.calls, [ "edge.test.ztlp", "gateway_key" ]
  end

  def test_renews_reserved_gateway_keys_without_touching_unreserved_gateways
    @zone.gateways.create!(name: "edge", kind: "rust_listen", status: "planned",
                           reservation_key_hex: "ab" * 32)
    @zone.gateways.create!(name: "fresh", kind: "rust_listen", status: "planned") # no reservation yet
    Ztlp::ServiceRegistrar.stubs(:key_records).with(@zone).returns({})
    publisher = FakePublisher.new
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher, sleep: ->(_s) { nil })

    keys = publisher.calls.select { |(_n, t)| t == "gateway_key" }.map(&:first)
    assert_equal [ "edge.test.ztlp" ], keys
  end

  def test_gateway_key_renewal_counts_in_count_writes
    @zone.gateways.create!(name: "edge", kind: "rust_listen", status: "planned",
                           reservation_key_hex: "ab" * 32)
    assert_equal 5, Ztlp::Republisher.count_writes(@zone) # authority + alice + staff + device + edge
  end

  def test_real_publisher_proxy_routes_gateway_key_through_ztlp_publisher
    @zone.gateways.create!(name: "edge", kind: "rust_listen", status: "planned",
                           reservation_key_hex: "ab" * 32)
    gw = @zone.gateways.find_by!(name: "edge")
    Ztlp::ServiceRegistrar.stubs(:key_records).with(@zone).returns({})
    Ztlp::Publisher.expects(:publish_gateway_key!).with(gw, ns_client: Ztlp::NsClient, admin: @admin).returns(:ok)
    Ztlp::Republisher.run(@zone, admin: @admin)
  end

  def test_skips_gateway_key_renewal_when_live_key_lookup_is_not_configured
    @zone.gateways.create!(name: "edge", kind: "rust_listen", status: "planned",
                           reservation_key_hex: "ab" * 32)
    Ztlp::ServiceRegistrar.stubs(:key_records).with(@zone).returns(:not_configured)
    publisher = FakePublisher.new
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher, sleep: ->(_s) { nil })

    refute_includes publisher.calls, [ "edge.test.ztlp", "gateway_key" ]
  end

  def test_skips_gateway_key_renewal_when_live_ns_holds_a_different_key
    @zone.gateways.create!(name: "edge", kind: "rust_listen", status: "planned",
                           reservation_key_hex: "ab" * 32)
    Ztlp::ServiceRegistrar.stubs(:key_records).with(@zone).returns(
      { "edge.test.ztlp" => { data: { "public_key" => "cd" * 32 } } }
    )
    publisher = FakePublisher.new
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher, sleep: ->(_s) { nil })

    refute_includes publisher.calls, [ "edge.test.ztlp", "gateway_key" ]
  end

  def test_skips_gateway_key_renewal_when_live_key_list_fails
    @zone.gateways.create!(name: "edge", kind: "rust_listen", status: "planned",
                           reservation_key_hex: "ab" * 32)
    Ztlp::ServiceRegistrar.stubs(:key_records).with(@zone).raises(Timeout::Error)
    publisher = FakePublisher.new
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher, sleep: ->(_s) { nil })

    refute_includes publisher.calls, [ "edge.test.ztlp", "gateway_key" ]
  end

  # SEC-125: a DISABLED device is included in the 6-hourly repair set until
  # its restrictive (owner-less) payload is acknowledged — disabling commits
  # the local status before the NS write, so a failed removal must not drop
  # the row from every retry path while its old access-bearing record is
  # still live on the NS. A revoked device is excluded: its removal is a
  # permanent REVOKE record, never a republish.
  def test_republishes_disabled_devices_but_never_revoked_ones
    suspended = @zone.devices.create!(name: "alice-off", ns_name: "alice-off.test.ztlp",
                                      node_id_hex: "dd" * 16, noise_pubkey_hex: "ee" * 32,
                                      assurance: 2, key_source: "file", status: "disabled",
                                      user: @active)
    revoked = @zone.devices.create!(name: "alice-gone", ns_name: "alice-gone.test.ztlp",
                                    node_id_hex: "ff" * 16, noise_pubkey_hex: "00" * 32,
                                    assurance: 2, key_source: "file", status: "revoked",
                                    user: @active)
    publisher = FakePublisher.new
    Ztlp::Republisher.run(@zone, admin: @admin, publisher: publisher, sleep: ->(_s) { nil })

    device_calls = publisher.calls.select { |(_n, t)| t == "device" }.map(&:first)
    assert_includes device_calls, suspended.ns_name,
                    "a disabled device must stay in the repair set until its removal is acknowledged"
    refute_includes device_calls, revoked.ns_name,
                    "a revoked device is never republished (its removal is a permanent REVOKE)"
    # The republishable set and the write count agree.
    assert_equal [ suspended, @device ].map(&:ns_name).sort,
                 Ztlp::Republisher.republishable_devices(@zone).map(&:ns_name).sort
    # 5 writes: authority + alice + staff + alice-mbp + alice-off.
    assert_equal 5, Ztlp::Republisher.count_writes(@zone)
  end
end
