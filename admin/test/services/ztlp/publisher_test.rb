# frozen_string_literal: true

require "test_helper"

# Slice 4c-i: Ztlp::Publisher. The single seam between panel rows and the NS:
# calls NsClient with the zone's authority seed, sets ns_published_at, audits
# `ns.publish` with {name, type, result} — NEVER the record data (spec §6.2,
# audit rule: "never data"). NsClient is mocked (mocha); the real wire format
# is covered by ns_client_test.rb and the 4c-ii roundtrip.
class PublisherTest < ActiveSupport::TestCase
  class FakeAdmin
    def id = 99
    def to_param = "99"
  end

  class FakeNs
    attr_reader :calls

    def initialize(throw: nil, revoked: [])
      @throw = throw
      @calls = []
      @revoked = revoked
    end

    # The registered seam method: Publisher calls this with the exact
    # NsClient.register keyword contract. SEC-26: `receipt` is the
    # authenticated read-back callable; a nil receipt means the ack alone
    # decides, a false result raises UnconfirmedReceipt (as the real client).
    def register(ns_addr, timeout, name:, type:, data:, seed:, receipt: nil, **)
      @calls << { ns_addr: ns_addr, timeout: timeout, name: name, type: type,
                  data: data, seed: seed }
      raise @throw if @throw
      raise Ztlp::NsClient::UnconfirmedReceipt, "read-back did not confirm" unless receipt.nil? || receipt.call(nil)
      :ok
    end

    # The SEC-26 receipt path: Publisher.revoke! queries the revoked ids over
    # query_verified; :revoked means the NS committed the revocation.
    def query_verified(_addr, _timeout, name:, type:, trusted_keys:, **)
      @revoked.include?(name) ? :revoked : :not_found
    end
  end

  def setup
    # authority_seed_ct holds the 64-hex Ed25519 seed exactly as identity.json's
    # signing_key_seed (the form NsClient.register(seed:) and Ed25519.sign take).
    @seed_hex, @authority_pub = Ztlp::Ed25519.generate
    @zone = Zone.create!(name: "test.ztlp", ns_addr: "127.0.0.1:23096", authority_seed_ct: @seed_hex)
    @user = @zone.users.create!(username: "alice", ns_name: "alice.users.test.ztlp",
                                role: "user", status: "active",
                                signing_pubkey_hex: "00" * 32)
    @group = @zone.groups.create!(name: "eng", ns_name: "eng.groups.test.ztlp")
    @device = @zone.devices.create!(name: "alice-mbp", ns_name: "alice-mbp.test.ztlp",
                                    node_id_hex: "ab" * 16, noise_pubkey_hex: "cd" * 32,
                                    assurance: 2, key_source: "file", status: "enrolled",
                                    user: @user)
    @fake = FakeNs.new
  end

  def audit_for(entity)
    AuditLog.where(action: "ns.publish",
                   target_type: entity.class.name, target_id: entity.id).order(:id)
  end

  # The Publisher takes the NS client as a seam so these tests stay hermetic
  # (mocha stubs cannot capture args into a per-test object).
  def publish_user(user, fake = @fake, **opts)
    Ztlp::Publisher.publish_user!(user, ns_client: fake, **opts)
  end

  def publish_group(group, fake = @fake, **opts)
    Ztlp::Publisher.publish_group!(group, ns_client: fake, **opts)
  end

  def publish_device(device, fake = @fake, **opts)
    Ztlp::Publisher.publish_device!(device, ns_client: fake, **opts)
  end

  def revoke(zone, fake = @fake, **opts)
    Ztlp::Publisher.revoke!(zone, ns_client: fake, **opts)
  end

  test "publish_user! registers USER under ns_name with the zone authority seed, stamps, audits ok" do
    result = publish_user(@user)

    assert_equal :ok, result
    call = @fake.calls.pop
    assert_equal @zone.ns_addr, call[:ns_addr]
    assert_equal "alice.users.test.ztlp", call[:name]
    assert_equal "user", call[:type]
    assert_equal Ztlp::Records.user_data(@user), call[:data]
    assert_equal @seed_hex, call[:seed]
    assert_match(/\A\h{64}\z/, call[:seed])
    assert_not_nil @user.reload.ns_published_at
    row = audit_for(@user).last
    assert_equal "ok", row.status
    assert_equal({ "name" => "alice.users.test.ztlp", "type" => "user", "result" => "ok" }, row.details)
  end

  test "publish_group! registers the GROUP and records the user member list" do
    @group.users << @user

    publish_group(@group)

    call = @fake.calls.pop
    assert_equal "eng.groups.test.ztlp", call[:name]
    assert_equal "group", call[:type]
    assert_equal({ "members" => [ "alice.users.test.ztlp" ], "description" => "" }, call[:data])
    row = audit_for(@group).last
    assert_equal({ "name" => "eng.groups.test.ztlp", "type" => "group", "result" => "ok" }, row.details)
  end

  test "publish_device! registers the DEVICE with the wire assurance value" do
    publish_device(@device)

    call = @fake.calls.pop
    assert_equal "alice-mbp.test.ztlp", call[:name]
    assert_equal "device", call[:type]
    assert_equal "software", call[:data]["assurance"]
    assert_equal "alice.users.test.ztlp", call[:data]["owner"]
  end

  # SEC-124: inside the lock the device row is RELOADED, so a stale caller
  # instance (a snapshot taken before a disable, reassignment or re-enrollment
  # committed) can never push its cached status/owner to the NS. The payload
  # is rebuilt from the reloaded row.
  test "SEC-124: a stale caller instance cannot publish a cached status/owner over a committed change" do
    stale = Device.find(@device.id) # snapshot BEFORE the disable commits
    @device.update!(status: "disabled")

    publish_device(stale) # the stale instance still says "enrolled" with an owner

    call = @fake.calls.pop
    assert_equal "device", call[:type]
    assert_equal "", call[:data]["owner"],
                 "the payload is rebuilt from the reloaded (disabled) row: no owner"
  end

  test "SEC-124: the caller's own pending in-memory changes still win (assign_owner workflow)" do
    # assign_owner publishes an in-memory owner BEFORE saving it: the pending
    # change must survive the reload-merge, or the record would go out owner-less.
    new_owner = @zone.users.create!(username: "carol", ns_name: "carol.users.test.ztlp",
                                    role: "user", status: "active", signing_pubkey_hex: "11" * 32)
    device = @zone.devices.create!(name: "carol-pc", user: @user, status: "enrolled",
                                   node_id_hex: "ef" * 16, noise_pubkey_hex: "cd" * 32)
    device.user = new_owner # pending, unsaved change

    publish_device(device)

    call = @fake.calls.pop
    assert_equal new_owner.ns_name, call[:data]["owner"],
                 "the pending unsaved owner is merged over the reloaded row"
    assert_equal @user.ns_name, device.reload.user.ns_name, "the row itself is untouched"
  end

  # CodeRabbit #5: changes_to_save holds [old, new] PAIRS. The reload-merge in
  # Publisher.serialized must extract each pair's NEW value, or a dirty SCALAR
  # field would be assigned an array instead of its value.
  test "CodeRabbit #5: a dirty scalar field publishes its NEW value, not the [old, new] pair" do
    device = @zone.devices.create!(name: "dirty-pc", ns_name: "dirty-pc.test.ztlp",
                                   node_id_hex: "a1" * 16, noise_pubkey_hex: "b2" * 32,
                                   assurance: 1, key_source: "file", status: "enrolled",
                                   user: @user, platform: "macos")
    # Change a field that IS published: key_source is in the device_data hash.
    device.key_source = "usb" # pending, unsaved scalar change
    device.enrolled_at = 2.minutes.ago

    publish_device(device)

    call = @fake.calls.pop
    # The merge must have applied the scalar's new value to the published record.
    # An [old, new] pair would have assigned an Array to key_source and failed
    # type coercion or published garbage. Check the published payload.
    assert_equal "usb", call[:data]["key_source"],
                 "the dirty scalar's NEW value is published, not its [old, new] pair"
    assert_not_nil call, "the publication happened"
  end

  test "publish_* never puts record data into the audit details" do
    publish_user(@user)
    publish_group(@group)
    publish_device(@device)

    AuditLog.where(action: "ns.publish").find_each do |row|
      details = row.details
      refute_includes details.to_json, "00" * 32, "pubkey leaked into audit"
      refute_includes details.to_json, "ab" * 16, "node id leaked into audit"
      assert_equal Set["name", "type", "result"], details.keys.to_set
    end
  end

  test "publish_user! surfaces NS failure as NsError and audits failed without data" do
    boom = Ztlp::NsClient::NsError.new(0x05, "unauthorized")
    failing = FakeNs.new(throw: boom)

    assert_raises(Ztlp::NsClient::NsError) { publish_user(@user, failing) }

    assert_nil @user.reload.ns_published_at
    row = audit_for(@user).last
    assert_equal "failed", row.status
    assert_equal({ "name" => "alice.users.test.ztlp", "type" => "user", "result" => "0x05 unauthorized" },
                 row.details)
  end

  test "revoke! writes a REVOKE record for the ns name, never republishing the entity" do
    @zone.update_columns(ns_pubkey_hex: "77" * 32)
    fake = FakeNs.new(revoked: [ "alice-mbp.test.ztlp" ])
    result = revoke(@zone, fake, name: "alice-mbp.test.ztlp",
                    target: @device, reason: "stolen")

    assert_equal :ok, result
    call = fake.calls.pop
    assert_equal "revoke", call[:type]
    # REVOKE records live at "revoke.<name>" (ztlp-cli.rs:11293 admin revoke).
    assert_equal "revoke.alice-mbp.test.ztlp", call[:name]
    assert_match(/\A\h{64}\z/, call[:seed])
    assert_equal({ "revoked_ids" => [ "alice-mbp.test.ztlp" ], "reason" => "stolen",
                   "effective_at" => "now" }, call[:data])
    assert_nil @device.reload.ns_published_at
    row = audit_for(@device).last
    assert_equal "ok", row.status
    assert_equal "revoke", row.details["type"]
    refute_includes row.details.to_json, "ab" * 16, "node id leaked into audit"
  end

  test "revoke! with also: lists every id in ONE record named for the primary name" do
    @zone.update_columns(ns_pubkey_hex: "77" * 32)
    fake = FakeNs.new(revoked: [ "alice.users.test.ztlp", "alice-mbp.test.ztlp", "alice-pc.test.ztlp" ])
    assert_equal :ok, revoke(@zone, fake, name: "alice.users.test.ztlp",
                                          also: [ "alice-mbp.test.ztlp", "alice-pc.test.ztlp" ],
                                          reason: "user revoked")
    call = fake.calls.pop
    assert_equal "revoke.alice.users.test.ztlp", call[:name]
    assert_equal [ "alice.users.test.ztlp", "alice-mbp.test.ztlp", "alice-pc.test.ztlp" ], call[:data]["revoked_ids"]
    assert_empty fake.calls, "one REVOKE record, not one per id"
  end

  # SEC-26: the 0x06 ack byte is not authenticated to the registrant. A bare
  # ack (no authenticated read-back) must NOT complete the revocation: the
  # revocation stays retryable (PendingRevocation), never locally done.
  test "SEC-26: an unconfirmed ack does not complete the revocation; it stays pending and retryable" do
    assert_raises(Ztlp::NsClient::UnconfirmedReceipt) do
      revoke(@zone, FakeNs.new(revoked: []), name: "alice-mbp.test.ztlp", reason: "stolen")
    end
    row = Ztlp::PendingRevocation.find_by(zone_id: @zone.id, ns_name: "alice-mbp.test.ztlp")
    refute_nil row, "the revocation is recorded as pending"
    refute row.confirmed, "an unconfirmed ack is not a receipt"
    assert Ztlp::PendingRevocation.pending_for?(@zone, "alice-mbp.test.ztlp")
    audit = AuditLog.where(action: "ns.publish", target_type: "Zone", target_id: @zone.id).order(:id).last
    assert_equal "failed", audit.status
    assert_equal "unconfirmed_receipt", audit.details["result"]
  end

  test "SEC-26: an authenticated read-back confirms the revocation" do
    @zone.update_columns(ns_pubkey_hex: "77" * 32)
    fake = FakeNs.new(revoked: [ "alice-mbp.test.ztlp" ])
    assert_equal :ok, revoke(@zone, fake, name: "alice-mbp.test.ztlp", reason: "stolen")
    row = Ztlp::PendingRevocation.find_by(zone_id: @zone.id, ns_name: "alice-mbp.test.ztlp")
    refute_nil row
    assert row.confirmed, "the signed read-back proved the NS committed the revocation"
    refute Ztlp::PendingRevocation.pending_for?(@zone, "alice-mbp.test.ztlp")
  end

  test "SEC-26: a zone without a pinned NS key cannot confirm a revocation (fail closed)" do
    assert_raises(Ztlp::NsClient::UnconfirmedReceipt) do
      revoke(@zone, FakeNs.new(revoked: [ "alice-mbp.test.ztlp" ]), name: "alice-mbp.test.ztlp", reason: "stolen")
    end
    assert Ztlp::PendingRevocation.pending_for?(@zone, "alice-mbp.test.ztlp"),
           "without a pinned key the read-back authenticates nothing: stays retryable"
  end

  test "SEC-26: a revoked name that still answers with a record is not confirmed" do
    # The read-back returns a record (not :revoked): the NS did not commit.
    @zone.update_columns(ns_pubkey_hex: "77" * 32)
    fake = FakeNs.new(revoked: [])
    assert_raises(Ztlp::NsClient::UnconfirmedReceipt) do
      revoke(@zone, fake, name: "alice-mbp.test.ztlp", reason: "stolen")
    end
    assert Ztlp::PendingRevocation.pending_for?(@zone, "alice-mbp.test.ztlp"),
           "the revocation stays retryable"
  end

  test "a zone without an authority seed raises before any NS call" do
    bare = Zone.create!(name: "empty.ztlp", ns_addr: "127.0.0.1:23096")
    u = bare.users.create!(username: "bob", ns_name: "bob.users.empty.ztlp",
                           role: "user", status: "active", signing_pubkey_hex: "11" * 32)

    assert_raises(Ztlp::NsClient::NsError) { publish_user(u) }
    assert_empty @fake.calls
  end

  # T-3: a generation-bearing publish that times out may still have COMMITTED on the NS and
  # overwritten a newer DEVICE record. The row must be cleared for the minute retry
  # (DevicePickup.publish_pending!), not skipped for the 6-hourly republish.
  test "a timed-out publish clears ns_published_at so the minute retry repairs the device" do
    enrolled = 10.minutes.ago
    published = 9.minutes.ago # the PREVIOUS ACK stamped the current enrollment; this write carries no newer one
    d = @zone.devices.create!(name: "timeout-pc", ns_name: "timeout-pc.test.ztlp",
                              node_id_hex: "ef" * 16, noise_pubkey_hex: "12" * 32,
                              status: "enrolled", user: @user, enrolled_at: enrolled, ns_published_at: published)
    boom = Ztlp::NsClient::NsError.new(0x0C, "timeout") # the panel's own timeout code (NsClient REASON_CODES)

    # Both attempts time out (NsClient retries the UDP exchange once), so the NS state is unknown.
    assert_raises(Ztlp::NsClient::NsError) { publish_device(d, FakeNs.new(throw: boom)) }

    row = audit_for(d).last # capture before the repair below writes its own audit rows
    assert_equal "failed", row.status
    assert_equal({ "name" => "timeout-pc.test.ztlp", "type" => "device", "result" => "0x0C timeout" }, row.details)

    assert_nil d.reload.ns_published_at, "a stale/unacked write must not leave the marker current"
    assert_includes Ztlp::DevicePickup.publish_pending!(ns_client: FakeNs.new).keys, d.ns_name,
                    "the minute retry republishes the current enrollment"
    assert_not_nil d.reload.ns_published_at
  end

  test "a timed-out publish clears a newer enrollment's marker too" do
    # The harder race: the device was RE-ENROLLED while this older publication was in flight, and
    # the newer record is already marked published on the row. The timed-out write may have
    # overwritten it on the NS, so the newer marker must be cleared as well.
    older_enrolled_at = 10.minutes.ago
    newer_enrolled_at = 1.minute.ago
    older_key = "fe" * 16
    newer_key = "56" * 32

    # Create the device with the OLDER generation, then persist the NEWER generation (both committed
    # before the stale publish). Keep two instances: older for the stale write, newer to verify persistence.
    d_older = @zone.devices.create!(name: "rekey-pc", ns_name: "rekey-pc.test.ztlp",
                                    node_id_hex: "fe" * 16, noise_pubkey_hex: older_key,
                                    status: "enrolled", user: @user, enrolled_at: older_enrolled_at, ns_published_at: nil)
    d_older.update!(enrolled_at: newer_enrolled_at, noise_pubkey_hex: newer_key, ns_published_at: Time.current)
    d_newer = d_older.reload

    ns = FakeNs.new(throw: Ztlp::NsClient::NsError.new(0x0C, "timeout"))
    assert_raises(Ztlp::NsClient::NsError) { publish_device(d_older, ns) }

    assert_nil d_older.reload.ns_published_at, "the NS may hold the older record: not published"
    # The newer enrollment (committed before the stale publish) remains intact.
    assert_equal newer_enrolled_at.to_i, d_newer.reload.enrolled_at.to_i, "the newer enrolled_at remains"
    assert_equal newer_key, d_newer.noise_pubkey_hex, "the newer key remains"
    assert_includes Ztlp::DevicePickup.publish_pending!(ns_client: FakeNs.new).keys, d_older.ns_name,
                    "the minute retry republishes the current enrollment"
    assert_not_nil d_older.reload.ns_published_at
  end

  test "a timed-out publish on a marked device clears the marker (not the 6-hourly path)" do
    boom = Ztlp::NsClient::NsError.new(0x0D, "refused")

    # Device WITH a marker (was published before this timeout): the marker MUST be cleared.
    @device.update_columns(ns_published_at: 5.minutes.ago, enrolled_at: 10.minutes.ago)
    published = @device.reload.ns_published_at
    assert_raises(Ztlp::NsClient::NsError) { publish_device(@device, FakeNs.new(throw: boom)) }
    assert_nil @device.reload.ns_published_at, "an unacked write must clear the marker for the minute retry"
    assert_includes Ztlp::DevicePickup.publish_pending!(ns_client: FakeNs.new).keys, @device.ns_name,
                    "the minute retry republishes the current enrollment"
  end

  # zone.ns_addr is the PUBLIC NS address (embedded in enrollment tokens for devices). The panel
  # itself may reach the NS on an internal address (prod: ztlp-ns:23096 on a docker network), set
  # by ZTLP_NS_PUBLISH_ADDR. Publishing must use that; tokens must keep the public one.
  test "publishing uses ZTLP_NS_PUBLISH_ADDR when set, zone.ns_addr otherwise" do
    ns = FakeNs.new
    old = ENV["ZTLP_NS_PUBLISH_ADDR"]
    ENV["ZTLP_NS_PUBLISH_ADDR"] = "ztlp-ns:23096"
    Ztlp::Publisher.publish_user!(@user, ns_client: ns)
    assert_equal "ztlp-ns:23096", ns.calls.last[:ns_addr]
    ENV.delete("ZTLP_NS_PUBLISH_ADDR")
    Ztlp::Publisher.publish_user!(@user, ns_client: ns)
    assert_equal "127.0.0.1:23096", ns.calls.last[:ns_addr]
  ensure
    old.nil? ? ENV.delete("ZTLP_NS_PUBLISH_ADDR") : ENV["ZTLP_NS_PUBLISH_ADDR"] = old
  end
end
