# frozen_string_literal: true

require "test_helper"

# CodeRabbit #149 round 3: two publications of one device must not interleave. Without per-device
# serialization the NS can commit B (current) then A (old enrollment) while A's ACK lands first:
# A's stale branch clears the marker, B's later ACK sets it, and the device looks published although
# the NS holds A, so the minute retry (DevicePickup.publish_pending!) never repairs it.
#
# SEC-124 adds the stronger guarantee: inside the lock the row is RELOADED and the payload rebuilt,
# so a stale caller instance can never push its cached status/owner over a committed change.
#
# Both guarantees are tested on ONE thread with a committed-but-stale in-memory record (no second
# thread, no cross-thread row locks): a spawned thread would block ~50s on the main thread's open
# transactional-fixture transaction (Lock wait timeout), and a non-transactional fixture zone would
# leak `serial.ztlp` into later tests, where Zone.primary (order(:id).first) picks IT up.
class PublisherSerializationTest < ActiveSupport::TestCase
  ZONE = "serial.ztlp"

  # The NS records every write and acks it immediately.
  class OkNs
    attr_reader :calls

    def initialize
      @calls = []
    end

    def register(_addr, _timeout, name:, type:, data:, **)
      @calls << { name: name, type: type, data: data }
      :ok
    end
  end

  setup do
    @zone = Zone.create!(name: ZONE, ns_addr: "127.0.0.1:23096")
    seed, = Ztlp::Ed25519.generate
    @zone.update!(authority_seed_ct: seed)
    @user = @zone.users.create!(username: "serial-user", display_name: "Serial", role: "user", status: "active")
    @device = @zone.devices.create!(name: "serial-pc", user: @user, status: "enrolled", node_id_hex: "44" * 16,
                                    noise_pubkey_hex: "55" * 32, enrolled_at: 10.minutes.ago, ns_published_at: nil)
  end

  teardown do
    # Belt and suspenders: the transactional fixture rolls this back anyway, but a leaked
    # non-transactional zone would hijack Zone.primary for every later test in the suite.
    zone = Zone.find_by(name: ZONE)
    return unless zone

    devices = Device.where(zone_id: zone.id)
    AuditLog.where(target_type: %w[Device User Zone Group], target_id: devices.select(:id)).delete_all
    AuditLog.where(target_type: "User", target_id: User.where(zone_id: zone.id).select(:id)).delete_all
    devices.delete_all
    Enrollment.where(zone_id: zone.id).delete_all
    gateway_ids = Gateway.where(zone_id: zone.id).select(:id)
    service_ids = Service.where(gateway_id: gateway_ids).select(:id)
    PolicyRule.where(service_id: service_ids).delete_all
    service_ids.delete_all
    gateway_ids.delete_all
    ActiveRecord::Base.connection.execute("DELETE FROM pending_revocations WHERE zone_id = #{zone.id}")
    TrustedDomain.where(zone_id: zone.id).delete_all
    User.where(zone_id: zone.id).delete_all
    GroupMembership.where(group_id: Group.where(zone_id: zone.id).select(:id)).delete_all
    Group.where(zone_id: zone.id).delete_all
    Admin.where(default_zone_id: zone.id).update_all(default_zone_id: nil)
    zone.delete
  end

  test "a stale caller instance publishes the reloaded (current) row, never its cached snapshot" do
    stale = Device.find(@device.id) # snapshot BEFORE the re-enrollment commits
    Device.where(id: @device.id).update_all(enrolled_at: 1.minute.ago, noise_pubkey_hex: "56" * 32)
    current_data = Ztlp::Records.device_data(Device.find(@device.id))
    stale_data = Ztlp::Records.device_data(stale)
    refute_equal stale_data, current_data, "the snapshot differs from the committed row"

    ns = OkNs.new
    Ztlp::Publisher.publish_device!(stale, ns_client: ns)

    assert_equal 1, ns.calls.size
    assert_equal current_data, ns.calls.first[:data],
                 "the NS receives the reloaded row, not the stale caller's cached payload (SEC-124)"
    assert_not_nil @device.reload.ns_published_at, "the current enrollment's ACK marks the device published"
  end

  test "a newer publication's ACK arriving after an older one's cannot mark a stale NS record published" do
    stale = Device.find(@device.id) # publication A: snapshot of the old enrollment
    Device.where(id: @device.id).update_all(enrolled_at: 1.minute.ago, noise_pubkey_hex: "56" * 32)
    new_data = Ztlp::Records.device_data(Device.find(@device.id)) # publication B: the current enrollment

    ns = OkNs.new
    # A (stale) publishes first, then B (current): both carry the reloaded row, so whichever
    # ACK lands last the NS holds the CURRENT record and the marker stays valid.
    Ztlp::Publisher.publish_device!(stale, ns_client: ns)
    Ztlp::Publisher.publish_device!(Device.find(@device.id), ns_client: ns)

    assert_equal [ new_data, new_data ], ns.calls.map { |c| c[:data] },
                 "both publications carry the reloaded row: the stale snapshot never reaches the NS"
    published = Device.uncached { Device.find(@device.id).ns_published_at }
    assert_not_nil published, "the device is published"
    refute_includes Ztlp::DevicePickup.publish_pending!(ns_client: OkNs.new).keys, @device.ns_name
  end
end
