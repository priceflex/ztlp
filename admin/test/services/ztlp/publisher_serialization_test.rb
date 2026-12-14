# frozen_string_literal: true

require "test_helper"

# CodeRabbit #149 round 3: two publications of one device must not interleave. Without per-device
# serialization the NS can commit B (current) then A (old enrollment) while A's ACK lands first:
# A's stale branch clears the marker, B's later ACK sets it, and the device looks published although
# the NS holds A, so the minute retry (DevicePickup.publish_pending!) never repairs it.
class PublisherSerializationTest < ActiveSupport::TestCase
  # Real row locks need committed rows and one connection per thread.
  self.use_transactional_tests = false

  ZONE = "serial.ztlp"

  # The NS commits a write the moment it arrives; the ACK is held until the test opens that call's gate.
  class GatedNs
    attr_reader :state, :entered

    def initialize
      @mutex = Mutex.new
      @gates = Hash.new { |h, k| h[k] = Queue.new }
      @entered = Queue.new
      @state = nil
    end

    def gate(key) = @mutex.synchronize { @gates[key] }

    def register(_addr, _timeout, data:, **)
      @mutex.synchronize { @state = data }
      @entered << data
      gate(data.to_s).pop
      :ok
    end
  end

  # The minute retry's NS: accepts every write.
  class OkNs
    def register(*, **) = :ok
  end

  setup do
    self.class.purge!
    @zone = Zone.create!(name: ZONE, ns_addr: "127.0.0.1:23096")
    seed, = Ztlp::Ed25519.generate
    @zone.update!(authority_seed_ct: seed)
    @user = @zone.users.create!(username: "serial-user", display_name: "Serial", role: "user", status: "active")
    @device = @zone.devices.create!(name: "serial-pc", user: @user, status: "enrolled", node_id_hex: "44" * 16,
                                    noise_pubkey_hex: "55" * 32, enrolled_at: 10.minutes.ago, ns_published_at: nil)
  end

  teardown { self.class.purge! }

  # Non-transactional rows persist across the suite: remove them (also any left by an aborted run).
  def self.purge!
    zone = Zone.find_by(name: ZONE)
    return unless zone

    devices = Device.where(zone_id: zone.id)
    AuditLog.where(target_type: "Device", target_id: devices.select(:id)).delete_all
    devices.delete_all
    User.where(zone_id: zone.id).delete_all
    zone.delete
  end

  test "a newer publication's ACK arriving after an older one's cannot mark a stale NS record published" do
    old_copy = Device.find(@device.id) # publication A: built from the old enrollment
    Device.where(id: @device.id).update_all(enrolled_at: 1.minute.ago, noise_pubkey_hex: "56" * 32)
    new_copy = Device.find(@device.id) # publication B: the current enrollment
    old_data = Ztlp::Records.device_data(old_copy)
    new_data = Ztlp::Records.device_data(new_copy)
    refute_equal old_data, new_data

    ns = GatedNs.new
    run = lambda do |dev|
      Thread.new do
        ActiveRecord::Base.connection_pool.with_connection do
          Ztlp::Publisher.publish_device!(dev, ns_client: ns)
        end
      end
    end

    tb = run.call(new_copy)
    assert_equal new_data, Timeout.timeout(5) { ns.entered.pop }, "B reaches the NS first"
    ta = run.call(old_copy)
    # Unserialized, A's write lands on the NS now (after B's). Serialized, A waits for B's lock.
    sleep 0.5
    ns.gate(old_data.to_s) << :ack # A's ACK completes first...
    sleep 0.5
    ns.gate(new_data.to_s) << :ack # ...then B's
    [ ta, tb ].each { |t| assert t.join(10), "publication finished" }

    # The test executor enables the query cache: read what the other threads committed.
    published = Device.uncached { Device.find(@device.id).ns_published_at }
    if ns.state == old_data
      assert_nil published, "the NS holds the old enrollment's record: the device must stay due for repair"
      assert_includes Ztlp::DevicePickup.publish_pending!(ns_client: OkNs.new).keys,
                      @device.ns_name
    else
      assert_not_nil published
    end
  end
end
