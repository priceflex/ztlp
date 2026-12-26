# frozen_string_literal: true

require "test_helper"

# Device pickup (docs/admin-panel/PLAN-enrollment-token-trust.md): the client never calls the panel
# back for a binary token, so the panel looks up KEY "<device>.<zone>" on the name server itself.
class DevicePickupTest < ActiveSupport::TestCase
  class FakeNs
    attr_reader :queries, :trusted

    # Callers pass `FakeNs.new([name, "key"] => rec)`, which Ruby delivers as keywords.
    attr_reader :registered

    def initialize(records = nil, raise_error: nil, register_error: nil, **by_name_type)
      @records = records || by_name_type
      @raise_error = raise_error
      @register_error = register_error
      @queries = []
      @registered = []
    end

    # Publisher's NS write seam (register(ns_addr, timeout, name:, type:, data:, seed:)).
    def register(_addr, _timeout, name:, type:, data:, **)
      raise @register_error if @register_error

      @registered << { name: name, type: type, data: data }
      :ok
    end

    # Pickup must only accept answers signed by the zone's NS key (NsClient.query_verified).
    def query_verified(_addr, _timeout, name:, type:, trusted_keys:, **)
      raise @raise_error if @raise_error

      @queries << [ name, type ]
      @trusted = trusted_keys
      @records.fetch([ name, type ], :not_found)
    end

    # NS admin API listing (NsClient.list): every record of a type in a zone.
    def list(_port, _secret, type:, zone:, **)
      raise @raise_error if @raise_error

      @records.select { |(n, t), r| t == type && r.is_a?(Hash) && n.end_with?(".#{zone}") }.values
    end
  end

  def key_rec(name, node:, pub:, created_at:)
    { name: name, type: "key", data: { "node_id" => node, "algorithm" => "Ed25519", "public_key" => pub },
      created_at: created_at, ttl: 31_536_000, serial: 1 }
  end

  # KEY record with the enrollment's token_ref in enrollment_ref
  def key_rec_with_ref(name, node:, pub:, created_at:, ref:)
    rec = key_rec(name, node: node, pub: pub, created_at: created_at)
    rec[:data]["enrollment_ref"] = ref
    rec
  end

  NS_KEY = "58" * 32

  setup do
    @zone = Zone.primary
    @zone.update!(ns_pubkey_hex: NS_KEY)
    @admin = Admin.create!(username: "op", display_name: "Op", pubkey_hex: "aa" * 32, role: "admin")
    @heidy = @zone.users.create!(username: "heidy", display_name: "Heidy", role: "user", status: "invited")
    # A token_ref (the NS enrollment reference) is minted with every modern
    # token; legacy rows without one are refused by SEC-22 below.
    @enr = @zone.enrollments.create!(kind: "user_device", user: @heidy, device_name: "heidy-mba",
                                     embed_relay_secret: true, max_uses: 1, uses: 0, status: "pending",
                                     expires_at: 1.hour.from_now, created_by_admin: @admin,
                                     token_id: "cc" * 16, token_ref: "e0" * 16)
    @name = "heidy-mba.#{@zone.name}"
  end

  test "a KEY published after the token was minted redeems it and creates the enrolled device" do
    ns = FakeNs.new([ @name, "key" ] => key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i + 30, ref: @enr.token_ref))
    result = Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal :redeemed, result
    d = @zone.devices.find_by!(name: "heidy-mba")
    assert_equal "enrolled", d.status
    assert_equal @heidy, d.user
    assert_equal "3f" * 16, d.node_id_hex
    assert_equal "0e" * 32, d.noise_pubkey_hex
    assert_equal @enr.id, d.enrollment_id
    assert_not_nil d.enrolled_at
    @enr.reload
    assert_equal "redeemed", @enr.status
    assert_not_nil @enr.redeemed_at, "redeemed_at is set like the other redemption paths"
    assert_equal 1, @enr.uses
    assert_equal d, @enr.redeemed_device
    assert_equal "active", @heidy.reload.status, "an invited user becomes active once a device enrolls"
    assert AuditLog.where(action: "enrollment.redeem", target_type: "Enrollment", target_id: @enr.id).exists?
  end

  test "no KEY yet leaves the token pending" do
    assert_equal :pending, Ztlp::DevicePickup.check(@enr, ns_client: FakeNs.new)
    assert_equal "pending", @enr.reload.status
    assert_nil @zone.devices.find_by(name: "heidy-mba")
  end

  test "a KEY older than the token is someone else's earlier enrollment, not this redemption" do
    ns = FakeNs.new([ @name, "key" ] => key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i - 3600, ref: @enr.token_ref))
    assert_equal :stale_key, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal "pending", @enr.reload.status
  end

  test "checking twice is harmless" do
    ns = FakeNs.new([ @name, "key" ] => key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i + 5, ref: @enr.token_ref))
    Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal :not_pending, Ztlp::DevicePickup.check(@enr.reload, ns_client: ns)
    assert_equal 1, @zone.devices.where(name: "heidy-mba").count
  end

  # SEC-24: a device-only (ownerless) token may not re-key an ESTABLISHED
  # device row. The collision is reported (:name_conflict); the device keeps
  # its keys, owner and security attributes.
  test "SEC-24: pickup refuses to re-key an established device (name collision)" do
    @enr.update_columns(user_id: nil, kind: "device_only")
    old = @zone.devices.create!(name: "heidy-mba", status: "enrolled", user: @heidy,
                                node_id_hex: "11" * 16, noise_pubkey_hex: "22" * 32,
                                assurance: 4, key_source: "yubikey")
    ns = FakeNs.new([ @name, "key" ] => key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i + 5, ref: @enr.token_ref))
    assert_equal :name_conflict, Ztlp::DevicePickup.check(@enr.reload, ns_client: ns)
    old.reload
    assert_equal "11" * 16, old.node_id_hex, "the established device keeps its node id"
    assert_equal "22" * 32, old.noise_pubkey_hex, "the established device keeps its key"
    assert_equal @heidy, old.user, "the established device keeps its owner"
    assert_equal 4, old.assurance, "security attributes are not inherited by a replacement key"
    assert_equal "yubikey", old.key_source
    assert_equal "pending", @enr.reload.status, "the token stays pending for an operator decision"
  end

  # SEC-24: an UNKEYED pending row (the token's own pre-created placeholder)
  # may be filled in, and security attributes come from the NEW enrollment.
  test "SEC-24: a pending placeholder row is filled in, attributes from the new enrollment" do
    pending = @zone.devices.create!(name: "heidy-mba", status: "pending")
    ns = FakeNs.new([ @name, "key" ] => key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i + 5, ref: @enr.token_ref))
    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    pending.reload
    assert_equal "enrolled", pending.status
    assert_equal "3f" * 16, pending.node_id_hex
    assert_equal 1, pending.assurance, "a record without an assurance attests only 'unknown'"
    assert_equal "unknown", pending.key_source
  end

  # SEC-24: replacing the device of the SAME enrollment (re-enrollment) is
  # allowed and re-derives attributes from the new record.
  test "SEC-24: re-enrollment of the same device row updates its key and re-derives attributes" do
    old = @zone.devices.create!(name: "heidy-mba", user: @heidy, status: "enrolled",
                                node_id_hex: "11" * 16, noise_pubkey_hex: "22" * 32,
                                assurance: 4, key_source: "yubikey", enrollment: @enr)
    rec = key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32, created_at: @enr.created_at.to_i + 5, ref: @enr.token_ref)
    rec[:data]["key_source"] = "tpm"
    rec[:data]["assurance"] = "software"
    ns = FakeNs.new([ @name, "key" ] => rec)
    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    old.reload
    assert_equal "3f" * 16, old.node_id_hex
    assert_equal "0e" * 32, old.noise_pubkey_hex
    assert_equal @enr.id, old.enrollment_id
    assert_equal "tpm", old.key_source, "attributes come from the NEW record, never inherited"
    assert_equal 2, old.assurance
  end

  # SEC-21: a revocation committed while the NS lookups were in flight must
  # not be overwritten. The pickup reloads and locks the enrollment row inside
  # the redemption transaction and re-checks pending/expiry/uses there.
  test "SEC-21: a revocation during the NS lookup is not overwritten by the stale redeem" do
    enr_id = @enr.id
    rec = key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32, created_at: @enr.created_at.to_i + 30, ref: @enr.token_ref)
    ns = FakeNs.new([ @name, "key" ] => rec)
    # The revocation commits while the signed KEY lookup is in flight, then the
    # lookup answers with a KEY that passes every other gate.
    ns.define_singleton_method(:query_verified) do |*_a, **_kw|
      Enrollment.where(id: enr_id).update_all(status: "revoked", revoked_at: Time.current)
      rec
    end
    assert_equal :stale_enrollment, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    @enr.reload
    assert_equal "revoked", @enr.status, "the revocation stands; the stale redeem was abandoned"
    assert_nil @zone.devices.find_by(name: "heidy-mba")
    assert_equal 0, @enr.uses, "the enrollment was not consumed"
  end

  test "SEC-21: an enrollment that expired during the lookup is not redeemed" do
    enr_id = @enr.id
    rec = key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32, created_at: @enr.created_at.to_i + 30, ref: @enr.token_ref)
    ns = FakeNs.new([ @name, "key" ] => rec)
    ns.define_singleton_method(:query_verified) do |*_a, **_kw|
      Enrollment.where(id: enr_id).update_all(expires_at: 1.minute.ago)
      rec
    end
    assert_equal :stale_enrollment, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_nil @zone.devices.find_by(name: "heidy-mba")
    assert_equal "pending", @enr.reload.status
  end

  # SEC-23: adoption into a directory identity that can authenticate as an
  # administrator requires operator authority (panel SSO would turn the owned
  # device into an administrator session).
  test "SEC-23: adopting into an admin-role identity requires an operator" do
    boss = @zone.users.create!(username: "boss", display_name: "Boss", role: "admin", status: "active")
    name = "boss-workstation.#{@zone.name}"
    ns = FakeNs.new([ name, "key" ] => key_rec(name, node: "9a" * 16, pub: "8b" * 32, created_at: 1))
    helpdesk, = make_admin(role: "helpdesk", username: "help")
    assert_raises(Ztlp::DevicePickup::NotFound) do
      Ztlp::DevicePickup.adopt!(@zone, boss, "boss-workstation", ns_client: ns, admin: helpdesk)
    end
    assert_nil @zone.devices.find_by(name: "boss-workstation")
    # An operator (admin) may adopt into the same identity.
    d = Ztlp::DevicePickup.adopt!(@zone, boss, "boss-workstation", ns_client: ns, admin: @admin)
    assert_equal boss, d.user
  end

  test "SEC-23: adopting into a normal user needs no operator authority" do
    ns = FakeNs.new([ @name, "key" ] => key_rec(@name, node: "3f" * 16, pub: "0e" * 32, created_at: 1))
    helpdesk, = make_admin(role: "helpdesk", username: "help2")
    d = Ztlp::DevicePickup.adopt!(@zone, @heidy, "heidy-mba", ns_client: ns, admin: helpdesk)
    assert_equal @heidy, d.user
  end

  # SEC-20: one stored record that nests too deep (or is oversized) is a
  # bounded per-enrollment error, never a batch abort.
  test "SEC-20: an over-deep KEY record is a per-enrollment record error, not a crash" do
    deep = { "node_id" => "3f" * 16 }
    33.times { deep = { "x" => deep } }
    rec = key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32, created_at: @enr.created_at.to_i + 30, ref: @enr.token_ref)
    rec[:data]["extra"] = deep
    ns = FakeNs.new([ @name, "key" ] => rec)
    assert_equal :record_error, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal "pending", @enr.reload.status
    assert_nil @zone.devices.find_by(name: "heidy-mba")
  end

  test "SEC-20: the job contains one unparsable listing record and still checks the others" do
    @zone.update!(ns_admin_api_secret_ct: "01" * 32)
    ref = Enrollment.token_ref_for("\x21" * 16)
    @enr.update!(token_ref: ref)
    other_ref = Enrollment.token_ref_for("\x22" * 16)
    other = @zone.enrollments.create!(kind: "user_device", user: @heidy, device_name: "heidy-ipad",
                                      status: "pending", expires_at: 1.hour.from_now,
                                      token_id: "dd" * 16, created_by_admin: @admin, token_ref: other_ref)
    deep = { "a" => 1 }
    33.times { deep = { "x" => deep } }
    bad = ref_rec("bad.#{@zone.name}", ref, created_at: @enr.created_at.to_i + 30)
    bad[:data]["evil"] = deep
    ns = FakeNs.new([ "bad.#{@zone.name}", "key" ] => bad,
                    [ other.device_name.to_s + ".#{@zone.name}", "key" ] =>
                      ref_rec("#{other.device_name}.#{@zone.name}", other_ref,
                              created_at: other.created_at.to_i + 30))
    results = EnrollmentPickupJob.new.perform(ns_client: ns)
    assert_equal :record_error, results[@enr.code], "the deep record is contained for its enrollment"
    assert_equal :redeemed, results[other.code], "the batch continued to the other enrollment"
  end

  test "an expired or revoked token is not picked up" do
    @enr.update!(status: "revoked")
    assert_equal :not_pending, Ztlp::DevicePickup.check(@enr, ns_client: FakeNs.new)
  end

  test "a token without a device name cannot be picked up" do
    @enr.update_columns(device_name: nil, token_ref: nil)
    assert_equal :no_device_name, Ztlp::DevicePickup.check(@enr, ns_client: FakeNs.new)
  end

  test "an NS error is reported, not raised, so one bad lookup does not stop the job" do
    ns = FakeNs.new(raise_error: Ztlp::NsClient::NsError.new(0x05, "timeout"))
    assert_equal :ns_error, Ztlp::DevicePickup.check(@enr, ns_client: ns)
  end

  test "the job checks every pending token that has a device name and is not expired" do
    other = @zone.enrollments.create!(kind: "device_only", status: "pending", expires_at: 1.hour.from_now,
                                      token_id: "dd" * 16, created_by_admin: @admin)
    old = @zone.enrollments.create!(kind: "user_device", user: @heidy, device_name: "old-pc", status: "pending",
                                    expires_at: 1.hour.ago, token_id: "ee" * 16, created_by_admin: @admin)
    ns = FakeNs.new
    EnrollmentPickupJob.new.perform(ns_client: ns)
    names = ns.queries.map(&:first)
    assert_includes names, @name
    refute_includes names, "old-pc.#{@zone.name}"
    assert other && old
  end

  test "the lookup trusts only the zone's NS key" do
    ns = FakeNs.new
    Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal [ NS_KEY ], ns.trusted
  end

  test "a zone without an NS key cannot pick devices up (an unsigned answer proves nothing)" do
    @zone.update!(ns_pubkey_hex: nil)
    ns = FakeNs.new
    assert_equal :no_ns_key, Ztlp::DevicePickup.check(@enr.reload, ns_client: ns)
    assert_empty ns.queries, "nothing is even asked"
  end

  test "an answer that fails verification leaves the token pending" do
    ns = FakeNs.new(raise_error: Ztlp::NsClient::UntrustedAnswer.new("untrusted signer"))
    assert_equal :untrusted, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal "pending", @enr.reload.status
  end

  test "a revoked user's pending token is not picked up" do
    @heidy.update!(status: "revoked")
    ns = FakeNs.new([ @name, "key" ] => key_rec(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i + 5))
    assert_equal :revoked_user, Ztlp::DevicePickup.check(@enr.reload, ns_client: ns)
    assert_nil @zone.devices.find_by(name: "heidy-mba")
  end

  # SEC-121: a suspended (disabled or revoked) owner's pending enrollments are
  # not usable — pickup refuses them instead of activating the owner later.
  test "SEC-121: a disabled user's pending token is not picked up" do
    @heidy.update!(status: "disabled")
    ns = FakeNs.new([ @name, "key" ] => key_rec(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i + 5))
    assert_equal :suspended_user, Ztlp::DevicePickup.check(@enr.reload, ns_client: ns)
    assert_nil @zone.devices.find_by(name: "heidy-mba")
    assert_equal "pending", @enr.reload.status
    assert_equal "disabled", @heidy.reload.status, "the owner is never activated by a pickup"
  end

  test "the job keeps going when one token's pickup fails with a database error" do
    second = @zone.enrollments.create!(kind: "user_device", user: @heidy, device_name: "heidy-ipad", status: "pending",
                                       expires_at: 1.hour.from_now, token_id: "ab" * 16, created_by_admin: @admin)
    seen = []
    original = Ztlp::DevicePickup.method(:check)
    Ztlp::DevicePickup.define_singleton_method(:check) do |enr, **|
      seen << enr.id
      raise ActiveRecord::RecordNotUnique, "dup node id" if enr.id == @enr_id_to_fail

      :pending
    end
    Ztlp::DevicePickup.instance_variable_set(:@enr_id_to_fail, @enr.id)
    results = EnrollmentPickupJob.new.perform(ns_client: FakeNs.new)
    assert_includes seen, second.id, "the later token is still checked"
    assert_equal :error, results[@enr.code]
    assert_equal :pending, results[second.code]
  ensure
    Ztlp::DevicePickup.define_singleton_method(:check, original) if original
    Ztlp::DevicePickup.remove_instance_variable(:@enr_id_to_fail) if Ztlp::DevicePickup.instance_variable_defined?(:@enr_id_to_fail)
  end

  # --- owner published the moment the device is picked up (whoami works right away) --------
  def authority!
    seed, = Ztlp::Ed25519.generate
    @zone.update!(authority_seed_ct: seed)
  end

  def fresh_key_ns(**kw)
    FakeNs.new({ [ @name, "key" ] => key_rec_with_ref(@name, node: "3f" * 16, pub: "0e" * 32,
                                                     created_at: @enr.created_at.to_i + 30, ref: @enr.token_ref) }, **kw)
  end

  test "pickup publishes the DEVICE record with the owner immediately, not at the next republish" do
    authority!
    ns = fresh_key_ns
    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    dev = ns.registered.find { |r| r[:type] == "device" }
    assert dev, "a DEVICE record is written during pickup"
    assert_equal @name, dev[:name]
    assert_equal @heidy.reload.ns_name, dev[:data]["owner"], "the owner is the token's user"
    assert_equal "0e" * 32, dev[:data]["public_key"]
    assert_not_nil @zone.devices.find_by!(name: "heidy-mba").ns_published_at
  end

  test "a failed owner publish does not undo the redemption (the job retries it)" do
    authority!
    ns = fresh_key_ns(register_error: Ztlp::NsClient::NsError.new(0x05, "timeout"))
    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    d = @zone.devices.find_by!(name: "heidy-mba")
    assert_equal "enrolled", d.status
    assert_equal @heidy, d.user
    assert_nil d.ns_published_at, "left unpublished so the next job run retries"
    assert_equal "redeemed", @enr.reload.status
  end

  test "a device-only token (no user) publishes nothing" do
    authority!
    @enr.update_columns(user_id: nil, kind: "device_only")
    ns = fresh_key_ns
    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr.reload, ns_client: ns)
    assert_empty ns.registered
  end

  test "the job re-publishes an owned device whose owner never reached the name server" do
    authority!
    stuck = @zone.devices.create!(name: "heidy-pc", user: @heidy, status: "enrolled", node_id_hex: "44" * 16,
                                  noise_pubkey_hex: "55" * 32, enrolled_at: 10.minutes.ago, ns_published_at: nil)
    rekeyed = @zone.devices.create!(name: "heidy-pc2", user: @heidy, status: "enrolled", node_id_hex: "46" * 16,
                                    noise_pubkey_hex: "57" * 32, enrolled_at: 2.minutes.ago,
                                    ns_published_at: 1.hour.ago)
    done = @zone.devices.create!(name: "heidy-old", user: @heidy, status: "enrolled", node_id_hex: "66" * 16,
                                 noise_pubkey_hex: "77" * 32, enrolled_at: 1.hour.ago,
                                 ns_published_at: 30.minutes.ago)
    unowned = @zone.devices.create!(name: "spare-pc", status: "enrolled", node_id_hex: "88" * 16,
                                    noise_pubkey_hex: "99" * 32, enrolled_at: 5.minutes.ago)
    ns = FakeNs.new
    EnrollmentPickupJob.new.perform(ns_client: ns)
    names = ns.registered.select { |r| r[:type] == "device" }.map { |r| r[:name] }
    assert_includes names, stuck.ns_name
    assert_includes names, rekeyed.ns_name, "re-enrolled after its last publish"
    refute_includes names, done.ns_name
    refute_includes names, unowned.ns_name
    assert_not_nil stuck.reload.ns_published_at
  end

  test "the retry skips zones without an authority (nothing could be published there)" do
    @zone.update!(authority_seed_ct: nil)
    @zone.devices.create!(name: "heidy-pc", user: @heidy, status: "enrolled", node_id_hex: "44" * 16,
                          noise_pubkey_hex: "55" * 32, enrolled_at: 10.minutes.ago)
    ns = FakeNs.new
    EnrollmentPickupJob.new.perform(ns_client: ns)
    assert_empty ns.registered
  end

  # SEC-125: a DISABLED device whose restrictive (owner-less) payload was
  # never acknowledged is retried here — its old access-bearing record is
  # still live on the NS until the removal lands, so excluding the row would
  # leave it unusable for repair forever. The republished payload carries no
  # owner (Records.device_data drops it while the device is suspended), so the
  # retry never re-enables the device. A revoked device is excluded: its
  # removal is a permanent REVOKE record, never a republish.
  test "SEC-125: the retry republishes a DISABLED device with an owner-less payload" do
    authority!
    suspended = @zone.devices.create!(name: "heidy-off", user: @heidy, status: "disabled",
                                      node_id_hex: "44" * 16, noise_pubkey_hex: "55" * 32,
                                      enrolled_at: 10.minutes.ago, ns_published_at: nil)
    revoked = @zone.devices.create!(name: "heidy-gone", user: @heidy, status: "revoked",
                                    node_id_hex: "46" * 16, noise_pubkey_hex: "57" * 32,
                                    enrolled_at: 10.minutes.ago, ns_published_at: nil)
    ns = FakeNs.new
    Ztlp::DevicePickup.publish_pending!(ns_client: ns)
    devices = ns.registered.select { |r| r[:type] == "device" }
    assert_includes devices.map { |r| r[:name] }, suspended.ns_name,
                    "a disabled device with an unacked removal must stay in the repair set"
    refute_includes devices.map { |r| r[:name] }, revoked.ns_name,
                    "a revoked device is never republished (its removal is a permanent REVOKE)"
    payload = devices.find { |r| r[:name] == suspended.ns_name }[:data]
    assert_equal "", payload["owner"], "the republished payload carries no owner: the retry never re-enables"
    assert_not_nil suspended.reload.ns_published_at
  end

  test "SEC-125: a device disabled between selection and publication publishes owner-less" do
    authority!
    dev = @zone.devices.create!(name: "heidy-race", user: @heidy, status: "enrolled",
                                node_id_hex: "48" * 16, noise_pubkey_hex: "59" * 32,
                                enrolled_at: 5.minutes.ago, ns_published_at: nil)
    # The disable commits after publish_pending! selected the row but before
    # publish_owner_stale_retry rebuilds the payload: the publisher reloads
    # under its lock, so the NS receives the restrictive (owner-less) record.
    dev.update!(status: "disabled")
    ns = FakeNs.new
    result = Ztlp::DevicePickup.publish_owner_stale_retry(dev.reload, ns)
    assert_equal :published, result
    payload = ns.registered.find { |r| r[:type] == "device" }[:data]
    assert_equal "", payload["owner"]
  end

  # --- adopt an already-enrolled device by name (no re-key) -----------------------------------
  test "adopt creates the device from its existing KEY record for the given user" do
    ns = FakeNs.new([ "heidys-macbook-air-2.#{@zone.name}", "key" ] =>
                      key_rec("heidys-macbook-air-2.#{@zone.name}", node: "3f" * 16, pub: "0e" * 32, created_at: 1))
    d = Ztlp::DevicePickup.adopt!(@zone, @heidy, "heidys-macbook-air-2", ns_client: ns, admin: @admin)
    assert d.persisted?
    assert_equal "enrolled", d.status
    assert_equal @heidy, d.user
    assert_equal "0e" * 32, d.noise_pubkey_hex
    assert AuditLog.where(action: "device.adopt").exists?
  end

  test "adopt refuses when the zone has no NS key" do
    @zone.update!(ns_pubkey_hex: nil)
    assert_raises(Ztlp::DevicePickup::NotFound) do
      Ztlp::DevicePickup.adopt!(@zone.reload, @heidy, "heidys-macbook-air-2", ns_client: FakeNs.new, admin: @admin)
    end
  end

  test "adopt refuses a revoked user" do
    @heidy.update!(status: "revoked")
    assert_raises(Ztlp::DevicePickup::NotFound) do
      Ztlp::DevicePickup.adopt!(@zone, @heidy, "heidys-macbook-air-2", ns_client: FakeNs.new, admin: @admin)
    end
  end

  test "adopt refuses a name with no KEY record" do
    err = assert_raises(Ztlp::DevicePickup::NotFound) do
      Ztlp::DevicePickup.adopt!(@zone, @heidy, "ghost", ns_client: FakeNs.new, admin: @admin)
    end
    assert_match(/ghost\./, err.message)
  end

  test "adopt refuses a full name or a bad label" do
    [ "heidy.#{@zone.name}", "Bad Name", "" ].each do |bad|
      assert_raises(ActiveRecord::RecordInvalid, Ztlp::DevicePickup::NotFound, bad) do
        Ztlp::DevicePickup.adopt!(@zone, @heidy, bad, ns_client: FakeNs.new, admin: @admin)
      end
    end
  end

  # ── token fingerprint (enrollment_ref): the client picks its own device name ──

  def ref_rec(name, ref, created_at:)
    r = key_rec(name, node: "4a" * 16, pub: "5b" * 32, created_at: created_at)
    r[:data]["enrollment_ref"] = ref
    r
  end

  test "the token's fingerprint finds the device under the name the client chose" do
    @zone.update!(ns_admin_api_secret_ct: "01" * 32)
    ref = Enrollment.token_ref_for("\x07" * 16)
    @enr.update!(token_ref: ref)
    chosen = "heidy-mba-heidy-smith.#{@zone.name}"
    ns = FakeNs.new([ chosen, "key" ] => ref_rec(chosen, ref, created_at: @enr.created_at.to_i + 30))

    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    d = @zone.devices.find_by!(name: "heidy-mba-heidy-smith")
    assert_equal "enrolled", d.status
    assert_equal @heidy, d.user
    assert_equal "redeemed", @enr.reload.status
    assert_equal "active", @heidy.reload.status
    assert_includes ns.queries, [ chosen, "key" ], "the listing hit is confirmed with a signed query"
  end

  test "a listed fingerprint the signed answer does not carry is ignored" do
    @zone.update!(ns_admin_api_secret_ct: "01" * 32)
    ref = Enrollment.token_ref_for("\x08" * 16)
    @enr.update!(token_ref: ref)
    chosen = "imposter.#{@zone.name}"
    listed = ref_rec(chosen, ref, created_at: @enr.created_at.to_i + 30)
    signed = key_rec(chosen, node: "4a" * 16, pub: "5b" * 32, created_at: @enr.created_at.to_i + 30)
    ns = FakeNs.new([ chosen, "key" ] => listed)
    ns.define_singleton_method(:query_verified) { |*_a, name:, type:, **| name == chosen ? signed : :not_found }

    assert_equal :pending, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_nil @zone.devices.find_by(name: "imposter")
  end

  test "the fingerprint wins over an older record that has the typed name" do
    @zone.update!(ns_admin_api_secret_ct: "01" * 32)
    ref = Enrollment.token_ref_for("\x09" * 16)
    @enr.update!(token_ref: ref)
    chosen = "heidy-mba-2.#{@zone.name}"
    ns = FakeNs.new([ @name, "key" ] => key_rec(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i - 86_400),
                    [ chosen, "key" ] => ref_rec(chosen, ref, created_at: @enr.created_at.to_i + 30))

    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert @zone.devices.exists?(name: "heidy-mba-2")
  end

  # CodeRabbit #149: two pending tokens for the same typed name. The first token's device is on the NS
  # under that name; the name fallback for the SECOND token must not take it.
  test "the name fallback for a fingerprinted token needs the signed KEY to carry that fingerprint" do
    ref = Enrollment.token_ref_for("\x0a" * 16)
    @enr.update!(token_ref: ref)
    other_ref = Enrollment.token_ref_for("\x0b" * 16)
    # No NS admin secret: listing unavailable, so only the name lookup runs.
    ns = FakeNs.new([ @name, "key" ] => ref_rec(@name, other_ref, created_at: @enr.created_at.to_i + 30))
    assert_equal :pending, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_nil @zone.devices.find_by(name: "heidy-mba")
    assert_equal "pending", @enr.reload.status

    ns = FakeNs.new([ @name, "key" ] => key_rec(@name, node: "3f" * 16, pub: "0e" * 32,
                                                       created_at: @enr.created_at.to_i + 30))
    assert_equal :pending, Ztlp::DevicePickup.check(@enr, ns_client: ns), "no fingerprint at all is no match either"

    ns = FakeNs.new([ @name, "key" ] => ref_rec(@name, ref, created_at: @enr.created_at.to_i + 30))
    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr, ns_client: ns), "the right fingerprint still works by name"
  end

  # SEC-22: a token WITHOUT a server-authenticated enrollment reference cannot
  # prove the NS KEY belongs to THIS enrollment. Automatic pickup refuses it:
  # the row expires (never auto-assigned by name alone) and the association is
  # made manually through adopt! instead.
  test "SEC-22: a token without a fingerprint is never auto-assigned by name; the row expires" do
    @enr.update!(token_ref: nil)
    ns = FakeNs.new([ @name, "key" ] => ref_rec(@name, Enrollment.token_ref_for("\x0c" * 16),
                                                created_at: @enr.created_at.to_i + 30))
    assert_equal :legacy_unverified, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal "expired", @enr.reload.status, "the row is expired, never redeemed by name alone"
    assert_nil @zone.devices.find_by(name: "heidy-mba")
  end

  test "SEC-22: a fingerprinted token still redeems through the name fallback" do
    @enr.update!(token_ref: Enrollment.token_ref_for("\x0e" * 16))
    ns = FakeNs.new([ @name, "key" ] => ref_rec(@name, @enr.token_ref, created_at: @enr.created_at.to_i + 30))
    assert_equal :redeemed, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal @heidy, @zone.devices.find_by!(name: "heidy-mba").user
  end

  # CodeRabbit #149: in an open-registration zone another registrant can copy a device's public
  # enrollment_ref into its own KEY. Two KEYs with one fingerprint prove nothing: adopt neither, and
  # do not fall back to the typed name (the copy may sit there).
  test "a fingerprint carried by more than one KEY is not picked up" do
    @zone.update!(ns_admin_api_secret_ct: "01" * 32)
    ref = Enrollment.token_ref_for("\x0d" * 16)
    @enr.update!(token_ref: ref)
    real = "heidy-mba-heidy-smith.#{@zone.name}"
    ns = FakeNs.new([ real, "key" ] => ref_rec(real, ref, created_at: @enr.created_at.to_i + 30),
                    [ @name, "key" ] => ref_rec(@name, ref, created_at: @enr.created_at.to_i + 60))

    assert_equal :ambiguous_ref, Ztlp::DevicePickup.check(@enr, ns_client: ns)
    assert_equal "pending", @enr.reload.status
    assert_equal 0, @zone.devices.where(name: [ "heidy-mba", "heidy-mba-heidy-smith" ]).count
  end

  # CodeRabbit #149: an older publication's ACK must not mark a newer enrollment as published.
  test "an ACK for an older enrollment does not mark the current one published" do
    authority!
    d = @zone.devices.create!(name: "heidy-pc", user: @heidy, status: "enrolled", node_id_hex: "44" * 16,
                              noise_pubkey_hex: "55" * 32, enrolled_at: 10.minutes.ago, ns_published_at: nil)
    ns = FakeNs.new
    # While this publication waits for its ACK, another pickup re-enrolls the device.
    ns.define_singleton_method(:register) do |*_a, **_kw|
      Device.where(id: d.id).update_all(enrolled_at: Time.current, noise_pubkey_hex: "56" * 32)
      :ok
    end
    Ztlp::DevicePickup.publish_pending!(ns_client: ns)
    assert_nil d.reload.ns_published_at, "the newer enrollment is still unpublished"
    assert_includes Ztlp::DevicePickup.publish_pending!(ns_client: FakeNs.new).keys, d.ns_name,
                    "the minute retry picks it up"
    assert_not_nil d.reload.ns_published_at
  end

  # CodeRabbit #149: the older write lands AFTER the newer enrollment was published and marked. The NS
  # may now hold the older record, so the marker must be cleared for the minute retry to republish.
  test "a stale write that lands after the newer publication clears the marker" do
    authority!
    d = @zone.devices.create!(name: "heidy-pc", user: @heidy, status: "enrolled", node_id_hex: "44" * 16,
                              noise_pubkey_hex: "55" * 32, enrolled_at: 10.minutes.ago, ns_published_at: nil)
    ns = FakeNs.new
    ns.define_singleton_method(:register) do |*_a, **_kw|
      # Meanwhile another pickup re-enrolls the device; its publication is ACKed and marked first.
      Device.where(id: d.id).update_all(enrolled_at: 1.minute.ago, noise_pubkey_hex: "56" * 32,
                                        ns_published_at: Time.current)
      :ok
    end
    Ztlp::Publisher.publish_device!(d, ns_client: ns)
    assert_nil d.reload.ns_published_at, "the NS may hold the older record: not published"
    assert_includes Ztlp::DevicePickup.publish_pending!(ns_client: FakeNs.new).keys, d.ns_name,
                    "the minute retry republishes the current enrollment"
    assert_not_nil d.reload.ns_published_at
  end

  test "token_ref_for matches the name server's enrollment_ref (first 16 bytes of SHA-256, hex)" do
    assert_equal Digest::SHA256.hexdigest("\x01" * 16)[0, 32], Enrollment.token_ref_for("\x01" * 16)
    assert_equal 32, Enrollment.token_ref_for(SecureRandom.random_bytes(16)).length
  end
end
