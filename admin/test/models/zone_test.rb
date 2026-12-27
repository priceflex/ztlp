# frozen_string_literal: true

require "test_helper"

# Zone.primary creates the zone on first use. It must come from the deployment's
# ZTLP_ZONE / ZTLP_NS_ADDR (docker-compose.yml sets both), never a hard-coded name
# or a 0.0.0.0 placeholder address.
class ZonePrimaryTest < ActiveSupport::TestCase
  setup do
    @saved = ENV.to_h.slice("ZTLP_ZONE", "ZTLP_NS_ADDR")
    Zone.delete_all
  end

  teardown do
    %w[ZTLP_ZONE ZTLP_NS_ADDR].each { |k| @saved.key?(k) ? ENV[k] = @saved[k] : ENV.delete(k) }
  end

  test "created from ZTLP_ZONE and ZTLP_NS_ADDR" do
    ENV["ZTLP_ZONE"] = "acme.ztlp"
    ENV["ZTLP_NS_ADDR"] = "10.0.0.5:23096"
    z = Zone.primary
    assert_equal "acme.ztlp", z.name
    assert_equal "10.0.0.5:23096", z.ns_addr
  end

  test "an existing zone is returned unchanged" do
    Zone.create!(name: "first.ztlp", ns_addr: "1.2.3.4:23096")
    ENV["ZTLP_ZONE"] = "other.ztlp"
    assert_equal "first.ztlp", Zone.primary.name
    assert_equal 1, Zone.count
  end

  test "without ZTLP_ZONE it refuses to invent a zone" do
    ENV.delete("ZTLP_ZONE")
    assert_raises(KeyError) { Zone.primary }
    assert_equal 0, Zone.count
  end

  test "authority_seed_ct must be the 64-hex seed" do
    ENV["ZTLP_ZONE"] = "acme.ztlp"
    z = Zone.primary
    z.authority_seed_ct = [ "x" * 32 ].pack("m")
    assert_not z.valid?
    z.authority_seed_ct = "ab" * 32
    assert z.valid?
  end

  test "relay_addrs must be IP-literal SocketAddr syntax (hostname relays rejected)" do
    ENV["ZTLP_ZONE"] = "relaytest.ztlp"
    z = Zone.primary

    # Hostname relays are rejected: the agent dials relays as SocketAddr and would
    # refuse a hostname with BadRelay, discarding the whole signed policy.
    z.relay_addrs = [ "relay1.example.ztlp:23099" ]
    assert_not z.valid?, "hostname relay must be rejected"
    assert_match(/IP literal/i, z.errors[:relay_addrs].first)

    # Valid IPv4:port entries are accepted.
    z.relay_addrs = [ "203.0.113.10:23099", "10.0.0.9:23095" ]
    assert z.valid?

    # Valid bracketed IPv6 entries are accepted.
    z.relay_addrs = [ "[2001:db8::1]:23099" ]
    assert z.valid?

    # Unbracketed IPv6 is rejected (SocketAddr splits at the wrong colon).
    z.relay_addrs = [ "2001:db8::1:23099" ]
    assert_not z.valid?, "unbracketed IPv6 must be rejected"

    # Bracketed IPv4 is rejected (SocketAddr rejects brackets on IPv4).
    z.relay_addrs = [ "[203.0.113.7]:23099" ]
    assert_not z.valid?, "bracketed IPv4 must be rejected"

    # Port 0 is rejected (must be 1-65535).
    z.relay_addrs = [ "203.0.113.10:0" ]
    assert_not z.valid?, "port 0 must be rejected"

    # Port 65536 is rejected.
    z.relay_addrs = [ "203.0.113.10:65536" ]
    assert_not z.valid?, "port 65536 must be rejected"

    # Empty list is valid (no relays).
    z.relay_addrs = []
    assert z.valid?
  end
end
