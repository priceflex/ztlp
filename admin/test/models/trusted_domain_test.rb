# frozen_string_literal: true

require "test_helper"

class TrustedDomainTest < ActiveSupport::TestCase
  setup do
    @zone = Zone.create!(name: "primary.ztlp", ns_addr: "127.0.0.1:23096", ns_pubkey_hex: "d" * 64)
    @trusted_domain = TrustedDomain.new(
      zone: @zone,
      domain: "partner.example.ztlp",
      ns_endpoints: "203.0.113.10:23096",
      ns_pubkey_hex: "a" * 64
    )
  end

  test "valid trusted domain" do
    assert @trusted_domain.valid?
  end

  test "requires domain" do
    @trusted_domain.domain = nil
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:domain], "can't be blank"
  end

  test "normalizes domain to lowercase" do
    @trusted_domain.domain = "PARTNER.EXAMPLE.ZTLP"
    @trusted_domain.valid?
    assert_equal "partner.example.ztlp", @trusted_domain.domain
  end

  test "rejects domain equal to zone name" do
    @trusted_domain.domain = @zone.name
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:domain], "cannot be equal to the zone name"
  end

  test "validates ns_pubkey_hex format" do
    @trusted_domain.ns_pubkey_hex = "short"
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:ns_pubkey_hex], "is invalid"
  end

  test "requires ns_pubkey_hex" do
    @trusted_domain.ns_pubkey_hex = nil
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:ns_pubkey_hex], "can't be blank"
  end

  test "validates ns_endpoints format" do
    @trusted_domain.ns_endpoints = "not-a-valid-endpoint"
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:ns_endpoints], "entry 1 must be host:port"
  end

  test "validates ns_endpoints port range" do
    @trusted_domain.ns_endpoints = "203.0.113.10:99999"
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:ns_endpoints], "entry 1 has invalid port"
  end

  test "rejects empty ns_endpoints" do
    @trusted_domain.ns_endpoints = ""
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:ns_endpoints], "cannot be empty"
  end

  test "caps ns_endpoints at MAX_ENDPOINTS" do
    @trusted_domain.ns_endpoints = (1..9).map { |i| "203.0.113.#{i}:23096" }.join(",")
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:ns_endpoints], "too many endpoints (max 8)"
  end

  test "accepts exactly MAX_ENDPOINTS endpoints" do
    @trusted_domain.ns_endpoints = (1..Ztlp::TrustedDomainVerifier::MAX_ENDPOINTS).map { |i|
      "203.0.113.#{i}:23096"
    }.join(",")
    assert @trusted_domain.valid?, @trusted_domain.errors.full_messages.to_sentence
    assert_equal Ztlp::TrustedDomainVerifier::MAX_ENDPOINTS, @trusted_domain.ns_endpoints_list.size
  end

  test "enforces unique domain per zone" do
    @trusted_domain.save!
    duplicate = TrustedDomain.new(
      zone: @zone,
      domain: @trusted_domain.domain,
      ns_endpoints: "203.0.113.11:23096",
      ns_pubkey_hex: "b" * 64
    )
    assert_not duplicate.valid?
    assert_includes duplicate.errors[:domain], "is already taken for this zone"
  end

  test "allows same domain in different zone" do
    other_zone = Zone.create!(name: "secondary.ztlp", ns_addr: "127.0.0.1:23097", ns_pubkey_hex: "e" * 64)
    @trusted_domain.save!
    other = TrustedDomain.new(
      zone: other_zone,
      domain: @trusted_domain.domain,
      ns_endpoints: "203.0.113.12:23096",
      ns_pubkey_hex: "c" * 64
    )
    assert other.valid?
  end

  test "validates direction inclusion" do
    @trusted_domain.direction = "invalid"
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:direction], "is not included in the list"
  end

  test "validates status inclusion" do
    @trusted_domain.status = "invalid"
    assert_not @trusted_domain.valid?
    assert_includes @trusted_domain.errors[:status], "is not included in the list"
  end

  test "active? paused? revoked? predicates" do
    @trusted_domain.status = "active"
    assert @trusted_domain.active?
    assert_not @trusted_domain.paused?
    assert_not @trusted_domain.revoked?

    @trusted_domain.status = "paused"
    assert_not @trusted_domain.active?
    assert @trusted_domain.paused?
    assert_not @trusted_domain.revoked?

    @trusted_domain.status = "revoked"
    assert_not @trusted_domain.active?
    assert_not @trusted_domain.paused?
    assert @trusted_domain.revoked?
  end

  test "rotate_secret! generates new secret" do
    @trusted_domain.save!
    old_secret = @trusted_domain.lookup_secret_ct
    @trusted_domain.rotate_secret!
    assert_not_equal old_secret, @trusted_domain.lookup_secret_ct
    assert_equal 64, @trusted_domain.lookup_secret_ct.length
  end

  test "ns_endpoints_list splits comma-separated" do
    @trusted_domain.ns_endpoints = "203.0.113.10:23096, 203.0.113.11:23096"
    assert_equal [ "203.0.113.10:23096", "203.0.113.11:23096" ], @trusted_domain.ns_endpoints_list
  end

  test "ns_endpoints_text= joins and trims" do
    @trusted_domain.ns_endpoints_text = "  203.0.113.10:23096,  203.0.113.11:23096  "
    assert_equal "203.0.113.10:23096,203.0.113.11:23096", @trusted_domain.ns_endpoints
  end

  test "lookup_secret encrypted at rest" do
    @trusted_domain.save!
    raw = @trusted_domain.read_attribute_before_type_cast(:lookup_secret_ct)
    assert_not_equal @trusted_domain.lookup_secret_ct, raw
  end

  test "default direction is mutual" do
    assert_equal "mutual", TrustedDomain.new.direction
  end

  test "default status is active" do
    assert_equal "active", TrustedDomain.new.status
  end
end
