# frozen_string_literal: true

require "test_helper"

class Ztlp::TrustBundleTest < ActiveSupport::TestCase
  setup do
    @zone = Zone.create!(name: "primary.ztlp", ns_addr: "127.0.0.1:23096", ns_pubkey_hex: "d" * 64)
  end

  test "export includes required fields" do
    zone = @zone
    bundle = Ztlp::TrustBundle.export(zone: zone, lookup_secret: "secret123")

    assert bundle.start_with?("ztlp-trust-v1:")
    parsed = Ztlp::TrustBundle.parse(bundle)
    assert_equal zone.name, parsed[:domain]
    assert_equal "secret123", parsed[:lookup_secret]
    assert_instance_of Array, parsed[:ns_endpoints]
  end

  test "export generates lookup_secret when not provided" do
    zone = @zone
    bundle = Ztlp::TrustBundle.export(zone: zone)
    parsed = Ztlp::TrustBundle.parse(bundle)

    assert parsed[:lookup_secret].present?
    assert_equal 64, parsed[:lookup_secret].length
  end

  test "round-trip export and parse" do
    zone = @zone
    bundle = Ztlp::TrustBundle.export(zone: zone)
    parsed = Ztlp::TrustBundle.parse(bundle)

    assert_equal zone.name, parsed[:domain]
    assert_equal zone.ns_pubkey_hex, parsed[:ns_pubkey_hex]
  end

  test "parse rejects missing prefix" do
    assert_raises(Ztlp::TrustBundle::InvalidBundle) do
      Ztlp::TrustBundle.parse("invalid-bundle")
    end
  end

  test "parse rejects wrong version" do
    bad_json = { version: 2, domain: "test.ztlp", ns_endpoints: [], ns_pubkey_hex: "a" * 64 }
    encoded = Base64.urlsafe_encode64(bad_json.to_json, padding: false)
    bundle = "ztlp-trust-v1:#{encoded}"

    assert_raises(Ztlp::TrustBundle::InvalidBundle) { Ztlp::TrustBundle.parse(bundle) }
  end

  test "parse rejects missing domain" do
    bad_json = { version: 1, ns_endpoints: [], ns_pubkey_hex: "a" * 64 }
    encoded = Base64.urlsafe_encode64(bad_json.to_json, padding: false)
    bundle = "ztlp-trust-v1:#{encoded}"

    assert_raises(Ztlp::TrustBundle::InvalidBundle) { Ztlp::TrustBundle.parse(bundle) }
  end

  test "parse rejects ns_endpoints not array" do
    bad_json = { version: 1, domain: "test.ztlp", ns_endpoints: "not-an-array", ns_pubkey_hex: "a" * 64 }
    encoded = Base64.urlsafe_encode64(bad_json.to_json, padding: false)
    bundle = "ztlp-trust-v1:#{encoded}"

    assert_raises(Ztlp::TrustBundle::InvalidBundle) { Ztlp::TrustBundle.parse(bundle) }
  end

  test "parse rejects invalid ns_pubkey_hex" do
    bad_json = { version: 1, domain: "test.ztlp", ns_endpoints: [], ns_pubkey_hex: "short" }
    encoded = Base64.urlsafe_encode64(bad_json.to_json, padding: false)
    bundle = "ztlp-trust-v1:#{encoded}"

    assert_raises(Ztlp::TrustBundle::InvalidBundle) { Ztlp::TrustBundle.parse(bundle) }
  end

  test "parse rejects malformed base64" do
    assert_raises(Ztlp::TrustBundle::InvalidBundle) { Ztlp::TrustBundle.parse("ztlp-trust-v1:not-valid-base64!!!") }
  end

  test "parse allows missing lookup_secret" do
    json = { version: 1, domain: "partner.ztlp", ns_endpoints: [ "203.0.113.10:23096" ], ns_pubkey_hex: "a" * 64 }
    encoded = Base64.urlsafe_encode64(json.to_json, padding: false)
    bundle = "ztlp-trust-v1:#{encoded}"
    parsed = Ztlp::TrustBundle.parse(bundle)

    assert_nil parsed[:lookup_secret]
  end
end
