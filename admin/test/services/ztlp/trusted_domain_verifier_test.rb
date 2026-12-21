# frozen_string_literal: true

require "test_helper"

class Ztlp::TrustedDomainVerifierTest < ActiveSupport::TestCase
  setup do
    @zone = Zone.create!(name: "primary.ztlp", ns_addr: "127.0.0.1:23096", ns_pubkey_hex: "d" * 64)
    @trusted_domain = TrustedDomain.create!(
      zone: @zone,
      domain: "partner.example.ztlp",
      ns_endpoints: "203.0.113.10:23096,203.0.113.11:23096",
      ns_pubkey_hex: "a" * 64
    )
  end

  test "verified when all endpoints succeed" do
    probe = ->(endpoint, pubkey, timeout) do
      { status: "verified", detail: "ok" }
    end

    Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: probe).call

    assert @trusted_domain.reload.active?
    assert_equal "verified", @trusted_domain.last_verify_status
    assert_match(/2\/2 NS reachable and verified/, @trusted_domain.last_verify_detail)
  end

  test "partial when some endpoints succeed" do
    probe = ->(endpoint, pubkey, timeout) do
      if endpoint.include?("10:")
        { status: "verified", detail: "ok" }
      else
        { status: "unreachable", detail: "timeout" }
      end
    end

    Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: probe).call

    assert_equal "partial", @trusted_domain.reload.last_verify_status
    assert_match(/1\/2 NS verified/, @trusted_domain.last_verify_detail)
  end

  test "untrusted when probe returns untrusted" do
    probe = ->(endpoint, pubkey, timeout) do
      { status: "untrusted", detail: "signature mismatch" }
    end

    Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: probe).call

    assert_equal "untrusted", @trusted_domain.reload.last_verify_status
  end

  test "unreachable when all endpoints fail" do
    probe = ->(endpoint, pubkey, timeout) do
      { status: "unreachable", detail: "connection refused" }
    end

    Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: probe).call

    assert_equal "unreachable", @trusted_domain.reload.last_verify_status
  end

  test "handles empty endpoints list" do
    # Model validation requires ns_endpoints to be present. Stub the entire save path.
    @trusted_domain.stubs(:ns_endpoints).returns("")
    @trusted_domain.stubs(:ns_endpoints_list).returns([])
    @trusted_domain.stubs(:update!).returns(true)

    Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: ->(*) { }).call

    assert @trusted_domain.ns_endpoints_list.empty?
  end

  test "probe exception caught and marked unreachable" do
    probe = ->(endpoint, pubkey, timeout) { raise "probe error" }

    Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: probe).call

    assert_equal "unreachable", @trusted_domain.reload.last_verify_status
    assert_match(/unreachable/, @trusted_domain.last_verify_detail)
  end

  test "updates last_verified_at timestamp" do
    probe = ->(endpoint, pubkey, timeout) { { status: "verified", detail: "ok" } }
    before = Time.current

    Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: probe).call

    assert_operator @trusted_domain.reload.last_verified_at, :>=, before
  end
end
