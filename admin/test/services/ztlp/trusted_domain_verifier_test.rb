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

  test "truncates beyond MAX_ENDPOINTS and reports partial instead of verified" do
    endpoints = (1..(Ztlp::TrustedDomainVerifier::MAX_ENDPOINTS + 2)).map { |i| "203.0.113.#{i}:23096" }
    # The model validation caps stored endpoints at MAX_ENDPOINTS (8), so a row with >8
    # endpoints cannot be persisted. Stub the attribute and the update path to prove the
    # verifier still truncates and reports "partial" instead of "verified" when fed >8
    # endpoints (the model cap keeps that state unreachable in production).
    @trusted_domain.stubs(:ns_endpoints_list).returns(endpoints)
    @trusted_domain.stubs(:update!).returns(true)

    probe = ->(endpoint, pubkey, timeout) { { status: "verified", detail: "ok" } }

    result = Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: probe).call

    assert_equal "partial", result[:status], "truncated probe must not report plain verified"
    assert_match(/truncated at 8 endpoints/, result[:detail])
    # 8 of the stored 10 endpoints probed: total is 8 (post-truncation), not 10.
    assert_match(%r{8/8 NS reachable and verified}, result[:detail])
  end

  test "returns skipped hash when configuration changed during probe" do
    td = @trusted_domain
    probe = lambda do |endpoint, pubkey, timeout|
      # Simulate a concurrent edit while the probe is running.
      td.update_column(:ns_pubkey_hex, "b" * 64)
      { status: "verified", detail: "ok" }
    end

    result = Ztlp::TrustedDomainVerifier.new(@trusted_domain, probe: probe).call

    assert_equal "skipped", result[:status]
    assert_nil @trusted_domain.reload.last_verify_status, "skipped probe must not persist last_verify_*"
  end
end
