# frozen_string_literal: true

# GW-KEY-1: reserve or replace the gateway KEY record from the Service page (no SSH).
# POST /services/:id/reserve_key publishes the permanent name reservation over the
# signed wire register (Ztlp::Publisher.publish_gateway_key! -> NsClient.register with
# the zone authority seed), the panel-side equivalent of `ztlp-bootstrap --allow-gateway`.
#
# Covers: valid 64-hex key publishes the KEY record (exact data shape + authority seed +
# gateway ns_name) and redirects with a notice; invalid keys are refused with an alert and
# NO NS publish; a different existing key is refused unless replace: "1" is checked;
# read_only is refused (operator required); the NS refusal path redirects with an alert and
# leaves the row unreserved; audit rows carry key prefixes only.
require "test_helper"

class ReserveGatewayKeyTest < ActionDispatch::IntegrationTest
  KEY = "5f9412dd" + "0a" * 28
  OTHER = "c6f0aa11" + "0b" * 28

  # Records every register() call the Publisher makes (same seam as PublisherTest::FakeNs).
  class FakeNs
    attr_reader :calls

    def initialize(throw: nil)
      @throw = throw
      @calls = []
    end

    def register(ns_addr, timeout, name:, type:, data:, seed:)
      @calls << { ns_addr: ns_addr, timeout: timeout, name: name, type: type, data: data, seed: seed }
      raise @throw if @throw
      :ok
    end
  end

  setup do
    @seed_hex, @authority_pub = Ztlp::Ed25519.generate
    @zone = Zone.primary
    @zone.update!(ns_addr: "203.0.113.10:23096", relay_addrs: [ "203.0.113.10:23095" ],
                  relay_secret_ct: "relay-secret-x", ns_admin_api_secret_ct: "01" * 32,
                  authority_seed_ct: @seed_hex)
    @gw = @zone.gateways.create!(name: "www", kind: "rust_listen", status: "planned", policy_file: true)
    @svc = @gw.services.create!(name: "www", backend: "172.20.0.2:80", protocol: "http")
    @ns = FakeNs.new
    @admin, @seed = make_admin(role: "admin", username: "reserve-key-admin")
    sign_in_as(@admin, @seed)
    # The controller calls Ztlp::Publisher.publish_gateway_key! with the real NsClient;
    # swap the class-level default for the recording fake (Publisher's ns_client: seam).
    Ztlp::Publisher.stubs(:call_register).with do |_ns_client, _addr, **kw|
      kw[:type] == "key"
    end.raises(NoMethodError, "unstubbed") # safety net: tests that do not stub must not hit the wire
    # The replace guard consults the live NS (ServiceRegistrar.key_lookup -> NsClient.list);
    # default: no KEY record on the NS, so the guard sees "not reserved" (live wins over a
    # stale cached column). Tests with a cached reservation stub this to the record they need.
    stub_live_key(nil)
  end

  # Stub the live KEY lookup the replace guard makes. Same pattern as
  # gateway_reservation_test.rb#stub_ns (mocha block stubs do not run in this harness —
  # see republisher_test.rb — so use .with{...}/.returns). `pub` = the public_key the NS
  # holds at the gateway's name, nil = no KEY record there (proves "not reserved").
  # Also stubs the SVC list (the guard only lists keys, but an unexpected svc call must
  # not hit the real wire either).
  def stub_live_key(pub)
    records = pub.nil? ? [] : [ { name: @gw.ns_name, type: "key", data: { "public_key" => pub } } ]
    Ztlp::NsClient.stubs(:list).with { |_p, _s, **kw| kw[:type] == "key" }.returns(records)
    Ztlp::NsClient.stubs(:list).with { |_p, _s, **kw| kw[:type] == "svc" }.returns([])
  end

  def stub_publish(throw: nil)
    Ztlp::Publisher.stubs(:call_register).with do |_ns_client, addr, **kw|
      @last_addr = addr
      @last_kw = kw
      true
    end.returns(throw || :ok)
  end

  # ── Valid key publishes the signed KEY record ─────────────────────

  test "a valid 64-hex key publishes the KEY record at the gateway's name and redirects with a notice" do
    stub_publish

    post reserve_key_service_path(@svc), params: { gateway_key: KEY.upcase }

    assert_redirected_to service_path(@svc)
    assert_match(/Reserved www\.test\.ztlp for key #{KEY[0, 12]}\.\.\./, flash[:notice])

    call = @last_kw
    assert_equal @zone.ns_publish_addr, @last_addr
    assert_equal @gw.ns_name, call[:name], "the record is registered at the gateway's FQDN"
    assert_equal "key", call[:type]
    assert_equal Ztlp::Records.gateway_key_data(KEY), call[:data]
    assert_equal({ "algorithm" => "Ed25519", "public_key" => KEY, "registered_by" => "zone-authority" }, call[:data])
    assert_equal @seed_hex, call[:seed], "signed with the zone authority seed"

    # The row now shows reserved (the page must say Reserved immediately after the redirect).
    @gw.reload
    assert_equal KEY, @gw.reservation_key_hex
    assert_equal KEY, @gw.expected_key_hex
    assert_not_nil @gw.reservation_checked_at
    follow_redirect!
    assert_select "[data-name-reservation]", text: /Reserved for key #{KEY[0, 12]}\.\.\./
  end

  test "the key is stripped and downcased before publishing" do
    stub_publish
    post reserve_key_service_path(@svc), params: { gateway_key: "  #{KEY.upcase} \n" }
    assert_redirected_to service_path(@svc)
    assert_equal KEY, @last_kw[:data]["public_key"]
    assert_equal KEY, @gw.reload.reservation_key_hex
  end

  test "the audit row carries the fqdn and key prefix only" do
    stub_publish
    post reserve_key_service_path(@svc), params: { gateway_key: KEY }
    log = AuditLog.find_by!(action: "service.reserve_gateway_key")
    assert_equal "Gateway", log.target_type
    assert_equal @gw.id, log.target_id
    assert_equal({ "fqdn" => @gw.ns_name, "key_prefix" => KEY[0, 12] }, log.details)
    refute_includes log.details.to_json, KEY, "the full key never enters the audit row"
  end

  test "the Publisher audits ns.publish for the KEY record with name/type/result only" do
    stub_publish
    post reserve_key_service_path(@svc), params: { gateway_key: KEY }
    row = AuditLog.where(action: "ns.publish", target_type: "Gateway", target_id: @gw.id).last
    assert_equal "ok", row.status
    assert_equal({ "name" => @gw.ns_name, "type" => "key", "result" => "ok" }, row.details)
  end

  # ── Invalid keys: refused, nothing published ──────────────────────

  test "a key that is not 64 hex is refused with an alert and publishes nothing" do
    [ "abc", "zz" * 32, KEY + "00", KEY[0, 63], "", "   " ].each do |bad|
      post reserve_key_service_path(@svc), params: { gateway_key: bad }
      assert_redirected_to service_path(@svc)
      assert_match(/64 hex/, flash[:alert])
    end
    assert_empty @ns.calls
    assert_nil @gw.reload.reservation_key_hex
    refute AuditLog.exists?(action: "service.reserve_gateway_key")
    follow_redirect!
    assert_match(/64 hex/, response.body)
  end

  test "a missing gateway_key param is refused like a blank one" do
    post reserve_key_service_path(@svc), params: {}
    assert_redirected_to service_path(@svc)
    assert_match(/64 hex/, flash[:alert])
    assert_nil @gw.reload.reservation_key_hex
  end

  # ── Replacement: refused without confirm, allowed with it ─────────

  test "a different existing key is refused unless replace is checked" do
    @gw.update!(reservation_key_hex: OTHER, reservation_checked_at: Time.current)
    stub_live_key(OTHER) # the live NS agrees with the cache

    post reserve_key_service_path(@svc), params: { gateway_key: KEY }

    assert_redirected_to service_path(@svc)
    assert_match(/already reserved for key #{OTHER[0, 12]}\.\.\./, flash[:alert])
    assert_match(/Replace existing key/, flash[:alert])
    assert_empty @ns.calls, "no NS write without the confirmation"
    assert_equal OTHER, @gw.reload.reservation_key_hex, "the old reservation is untouched"
    refute AuditLog.exists?(action: "service.reserve_gateway_key")
  end

  test "the live NS reservation alone triggers the replace guard even when the cache is stale" do
    # Cache says KEY (stale), the live NS holds OTHER, the operator pastes a THIRD key
    # without checking replace: the guard consults the live NS (not the stale cache),
    # refreshes the cached reservation, and asks the operator to confirm the replacement.
    @gw.update!(reservation_key_hex: KEY, reservation_checked_at: Time.current)
    stub_live_key(OTHER)

    post reserve_key_service_path(@svc), params: { gateway_key: "ee" + "11" * 31 }

    assert_redirected_to service_path(@svc)
    assert_match(/already reserved for key #{OTHER[0, 12]}\.\.\./, flash[:alert])
    assert_match(/Replace existing key/, flash[:alert])
    assert_empty @ns.calls, "no NS write without the confirmation"
    assert_equal OTHER, @gw.reload.reservation_key_hex, "the cached reservation is refreshed from the live NS"
    refute AuditLog.exists?(action: "service.reserve_gateway_key")
  end

  test "a live lookup failure degrades to the cached reservation instead of breaking" do
    @gw.update!(reservation_key_hex: OTHER, reservation_checked_at: Time.current)
    # Re-stub the live KEY lookup to fail (a later stub replaces the setup's .returns).
    Ztlp::NsClient.stubs(:list).with { |_p, _s, **kw| kw[:type] == "key" }
                   .raises(Ztlp::NsClient::NsError.new(0x0C, "timeout"))

    post reserve_key_service_path(@svc), params: { gateway_key: KEY }

    assert_redirected_to service_path(@svc)
    assert_match(/already reserved for key #{OTHER[0, 12]}\.\.\./, flash[:alert])
    assert_equal OTHER, @gw.reload.reservation_key_hex
  end

  test "a live NS with no KEY record lets the reservation through even with a stale cache" do
    @gw.update!(reservation_key_hex: OTHER, reservation_checked_at: 3.days.ago)
    stub_live_key(nil) # the NS proves the name is not reserved
    stub_publish

    post reserve_key_service_path(@svc), params: { gateway_key: KEY }

    assert_redirected_to service_path(@svc)
    assert_match(/Reserved www\.test\.ztlp for key/, flash[:notice])
    assert_equal KEY, @gw.reload.reservation_key_hex
  end

  test "replace: \"1\" publishes the new key over the old one and audits both prefixes" do
    @gw.update!(reservation_key_hex: OTHER, reservation_checked_at: Time.current)
    stub_live_key(OTHER)
    stub_publish

    post reserve_key_service_path(@svc), params: { gateway_key: KEY, replace: "1" }

    assert_redirected_to service_path(@svc)
    assert_match(/Replaced the reservation for www\.test\.ztlp/, flash[:notice])
    assert_equal KEY, @last_kw[:data]["public_key"]
    assert_equal KEY, @gw.reload.reservation_key_hex

    log = AuditLog.find_by!(action: "service.reserve_gateway_key")
    assert_equal({ "fqdn" => @gw.ns_name, "key_prefix" => KEY[0, 12], "old_key_prefix" => OTHER[0, 12] }, log.details)
  end

  test "the same key as the existing reservation needs no replace flag" do
    @gw.update!(reservation_key_hex: KEY, reservation_checked_at: Time.current)
    stub_live_key(KEY)
    stub_publish

    post reserve_key_service_path(@svc), params: { gateway_key: KEY }

    assert_redirected_to service_path(@svc)
    assert_match(/Reserved www\.test\.ztlp for key/, flash[:notice])
    assert_equal KEY, @last_kw[:data]["public_key"]
  end

  test "replace: \"1\" is not required when nothing is reserved yet" do
    stub_publish
    post reserve_key_service_path(@svc), params: { gateway_key: KEY }
    assert_redirected_to service_path(@svc)
    assert_equal KEY, @last_kw[:data]["public_key"]
  end

  # ── Authorization: operator required ──────────────────────────────

  test "read_only is forbidden and publishes nothing" do
    @admin.update!(role: "read_only")
    sign_in_as(@admin, @seed)

    post reserve_key_service_path(@svc), params: { gateway_key: KEY }

    assert_response :forbidden
    assert_nil @gw.reload.reservation_key_hex
    refute AuditLog.exists?(action: "service.reserve_gateway_key")
  end

  test "helpdesk is forbidden (same operator gate as the other service mutations)" do
    @admin.update!(role: "helpdesk")
    sign_in_as(@admin, @seed)

    post reserve_key_service_path(@svc), params: { gateway_key: KEY }

    assert_response :forbidden
    assert_nil @gw.reload.reservation_key_hex
  end

  test "a service in another zone is not found" do
    other = Zone.create!(name: "other-zone.ztlp", ns_addr: "203.0.113.11:23096")
    ogw = other.gateways.create!(name: "x", kind: "rust_listen", status: "planned")
    osvc = ogw.services.create!(name: "x", backend: "1.2.3.4:80")

    post reserve_key_service_path(osvc), params: { gateway_key: KEY }

    assert_response :not_found
    assert_nil ogw.reload.reservation_key_hex
  end

  # ── NS failure paths ──────────────────────────────────────────────

  test "an NS refusal redirects with an alert, keeps the pasted key for the fallback, and leaves the row unreserved" do
    boom = Ztlp::NsClient::NsError.new(0x06, "key_overwrite")
    Ztlp::Publisher.stubs(:call_register).raises(boom)

    post reserve_key_service_path(@svc), params: { gateway_key: KEY }

    assert_redirected_to service_path(@svc)
    assert_match(/name server refused the reservation/, flash[:alert])
    assert_match(/key_overwrite/, flash[:alert])
    assert_nil @gw.reload.reservation_key_hex, "a refused publish must not mark the row reserved"
    # Fix: the format-valid key survives the failed publish so the collapsible
    # ztlp-bootstrap --allow-gateway fallback is immediately available.
    assert_equal KEY, @gw.reload.expected_key_hex
    follow_redirect!
    assert_select "[data-bootstrap-fallback]"
    assert_select "[data-bootstrap-command]", text: "sudo ./ztlp-bootstrap --allow-gateway #{@gw.ns_name}=#{KEY}"
    refute AuditLog.exists?(action: "service.reserve_gateway_key")
  end

  test "a zone without an authority seed is refused before any NS call" do
    @zone.update!(authority_seed_ct: nil)
    stub_publish

    post reserve_key_service_path(@svc), params: { gateway_key: KEY }

    assert_redirected_to service_path(@svc)
    assert_match(/name server refused/, flash[:alert])
    assert_nil @gw.reload.reservation_key_hex
  end

  # ── The view ──────────────────────────────────────────────────────

  test "the panel offers the reserve button and keeps the bootstrap command as a fallback" do
    @gw.update!(reservation_checked_at: Time.current)
    get service_path(@svc)
    assert_select "form[action='#{reserve_key_service_path(@svc)}']" do
      assert_select "input[name='gateway_key']"
      assert_select "button[type='submit']", text: /Reserve key on name server/
    end
    # CSP-clean: the panel itself carries no inline script or onclick handler (the layout's
    # external JS bundle is fine; assert on the reservation fragment only).
    panel = response.body[/<div class="panel" data-name-reservation>.*?<div class="panel">/m]
    refute_nil panel, "reservation panel fragment not found"
    refute_match(/onclick=/, panel)
    refute_match(/<script/, panel)
  end

  test "a reserved name with a different expected key shows the replace checkbox" do
    @gw.update!(reservation_key_hex: OTHER, expected_key_hex: KEY, reservation_checked_at: Time.current)
    get service_path(@svc)
    assert_select "form[action='#{reserve_key_service_path(@svc)}'] input[type='checkbox'][name='replace'][value='1']"
  end

  test "a reserved name with a matching expected key still shows the replace checkbox" do
    # Fix: an operator replacing the key of an ALREADY-reserved name can check replace on
    # the very first submit (the guard consults the live NS anyway).
    @gw.update!(reservation_key_hex: OTHER, expected_key_hex: OTHER, reservation_checked_at: Time.current)
    get service_path(@svc)
    assert_select "form[action='#{reserve_key_service_path(@svc)}'] input[type='checkbox'][name='replace'][value='1']"
  end

  test "an unreserved name shows no replace checkbox" do
    @gw.update!(reservation_checked_at: Time.current)
    get service_path(@svc)
    assert_select "form[action='#{reserve_key_service_path(@svc)}'] input[type='checkbox'][name='replace']", count: 0
  end
end
