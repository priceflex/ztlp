# frozen_string_literal: true

# docs/PLAN-gateway-tokens.md 4b: the "Name reservation" panel, the backup path. Check now also
# reads the KEY record at the gateway's name (NS admin API) so the page can say whether the name is
# reserved and for which key; when it is not, the operator pastes the gateway's key and the page
# shows the exact `ztlp-bootstrap --allow-gateway` command to run on the name server box.
require "test_helper"

class GatewayReservationTest < ActionDispatch::IntegrationTest
  KEY = "5f9412dd" + "0a" * 28
  OTHER = "c6f0aa11" + "0b" * 28

  setup do
    @zone = Zone.primary
    @zone.update!(ns_addr: "203.0.113.10:23096", relay_addrs: [ "203.0.113.10:23095" ], relay_secret_ct: "relay-secret-x",
                  ns_admin_api_secret_ct: "01" * 32)
    @gw = @zone.gateways.create!(name: "www", kind: "rust_listen", status: "planned", policy_file: true)
    @svc = @gw.services.create!(name: "www", backend: "172.20.0.2:80", protocol: "http")
  end

  def as(role)
    admin, seed = make_admin(role: role, username: "#{role.tr('_', '-')}-1")
    sign_in_as(admin, seed)
  end

  def stub_ns(svc: [], key: [])
    Ztlp::NsClient.stubs(:list).with { |_port, _secret, **kw| kw[:type] == "svc" }.returns(svc)
    Ztlp::NsClient.stubs(:list).with { |_port, _secret, **kw| kw[:type] == "key" }.returns(key)
  end

  def key_record(pub, name: @gw.ns_name) = { name: name, type: "key", data: { "public_key" => pub } }

  # ── Check now: the KEY lookup ────────────────────────────────────

  test "Check now stores the key the name is reserved for" do
    stub_ns(key: [ key_record(OTHER, name: "other.#{@zone.name}"), key_record(KEY.upcase) ])
    freeze_time do
      assert_equal :not_found, Ztlp::GatewayStatus.check!(@gw)
      @gw.reload
      assert_equal KEY, @gw.reservation_key_hex, "lowercased, and only the record at the gateway's name"
      assert_equal Time.current, @gw.reservation_checked_at
    end
  end

  test "Check now asks the NS admin API for KEY records of the zone" do
    Ztlp::NsClient.stubs(:list).with { |_p, _s, **kw| kw[:type] == "svc" }.returns([])
    Ztlp::NsClient.expects(:list).with { |_p, secret, **kw| kw[:type] == "key" && kw[:zone] == @zone.name && secret == "01" * 32 }
                  .returns([])
    Ztlp::GatewayStatus.check!(@gw)
  end

  test "no KEY record clears the stored key" do
    @gw.update!(reservation_key_hex: KEY, reservation_checked_at: 1.day.ago)
    Ztlp::NsClient.stubs(:list).with { |_p, _s, **kw| kw[:type] == "svc" }.returns([])
    Ztlp::NsClient.stubs(:list).with { |_p, _s, **kw| kw[:type] == "key" }.returns([])
    # Batched path (what the job uses): an empty zone KEY list clears the stored key.
    Ztlp::GatewayStatus.check!(@gw, records: { svc: {}, key: {} })
    @gw.reload
    assert_nil @gw.reservation_key_hex
    assert @gw.reservation_checked_at > 1.minute.ago
  end

  test "an unbatched lookup that finds no KEY record leaves the stored key alone" do
    # Without pre-fetched records, nil is ambiguous (could be a swallowed transport failure),
    # so check! does not clear — same contract as the transport-error test below.
    @gw.update!(reservation_key_hex: KEY, reservation_checked_at: 1.day.ago)
    stub_ns(key: [])
    Ztlp::GatewayStatus.check!(@gw)
    @gw.reload
    assert_equal KEY, @gw.reservation_key_hex
  end

  test "a transport error on the KEY lookup leaves the stored values alone" do
    checked = 2.hours.ago.change(usec: 0)
    @gw.update!(reservation_key_hex: KEY, reservation_checked_at: checked)
    Ztlp::NsClient.stubs(:list).with { |_p, _s, **kw| kw[:type] == "svc" }.returns([])
    Ztlp::NsClient.stubs(:list).with { |_p, _s, **kw| kw[:type] == "key" }.raises(Errno::ECONNREFUSED)
    assert_equal :not_found, Ztlp::GatewayStatus.check!(@gw)
    @gw.reload
    assert_equal KEY, @gw.reservation_key_hex
    assert_equal checked, @gw.reservation_checked_at
  end

  # ── The panel ────────────────────────────────────────────────────

  test "before any check the panel says to press Check now" do
    as("admin")
    get service_path(@svc)
    assert_select "[data-name-reservation]", text: /Not checked yet - press Check now/
  end

  test "a reserved name shows the key prefix and the reserve form is still available for replacement" do
    @gw.update!(reservation_key_hex: KEY, reservation_checked_at: Time.current)
    as("admin")
    get service_path(@svc)
    assert_select "[data-name-reservation]", text: /Reserved for key #{KEY[0, 12]}\.\.\./
    # GW-KEY-1: the reserve form stays visible (for replacement), with the confirm checkbox
    assert_select "form[action='#{reserve_key_service_path(@svc)}'] input[name='gateway_key']"
    # Fix: the checkbox shows for ANY reservation — an operator pasting a new key over it
    # can check replace on the very first submit (the guard consults the live NS anyway).
    assert_select "form[action='#{reserve_key_service_path(@svc)}'] input[type='checkbox'][name='replace'][value='1']"
  end

  test "a name that is not reserved offers the key field" do
    @gw.update!(reservation_checked_at: Time.current)
    as("admin")
    get service_path(@svc)
    assert_select "[data-name-reservation]", text: /Not reserved yet/
    assert_select "form[action='#{reserve_key_service_path(@svc)}'] input[name='gateway_key']"
  end

  test "pasting the key shows the exact bootstrap command and audits the prefix only" do
    @gw.update!(reservation_checked_at: Time.current)
    as("admin")
    post expected_key_service_path(@svc), params: { expected_key_hex: "  #{KEY.upcase} \n" }
    assert_redirected_to service_path(@svc)
    assert_equal KEY, @gw.reload.expected_key_hex
    log = AuditLog.find_by!(action: "gateway.expected_key")
    assert_equal({ "fqdn" => @gw.ns_name, "key_prefix" => KEY[0, 12] }, log.details)

    follow_redirect!
    assert_select "[data-name-reservation] [data-bootstrap-command]", text: "sudo ./ztlp-bootstrap --allow-gateway #{@gw.ns_name}=#{KEY}"
    assert_match(/Run this in the directory holding ztlp-bootstrap on the name server box \(usually \/home\/ubuntu\), then press Check now\./,
                 response.body)
  end

  test "a key that is not 64 hex is refused and nothing is stored" do
    as("admin")
    [ "abc", "zz" * 32, KEY + "00", "#{KEY[0, 63]}\n1" ].each do |bad|
      post expected_key_service_path(@svc), params: { expected_key_hex: bad }
      assert_redirected_to service_path(@svc)
      assert_nil @gw.reload.expected_key_hex
    end
    follow_redirect!
    assert_match(/64 hex/, response.body)
    refute AuditLog.exists?(action: "gateway.expected_key")
  end

  test "a reservation for a different key than the pasted one is shown as a mismatch" do
    @gw.update!(reservation_key_hex: OTHER, expected_key_hex: KEY, reservation_checked_at: Time.current)
    as("admin")
    get service_path(@svc)
    assert_select "[data-reservation-mismatch]",
                  text: /The name is reserved for a different key than the one you pasted\. The gateway with key #{KEY[0, 12]}\S* cannot publish\./
    assert_select "[data-reservation-mismatch]", text: /#{OTHER[0, 12]}/
  end

  test "matching keys show no mismatch" do
    @gw.update!(reservation_key_hex: KEY, expected_key_hex: KEY, reservation_checked_at: Time.current)
    as("admin")
    get service_path(@svc)
    assert_select "[data-reservation-mismatch]", count: 0
  end

  test "only operators can set the key or see the panel" do
    %w[helpdesk read_only].each do |role|
      reset!
      as(role)
      post expected_key_service_path(@svc), params: { expected_key_hex: KEY }
      assert_response :forbidden
      get service_path(@svc)
      assert_select "[data-name-reservation]", count: 0
    end
    assert_nil @gw.reload.expected_key_hex
  end

  test "a service in another zone is not found" do
    other = Zone.create!(name: "other.ztlp", ns_addr: "203.0.113.11:23096")
    ogw = other.gateways.create!(name: "x", kind: "rust_listen", status: "planned")
    osvc = ogw.services.create!(name: "x", backend: "1.2.3.4:80")
    as("admin")
    post expected_key_service_path(osvc), params: { expected_key_hex: KEY }
    assert_response :not_found
    assert_nil ogw.reload.expected_key_hex
  end

  test "pasting a key for an unreserved name points at the command" do
    @gw.update!(reservation_checked_at: Time.current)
    as("admin")
    post expected_key_service_path(@svc), params: { expected_key_hex: KEY }
    assert_equal "Gateway key saved. Run the command under Name reservation on the name server box.", flash[:notice]
  end

  test "pasting a key for a name reserved meanwhile asks to compare, not to run a hidden command" do
    @gw.update!(reservation_key_hex: OTHER, reservation_checked_at: Time.current)
    as("admin")
    post expected_key_service_path(@svc), params: { expected_key_hex: KEY }
    assert_equal KEY, @gw.reload.expected_key_hex
    assert_no_match(/Run the command/, flash[:notice])
    assert_match(/already reserved/, flash[:notice])
    assert_match(/compare/i, flash[:notice])
  end

  # ── GW-KEY-1 fix: the fallback command gate ──────────────────────
  # The collapsible ztlp-bootstrap command stays visible while the reservation is
  # unproven (no KEY at the name, or the pasted key differs from the reserved one)
  # and hides only once the row is reserved AND the pasted key matches it.

  test "the fallback command shows for an unreserved name with a pasted key" do
    @gw.update!(reservation_checked_at: Time.current)
    as("admin")
    post expected_key_service_path(@svc), params: { expected_key_hex: KEY }
    follow_redirect!
    assert_select "[data-bootstrap-fallback]"
    assert_select "[data-bootstrap-command]", text: "sudo ./ztlp-bootstrap --allow-gateway #{@gw.ns_name}=#{KEY}"
  end

  test "the fallback command hides once the row is reserved for the pasted key" do
    @gw.update!(reservation_key_hex: KEY, expected_key_hex: KEY, reservation_checked_at: Time.current)
    as("admin")
    get service_path(@svc)
    assert_select "[data-bootstrap-fallback]", count: 0
  end

  test "the fallback command shows while the pasted key differs from the reserved one" do
    @gw.update!(reservation_key_hex: OTHER, expected_key_hex: KEY, reservation_checked_at: Time.current)
    as("admin")
    get service_path(@svc)
    assert_select "[data-bootstrap-fallback]"
    assert_select "[data-bootstrap-command]", text: "sudo ./ztlp-bootstrap --allow-gateway #{@gw.ns_name}=#{KEY}"
  end
end
