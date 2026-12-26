# frozen_string_literal: true

require "test_helper"

class ServiceTest < ActiveSupport::TestCase
  test "backend must be host:port (no whitespace, newlines or markup)" do
    gw = Zone.primary.gateways.create!(name: "gwv", kind: "rust_listen")
    ok = gw.services.new(name: "a1", backend: "10.0.0.5:8080")
    assert ok.valid?, ok.errors.full_messages.inspect
    assert gw.services.new(name: "a2", backend: "http://wiki.lan:80").valid?
    assert gw.services.new(name: "a3", backend: "[fd00::5]:443").valid?
    [ "10.0.0.5:80\nallow = [\"*\"]", "<script>x</script>:80", "host only", "10.0.0.5" ].each do |bad|
      refute gw.services.new(name: "a4", backend: bad).valid?, "accepted #{bad.inspect}"
    end
  end

  # SEC-123: "default" is the gateway's reserved FALLBACK policy name — a
  # service with that name would silently widen the fallback for every
  # backend whose policy entry was omitted. The panel reserves it for every
  # gateway kind, on create AND on update.
  test "SEC-123: the reserved policy name 'default' is refused for a service" do
    gw = Zone.primary.gateways.create!(name: "gwdef", kind: "rust_listen")
    bad = gw.services.new(name: "default", backend: "10.0.0.5:8080")
    refute bad.valid?, "a service named 'default' must be refused"
    assert_match(/reserved/, bad.errors[:name].first.to_s)

    # An existing service cannot be RENAMED into the reserved name either.
    svc = gw.services.create!(name: "www", backend: "10.0.0.5:8080")
    svc.name = "default"
    refute svc.valid?, "renaming a service to 'default' must be refused"
    assert_match(/reserved/, svc.errors[:name].first.to_s)

    # Near-miss names stay legal (the reservation is exact, not a prefix ban).
    assert gw.services.new(name: "default2", backend: "10.0.0.5:8080").valid?
    assert gw.services.new(name: "defaults", backend: "10.0.0.5:8080").valid?
    assert gw.services.new(name: "web-default", backend: "10.0.0.5:8080").valid?
  end

  test "SEC-123: the reservation applies to the elixir gateway kind too" do
    gw = Zone.primary.gateways.create!(name: "gwx", kind: "elixir")
    refute gw.services.new(name: "default", backend: "10.0.0.5:8080").valid?
  end

  # CodeRabbit #4/#8: a service row ALREADY named "default" (created before
  # the reservation existed) must stay manageable — the panel cannot rename it
  # and disabling it runs update!(enabled: false). Only the rename INTO
  # "default" is refused; the legacy row keeps its name and stays editable.
  test "SEC-123: a legacy 'default' row stays editable and disablable (CodeRabbit #4/#8)" do
    gw = Zone.primary.gateways.create!(name: "gwleg", kind: "rust_listen")
    legacy = gw.services.create!(name: "legacy-web", backend: "10.0.0.5:8080")
    # Simulate a pre-reservation row: rename it to "default" behind the
    # validation (update_columns skips validations, like the migration does).
    legacy.update_columns(name: "default")

    # Editing the legacy row (any attribute except the name) must succeed.
    assert legacy.update(backend: "10.0.0.6:9090"), legacy.errors.full_messages.inspect
    # Disabling it (set_enabled runs update!(enabled: false)) must succeed.
    assert legacy.update(enabled: false), legacy.errors.full_messages.inspect
    refute legacy.reload.enabled

    # A NEW service named "default" is still refused.
    refute gw.services.new(name: "default", backend: "10.0.0.7:80").valid?
    # Renaming ANOTHER service into "default" is still refused.
    other = gw.services.create!(name: "other-web", backend: "10.0.0.8:80")
    other.name = "default"
    refute other.valid?, "renaming into 'default' must stay refused"
  end
end
