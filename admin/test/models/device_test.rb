# frozen_string_literal: true

# ADM-3A (Admin Panel Spec §11 Phase 3): agent fleet check-in — the
# Device model's online/offline and version-drift helpers.
#
# online?            — last accepted check-in (last_checkin_received_at, the
#                      panel's RECEIVED time) within the last 15 min.
#                      Never-checked-in devices fall back to last_seen_at.
#                      ADM-3A R2: the reference is the received time, NOT the
#                      agent's signed last_checkin_at (agent clock skew up to
#                      ±300 s must not shift the window).
# version_drifted?   — the device's agent_version differs from the target.
# fleet_online?      — badge state for the Devices UI (enrolled + online).
require "test_helper"

class DeviceFleetCheckinTest < ActiveSupport::TestCase
  def setup
    @zone = Zone.create!(name: "example.ztlp", ns_addr: "127.0.0.1:9103")
  end

  def build(over = {})
    @zone.devices.build(name: "laptop1", **over)
  end

  # ---------------------------------------------------------------- online?
  #
  # ADM-3A R2: online? measures last_checkin_received_at (panel wall time),
  # not the agent's signed last_checkin_at. A fast-clock agent's signed
  # timestamp 20 minutes old must NOT keep the device online; a slow-clock
  # agent's signed timestamp 10 minutes old must NOT drop it offline.

  test "online? is true when last_checkin_received_at is within 15 minutes" do
    d = build(last_checkin_received_at: 14.minutes.ago)
    assert d.online?
  end

  test "online? is false when last_checkin_received_at is older than 15 minutes" do
    d = build(last_checkin_received_at: 16.minutes.ago)
    refute d.online?
  end

  test "online? is false when there has been no check-in and no last_seen_at" do
    d = build
    refute d.online?
  end

  test "online? falls back to last_seen_at for devices that never checked in" do
    d = build(last_checkin_received_at: nil, last_seen_at: 5.minutes.ago)
    assert d.online?

    stale = build(last_checkin_received_at: nil, last_seen_at: 2.hours.ago)
    refute stale.online?
  end

  test "online? prefers last_checkin_received_at over an older last_seen_at" do
    d = build(last_checkin_received_at: 1.minute.ago, last_seen_at: 3.hours.ago)
    assert d.online?
  end

  test "online? ignores the agent's signed last_checkin_at (clock skew, Greptile #2)" do
    # Fast clock: signed timestamp 20 minutes in the future-ish relative to
    # received time — but the RECEIVED time is 16 minutes old, so the device
    # is offline regardless of what the agent's clock claims.
    fast = build(last_checkin_received_at: 16.minutes.ago,
                 last_checkin_at: 20.minutes.from_now)
    refute fast.online?

    # Slow clock: signed timestamp is 10 minutes old (would look "online" if
    # measured against the agent clock) but the panel received it 16 minutes
    # ago — offline is correct.
    slow = build(last_checkin_received_at: 16.minutes.ago,
                 last_checkin_at: 10.minutes.ago)
    refute slow.online?
  end

  # ------------------------------------------------------- version_drifted?

  test "version_drifted? is true when the agent version differs from the target" do
    d = build(agent_version: "0.35.16")
    assert d.version_drifted?("0.35.17")
  end

  test "version_drifted? is false when the agent version equals the target" do
    d = build(agent_version: "0.35.17")
    refute d.version_drifted?("0.35.17")
  end

  test "version_drifted? is false (honest) when the agent version is unknown" do
    d = build(agent_version: nil)
    refute d.version_drifted?("0.35.17")

    blank = build(agent_version: "")
    refute blank.version_drifted?("0.35.17")
  end

  test "version_drifted? is false when no target version is given" do
    d = build(agent_version: "0.35.16")
    refute d.version_drifted?(nil)
    refute d.version_drifted?("")
  end

  test "version_drifted? compares stripped versions" do
    d = build(agent_version: " 0.35.17 ")
    refute d.version_drifted?("0.35.17")
  end

  # ------------------------------------------------------------ fleet badge

  test "fleet_online? is true only for enrolled devices that checked in recently" do
    fresh = build(status: "enrolled", last_checkin_received_at: 1.minute.ago)
    assert fresh.fleet_online?

    stale = build(status: "enrolled", last_checkin_received_at: 1.hour.ago)
    refute stale.fleet_online?

    disabled = build(status: "disabled", last_checkin_received_at: 1.minute.ago)
    refute disabled.fleet_online?

    revoked = build(status: "revoked", last_checkin_received_at: 1.minute.ago)
    refute revoked.fleet_online?

    pending = build(status: "pending", last_checkin_received_at: 1.minute.ago)
    refute pending.fleet_online?
  end
end
