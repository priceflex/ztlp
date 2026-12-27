# frozen_string_literal: true

# ADM-3A (Admin Panel Spec §11 Phase 3): agent fleet check-in telemetry.
#
# `agent_version`, `platform` and `last_seen_at` already exist on devices
# (enrollment redeem writes them). This migration adds the columns the
# signed check-in endpoint (POST /api/v1/devices/:node_id/checkin) maintains:
#
#   last_checkin_at — the agent's SIGNED timestamp, stored for ORDERING only
#                     (the replay guard compares requests against it). It is
#                     NOT the fleet-status clock: agent clocks skew up to
#                     ±300 s, so the Online/Offline badge must measure from
#                     the panel's RECEIVED time instead.
#   last_checkin_received_at — panel wall time of the last accepted signed
#                     check-in (drives the Online/Offline badge: online =
#                     received within 15 minutes). Clock-skew-proof.
#   health_json     — bounded JSON telemetry blob the agent reports
#                     (tunnels count, dns_healthy, ...).
class AddFleetCheckinToDevices < ActiveRecord::Migration[7.1]
  def change
    add_column :devices, :last_checkin_at, :datetime
    add_column :devices, :last_checkin_received_at, :datetime
    add_column :devices, :health_json, :text
  end
end
