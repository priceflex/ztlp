# frozen_string_literal: true

# ADM-3A (Admin Panel Spec §11 Phase 3): agent fleet check-in telemetry.
#
# `agent_version`, `platform` and `last_seen_at` already exist on devices
# (enrollment redeem writes them). This migration adds the two columns the
# signed check-in endpoint (POST /api/v1/devices/:node_id/checkin) maintains:
#
#   last_checkin_at — when the agent last POSTed a signed check-in (drives
#                     the Online/Offline badge: online = within 15 minutes).
#   health_json     — bounded JSON telemetry blob the agent reports
#                     (tunnels count, dns_healthy, ...).
class AddFleetCheckinToDevices < ActiveRecord::Migration[7.1]
  def change
    add_column :devices, :last_checkin_at, :datetime
    add_column :devices, :health_json, :text
  end
end
