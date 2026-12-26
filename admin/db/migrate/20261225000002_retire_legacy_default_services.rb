# frozen_string_literal: true

# SEC-123 (CodeRabbit #4/#8): the panel reserves the service name "default"
# as the gateway's FALLBACK authorization name (PolicyEngine.authorize?
# consults it when no per-service entry matches). A regular service row named
# "default" would silently widen that fallback: its rules would apply to every
# backend whose policy entry was omitted.
#
# Rows created BEFORE the reservation existed are legacy: the panel cannot
# rename them (ServicesController#update strips :name) and disabling them runs
# update!(enabled: false), which the new model validation would reject —
# leaving the operator stuck. This migration safely retires those rows:
# disable them and rename them to "retired-default-<id>" (a name no policy
# rule can match, since the gateway's fallback is exactly "default"). The
# rules they carried stop applying once disabled in the admin database; each
# gateway that carried a legacy `default` rule keeps its fallback until its
# policy is re-rendered and the gateway is restarted.
#
# The model validation (Service#name_is_not_reserved) keeps rejecting NEW
# services and renames to "default"; only these legacy rows are retired here.
class RetireLegacyDefaultServices < ActiveRecord::Migration[7.1]
  def up
    affected_gateway_ids = []

    Service.where(name: "default").find_each do |svc|
      # Greptile P1: pick an unused destination name per row so the rename
      # never collides with an existing retired-default-<id> on the same
      # gateway (idx_services_gw_name is unique per gateway+name).
      new_name = "retired-default-#{svc.id}"
      if Service.where(gateway_id: svc.gateway_id, name: new_name).where.not(id: svc.id).exists?
        new_name = "retired-default-#{svc.id}-#{SecureRandom.hex(4)}"
      end
      svc.update_columns(name: new_name, enabled: false)
      affected_gateway_ids << svc.gateway_id
    end

    if affected_gateway_ids.any?
      gw_names = Gateway.where(id: affected_gateway_ids.uniq).order(:name).pluck(:name)
      say(
        "SEC-123: retired legacy 'default' service row(s) on gateway(s): #{gw_names.join(", ")}. " \
        "Re-render and deploy gateway policies and restart those gateway(s) to enforce the change."
      )
    end
  end

  def down
    # Irreversible by design: the reservation is the point of the change.
    # Restoring the legacy name would reintroduce the fallback-widening bug.
    raise ActiveRecord::IrreversibleMigration, "legacy 'default' services are retired permanently (SEC-123)"
  end
end
