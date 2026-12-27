# frozen_string_literal: true

# Background seam for zone IdP directory synchronization. The provider is
# injected by the caller so jobs remain testable and provider credentials stay
# outside the job payload.
class IdpSyncJob < ApplicationJob
  queue_as :default

  def perform(zone_id, provider:, admin: nil, force: false, dry_run: false)
    zone = Zone.find(zone_id)
    Ztlp::IdpSync.new(zone: zone, provider: provider).sync(admin: admin, force: force, dry_run: dry_run)
  end
end
