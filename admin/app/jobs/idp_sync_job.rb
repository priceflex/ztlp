# frozen_string_literal: true

# Background seam for zone IdP directory synchronization. The job receives a
# provider IDENTIFIER (never a credential-bearing object: Active Job arguments
# must serialize), builds the provider from Rails credentials inside the
# worker, and hands it to Ztlp::IdpSync.
class IdpSyncJob < ApplicationJob
  queue_as :default

  # provider_id: "entra_id" or "google_workspace" (see Ztlp::IdpSync.providers)
  def perform(zone_id, provider_id:, admin: nil, force: false, dry_run: false)
    zone = Zone.find(zone_id)
    provider = Ztlp::IdpSync.build_provider(provider_id)
    Ztlp::IdpSync.new(zone: zone, provider: provider).sync(admin: admin, force: force, dry_run: dry_run)
  end
end
