# frozen_string_literal: true

# SEC-26 retry queue consumer: every 5 minutes, retry unconfirmed revocations.
# For each pending row, re-verify via query_verified (signed read-back) or
# re-submit the revocation, then confirm and complete the local state change.
class PendingRevocationRetryJob < ApplicationJob
  queue_as :default

  def perform
    Ztlp::PendingRevocation.unconfirmed.includes(:zone).find_each do |pr|
      next if pr.zone.nil? # zone deleted; drop the row
      retry_or_verify!(pr)
    rescue StandardError => e
      Rails.logger.warn("pending_revocation_retry #{pr.id} (#{pr.ns_name}): #{e.class}: #{e.message}")
    end
  end

  private

  def retry_or_verify!(pr)
    zone = pr.zone
    return if zone.ns_publish_addr.blank?

    # SEC-26 fix: check every saved ID (ns_name + also_names), not just the primary name.
    # If the name was already revoked by an earlier operation, devices/node IDs in
    # pr.also_names can still be active. Check all before confirming.
    ids_to_verify = [ pr.ns_name ] + Array(pr.also_names).map(&:to_s)
    all_confirmed = ids_to_verify.all? { |name| verify_confirmed?(zone, name) }

    # If not all confirmed, re-submit the revocation.
    confirmed = all_confirmed ? true : resubmit!(zone, pr)

    return unless confirmed

    # SEC-26: condition confirmation on an unchanged ledger row. A later
    # revoke! may have refreshed the same row (expanded also_names, or a
    # re-submission in flight). If the row changed while we verified, we
    # cannot confirm the expanded operation; leave it pending for the next
    # cycle. We lock the row, re-check that the snapshot we verified is still
    # the one on disk, and only then confirm + complete local state.
    Ztlp::PendingRevocation.transaction do
      locked = Ztlp::PendingRevocation.lock.find_by(id: pr.id)
      next unless locked
      next unless locked.ns_name == pr.ns_name
      next unless Array(locked.also_names).map(&:to_s) == Array(pr.also_names).map(&:to_s)
      next if locked.confirmed

      # NEW: expand `also_names` to include any devices the local state is about to revoke.
      # The controller submitted the user revoke + the devices that were enrolled at that time.
      # But while this revocation is pending retry, the user may have enrolled new devices
      # (or the same devices changed their ns_name). `complete_local_state!` will mark all
      # currently enrolled devices as revoked, but only the saved `also_names` were submitted
      # to the NS. We need to add the missing device IDs before confirming.
      expanded = expand_also_names_with_current_devices(zone, locked)
      if expanded != Array(locked.also_names).map(&:to_s)
        # The row's also_names changed; update it and leave pending for the next cycle
        # with the expanded operation (re-submitted with the new IDs).
        locked.update!(also_names: expanded)
        next
      end

      Ztlp::PendingRevocation.confirm!(zone, locked.ns_name)
      complete_local_state!(zone, locked)
      AuditLog.record!("ns.publish_retry", admin: nil, target: zone, status: "ok",
                                  details: { name: locked.ns_name, type: "revoke", result: "confirmed" })
    end
  end

  # SEC-26: expand the revocation's also_names to include all devices that will be
  # marked revoked locally. The controller submitted the user revoke + devices enrolled
  # at that time, but new devices may have enrolled while the revocation is pending.
  # complete_local_state! will revoke all currently enrolled devices, so we need to
  # ensure they are in the NS operation before confirming.
  def expand_also_names_with_current_devices(zone, pr)
    saved = Array(pr.also_names).map(&:to_s)
    return saved unless pr.ns_name.end_with?(".users.#{zone.name}")

    user = zone.users.find_by(ns_name: pr.ns_name)
    return saved if user.nil? || user.revoked?

    # Get all currently enrolled devices for this user
    devices = user.devices.where(status: "enrolled").to_a
    # Extract their ns_names and node_ids
    device_ids = devices.flat_map { |d| [ d.ns_name, d.node_id_hex ] }.compact

    # Merge with saved IDs (deduplicate)
    (saved + device_ids).uniq
  end

  # SEC-26: after the retry confirms a revocation, apply the local state
  # changes that the controller would have made (UsersController#revoke or
  # DevicesController#revoke). Idempotent: already-revoked rows are skipped.
  def complete_local_state!(zone, pr)
    # The primary name is a user ("steve.users.trs.ztlp") or a device ("stevens-macbook.trs.ztlp").
    # We need to find the matching local row and apply the same status change
    # the controller would have made.
    #
    # User revocation: set status to "revoked" and revoke all their enrolled devices.
    if pr.ns_name.end_with?(".users.#{zone.name}")
      user = zone.users.find_by(ns_name: pr.ns_name)
      if user && !user.revoked?
        devices = user.devices.where(status: "enrolled").to_a
        User.transaction do
          user.update!(status: "revoked")
          devices.each { |d| d.update!(status: "revoked", revoked_at: Time.current) }
        end
      end
    # Device revocation: set status to "revoked" and revoked_at.
    elsif pr.ns_name.end_with?(".#{zone.name}")
      device = zone.devices.find_by(ns_name: pr.ns_name)
      if device && !device.revoked?
        device.update!(status: "revoked", revoked_at: Time.current)
        # Drop it from the owner's USER devices[] (the revocation already stands).
        if device.user
          begin
            Ztlp::Publisher.publish_user!(device.user)
          rescue Ztlp::NsClient::NsError
            # Save-and-warn: the revocation stands; the republish will retry.
          end
        end
      end
    end
  end

  def verify_confirmed?(zone, ns_name)
    return false if zone.ns_pubkey_hex.blank?

    answer = Ztlp::NsClient.query_verified(zone.ns_publish_addr, Ztlp::Publisher::NS_TIMEOUT,
                                           name: ns_name, type: "revoke",
                                           trusted_keys: [ zone.ns_pubkey_hex ])
    answer == :revoked
  rescue Ztlp::NsClient::NsError, Ztlp::NsClient::UntrustedAnswer, StandardError => e
    Rails.logger.debug("pending_revocation_retry verify #{ns_name}: #{e.class}")
    false
  end

  def resubmit!(zone, pr)
    also = Array(pr.also_names).map(&:to_s)
    data = Ztlp::Records.revoke_data(pr.ns_name, pr.reason, also)
    seed = zone.authority_seed_ct
    return false if seed.blank?

    # SEC-26 fix: NsClient.register passes the raw reply string to the receipt callback.
    # The callback must ignore this argument and pass data["revoked_ids"] (the list of
    # revoked names), as Publisher.revoke! does. Passing the raw string would cause
    # revoke_receipt_ok? to call .all? on a string, raising NoMethodError.
    receipt = ->(_reply) { Ztlp::Publisher.revoke_receipt_ok?(zone, Ztlp::NsClient, data["revoked_ids"]) }
    Ztlp::NsClient.register(zone.ns_publish_addr, Ztlp::Publisher::NS_TIMEOUT,
                            name: "revoke.#{pr.ns_name}", type: "revoke",
                            data: data, seed: seed, receipt: receipt)
    true
  rescue Ztlp::NsClient::NsError, Ztlp::NsClient::UnconfirmedReceipt, StandardError => e
    Rails.logger.debug("pending_revocation_retry resubmit #{pr.ns_name}: #{e.class}")
    false
  end
end
