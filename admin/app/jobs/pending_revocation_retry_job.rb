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

    Ztlp::PendingRevocation.confirm!(zone, pr.ns_name)
    AuditLog.record!("ns.publish_retry", admin: nil, target: zone, status: "ok",
                                details: { name: pr.ns_name, type: "revoke", result: "confirmed" })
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
