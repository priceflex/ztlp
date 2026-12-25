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

    # First: try a signed read-back (the revocation may have committed after all).
    confirmed = verify_confirmed?(zone, pr.ns_name)

    # If not confirmed, re-submit the revocation.
    unless confirmed
      confirmed = resubmit!(zone, pr)
    end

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

    receipt = ->(names) { Ztlp::Publisher.revoke_receipt_ok?(zone, Ztlp::NsClient, names) }
    Ztlp::NsClient.register(zone.ns_publish_addr, Ztlp::Publisher::NS_TIMEOUT,
                            name: "revoke.#{pr.ns_name}", type: "revoke",
                            data: data, seed: seed, receipt: receipt)
    true
  rescue Ztlp::NsClient::NsError, Ztlp::NsClient::UnconfirmedReceipt, StandardError => e
    Rails.logger.debug("pending_revocation_retry resubmit #{pr.ns_name}: #{e.class}")
    false
  end
end
