# frozen_string_literal: true

require "json"

module Ztlp
  # SEC-26: a revocation is only complete when the name server COMMITTED it,
  # and the UDP wire's 0x06 ack byte is not authenticated to the registrant (an
  # on-path attacker can substitute it). This ledger records every revocation
  # the panel submits with its exact submitted operation and whether an
  # authenticated receipt (a signed query or admin-listing read-back) proved it
  # committed. Pending rows are the retry queue: they are NOT removed on a
  # bare ack, only when a receipt confirms them or the row is re-verified.
  #
  # Read-only helpers for callers that must not report a revocation as done on
  # an unacknowledged write: `pending_for?(zone, name)` answers "is this
  # revocation still unconfirmed?" without touching the NS.
  class PendingRevocation < ApplicationRecord
    belongs_to :zone
    serialize :also_names, coder: JSON

    # Record (or refresh) the submitted revocation. `confirmed: true` only
    # when an authenticated receipt proved the NS committed it.
    def self.record!(zone:, name:, reason: nil, also: [], confirmed: false)
      rec = find_or_initialize_by(zone_id: zone.id, ns_name: name.to_s)
      rec.reason = reason
      rec.also_names = Array(also).map(&:to_s)
      rec.confirmed = confirmed
      rec.confirmed_at = Time.current if confirmed && rec.confirmed_at.nil?
      rec.save!
      rec
    end

    # True when a revocation for this zone+name has not been confirmed yet.
    def self.pending_for?(zone, name)
      where(zone_id: zone.id, ns_name: name.to_s, confirmed: false).exists?
    end

    # Mark a revocation confirmed by an authenticated receipt.
    def self.confirm!(zone, name)
      where(zone_id: zone.id, ns_name: name.to_s, confirmed: false)
                 .update_all(confirmed: true, confirmed_at: Time.current)
    end

    # Rows still awaiting an authenticated receipt (the retry queue).
    def self.unconfirmed = where(confirmed: false)
  end
end
