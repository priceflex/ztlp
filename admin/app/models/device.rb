# frozen_string_literal: true

# A device enrolled (or to be enrolled) into the zone. Identity fields come
# from the NS DEVICE record (G7); PII lives only on the owner User.
class Device < ApplicationRecord
  KEY_SOURCES = %w[yubikey tpm secure-enclave strongbox file unknown].freeze
  ASSURANCE_LEVELS = (1..4).freeze
  STATUSES = %w[pending enrolled disabled revoked].freeze

  belongs_to :zone
  belongs_to :user, optional: true
  belongs_to :enrollment, optional: true

  before_validation :normalize_name

  def normalize_name
    self.name = name.to_s.strip.downcase
    self.ns_name = "#{name}.#{zone&.name}" if name.present? && zone&.name.present?
  end

  validates :name, presence: true, length: { maximum: 63 },
                   format: { with: Admin::USERNAME, message: "must be a lowercase DNS label" },
                   uniqueness: { scope: :zone_id }
  validates :ns_name, presence: true, length: { maximum: 255 }, allow_nil: true
  validates :key_source, inclusion: { in: KEY_SOURCES }
  validates :assurance, inclusion: { in: ASSURANCE_LEVELS }
  validates :status, inclusion: { in: STATUSES }

  def revoked? = status == "revoked"
  def enrolled? = status == "enrolled"
  def disabled? = status == "disabled"

  # ------------------------------------------------- ADM-3A: fleet check-in

  # Online = the agent's signed check-in was RECEIVED (last_checkin_received_at,
  # panel wall time) within the last 15 minutes. Never-checked-in devices fall
  # back to last_seen_at (written by enrollment redeem / reconcile) so a freshly
  # enrolled device is not shown as offline before its first check-in.
  # ADM-3A R1: also fall back to enrolled_at (set by DevicePickup.check for
  # automatically enrolled devices) so the initial online reference covers
  # that path, not just manual redemption.
  #
  # ADM-3A R2 (Greptile #2): the reference is the RECEIVED time, never the
  # agent's signed timestamp (last_checkin_at). The endpoint accepts clocks up
  # to ±300 s ahead or behind, so a slow-clock agent storing its own timestamp
  # would appear offline after ten minutes and a fast-clock agent could stay
  # "online" for twenty. last_checkin_at remains the ORDERING clock for the
  # replay guard only.
  ONLINE_WINDOW = 15.minutes

  def checkin_reference_at
    last_checkin_received_at || last_seen_at || enrolled_at
  end

  def online?(now = Time.current)
    ref = checkin_reference_at
    ref.present? && (now - ref) <= ONLINE_WINDOW
  end

  # Version drift: the device's agent_version differs from the fleet target.
  # Unknown versions (never reported) and a missing target are NOT drift —
  # the panel does not guess.
  def version_drifted?(target_version)
    target = target_version.to_s.strip
    current = agent_version.to_s.strip
    return false if target.empty? || current.empty?

    current != target
  end

  # Badge state for the Devices UI: only an enrolled device that checked in
  # recently counts as online (disabled/revoked/pending are not "online"
  # however fresh their telemetry).
  def fleet_online?
    enrolled? && online?
  end

  # Parsed health_json (bounded telemetry the agent reports). {} when absent
  # or unparseable — the column is advisory, never load-bearing.
  def health
    return {} if health_json.blank?

    parsed = JSON.parse(health_json)
    parsed.is_a?(Hash) ? parsed : {}
  rescue JSON::ParserError
    {}
  end

  # Disabled/revoked, or owned by a disabled/revoked user: the zone stops vouching for it
  # (no owner in its DEVICE record, dropped from rendered policy). Pending devices are not suspended.
  def suspended? = disabled? || revoked? || (user.present? && (user.disabled? || user.revoked?))
end
