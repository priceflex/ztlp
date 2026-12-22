# frozen_string_literal: true

class TrustedDomain < ApplicationRecord
  # Bound the NS endpoint list at the model level too (Ztlp::TrustedDomainVerifier::MAX_ENDPOINTS):
  # a domain must never store more endpoints than the verifier will probe.
  MAX_ENDPOINTS = Ztlp::TrustedDomainVerifier::MAX_ENDPOINTS

  belongs_to :zone
  encrypts :lookup_secret_ct

  validates :domain, presence: true,
                     format: { with: /\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+\z/,
                               message: "must be a lowercase dotted DNS name" }
  validates :ns_pubkey_hex, presence: true, format: { with: /\A\h{64}\z/ }
  validates :direction, inclusion: { in: %w[inbound outbound mutual] }
  validates :status, inclusion: { in: %w[active paused revoked] }
  validates :ns_endpoints, presence: true

  validate :domain_not_equal_zone_name
  validate :validate_ns_endpoints_format
  validate :validate_unique_per_zone

  before_validation :normalize_domain
  before_validation :ensure_lookup_secret

  scope :active, -> { where(status: "active") }
  scope :inactive, -> { where.not(status: "active") }

  def active?
    status == "active"
  end

  def paused?
    status == "paused"
  end

  def revoked?
    status == "revoked"
  end

  def rotate_secret!
    self.lookup_secret_ct = SecureRandom.hex(32)
    save!
  end

  def ns_endpoints_list
    ns_endpoints.to_s.split(",").map(&:strip).reject(&:empty?)
  end

  def ns_endpoints_text=(text)
    self.ns_endpoints = text.to_s.split(",").map(&:strip).reject(&:empty?).join(",")
  end

  private

  def domain_not_equal_zone_name
    return if domain.blank? || zone.nil?

    if domain.downcase == zone.name.downcase
      errors.add(:domain, "cannot be equal to the zone name")
    end
  end

  def validate_ns_endpoints_format
    endpoints = ns_endpoints_list
    if endpoints.empty?
      errors.add(:ns_endpoints, "cannot be empty")
      return
    end

    if endpoints.size > MAX_ENDPOINTS
      errors.add(:ns_endpoints, "too many endpoints (max #{MAX_ENDPOINTS})")
      return
    end

    endpoints.each_with_index do |ep, idx|
      host, port = ep.split(":", 2)
      if host.blank? || port.blank?
        errors.add(:ns_endpoints, "entry #{idx + 1} must be host:port")
        next
      end
      unless port.match?(/\A\d+\z/) && port.to_i.between?(1, 65535)
        errors.add(:ns_endpoints, "entry #{idx + 1} has invalid port")
      end
    end
  end

  def validate_unique_per_zone
    return if zone_id.nil? || domain.blank?

    scope = TrustedDomain.where(zone_id: zone_id, domain: domain)
    scope = scope.where.not(id: id) if persisted?
    if scope.exists?
      errors.add(:domain, "is already taken for this zone")
    end
  end

  def normalize_domain
    self.domain = domain.to_s.strip.downcase.presence
  end

  def ensure_lookup_secret
    return if lookup_secret_ct.present?

    self.lookup_secret_ct = SecureRandom.hex(32)
  end
end
