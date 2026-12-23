# frozen_string_literal: true

# HW-3: Admin WebAuthn/passkey credential for user-presence verification
class WebauthnCredential < ApplicationRecord
  belongs_to :admin

  validates :external_id, presence: true, uniqueness: true
  validates :public_key_pem, presence: true
  validates :nickname, presence: true, length: { maximum: 255 }

  before_validation :normalize_external_id

  scope :recent, -> { order(created_at: :desc) }

  def self.rp_id_hash
    # RP ID is the domain/host — in production, use the actual hostname
    # For now, we'll use a configurable value or default to localhost in dev
    rp_id = ENV.fetch("WEBAUTHN_RP_ID", "localhost")
    Digest::SHA256.digest(rp_id)
  end

  private

  def normalize_external_id
    self.external_id = external_id.to_s.strip
  end
end
