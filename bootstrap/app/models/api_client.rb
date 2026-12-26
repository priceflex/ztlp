# frozen_string_literal: true

# An ApiClient is a trusted external system that may call the ZTLP
# Bootstrap API. The first concrete consumer is Z2LS, which calls
# `POST /api/v1/enrollment_tokens` to mint short-lived enrollment URIs
# for newly-provisioned customer devices.
#
# Authentication contract (v1, HMAC headers):
#
#   1. Caller sends X-ZTLP-Zone, X-ZTLP-Client, X-ZTLP-Timestamp,
#      X-ZTLP-Signature headers (see `Ztlp::ApiAuthenticator`).
#   2. Bootstrap looks up the ApiClient row by (zone, name).
#   3. If found AND `active`, the HMAC signature is verified against
#      the per-zone secret (same `ZTLP_HMAC_SECRET_<UPCASE_ZONE>` env
#      var the relay and gateway use).
#   4. On success, `last_used_at` is bumped via `touch_last_used!`.
#
# This model is the ALLOWLIST. The HMAC verification proves the caller
# actually holds the per-zone secret; this row says "we permit them
# to talk to the API at all." Both checks must pass.
#
# Why no `api_keys` table: Steve's brief is explicit — "Do not use a
# traditional API key model. Instead, use ZTLP-secured device-to-
# device communication." The HMAC is the credential; this row just
# carries authorization metadata (active flag, audit fields).
class ApiClient < ApplicationRecord
  validates :name, presence: true
  validates :zone, presence: true
  validates :name, uniqueness: { scope: :zone, message: "must be unique per zone" }

  scope :active, -> { where(active: true) }

  # SEC-141: independently revocable per-client credential. Each client
  # gets its own secret (hex, 64 chars) so deactivating one row cannot
  # be bypassed by another client in the same zone still holding the
  # shared per-zone secret. `secret_hex` is nil for legacy rows that
  # have not been rotated yet — those fall back to the shared zone
  # secret in the authenticator until an operator rotates them.
  before_validation :ensure_secret_hex, on: :create

  # Lookup helper for the authenticator. Returns nil on miss; lets the
  # caller render a single "unauthorized" response without leaking
  # whether the (zone, name) was unknown vs. inactive.
  def self.find_active(zone:, name:)
    return nil if zone.blank? || name.blank?

    where(zone: zone, name: name, active: true).first
  end

  # SEC-141: the credential this client signs with. Nil means "not yet
  # provisioned" — the caller falls back to the legacy shared zone
  # secret. Never nil for rows created after the secret_hex column.
  #
  # SEC-141 (Greptile #5): the stored `secret_hex` is 64 hex chars
  # (32 bytes). The zone-secret path (`resolve_zone_secret`) decodes
  # that format into raw bytes via `pack("H*")` before HMAC. To keep
  # the key bytes identical for clients following the existing
  # convention, decode `secret_hex` here too — returning the hex TEXT
  # would make the server HMAC over different key bytes than a client
  # that decoded the hex, producing `bad_signature`.
  def signing_secret
    return nil if secret_hex.blank?
    return [secret_hex].pack("H*") if secret_hex.length == 64 && secret_hex.match?(/\A[0-9a-fA-F]+\z/)

    # Legacy / non-hex secrets: pass through unchanged (matches the
    # gateway's decoding rule for non-64-hex values).
    secret_hex
  end

  # SEC-141: rotate this client's credential. Returns the new hex
  # secret. The old secret stops verifying immediately.
  def rotate_secret!
    update!(secret_hex: self.class.generate_secret_hex)
    secret_hex
  end

  # SEC-141: hex secret generator (64 hex chars = 32 bytes).
  def self.generate_secret_hex
    SecureRandom.hex(32)
  end

  # Bump `last_used_at` to mark a successful auth. Wrapped so the
  # authenticator doesn't have to know about the column.
  def touch_last_used!
    update_column(:last_used_at, Time.current)
  end

  # SEC-142: keep the authenticator's zone-slug collision cache fresh
  # when zone-bearing rows change.
  after_commit :reset_zone_slug_cache, on: %i[create update destroy]

  private

  def ensure_secret_hex
    return if secret_hex.present?
    self.secret_hex = self.class.generate_secret_hex
  end

  def reset_zone_slug_cache
    Ztlp::ApiAuthenticator.reset_configured_zone_names!
  end
end
