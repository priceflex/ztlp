# frozen_string_literal: true

module Ztlp
  # Device-identity assurance levels (spec §5, ztlp-cli.rs cbor_extract_string
  # "assurance"). Ordered floor for the mandatory gateway gate
  # (ZTLP_MIN_ASSURANCE) and the device list.
  class Assurance
    LEVELS = { "unknown" => 1, "software" => 2, "device-bound" => 3, "device_bound" => 3, "hardware" => 4 }.freeze
    MAX_LEVEL = 4
    # The floor a NEW identity starts at when nothing on the record attests
    # higher (SEC-24: replacement keys never inherit a replaced device's level).
    MIN_LEVEL = 1

    # B-4: Canonical wire strings from the enrollment packet (proto KeyAssurance)
    # Map to the admin panel's internal level numbers for consistency.
    CANONICAL_WIRE_TO_LEVEL = {
      "software" => 2,
      "tpm" => 4,
      "secure_enclave" => 4,
      "yubikey" => 4,
      "fido2" => 4,
      "hardware" => 4,  # coarse legacy
      # A gateway's user-presence proof. It shows control of the enrolled key,
      # not that the key is in attested hardware, so it stays at device-bound.
      "hardware-presence" => 3,
      "device-bound-presence" => 3,
      "unknown" => 1
    }.freeze

    # 4 = "hardware" but until attestation is verified (ATTESTATION_VERIFIED=1)
    # it is presented as unverified.
    # Value written into the NS DEVICE record (G4) and compared by gateways.
    # Never the display label: "hardware (unverified)" is UI text only.
    def self.wire(level)
      case level.to_i
      when 2 then "software"
      when 3 then "device-bound"
      when 4 then "hardware"
      else "unknown"
      end
    end

    def self.label(level)
      case level.to_i
      when 1 then "unknown"
      when 2 then "software"
      when 3 then "device-bound"
      when 4 then attested? ? "hardware" : "hardware (unverified)"
      else "unknown"
      end
    end

    def self.level(value)
      # B-4: Check canonical wire strings first (from enrollment packet)
      return CANONICAL_WIRE_TO_LEVEL[value.to_s] if CANONICAL_WIRE_TO_LEVEL.key?(value.to_s)
      # Fall back to legacy LEVELS map
      LEVELS.fetch(value.to_s, 1)
    end

    def self.attested? = ENV["ATTESTATION_VERIFIED"] == "1"

    # Device records carry one of these (spec §2.2 devices.key_source).
    KEY_SOURCES = %w[yubikey tpm secure-enclave strongbox file unknown].freeze
  end
end
