# frozen_string_literal: true

require "base64"
require "json"

module Ztlp
  class TrustBundle
    class InvalidBundle < StandardError; end

    PREFIX = "ztlp-trust-v1:"

    def self.export(zone:, lookup_secret: nil)
      payload = {
        version: 1,
        domain: zone.name,
        ns_endpoints: zone.ns_publish_addr ? [ zone.ns_publish_addr ] : [],
        ns_pubkey_hex: zone.ns_pubkey_hex,
        lookup_secret: lookup_secret || SecureRandom.hex(32)
      }

      json = JSON.generate(payload)
      encoded = Base64.urlsafe_encode64(json, padding: false)
      "#{PREFIX}#{encoded}"
    end

    def self.parse(token)
      raise InvalidBundle, "missing prefix" unless token.to_s.start_with?(PREFIX)

      encoded = token.to_s.delete_prefix(PREFIX)
      json = Base64.urlsafe_decode64(encoded)
      data = JSON.parse(json)

      raise InvalidBundle, "wrong version" unless data["version"] == 1
      raise InvalidBundle, "missing domain" if data["domain"].blank?
      raise InvalidBundle, "ns_endpoints must be an array" unless data["ns_endpoints"].is_a?(Array)
      raise InvalidBundle, "ns_pubkey_hex must be 64 hex characters" unless data["ns_pubkey_hex"].to_s.match?(/\A\h{64}\z/)

      {
        domain: data["domain"],
        ns_endpoints: data["ns_endpoints"],
        ns_pubkey_hex: data["ns_pubkey_hex"],
        lookup_secret: data["lookup_secret"]
      }
    rescue JSON::ParserError, ArgumentError
      raise InvalidBundle, "malformed bundle"
    end
  end
end
