# frozen_string_literal: true

require "json"

module Ztlp
  class TrustedDomainVerifier
    TIMEOUT = 5

    def initialize(trusted_domain, probe: nil)
      @trusted_domain = trusted_domain
      @probe = probe || method(:default_probe)
    end

    def call
      endpoints = @trusted_domain.ns_endpoints_list
      return update!("unreachable", "no endpoints configured") if endpoints.empty?

      results = endpoints.map { |ep| probe_endpoint(ep) }
      verified_count = results.count { |r| r[:status] == "verified" }
      total = endpoints.size

      if verified_count == total
        update!("verified", "#{verified_count}/#{total} NS reachable and verified")
      elsif verified_count.positive?
        update!("partial", "#{verified_count}/#{total} NS verified")
      else
        untrusted = results.any? { |r| r[:status] == "untrusted" }
        status = untrusted ? "untrusted" : "unreachable"
        update!(status, results.map { |r| "#{r[:endpoint]}: #{r[:status]}" }.join("; "))
      end
    end

    private

    def probe_endpoint(endpoint)
      host, port = endpoint.split(":", 2)
      return { endpoint: endpoint, status: "unreachable", detail: "malformed endpoint" } if port.blank?

      result = @probe.call(endpoint, @trusted_domain.ns_pubkey_hex, TIMEOUT)
      { endpoint: endpoint, **result }
    rescue StandardError => e
      { endpoint: endpoint, status: "unreachable", detail: e.message }
    end

    def default_probe(endpoint, pubkey_hex, timeout)
      response = Ztlp::NsClient.query_verified(
        endpoint,
        timeout,
        name: @trusted_domain.domain,
        type: "key",
        trusted_keys: [ pubkey_hex ]
      )

      case response
      when :not_found
        { status: "verified", detail: "not found (valid negative response)" }
      when Hash
        { status: "verified", detail: "record found and verified" }
      else
        { status: "untrusted", detail: "unexpected response" }
      end
    rescue Ztlp::NsClient::NsError, Ztlp::NsClient::UntrustedAnswer => e
      { status: "unreachable", detail: e.message }
    end

    def update!(status, detail)
      @trusted_domain.update!(
        last_verified_at: Time.current,
        last_verify_status: status,
        last_verify_detail: detail
      )
    end
  end
end
