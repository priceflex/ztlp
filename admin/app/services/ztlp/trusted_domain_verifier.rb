# frozen_string_literal: true

require "json"

module Ztlp
  class TrustedDomainVerifier
    TIMEOUT = 5
    MAX_ENDPOINTS = 8

    def initialize(trusted_domain, probe: nil)
      @trusted_domain = trusted_domain
      @probe = probe || method(:default_probe)
    end

    # Returns a Hash: { status: "verified"|"partial"|"untrusted"|"unreachable"|"skipped",
    #   detail: String }. `skipped` means the domain's configuration changed during the probe
    # (the TOCTOU guard below), so the result was NOT persisted — callers must not display
    # last_verify_status after a skip.
    def call
      endpoints = @trusted_domain.ns_endpoints_list
      return update!("unreachable", "no endpoints configured") if endpoints.empty?

      # Bound probe duration: cap endpoints. Anything beyond the cap is truncated, and the
      # stored status says so ("partial") instead of a plain "verified".
      truncated = endpoints.size > MAX_ENDPOINTS
      endpoints = endpoints.first(MAX_ENDPOINTS)

      # Capture configuration for TOCTOU guard
      config_snapshot = {
        domain: @trusted_domain.domain,
        ns_endpoints: @trusted_domain.ns_endpoints,
        ns_pubkey_hex: @trusted_domain.ns_pubkey_hex
      }

      results = endpoints.map { |ep| probe_endpoint(ep) }
      verified_count = results.count { |r| r[:status] == "verified" }
      total = endpoints.size

      # TOCTOU guard: reload and check if config changed during probe
      fresh = TrustedDomain.find_by(id: @trusted_domain.id)
      current_config = fresh ? {
        domain: fresh.domain,
        ns_endpoints: fresh.ns_endpoints,
        ns_pubkey_hex: fresh.ns_pubkey_hex
      } : nil

      if current_config.nil? || config_snapshot != current_config
        # Do NOT persist last_verify_* — the probe ran against a stale configuration.
        return { status: "skipped",
                 detail: "skipped: configuration changed during probe" }
      end

      # Truncation beyond MAX_ENDPOINTS means we never probed every endpoint: report
      # partial/truncated rather than a plain "verified" even when all probed endpoints pass.
      if verified_count == total
        status = truncated ? "partial" : "verified"
        note = truncated ? " (truncated at #{MAX_ENDPOINTS} endpoints)" : ""
        detail = update!(status, "#{verified_count}/#{total} NS reachable and verified#{note}")
      elsif verified_count.positive?
        # Preserve per-endpoint details in partial branch
        status = "partial"
        detail_parts = results.map { |r| "#{r[:endpoint]}: #{r[:status]}" }
        detail = update!(status, "#{verified_count}/#{total} NS verified (#{detail_parts.join('; ')})")
      else
        untrusted = results.any? { |r| r[:status] == "untrusted" }
        status = untrusted ? "untrusted" : "unreachable"
        detail_parts = results.map { |r| "#{r[:endpoint]}: #{r[:status]}" }
        detail = update!(status, detail_parts.join("; "))
      end

      { status: status, detail: detail }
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
        # Unsigned negative response: reachable but not a verified signed answer
        { status: "unreachable", detail: "not found (unsigned negative response)" }
      when Hash
        # Signed positive response: verified against pinned key
        { status: "verified", detail: "record found and verified" }
      else
        { status: "untrusted", detail: "unexpected response" }
      end
    rescue Ztlp::NsClient::UntrustedAnswer => e
      # Authentication failure: wrong signer or bad signature (distinct from transport)
      { status: "untrusted", detail: e.message }
    rescue Ztlp::NsClient::NsError => e
      # Transport failure (timeout, connection refused, NS rejection)
      { status: "unreachable", detail: e.message }
    end

    def update!(status, detail)
      @trusted_domain.update!(
        last_verified_at: Time.current,
        last_verify_status: status,
        last_verify_detail: detail
      )
      detail
    end
  end
end
