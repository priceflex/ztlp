# frozen_string_literal: true

module Ztlp
  # Is the gateway on the name server? (slice 5: "Check now" + GatewayStatusJob). A gateway
  # publishes its own SVC record; finding it means online. A gateway that was online/registered and
  # has disappeared goes stale; a planned one stays planned until its first SVC shows up.
  #
  # `records` carries pre-fetched NS records for one zone (see
  # .records_for_gateways): { svc: {name => record}, key: {name => record} }. The job passes it so a
  # zone with N gateways costs 2 admin-API list calls instead of 2*N (B-1 NS metrics burst cap).
  # Called without it (Check now), this class looks each record up per gateway, as before.
  class GatewayStatus
    def self.check!(gateway, ns_client: NsClient, records: nil)
      svc = fetch!(gateway, ns_client, records, :svc)
      return :not_configured if svc == :not_configured

      record_reservation!(gateway, ns_client, records)
      if svc
        data = svc[:data] || {}
        gateway.update!(status: "online", last_svc_seen_at: Time.current,
                        node_id_hex: data["node_id"].presence || gateway.node_id_hex,
                        addresses: ServiceRegistrar.addresses_of(data).presence || gateway.addresses)
        record_pin!(gateway, data, ns_client)
        :online
      else
        gateway.update!(status: "stale") if %w[online registered].include?(gateway.status)
        :not_found
      end
    end

    def self.refresh_zone!(zone, ns_client: NsClient)
      records = ServiceRegistrar.records_for_gateways(zone, ns_client: ns_client)
      results = {}
      zone.gateways.where(kind: "rust_listen").find_each do |gateway|
        results[gateway.ns_name] = check!(gateway, ns_client: ns_client, records: records)
      end
      results
    end

    PIN = /\A\h{64}\z/
    NS_ERRORS = [ NsClient::NsError, SystemCallError, IOError, Timeout::Error, SocketError ].freeze

    # The SVC record for the gateway: from the pre-fetched zone map when the job passed one
    # (a name absent from the map = not on the NS), else one admin-API lookup as before.
    def self.fetch!(gateway, ns_client, records, type)
      if records
        list = records[type]
        return list.nil? ? :not_configured : list[gateway.ns_name]
      end

      type == :svc ? ServiceRegistrar.lookup(gateway.ns_name, gateway.zone, ns_client: ns_client) :
                     ServiceRegistrar.key_lookup(gateway.ns_name, gateway.zone, ns_client: ns_client)
    end
    private_class_method :fetch!

    # Is the gateway's name reserved on the NS, and for which key? (docs/PLAN-gateway-tokens.md 4b) The
    # KEY record's public_key, lowercased, or nil when there is no KEY. A transport error leaves what is
    # stored alone. With pre-fetched `records`, a name absent from the KEY map clears the stored key
    # (the zone list already proved there is no KEY); a transport error on the list leaves it alone.
    def self.record_reservation!(gateway, ns_client, records = nil)
      rec =
        if records
          records[:key]&.[](gateway.ns_name)
        else
          ServiceRegistrar.key_lookup(gateway.ns_name, gateway.zone, ns_client: ns_client)
        end
      return if rec == :not_configured
      return if rec.nil? && records.nil? # unbatched: nil can mean "transport failed", leave stored key

      key = rec.is_a?(Hash) ? (rec[:data] || {})["public_key"].to_s.strip.downcase : ""
      gateway.update!(reservation_key_hex: key.match?(PIN) ? key : nil, reservation_checked_at: Time.current)
    rescue *NS_ERRORS => e
      Rails.logger.warn("gateway_status #{gateway.ns_name}: KEY lookup failed (#{e.class})")
    end

    # The QUIC cert pin clients will trust. With the zone's NS key, read it from the SVC record the name
    # server SIGNED (what v0.5 clients verify); without one, from the admin-API record, marked unverified.
    # A transport error leaves what is stored alone.
    def self.record_pin!(gateway, admin_data, ns_client)
      zone = gateway.zone
      if zone.ns_pubkey_hex.present?
        begin
          rec = ns_client.query_verified(zone.ns_addr, 3, name: gateway.ns_name, type: "svc",
                                                         trusted_keys: [ zone.ns_pubkey_hex ])
          pin = rec.is_a?(Hash) ? (rec[:data] || {})["quic_cert_sha256"] : nil
          store_pin!(gateway, pin, signed: true)
        rescue NsClient::UntrustedAnswer => e
          Rails.logger.warn("gateway_status #{gateway.ns_name}: SVC did not verify (#{e.message})")
          gateway.update!(quic_cert_sha256: nil, quic_cert_verified: false, quic_cert_status: "untrusted",
                          quic_cert_seen_at: Time.current)
        rescue *NS_ERRORS => e
          Rails.logger.warn("gateway_status #{gateway.ns_name}: signed SVC lookup failed (#{e.class})")
        end
      else
        store_pin!(gateway, admin_data["quic_cert_sha256"], signed: false)
      end
    end

    def self.store_pin!(gateway, raw, signed:)
      pin = raw.to_s.strip.downcase
      pin = nil unless pin.match?(PIN)
      attrs = { quic_cert_sha256: pin, quic_cert_verified: signed && pin.present?,
                quic_cert_status: if pin.nil? then "none" elsif signed then "verified" else "unverified" end,
                quic_cert_seen_at: Time.current }
      old = gateway.quic_cert_sha256
      if pin && old.present? && old != pin
        attrs[:quic_cert_previous_sha256] = old
        attrs[:quic_cert_changed_at] = Time.current
      end
      gateway.update!(attrs)
    end
    private_class_method :record_reservation!, :record_pin!, :store_pin!
  end
end
