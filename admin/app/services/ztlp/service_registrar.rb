# frozen_string_literal: true

module Ztlp
  # Register a service by its full ZTLP name (www.chooseforce.ztlp, blitz.trs.ztlp): find the
  # zone from the name, look the service up on the NS (SVC record via the admin API), and create the
  # gateway + service rows. READ-ONLY toward the NS: registering never publishes anything.
  # PLAN-multizone-and-app-registration.md, Phase B.
  class ServiceRegistrar
    class Error < StandardError; end

    LABEL = Admin::USERNAME

    # The configured zone the name belongs to: the LONGEST zone suffix, matched on a whole label
    # ("www.evilcf.test" is not in "cf.test"); the zone name itself is not a service.
    def self.zone_for(fqdn)
      name = fqdn.to_s.strip.downcase
      Zone.all.select { |z| name.end_with?(".#{z.name}") }.max_by { |z| z.name.length }
    end

    # The service label inside its zone ("www" for www.chooseforce.ztlp). nil unless ONE DNS label.
    def self.label_for(fqdn, zone)
      label = fqdn.to_s.strip.downcase.delete_suffix(".#{zone.name}")
      label.match?(LABEL) ? label : nil
    end

    # SVC record for the name, or nil (not on the NS). :not_configured without an NS admin secret.
    def self.lookup(fqdn, zone, ns_client: NsClient)
      secret = zone.ns_admin_secret
      return :not_configured if secret.blank?

      records(zone, secret, "svc", ns_client).find { |r| r[:name] == fqdn.to_s.strip.downcase }
    end

    # KEY record at the name, or nil (no KEY: the name is not reserved). :not_configured without an NS
    # admin secret. Same NS admin API listing as #lookup (docs/PLAN-gateway-tokens.md 4b).
    def self.key_lookup(fqdn, zone, ns_client: NsClient)
      keys = key_records(zone, ns_client: ns_client)
      return :not_configured if keys == :not_configured

      keys[fqdn.to_s.strip.downcase]
    end

    # All KEY records in the zone in a single admin-API call, indexed by lowercased name.
    # Returns :not_configured when the zone has no NS admin secret.
    def self.key_records(zone, ns_client: NsClient)
      secret = zone.ns_admin_secret
      return :not_configured if secret.blank?

      records(zone, secret, "key", ns_client).index_by { |r| r[:name].to_s.strip.downcase }
    end

    # Both record types for every gateway in a zone in TWO admin-API calls (one SVC list + one KEY
    # list), keyed by name. Used by GatewayStatusJob so a zone with N gateways costs 2 requests
    # instead of 2*N (B-1: 13 gateways used to fire 26 requests into the NS metrics accept loop's
    # per-IP burst cap). Records are returned even when a name has no record (missing = not found).
    def self.records_for_gateways(zone, ns_client: NsClient)
      secret = zone.ns_admin_secret
      return { svc: nil, key: nil } if secret.blank?

      # SVC list first: when it raises, the zone aborts before spending a second request on KEY.
      svc = records(zone, secret, "svc", ns_client).index_by { |r| r[:name] }
      key = records(zone, secret, "key", ns_client).index_by { |r| r[:name] }
      { svc: svc, key: key }
    end

    # Services on the NS (in configured zones) that have no gateway row yet.
    # Returns [ [rows], [errors] ].
    def self.discover(ns_client: NsClient)
      rows = []
      errors = []
      Zone.order(:name).each do |zone|
        secret = zone.ns_admin_secret
        next if secret.blank?

        records(zone, secret, "svc", ns_client).each do |r|
          next unless zone_for(r[:name]) == zone && label_for(r[:name], zone)
          next if zone.gateways.exists?(ns_name: r[:name])

          rows << { fqdn: r[:name], zone: zone, data: r[:data] || {}, created_at: r[:created_at] }
        end
      rescue NsClient::NsError, SystemCallError, IOError, Timeout::Error, Net::OpenTimeout => e
        errors << "#{zone.name}: #{e.class}"
      end
      [ rows.sort_by { |row| row[:fqdn] }, errors ]
    end

    # Create (or return the existing) gateway + service for the name. `record` is the SVC
    # record from #lookup (nil = not running yet -> planned). Returns the Service.
    def self.register!(fqdn, zone, record:, backend: nil)
      label = label_for(fqdn, zone) or raise Error, "#{fqdn} must be one DNS label inside #{zone.name}"
      data = (record && record[:data]) || {}
      Gateway.transaction do
        gateway = zone.gateways.find_or_initialize_by(name: label)
        if gateway.new_record?
          gateway.assign_attributes(
            kind: "rust_listen",
            status: record ? "registered" : "planned",
            node_id_hex: data["node_id"].presence,
            addresses: addresses_of(data).presence,
            host_note: data["address"].present? ? "registered from the NS (#{data['address']})" : nil
          )
          gateway.save!
        end
        app = gateway.services.find_or_initialize_by(name: label)
        if app.new_record?
          app.backend = backend.to_s.strip.presence
          app.save!
        end
        app
      end
    end

    # The relay secret env var the Rust gateway reads for its zone (ztlp-cli.rs relay_hmac_env_var).
    def self.relay_env_var(zone) = "ZTLP_HMAC_SECRET_#{zone.name.upcase.gsub(/[^A-Z0-9]+/, '_')}"

    def self.records(zone, secret, type, ns_client)
      ns_client.list(Reconciler.ns_admin_port(zone), secret, type: type, zone: zone.name)
    end

    def self.addresses_of(data)
      list = data["addresses"].to_s.split(",").map(&:strip).reject(&:empty?)
      list.presence || [ data["address"] ].compact_blank
    end
    private_class_method :records
  end
end
