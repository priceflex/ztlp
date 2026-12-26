# frozen_string_literal: true

module Ztlp
  # The 6-hourly re-publish (spec Slice 5). Re-writes every record the panel
  # owns so the NS copy never goes stale: the zone's authority KEY, every
  # ACTIVE user, every group, every ENROLLED device — in that order, spaced
  # ~1.1 s between writes (NS rate-limit headroom).
  #
  # Every write flows through Ztlp::Publisher (the injectable `publisher:`
  # seam; the real one audits `ns.publish` with {name, type, result} — never
  # the record data). The `sleep:` seam is a callable the test replaces with
  # a recorder so the suite never really sleeps 1.1 s per write.
  class Republisher
    PUBLISH_INTERVAL = 1.1

    # `publisher:` must respond to `publish_user!`, `publish_group!`,
    # `publish_device!`, `publish_gateway_key!`, and `authority!`, each taking the entity/zone first
    # and `ns_client:`/`admin:` keyword args (the Ztlp::Publisher contract).
    # `sleep:` is a callable taking the seconds to sleep (default: Kernel).
    # Returns :no_authority (nothing written) when the zone has no authority seed yet,
    # otherwise { ok: <count>, failed: [<ns names>] }. One rejected write (rate limit,
    # timeout) is audited by Publisher and does NOT stop the remaining writes.
    # SEC-125: a DISABLED device is included in the repair set until its
    # restrictive (owner-less) payload is acknowledged: disabling commits the
    # local status before the NS write, so a failed removal must not drop the
    # row from every retry path while its old access-bearing record is still
    # live on the NS. The payload carries no owner (Records.device_data drops
    # it for suspended devices), so republishing never re-enables the device.
    # A revoked device is excluded: its removal is a permanent REVOKE record,
    # not a republish.
    def self.republishable_devices(zone)
      zone.devices.where(status: %w[enrolled disabled]).order(:name).to_a
    end

    def self.run(zone, admin: nil, publisher: nil, sleep: nil)
      return :no_authority unless zone.authority_configured?

      publisher ||= NsClientPublisherProxy.new
      sleep ||= ->(secs) { Kernel.sleep(secs) }

      writes = [ [ zone.name, -> { publisher.authority!(zone, admin: admin) } ] ]
      zone.users.where(status: "active").order(:username).each do |u|
        writes << [ u.ns_name, -> { publisher.publish_user!(u, admin: admin) } ]
      end
      zone.groups.order(:name).each { |g| writes << [ g.ns_name, -> { publisher.publish_group!(g, admin: admin) } ] }
      republishable_devices(zone).each do |d|
        # SEC-125/CodeRabbit #10: a device queued for repair may be revoked
        # between selection and this write (the 6-hourly cycle selects the
        # whole set up front). Re-check the current status before publishing:
        # a revoked device's removal is a permanent REVOKE record, never a
        # republish, so skip it here too (mirrors publish_owner_stale_retry).
        next if d.reload.revoked?

        writes << [ d.ns_name, -> { publisher.publish_device!(d, admin: admin) } ]
      end
      # GW-KEY-1 fix: renew every reserved gateway KEY so a name reservation (TTL 24 h on the
      # wire register path) survives offline gateways. Fetch the zone's live KEY list ONCE
      # (not N times) and skip renewal when the live NS holds a different key or when the
      # live lookup fails (fail-safe: never clobber an unknown live key).
      reserved_gateways = zone.gateways.where.not(reservation_key_hex: nil).order(:ns_name).includes(:zone).to_a
      if reserved_gateways.any?
        live_keys = fetch_live_gateway_keys(zone)
        if live_keys.is_a?(Hash)
          reserved_gateways.each do |gw|
            next unless gw.zone.authority_configured?
            next if live_gateway_key_differs?(gw, live_keys)

            writes << [ gw.ns_name, -> { publisher.publish_gateway_key!(gw, admin: admin) } ]
          end
        end
      end

      ok = 0
      failed = []
      writes.each_with_index do |(name, write), i|
        sleep.call(PUBLISH_INTERVAL) if i.positive? # one gap between EVERY pair of record writes
        begin
          write.call
          ok += 1
        rescue NsClient::NsError
          failed << name
        end
      end
      { ok: ok, failed: failed }
    end

    # Total NS writes the republisher will make for `zone`.
    def self.count_writes(zone)
      1 + # authority KEY
        zone.users.where(status: "active").count +
        zone.groups.count +
        republishable_devices(zone).count +
        zone.gateways.where.not(reservation_key_hex: nil).count # reserved gateway KEY renewals
    end

    # Fetch all live KEY records for `zone` in a single admin-API request.
    # Returns a Hash (fqdn -> record), :not_configured (no admin secret), or :lookup_failed.
    def self.fetch_live_gateway_keys(zone)
      ServiceRegistrar.key_records(zone)
    rescue StandardError => e
      Rails.logger.warn("republisher #{zone.name}: live KEY list failed (#{e.class}); skipping reserved key renewals")
      :lookup_failed
    end
    private_class_method :fetch_live_gateway_keys

    # Returns true only when `live_keys` (Hash from fetch_live_gateway_keys) holds a non-empty
    # KEY record that differs from the gateway's cached reservation_key_hex.
    def self.live_gateway_key_differs?(gw, live_keys)
      rec = live_keys[gw.ns_name.to_s.strip.downcase]
      return false if rec.nil?

      live_key = (rec[:data] || {})["public_key"].to_s.strip.downcase
      live_key.present? && live_key != gw.reservation_key_hex.to_s.strip.downcase
    end
    private_class_method :live_gateway_key_differs?

    # The default publisher: Ztlp::Publisher's own class methods, wrapped so
    # the seam contract (keyword `admin:`) matches. Kept as a small constant
    # class so the default is inspectable and the /zone "Publish now" button
    # works without an inject.
    class NsClientPublisherProxy
      def publish_user!(user, ns_client: NsClient, admin: nil, **kw)
        Publisher.publish_user!(user, ns_client: ns_client, admin: admin, **kw)
      end

      def publish_group!(group, ns_client: NsClient, admin: nil, **kw)
        Publisher.publish_group!(group, ns_client: ns_client, admin: admin, **kw)
      end

      def publish_device!(device, ns_client: NsClient, admin: nil, **kw)
        Publisher.publish_device!(device, ns_client: ns_client, admin: admin, **kw)
      end

      def publish_gateway_key!(gateway, ns_client: NsClient, admin: nil, **kw)
        Publisher.publish_gateway_key!(gateway, ns_client: ns_client, admin: admin, **kw)
      end

      def authority!(zone, ns_client: NsClient, admin: nil, **kw)
        Publisher.publish_authority!(zone, ns_client: ns_client, admin: admin, **kw)
      end
    end
  end
end
