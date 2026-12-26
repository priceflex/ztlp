# frozen_string_literal: true

module Ztlp
  # Finds enrolled devices on the name server (docs/admin-panel/PLAN-enrollment-token-trust.md).
  #
  # `ztlp setup` with a binary token enrolls straight against the NS and never calls the panel back
  # (the client only confirms query-param tokens), so the panel looks for the device itself: the
  # NS writes KEY "<device>.<zone>" at enrollment, carrying the device's node id and public key.
  #
  #   check(enrollment)          pending token -> device row (enrolled) + token redeemed, once the KEY
  #                              exists and is newer than the token
  #   adopt!(zone, user, name)   list a device that is ALREADY enrolled (e.g. with a CLI token) under a
  #                              user, from its existing KEY record: no re-key, nothing published
  #
  # Read-only toward the NS: a KEY query, accepted only when the zone's name server signed the answer
  # (NsClient.query_verified with zones.ns_pubkey_hex). A zone without that key cannot pick devices up:
  # an unsigned UDP answer would let anyone on the path list their own key as a user's device.
  module DevicePickup
    class NotFound < StandardError; end

    # SEC-24: the name belongs to an established device; automatic pickup
    # refuses to re-key it (the device keeps its keys).
    class DeviceNameConflict < StandardError; end

    NS_TIMEOUT = 3
    # A KEY record a little older than the token is still this redemption (clock skew between the
    # panel and the NS); anything older is an earlier enrollment of the same name.
    CLOCK_SKEW = 120
    NS_ERRORS = [ Ztlp::NsClient::NsError, SystemCallError, IOError, Timeout::Error, SocketError ].freeze
    NO_NS_KEY = "set the zone's name server key first (Name server page): without it the panel cannot verify the answer"

    # Raised when a remote record fails parsing at the enrollment boundary
    # (SEC-20): over-deep nesting, an oversized payload, or a JSON/CBOR
    # failure. Contained per enrollment so one stored record can never abort
    # the pickup batch or stop the publication retries.
    class RecordParseError < StandardError; end

    # Raised when the enrollment row changed under us between the pre-check
    # and the transaction (SEC-21): a revocation, expiry or use exhaustion
    # committed while the NS lookups were in flight. The stale redeem is
    # abandoned, never applied.
    class StaleRedemption < StandardError; end

    # SEC-20: a remote record's nesting budget. The NS stores extra fields an
    # enrolled device pushed with a KEY refresh; nothing on the wire stops one
    # record from nesting deeply enough to blow the decoder's stack (or, for
    # the JSON admin listing, to raise JSON::NestingError) before record
    # selection ever runs. Both the CBOR decoder and the JSON listing are
    # bounded here so a single stored record is a bounded per-enrollment
    # error, never a batch abort.
    MAX_RECORD_DEPTH = 32
    MAX_RECORD_BYTES = 64 * 1024

    # The record's data may not nest deeper than MAX_RECORD_DEPTH or exceed
    # MAX_RECORD_BYTES once re-encoded. Raises RecordParseError otherwise;
    # JSON::NestingError / Cbor decode failures are converted, never raised.
    def self.check_record_depth!(rec)
      data = rec.is_a?(Hash) ? (rec[:data] || rec["data"]) : nil
      return if data.nil?

      bin = begin
        Cbor.encode(data)
      rescue StandardError => e
        raise RecordParseError, "record data cannot be decoded (#{e.class})"
      end
      raise RecordParseError, "record data exceeds #{MAX_RECORD_BYTES} bytes" if bin.bytesize > MAX_RECORD_BYTES
      # Re-decode under the same budget the wire decoder uses: a record the
      # NS stored with extra nested fields must not be able to exhaust the
      # stack (or the decoder budget) of any consumer.
      decoded = begin
        Cbor.decode(bin)
      rescue ArgumentError => e
        raise RecordParseError, "record data is too deeply nested (#{e.message})"
      end
      raise RecordParseError, "record data decoded to an unsupported shape" unless decoded.is_a?(Hash)
      decoded
    end

    def self.check(enrollment, ns_client: NsClient)
      return :not_pending unless enrollment.pending? && !enrollment.expired?
      return :no_device_name if enrollment.device_name.blank? && enrollment.token_ref.blank?
      # SEC-121: a suspended (disabled or revoked) owner's pending enrollments are
      # not usable — pickup refuses them instead of activating the owner later.
      return :revoked_user if enrollment.user&.revoked?
      return :suspended_user if enrollment.user&.disabled?

      zone = enrollment.zone
      return :no_ns_key if zone.ns_pubkey_hex.blank?

      # The client may enroll under a different name than the one typed into the token (the
      # Windows and Mac apps append the computer's user name), so look for the KEY record carrying
      # this token's fingerprint first. Tokens minted before token_ref existed fall back to the name.
      name, rec = find_by_token_ref(zone, enrollment.token_ref, ns_client)
      return :ambiguous_ref if name == :ambiguous

      via = "ns_enrollment_ref"
      if rec.nil? && enrollment.device_name.present?
        name = enrollment.device_name
        rec = lookup_key(zone, name, ns_client)
        via = "ns_key_lookup"
        # SEC-22: a token WITHOUT a server-authenticated enrollment reference
        # (token_ref) cannot prove the KEY on the name server belongs to THIS
        # enrollment: a valid zone signature authenticates the record, not the
        # link to this token. Another token holder's device registered at the
        # known, available name would otherwise receive this enrollment's
        # owner. Automatic pickup refuses such legacy enrollments: the row is
        # expired (never auto-assigned) and reissued with a token_ref, or the
        # association is made manually through adopt! (separately authorized).
        if rec && enrollment.token_ref.blank?
          enrollment.update_columns(status: "expired") unless enrollment.expired?
          return :legacy_unverified
        end
        # The fingerprinted token only takes a KEY carrying ITS fingerprint.
        rec = nil if rec && ref_of(rec) != enrollment.token_ref&.downcase
      end
      return :pending unless rec

      # SEC-20: enforce the same nesting budget on the accepted record before
      # it reaches upsert_device!/the DB. One stored record that nests too deep
      # is this enrollment's error, never the batch's.
      check_record_depth!(rec)
      return :stale_key if rec[:created_at].to_i < enrollment.created_at.to_i - CLOCK_SKEW

      # SEC-21/SEC-22: the row loaded before the NS lookups may be stale (a
      # revocation can commit while we are on the wire). Reload AND lock it
      # inside the transaction, then re-verify it is still pending, unexpired,
      # and has uses left before touching the device or consuming it. Pickup
      # and revocation serialize on this row lock, so a revocation committed
      # during the lookup can no longer be overwritten by a stale redeem.
      redeemed = Enrollment.transaction do
        fresh = Enrollment.lock.find_by(id: enrollment.id)
        unless fresh&.pending? && !fresh.expired? &&
               fresh.uses.to_i < (fresh.max_uses || 1).to_i
          raise StaleRedemption, "the enrollment changed while the name server was being queried"
        end

        # SEC-121: lock and re-check the owner INSIDE the transaction, as the
        # API redeem path does. An unlocked read of fresh.user can see "invited"
        # while an administrator's disable commits right after it; the activation
        # write below would then overwrite the suspension. Under the row lock the
        # suspension serializes against this redemption instead.
        owner = fresh.user
        owner = User.lock.find_by(id: owner.id) if owner
        if owner && %w[disabled revoked].include?(owner.status)
          raise StaleRedemption, "the enrollment owner was suspended while the name server was being queried"
        end

        d = begin
          upsert_device!(zone, owner, name, rec, enrollment: fresh)
        rescue DeviceNameConflict
          # SEC-24: an established device owns this name. Leave the token
          # pending and surface the collision; the device keeps its keys.
          raise
        end
        fresh.update!(status: "redeemed", uses: fresh.uses.to_i + 1, redeemed_device: d,
                      redeemed_at: Time.current)
        AuditLog.record!("enrollment.redeem", admin: nil, target: fresh, status: "ok",
                                              details: { code: fresh.code, device: d.ns_name,
                                                         node_id: d.node_id_hex, via: via })
        d
      end

      # The DEVICE record carries the owner the gateways sign into X-ZTLP-* (whoami, app sign-in).
      # Write it now instead of waiting for the 6-hourly republish. Outside the transaction: the
      # device IS enrolled either way; a failed write is retried by publish_pending! next run.
      publish_owner(redeemed, ns_client)
      :redeemed
    rescue Ztlp::NsClient::UntrustedAnswer => e
      Rails.logger.warn("device_pickup #{enrollment.code}: #{e.message}")
      :untrusted
    rescue RecordParseError => e
      Rails.logger.warn("device_pickup #{enrollment.code}: #{e.message}")
      :record_error
    rescue DeviceNameConflict => e
      Rails.logger.warn("device_pickup #{enrollment.code}: #{e.message}")
      :name_conflict
    rescue StaleRedemption => e
      Rails.logger.warn("device_pickup #{enrollment.code}: #{e.message}")
      :stale_enrollment
    rescue *NS_ERRORS
      :ns_error
    end

    # SEC-23: adoption publishes an owner as the gateway subject, which panel
    # SSO turns into an administrator session. A directory identity that can
    # authenticate as an administrator (User role "admin", or a panel Admin
    # account) is a privileged authentication identity: assigning its devices
    # needs operator authority, not general directory write access. A
    # helpdesk admin adopting into such an identity would create an effective
    # sign-in device for a super administrator.
    #
    # SEC-23/SSO: check the actual SSO-to-Admin mapping (Admin table by
    # username), not just the directory role. A directory user with the same
    # username as an active Admin is privileged even if their User.role is "user".
    PRIVILEGED_USER_ROLES = %w[admin].freeze

    def self.privileged_identity?(user)
      return false if user.nil?

      # Check directory role first
      directory_privileged = (user.respond_to?(:role) && PRIVILEGED_USER_ROLES.include?(user.role.to_s)) ||
                             (user.respond_to?(:type) && user.type.to_s == "Admin")
      return true if directory_privileged

      # SEC-23/SSO: check if this user maps to an active Admin by username
      return false if user.username.blank?

      Admin.active.exists?(username: user.username)
    end

    def self.adopt!(zone, user, name, ns_client: NsClient, admin: nil)
      name = name.to_s.strip
      probe = zone.devices.new(name: name)
      probe.validate
      raise ActiveRecord::RecordInvalid, probe if probe.errors[:name].any?
      raise NotFound, "#{user.display_name} is revoked; a revoked user cannot get devices" if user&.revoked?
      raise NotFound, NO_NS_KEY if zone.ns_pubkey_hex.blank?
      # SEC-23: only an operator may assign devices to an identity that can
      # authenticate as an administrator.
      if privileged_identity?(user) && !(admin&.operator?)
        raise NotFound, "#{user.display_name} can authenticate as an administrator: " \
                        "assigning their devices requires an operator (admin or super_admin) account"
      end

      rec = begin
        lookup_key(zone, name, ns_client)
      rescue Ztlp::NsClient::UntrustedAnswer => e
        raise NotFound, "the name server's answer for #{name}.#{zone.name} did not verify (#{e.message})"
      end
      raise NotFound, "no KEY record for #{name}.#{zone.name} on the name server" unless rec

      Device.transaction do
        # CodeRabbit #7: acquire the OWNER lock before the device write, matching
        # redemption's owner-to-device order. Without this, pickup/adoption hold
        # the device lock while waiting for the owner lock held by a concurrent
        # redemption, which holds the owner lock while waiting for the device
        # lock — a deadlock MySQL must abort. Both paths now serialize on the
        # same owner-first order.
        locked_owner = user ? User.lock.find_by(id: user.id) : nil
        if locked_owner && %w[disabled revoked].include?(locked_owner.status)
          raise NotFound, "#{locked_owner.display_name} is #{locked_owner.status}; a suspended user cannot get devices"
        end

        device = upsert_device!(zone, locked_owner || user, name, rec)
        AuditLog.record!("device.adopt", admin: admin, target: device, status: "ok",
                                         details: { device: device.ns_name, user: user&.username,
                                                    node_id: device.node_id_hex })
        device
      end
    end

    # Owned devices whose DEVICE record never reached the NS since their last enrollment
    # (a failed publish during pickup, or a re-key): publish them now. Recent enrollments only, and
    # only in zones that can publish at all, so a zone without an authority is not retried forever.
    #
    # SEC-125: a DISABLED device whose restrictive (owner-less) payload was never acknowledged is
    # also retried here — its old access-bearing record is still live on the NS until the removal
    # lands, and excluding the row would leave it unusable for repair forever. The republished
    # payload carries no owner (Records.device_data drops it while the device is suspended), so the
    # retry never re-enables the device.
    RETRY_WINDOW = 1.day

    def self.publish_pending!(ns_client: NsClient)
      Device.joins(:zone).includes(:zone, :user)
            .where(status: %w[enrolled disabled]).where.not(user_id: nil)
            .where.not(zones: { authority_seed_ct: [ nil, "" ] })
            .where("devices.enrolled_at > ?", RETRY_WINDOW.ago)
            .where("devices.ns_published_at IS NULL OR devices.ns_published_at < devices.enrolled_at")
            .find_each.map { |d| [ d.ns_name, publish_owner_stale_retry(d, ns_client) ] }.to_h
    end

    # Serialize a minute-retry with concurrent owner changes (DevicesController#assign_owner).
    # A delayed retry may see the device with owner A cached, then assign_owner changes owner to C.
    # Reload inside the lock and check ns_published_at is still stale/nil BEFORE building the NS payload,
    # so the retry never publishes stale owner A over newly committed owner C.
    #
    # SEC-125: a DISABLED device is retried like an enrolled one until its restrictive payload is
    # acknowledged; the publisher rebuilds the payload from the locked row, so a device disabled
    # between selection and publication publishes owner-less (never re-enabling it).
    def self.publish_owner_stale_retry(device, ns_client)
      return :no_owner if device.user.nil?
      return :no_authority unless device.zone.authority_configured?
      # SEC-125: only enrolled and disabled devices are in the repair set (see
      # publish_pending!); a revoked device's removal is a permanent REVOKE record,
      # never a republish, so a stray revoked row is skipped rather than rewritten.
      return :revoked if device.revoked?

      result = :published
      # Reload inside the lock to get current owner (assign_owner may have committed while we waited).
      Publisher.serialized_device!(device) do |locked_device|
        # SEC-125/CodeRabbit #10: a revocation can commit after the repair set
        # was selected but before this retry takes the row lock. The selected
        # instance still says "disabled"; the freshly locked row may now be
        # "revoked". Check the locked row's current status before publishing:
        # a revoked device's removal is a permanent REVOKE record, never a
        # republish, so return :revoked instead of attempting publication.
        next result = :revoked if locked_device.revoked?

        # Only republish if the marker is still stale/nil; a newer ACK may have marked it published.
        next result = :already_published unless locked_device.ns_published_at.nil? ||
                                                 locked_device.ns_published_at < locked_device.enrolled_at

        # Publish the reloaded device: Records.device_data builds from the current owner.
        Publisher.publish_device!(locked_device, ns_client: ns_client)
      end
      result
    rescue *NS_ERRORS, Ztlp::Records::Error => e
      Rails.logger.warn("device_pickup publish #{device.ns_name}: #{e.class}: #{e.message}")
      :publish_failed
    end

    def self.publish_owner(device, ns_client)
      return :no_owner if device.user.nil?
      return :no_authority unless device.zone.authority_configured?

      Publisher.publish_device!(device, ns_client: ns_client)
      :published
    rescue *NS_ERRORS, Ztlp::Records::Error => e
      Rails.logger.warn("device_pickup publish #{device.ns_name}: #{e.class}: #{e.message}")
      :publish_failed
    end

    # [label, record] for the zone's KEY record whose `enrollment_ref` is this token's fingerprint,
    # or nil. Found through the NS admin API listing, then re-read with a SIGNED query (the listing is
    # only a hint) and the fingerprint checked again on the signed answer.
    # [:ambiguous, nil] when several KEYs carry the fingerprint: on an open-registration NS anyone can
    # copy a device's public enrollment_ref into its own KEY, so a duplicate proves neither record.
    # (The real fix is on the NS: ordinary registrations cannot set or change enrollment_ref.)
    def self.find_by_token_ref(zone, ref, ns_client)
      return nil if ref.blank? || zone.ns_admin_secret.blank? || !ns_client.respond_to?(:list)

      ref = ref.downcase
      records = begin
        ns_client.list(Reconciler.ns_admin_port(zone), zone.ns_admin_secret, type: "key", zone: zone.name)
      rescue JSON::ParserError => e
        # SEC-29: one stored KEY that exceeds JSON's nesting limit makes the
        # ENTIRE zone listing unparsable. The listing is only a hint: degrade
        # to the device-name lookup (check's existing fallback), which reads
        # the single record over the signed wire instead.
        Rails.logger.warn("device_pickup: NS listing is unparsable (#{e.class}); falling back to the device name")
        return nil
      end
      hits = Array(records).select { |r| ref_of(r) == ref }
      return [ :ambiguous, nil ] if hits.map { |r| (r[:name] || r["name"]).to_s.downcase }.uniq.size > 1

      hit = hits.first
      return nil unless hit

      label = (hit[:name] || hit["name"]).to_s.delete_suffix(".#{zone.name}")
      return nil if label.empty? || label.include?(".")

      # SEC-20: bound the listing parse before any record selection: one stored
      # record that nests too deep must not raise JSON::NestingError out of the
      # pickup batch (the listing is only a hint; a parse failure degrades to
      # the device-name lookup, contained per enrollment).
      # But if we have a specific hit, try the signed query anyway (it will
      # also fail with RecordParseError, which propagates to :record_error).
      # Only check the hit record's depth, not the whole listing.
      begin
        check_listing_depth!([ hit ])
      rescue RecordParseError => e
        # If the hit itself is unparsable, let the error propagate (signed query
        # will also fail, giving :record_error). If other records in the listing
        # are bad but not our hit, degrade to nil and fall back to name lookup.
        raise if hit && ref_of(hit) == ref
        Rails.logger.warn("device_pickup: NS listing has unparsable records (#{e.class}); falling back to the device name")
        return nil
      end

      rec = lookup_key(zone, label, ns_client)
      rec && ref_of(rec) == ref ? [ label, rec ] : nil
    rescue *NS_ERRORS => e
      Rails.logger.warn("device_pickup: NS listing failed (#{e.class}); falling back to the device name")
      nil
    end

    # SEC-20/SEC-29: a JSON listing record over the nesting/size budget is
    # contained here (RecordParseError); callers that treat the listing as a
    # hint downgrade it, the signed-answer path surfaces it as :record_error.
    # The NS supports CBOR null values in KEY records, but Ruby's Cbor.encode
    # rejects nil — convert that ArgumentError to RecordParseError so one null
    # field degrades to a per-enrollment error, never a batch abort.
    def self.check_listing_depth!(records)
      Array(records).each do |r|
        data = r.is_a?(Hash) ? (r[:data] || r["data"]) : nil
        next unless data

        bin = begin
          Cbor.encode(data)
        rescue ArgumentError => e
          raise RecordParseError, "listed record data cannot be encoded (#{e.message})"
        end
        raise RecordParseError, "listed record data exceeds #{MAX_RECORD_BYTES} bytes" if bin.bytesize > MAX_RECORD_BYTES

        begin
          Cbor.decode(bin)
        rescue ArgumentError => e
          raise RecordParseError, "listed record data is too deeply nested (#{e.message})"
        end
      end
    end

    def self.ref_of(rec)
      data = rec[:data] || rec["data"]
      # SEC-22: a record WITHOUT an enrollment_ref carries no fingerprint. A
      # token whose fingerprint is blank must NOT match it (blank == blank
      # would otherwise match every ref-less record), so a missing fingerprint
      # is a distinct value that never compares equal.
      ref = data.is_a?(Hash) ? data.transform_keys(&:to_s)["enrollment_ref"] : nil
      ref.to_s.downcase.presence
    end

    def self.lookup_key(zone, name, ns_client)
      rec = ns_client.query_verified(zone.ns_addr, NS_TIMEOUT, name: "#{name}.#{zone.name}", type: "key",
                                                              trusted_keys: [ zone.ns_pubkey_hex ])
      rec.is_a?(Hash) ? rec : nil
    end

    def self.upsert_device!(zone, user, name, rec, enrollment: nil)
      data = rec[:data].is_a?(Hash) ? rec[:data].transform_keys(&:to_s) : {}
      device = zone.devices.find_or_initialize_by(name: name)

      # SEC-24: automatic pickup may not install a new key over an ESTABLISHED
      # device. A pending row this enrollment created is the token's own
      # (pre-created placeholder) and may be filled in; a row that is already
      # enrolled (or disabled/revoked) belongs to an existing identity, and
      # replacing its key would transfer ownership/assurance metadata to a new
      # key without proving the new key continues that identity. Refuse: the
      # device keeps its keys, and the collision is reported instead.
      if device.persisted? && enrollment && device.status != "pending" && device.enrollment_id != enrollment.id
        raise DeviceNameConflict, "the name #{name} is already an established device in this zone; " \
                                  "a new enrollment cannot replace its key (use Add an existing device " \
                                  "on the owner's page for a separately authorized replacement)"
      end

      # SEC-24: initialize security attributes from the NEW enrollment, never
      # inherit them from a replaced device: the record's own key_source and
      # assurance (defaulting to unknown/1 when the NS carries none) replace
      # whatever the old row held.
      #
      # SEC-29: a device-supplied "hardware" claim is NOT a trusted attestation.
      # The NS signature authenticates the RECORD, not the hardware claim inside
      # it. Cap hardware claims to device-bound (3) unless ATTESTATION_VERIFIED=1.
      # Lower claims (software/device-bound) are honored as-is.
      key_source = Assurance::KEY_SOURCES.include?(data["key_source"].to_s) ? data["key_source"] : "unknown"
      if data.key?("assurance")
        claimed = Assurance.level(data["assurance"])
        assurance =
          if claimed == 4 && !Assurance.attested?
            3 # cap hardware to device-bound unless attested
          else
            claimed
          end
      else
        assurance = Assurance::MIN_LEVEL
      end

      device.assign_attributes(user: user || device.user, status: "enrolled",
                               node_id_hex: data["node_id"].to_s.downcase.presence,
                               noise_pubkey_hex: data["public_key"].to_s.downcase.presence,
                               enrolled_at: Time.current, revoked_at: nil, revocation_reason: nil,
                               key_source: key_source, assurance: assurance)
      device.enrollment_id = enrollment.id if enrollment
      device.save!
      user.update!(status: "active") if user&.status == "invited"
      device
    end
    private_class_method :lookup_key, :upsert_device!
  end
end
