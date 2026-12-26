# frozen_string_literal: true

module Ztlp
  # The single seam between panel rows and the name server.
  #
  # Every NS write flows through here: build the record data with
  # Ztlp::Records (the PII boundary), sign it with the zone's authority
  # seed, and audit `ns.publish` with {name, type, result} — NEVER the
  # record data itself (spec §6.2 / §11: secrets and record contents do not
  # go into audit rows).
  #
  # The NS client is an injectable seam (`ns_client:`) defaulting to the real
  # Ztlp::NsClient class, whose `register` method (class or instance) is
  # called with the keyword contract register(ns_addr, timeout, name:,
  # type:, data:, seed:).
  class Publisher
    NS_TIMEOUT = 5

    # ── public API ─────────────────────────────────────────────────

    # Publish the USER record (0x11) for `user` to its zone.
    def self.publish_user!(user, ns_client: NsClient, admin: nil, **kw)
      publish!(user, "user", Records.user_data(user), ns_client: ns_client, admin: admin, **kw)
    end

    # Publish the GROUP record (0x12) for `group` to its zone.
    def self.publish_group!(group, ns_client: NsClient, admin: nil, **kw)
      publish!(group, "group", Records.group_data(group), ns_client: ns_client, admin: admin, **kw)
    end

    # Publish the DEVICE record (0x10) for `device` to its zone.
    def self.publish_device!(device, ns_client: NsClient, admin: nil, **kw)
      publish!(device, "device", Records.device_data(device), ns_client: ns_client, admin: admin, **kw)
    end

    # Write a REVOKE record (0x05) for `name` in `zone`. `target` (optional)
    # is the panel row the revocation applies to — used only for the audit
    # row's target. Never republishes the entity.
    # `also:` = extra ns names revoked by the SAME record (one write, one rate-limit slot).
    # A revocation is PERMANENT in the NS: a revoked name can never be re-registered.
    #
    # SEC-26: success requires a server-authenticated receipt bound to the
    # submitted revocation — after the 0x06 ack the client re-queries the
    # revoked names over the signed wire (NS query_verified) and counts the
    # revocation committed only when every name answers :revoked. The ack byte
    # alone is forgeable by an on-path attacker, so a bare ack is an
    # UnconfirmedReceipt, never :ok: the revocation stays retryable (the
    # PendingRevocation row keeps it visible) and callers must not report it
    # as complete.
    def self.revoke!(zone, name:, also: [], reason: nil, target: nil, ns_client: NsClient, admin: nil,
                     receipt: ->(names) { revoke_receipt_ok?(zone, ns_client, names) }, **kw)
      data = Records.revoke_data(name, reason, also)
      seed = zone.authority_seed_ct # 64-hex Ed25519 seed (identity.json signing_key_seed)
      audit_target = target || zone
      revoked_ids = data["revoked_ids"]

      result = begin
        # REVOKE records live at "revoke.<name>" (ztlp-cli.rs:11293 `admin revoke`).
        ack = call_register(ns_client, zone.ns_publish_addr, name: "revoke.#{name}", type: "revoke",
                            data: data, seed: seed, receipt: ->(_reply) { receipt.call(revoked_ids) }, **kw)
        # `receipt` decides; a false receipt raised UnconfirmedReceipt above, so
        # reaching here means an authenticated read-back proved the commit.
        _ = ack
        :ok
      rescue NsClient::UnconfirmedReceipt => e
        PendingRevocation.record!(zone: zone, name: name, also: also, reason: reason, confirmed: false)
        audit(zone, "ns.publish", audit_target, "failed",
              { "name" => name, "type" => "revoke", "result" => "unconfirmed_receipt" }, admin)
        raise
      rescue NsClient::NsError => e
        audit(zone, "ns.publish", audit_target, "failed",
              { "name" => name, "type" => "revoke", "result" => format("0x%02X %s", e.code, e.reason) },
              admin)
        raise
      end

      PendingRevocation.record!(zone: zone, name: name, also: also, reason: reason, confirmed: true)
      audit(zone, "ns.publish", audit_target, "ok",
            { "name" => name, "type" => "revoke", "result" => "ok" }, admin)
      result
    end

    # SEC-26/27: the receipt query uses the panel-reachable NS address (same
    # as the write), not the public device-facing address. An on-path attacker
    # can substitute the 0x04 "revoked" reply, so the receipt requires a
    # server-authenticated read-back: a signed query (query_verified) proving
    # the NS committed the revocation, not just a bare 0x04 reply.
    def self.revoke_receipt_ok?(zone, ns_client, revoked_ids)
      return false if revoked_ids.empty?
      return false if zone.ns_pubkey_hex.blank? # no pinned key: nothing can authenticate the read-back

      revoked_ids.all? do |id|
        answer = ns_client.query_verified(zone.ns_publish_addr, NS_TIMEOUT, name: id.to_s, type: "revoke",
                                                              trusted_keys: [ zone.ns_pubkey_hex ])
        answer == :revoked
      end
    rescue NsClient::UntrustedAnswer, NsClient::NsError, SystemCallError, IOError, Timeout::Error, SocketError
      false
    end

    # Publish the zone's authority KEY record (0x01) — the record the zone's
    # own authority signs, self-registered (registration_auth.ex:290-298).
    # The KEY is republished on every republish cycle so a fresh NS copy can
    # verify records the zone's authority has already written.
    def self.publish_authority!(zone, ns_client: NsClient, admin: nil, **kw)
      raise NsClient::NsError.new(0x00, "no_authority") unless zone.authority_configured?

      seed = zone.authority_seed_ct
      name = zone.name # the zone name IS the KEY record's name

      result = begin
        call_register(ns_client, zone.ns_publish_addr, name: name, type: "key",
                      data: Records.authority_data(zone), seed: seed, **kw)
        :ok
      rescue NsClient::NsError => e
        audit(zone, "ns.publish", zone, "failed",
              { "name" => name, "type" => "key", "result" => format("0x%02X %s", e.code, e.reason) },
              admin)
        raise
      end

      audit(zone, "ns.publish", zone, "ok",
            { "name" => name, "type" => "key", "result" => "ok" }, admin)
      result
    end

    # GW-KEY-1: reserve a gateway's name on the NS by writing its KEY record
    # (type 0x01) — the panel-side equivalent of `ztlp-bootstrap --allow-gateway`
    # (scripts/ztlp-bootstrap preregister_gateway), minus the SSH: the record
    # goes over the same signed wire register (0x09) every other publication
    # uses, signed with the zone authority seed. The NS accepts a zone
    # authority's KEY write for a name in its zone (registration_auth.ex
    # check_zone_authority path 1).
    #
    # TTL: the wire register path assigns the NS default TTL (24 h for KEY,
    # RecordDefaults.default_ttl(:key)) — only the in-process bootstrap path
    # writes TTL 0. A reserved gateway refreshes its own KEY every boot, and
    # refresh_ttl never shortens a record's remaining life, so the name stays
    # owned; the panel cannot force TTL 0 from here (the NS owns that policy).
    #
    # Overwriting an EXISTING KEY is refused by the NS unless the registrant
    # owns it (check_self_registration :key): a replacement therefore needs
    # the gateway itself re-registered (its next self-publish), or the old
    # reservation removed on the NS box. The controller surfaces that.
    def self.publish_gateway_key!(gateway, ns_client: NsClient, admin: nil, **kw)
      zone = gateway.zone
      raise NsClient::NsError.new(0x00, "no_authority") unless zone.authority_configured?

      name = gateway.ns_name
      seed = zone.authority_seed_ct
      data = Records.gateway_key_data(gateway.reservation_key_hex)

      result = begin
        call_register(ns_client, zone.ns_publish_addr, name: name, type: "key",
                      data: data, seed: seed, **kw)
        :ok
      rescue NsClient::NsError => e
        audit(zone, "ns.publish", gateway, "failed",
              { "name" => name, "type" => "key", "result" => format("0x%02X %s", e.code, e.reason) },
              admin)
        raise
      end

      audit(zone, "ns.publish", gateway, "ok",
            { "name" => name, "type" => "key", "result" => "ok" }, admin)
      result
    end

    def self.publish!(entity, type, data, ns_client:, admin: nil, **kw)
      zone = entity.zone
      raise NsClient::NsError.new(0x00, "no_authority") unless zone.authority_configured?

      name = entity.ns_name
      seed = zone.authority_seed_ct
      # The enrollment this record was built from: an ACK marks only that one published, so a
      # re-enrollment while the write was in flight stays due for the next retry.
      generation = entity.has_attribute?(:enrolled_at) ? { enrolled_at: entity.enrolled_at } : {}

      result = begin
        serialized(entity, generation) do |current|
          # SEC-124: for devices the payload is rebuilt from the freshly reloaded
          # row (`current`), so a stale caller instance can never push its cached
          # status/owner over a newer committed disable or reassignment.
          payload = type == "device" ? Records.device_data(current) : data
          call_register(ns_client, zone.ns_publish_addr, name: name, type: type,
                        data: payload, seed: seed, **kw)
          now = Time.current
          # SEC-124: the ACK marks the CURRENT (reloaded) row published, not the
          # stale caller's cached generation. The row was reloaded inside the lock,
          # so its enrolled_at is authoritative for the generation check.
          ack_generation = current.has_attribute?(:enrolled_at) ? { enrolled_at: current.enrolled_at } : {}
          if entity.class.where(id: entity.id, **ack_generation).update_all(ns_published_at: now) == 1
            entity.ns_published_at = now
            entity.clear_attribute_changes([ :ns_published_at ])
          elsif ack_generation.any? && ack_generation != generation
            # Stale write: the entity was re-enrolled while it was in flight. The reloaded
            # row carries the NEW generation, so the ACK above already marked it. Nothing
            # to clear — the marker is valid for the current enrollment.
            nil
          elsif generation.any?
            # Older-style write without reload: the entity was re-enrolled while it was in
            # flight, and the newer record may already be published and marked. Clear the
            # marker: the minute retry (DevicePickup.publish_pending!) republishes.
            entity.class.where(id: entity.id).update_all(ns_published_at: nil)
            entity.ns_published_at = nil
            entity.clear_attribute_changes([ :ns_published_at ])
          end
        end
        :ok
      rescue NsClient::NsError => e
        # T-3: a generation-bearing write that ends without an ACK (timeout, transport error) may
        # still have committed on the NS and overwritten a newer record. Clear the marker so the
        # minute retry (DevicePickup.publish_pending!) republishes the current generation instead of
        # skipping it for the 6-hourly republish. Inside an outer transaction (the redeem path) the
        # clear rides that transaction and rolls back with it — there the device row is not
        # committed either way, so nothing is left needing repair.
        if generation.any?
          entity.class.where(id: entity.id).update_all(ns_published_at: nil)
          entity.ns_published_at = nil
          entity.clear_attribute_changes([ :ns_published_at ])
        end
        audit(zone, "ns.publish", entity, "failed",
              { "name" => name, "type" => type, "result" => format("0x%02X %s", e.code, e.reason) },
              admin)
        raise
      end

      audit(zone, "ns.publish", entity, "ok",
            { "name" => name, "type" => type, "result" => "ok" }, admin)
      result
    end

    # One publication at a time per generation-bearing row (devices): a row lock (SELECT ... FOR
    # UPDATE) held across the NS write and the marker update, so the NS commit order and the ACK
    # order are the same. Otherwise an older write could land on the NS after a newer one while its
    # ACK (which clears the marker) arrived first, and the newer ACK would then mark a device
    # published although the NS holds the older record.
    #
    # SEC-124: inside the lock the device row is RELOADED, so a stale caller instance (a snapshot
    # taken before a disable, reassignment or re-enrollment committed) can never push its cached
    # status/owner to the NS. The caller's own pending in-memory changes are merged back on top of
    # the reloaded row, which preserves the intentional unsaved-owner workflow (assign_owner
    # publishes an in-memory owner before saving). The block receives the reloaded instance.
    def self.serialized(entity, generation)
      return yield(entity) if generation.empty? || entity.id.nil?

      entity.class.transaction do
        entity.class.lock.where(id: entity.id).pick(:id)
        # Plain read (NOT .lock): the row lock is already held by THIS transaction.
        # InnoDB's REPEATABLE READ snapshot was taken before the lock acquisition,
        # so this reads the newest committed row (a concurrent disable/reassignment
        # that committed before we took the lock is visible; one that commits after
        # us cannot, we hold the write lock). A .lock here would self-deadlock when
        # two publications of the same row serialize (publisher_serialization_test).
        fresh = entity.class.unscoped.where(id: entity.id).take
        fresh ||= entity.class.find(entity.id)
        # The caller's pending in-memory changes (assign_owner publishes an
        # unsaved owner on purpose) win over the reloaded row. Only the columns
        # the caller actually changed are merged, so a stale cached value on the
        # caller instance can never clobber the fresh row (SEC-124).
        # changes_to_save holds [old, new] PAIRS, not values: assign_attributes
        # needs the NEW value of each dirty field (CodeRabbit #5).
        changed = entity.changes_to_save.transform_values(&:last)
        fresh.assign_attributes(changed) unless changed.empty?
        # Preserve the intentional unsaved-owner workflow: if the caller set user
        # but did not save yet, that association must survive the reload-merge.
        # (assign_owner publishes an in-memory owner before saving it.)
        fresh.user = entity.user if entity.user_id_changed?
        yield(fresh)
      end
    end

    # Serialize a device publication with concurrent owner changes (assign_owner). Reload the device
    # inside the lock before building the NS payload, so a delayed minute-retry (DevicePickup) never
    # publishes a stale cached owner over a newly committed owner. The block receives the locked device
    # instance; callers should rebuild the payload from it if the owner may have changed.
    def self.serialized_device!(device)
      generation = device.has_attribute?(:enrolled_at) ? { enrolled_at: device.enrolled_at } : {}
      return yield(device) if generation.empty? || device.id.nil?

      device.class.transaction do
        locked_id = device.class.lock.where(id: device.id).pick(:id)
        # Reload to get the current owner (assign_owner may have committed while we waited for the lock).
        current = device.class.find(locked_id)
        yield(current)
      end
    end

    def self.call_register(ns_client, ns_addr, name:, type:, data:, seed:, **kw)
      args = { name: name, type: type, data: data, seed: seed }.merge(kw)
      ns_client.respond_to?(:register) ? ns_client.register(ns_addr, NS_TIMEOUT, **args)
                                       : ns_client.call(ns_addr, NS_TIMEOUT, **args)
    end

    def self.audit(zone, action, target, status, details, admin)
      # Target the entity's own class/id when given; fall back to the zone.
      AuditLog.record!(action, admin: admin,
                       target: target.is_a?(ActiveRecord::Base) ? target : zone,
                       status: status, details: details)
    end
  end
end
