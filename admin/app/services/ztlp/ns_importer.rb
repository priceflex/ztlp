# frozen_string_literal: true

module Ztlp
  # Copy the NS directory of the panel's zone (users, devices, groups) into the panel DB, in the
  # PANEL's naming convention (spec F4 + §12 step 5): NS user "steve@trs.ztlp" -> panel user
  # "steve" (ns_name "steve.users.trs.ztlp", derived by the model); NS group "blitz@trs.ztlp" ->
  # panel group "blitz"; devices keep their "<label>.<zone>" names. The original NS name is kept in
  # the row's notes/description for reference.
  #
  # READ-ONLY toward the NS: lists via the NS admin API (/admin/records, the Reconciler seam) and
  # never publishes, so the existing NS records stay exactly as they are. Idempotent: rows that
  # already exist (same username / group name / device ns_name) are reused, never modified.
  # Records outside the panel zone are ignored.
  #
  # Returns :not_configured (no NS admin API secret), or
  #   { created: {"users"=>n, "devices"=>n, "groups"=>n, "memberships"=>n},
  #     skipped: [ns names already present], errors: [strings] }
  class NsImporter
    TYPES = %w[user device group].freeze

    def self.run(zone, admin: nil, ns_client: NsClient)
      secret = zone.ns_admin_secret
      return :not_configured if secret.blank?

      new(zone, admin).run(ns_client, secret)
    end

    def initialize(zone, admin)
      @zone = zone
      @admin = admin
      @created = { "users" => 0, "devices" => 0, "groups" => 0, "memberships" => 0 }
      @skipped = []
      @errors = []
      # SEC-28: identity references outside this zone (or ambiguous ones),
      # preserved for reference in the audit row — never resolved to a local
      # look-alike user, so publication keeps the original NS reference.
      @foreign_refs = []
    end

    def run(ns_client, secret)
      port = Reconciler.ns_admin_port(@zone)
      records = TYPES.to_h { |t| [ t, ns_client.list(port, secret, type: t, zone: @zone.name) ] }
      ActiveRecord::Base.transaction do
        records["user"].each { |r| import_user(r) }
        records["device"].each { |r| import_device(r) }
        records["group"].each { |r| import_group(r) }
      end
      AuditLog.record!("ns.import", admin: @admin, target: @zone, status: "ok",
                                    details: { created: @created, skipped: @skipped.size, errors: @errors,
                                               foreign_refs: @foreign_refs })
      result
    rescue NsClient::NsError => e
      @errors << format("NS list failed: 0x%02X %s", e.code, e.reason)
      AuditLog.record!("ns.import", admin: @admin, target: @zone, status: "failed", details: { errors: @errors })
      result
    end

    private

    def result = { created: @created, skipped: @skipped, errors: @errors, foreign_refs: @foreign_refs }

    def field(rec, key) = rec[key.to_sym] || rec[key.to_s]

    def data_of(rec)
      d = field(rec, :data)
      d.is_a?(Hash) ? d.transform_keys(&:to_s) : {}
    end

    # "steve@trs.ztlp", "aipc@aicomputer.trs.ztlp", "box.trs.ztlp" are in zone trs.ztlp.
    def in_zone?(ns_name)
      ns_name.end_with?(".#{@zone.name}", "@#{@zone.name}")
    end

    def dns_label(str) = str.to_s.downcase.gsub(/[^a-z0-9-]+/, "-").gsub(/\A-+|-+\z/, "")[0, 63]

    # The panel username / group name an NS user or group name maps to:
    # "steve@trs.ztlp" / "steve.users.trs.ztlp" -> "steve"; "aipc@aicomputer.trs.ztlp" -> "aipc".
    def principal_label(ns_name)
      name = ns_name.to_s
      name.include?("@") ? dns_label(name.split("@", 2).first) : dns_label(name.split(".", 2).first)
    end

    def import_user(rec)
      ns_name = field(rec, :name).to_s
      return unless in_zone?(ns_name)

      label = principal_label(ns_name)
      return @skipped << ns_name if @zone.users.exists?(username: label)

      d = data_of(rec)
      email = d["email"].to_s
      @zone.users.create!(username: label, display_name: label, kind: "person",
                          role: d["role"].to_s == "admin" ? "admin" : "user", status: "active",
                          email: email.include?("@") && email != ns_name ? email : nil,
                          signing_pubkey_hex: d["public_key"].presence,
                          notes: "Imported from name server record #{ns_name}")
      @created["users"] += 1
    rescue ActiveRecord::RecordInvalid => e
      @errors << "#{ns_name}: #{e.record.errors.full_messages.to_sentence}"
    end

    def import_device(rec)
      ns_name = field(rec, :name).to_s
      return unless ns_name.end_with?(".#{@zone.name}")

      label = dns_label(ns_name.delete_suffix(".#{@zone.name}"))
      return @skipped << ns_name if @zone.devices.exists?(name: label)

      d = data_of(rec)
      owner = resolve_reference(d["owner"], user: true)
      if owner.nil? && d["owner"].to_s.present?
        # SEC-28/SEC-29: an owner reference outside this zone (or matching more
        # than one local user) is NOT imported. Creating the device with no
        # local owner would let the republisher write `owner: ""` over the
        # original NS reference, erasing it. Skip the device entirely; the
        # operator reconciles the owner reference first (or the device is
        # adopted manually through the panel's adopt! flow).
        foreign_ref = d["owner"].to_s
        @foreign_refs << [ ns_name, foreign_ref ]
        @errors << "#{ns_name}: owner reference #{foreign_ref} is not a user of this zone" \
                   " (not imported; reconcile the owner first)"
        return
      end
      key_source = Assurance::KEY_SOURCES.include?(d["key_source"].to_s) ? d["key_source"].to_s : "unknown"
      @zone.devices.create!(name: label, status: "enrolled", user: owner || nil,
                            node_id_hex: d["node_id"].presence, noise_pubkey_hex: d["public_key"].presence,
                            assurance: Assurance.level(d["assurance"]), key_source: key_source)
      @created["devices"] += 1
    rescue ActiveRecord::RecordInvalid => e
      @errors << "#{ns_name}: #{e.record.errors.full_messages.to_sentence}"
    end

    def import_group(rec)
      ns_name = field(rec, :name).to_s
      return unless in_zone?(ns_name)

      label = principal_label(ns_name)
      return @skipped << ns_name if @zone.groups.exists?(name: label)

      d = data_of(rec)
      desc = [ d["description"].to_s.presence, "imported from #{ns_name}" ].compact.join(" - ")
      group = @zone.groups.create!(name: label, description: desc[0, 255])
      @created["groups"] += 1
      Array(d["members"]).each do |m|
        user = resolve_reference(m, user: true)
        if user
          group.group_memberships.create!(user: user, added_by_admin: @admin)
          @created["memberships"] += 1
        else
          # SEC-28: a member reference outside this zone (or matching more than
          # one local user) never becomes a membership: it is preserved for
          # reference in the audit row and reported, instead of being replaced
          # by a local look-alike's identity on the next publication.
          @foreign_refs << [ ns_name, m.to_s ]
          @errors << "#{ns_name}: member #{m} is not a user of this zone (preserved, not added)"
        end
      end
    rescue ActiveRecord::RecordInvalid => e
      @errors << "#{ns_name}: #{e.record.errors.full_messages.to_sentence}"
    end

    # SEC-28/SEC-29: resolve an NS identity reference (a GROUP member or a DEVICE
    # owner) against the COMPLETE name, in THIS zone only. The supported
    # aliases are the panel conventions for zone users: "steve@zone",
    # "steve.users.zone" (and the group/device forms for completeness). A
    # reference outside the zone, or one matching more than one local user,
    # resolves to nil — never to a short-label look-alike.
    #
    # SEC-29: delegated users ("aipc@aicomputer.trs.ztlp" -> local user
    # "aipc") are resolved by matching the label part against users whose
    # ns_name follows the panel convention, requiring exactly one match.
    # The zone_part may be the zone itself OR a subzone (delegated form).
    # For subzone references, we must verify the exact identity to prevent
    # mixing up users from different zones.
    def resolve_reference(raw, user:)
      ref = raw.to_s.strip
      return nil if ref.empty?

      label, zone_part =
        if ref.include?("@")
          ref.split("@", 2)
        else
          # "steve.users.zone" or "steve.zone" — skip type indicators
          parts = ref.split(".")
          return nil if parts.length < 2

          # Skip type indicators like "users", "groups", "devices"
          idx = 1
          idx += 1 if %w[users groups devices].include?(parts[1])
          return nil if idx >= parts.length

          [ parts.first, parts[idx..].join(".") ]
        end

      # SEC-29: the zone_part must be the zone itself OR a subzone of it
      # (delegated form: "aicomputer.trs.ztlp" is a subzone of "trs.ztlp").
      return nil unless zone_part == @zone.name || zone_part.to_s.end_with?(".#{@zone.name}")

      username = dns_label(label)
      return nil if username.empty?

      # SEC-29 fix: match against the full NS identity, not just the short label.
      # For a direct zone reference ("steve@trs.ztlp"), match "steve.users.trs.ztlp".
      # For a delegated reference ("steve@branch.trs.ztlp"), we must verify the
      # exact original identity to prevent mixing up users from different zones.
      #
      # A delegated user "aipc@aicomputer.trs.ztlp" has ns_name
      # "aipc.users.trs.ztlp", but the ref is "aipc@aicomputer.trs.ztlp".
      # We try both: exact match first (if the NS stored a subzone-specific identity),
      # then fallback to the parent zone convention.
      #
      # For subzone references, construct the expected ns_name pattern:
      # "steve@branch.trs.ztlp" could be "steve.users.branch.trs.ztlp" (subzone-specific)
      # or "steve.users.trs.ztlp" (parent zone convention, which is ambiguous).
      # We require exactly one match and reject collisions.

      # Build candidate ns_name patterns to match against
      ns_name_patterns = []

      if zone_part == @zone.name
        # Direct zone reference: "steve@trs.ztlp" -> "steve.users.trs.ztlp"
        ns_name_patterns << "#{username}.users.#{@zone.name}"
      else
        # Subzone reference: "steve@branch.trs.ztlp"
        # SEC-29 fix: require the exact delegated identity. A subzone reference
        # must match a user whose ns_name follows the subzone convention
        # ("steve.users.branch.trs.ztlp"), NOT the parent-zone convention
        # ("steve.users.trs.ztlp"). The parent-zone fallback would allow
        # "steve@branch.trs.ztlp" to resolve to a different principal
        # ("steve.users.trs.ztlp"), which is a security issue.
        subzone_part = zone_part.to_s.delete_suffix(".#{@zone.name}")
        ns_name_patterns << "#{username}.users.#{subzone_part}.#{@zone.name}"
      end

      # Try to find exactly one match across all patterns
      all_matches = @zone.users.where(ns_name: ns_name_patterns).to_a
      return nil unless all_matches.length == 1

      all_matches.first
    end
  end
end
