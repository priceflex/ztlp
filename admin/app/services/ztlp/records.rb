# frozen_string_literal: true

module Ztlp
  # Maps panel rows → NS record data.
  #
  # THE PII BOUNDARY (spec §3, decision 10): this module is the single place
  # that decides what leaves the panel DB for the name server. It MUST NOT
  # include display_name, email (non-empty), phone, first_name, last_name,
  # attributes or notes. The NS is the authentication authority (Service A);
  # PII lives only in the panel DB (Service B).
  #
  # Record shapes follow spec §6.3 and `ns/lib/ztlp_ns/record.ex`:
  #   USER   0x11  {public_key, role, devices:[ns names], email:""}
  #   GROUP  0x12  {members:[user ns names], description:""}
  #   DEVICE 0x10  {node_id, public_key, owner:<user ns name>, assurance, key_source}
  #   REVOKE 0x05  {revoked_ids:[name], reason, effective_at:"now"}
  class Records
    class Error < StandardError; end

    # USER record (type 0x11). `email` is always "" — the NS USER record
    # schema allows the field but the panel writes it empty (G7, spec §3).
    def self.user_data(user)
      raise Error, "user has no ns_name" if user.ns_name.nil?

      # A disabled user stops vouching: no role (role: rules miss) and no devices.
      off = user.disabled? || user.revoked?
      {
        "public_key" => user.signing_pubkey_hex.to_s,
        "role" => off ? "" : user.role.to_s,
        "devices" => off ? [] : user.devices.where(status: "enrolled").order(:name).map(&:ns_name), # never pending/disabled/revoked
        "email" => ""
      }
    end

    # GROUP record (type 0x12). `description` is always "" — panel-only.
    def self.group_data(group)
      raise Error, "group has no ns_name" if group.ns_name.nil?

      {
        "members" => group.users.where.not(status: %w[disabled revoked]).order(:username).map(&:ns_name),
        "description" => ""
      }
    end

    # DEVICE record (type 0x10). `assurance` is the wire value
    # ("hardware|device-bound|software|unknown"), never the display label.
    def self.device_data(device)
      owner = device.user
      {
        "node_id" => device.node_id_hex.to_s,
        "public_key" => device.noise_pubkey_hex.to_s,
        # No owner while the device or its owner is disabled: group:/role: rules resolve via the owner.
        "owner" => owner && !device.suspended? ? owner.ns_name : "",
        "assurance" => Assurance.wire(device.assurance),
        "key_source" => device.key_source.to_s
      }
    end

    # Zone authority KEY record data (type 0x01). Self-registration is
    # permitted when public_key == signer (registration_auth.ex:290-298).
    def self.authority_data(zone)
      raise Error, "zone has no authority seed" unless zone.authority_configured?

      pubkey = OpenSSL::PKey.new_raw_private_key(
        "ED25519", [ zone.authority_seed_ct ].pack("H*")
      ).raw_public_key.unpack1("H*")

      {
        "algorithm" => "Ed25519",
        "node_id" => "zone:#{zone.name}",
        "public_key" => pubkey,
        "delegation" => true,
        "role" => "zone-authority"
      }
    end

    # Gateway name-reservation KEY record data (type 0x01): the same shape
    # `ztlp-bootstrap`'s preregister_gateway writes (scripts/ztlp-bootstrap):
    # algorithm, the gateway's Ed25519 public key, and who reserved it.
    # Registered over the wire with the zone's authority seed (Publisher
    # .publish_gateway_key!), which is the zone-authority authorization path
    # (registration_auth.ex check_zone_authority); the NS stamps registered_by
    # with the signer's pubkey, so this field records the intent at write time.
    def self.gateway_key_data(public_key_hex)
      {
        "algorithm" => "Ed25519",
        "public_key" => public_key_hex.to_s.strip.downcase,
        "registered_by" => "zone-authority"
      }
    end

    # REVOKE record data (type 0x05). TTL 0 — never expires. `also` adds more ids to the
    # same record (user revoke lists the user + every enrolled device; the NS indexes each).
    def self.revoke_data(name, reason, also = [])
      {
        "revoked_ids" => ([ name ] + Array(also)).uniq,
        "reason" => reason.to_s,
        "effective_at" => "now"
      }
    end
  end
end
