# frozen_string_literal: true

class CreateTrustedDomains < ActiveRecord::Migration[7.1]
  def change
    create_table :trusted_domains do |t|
      t.references :zone, null: false, foreign_key: true
      t.string :domain, null: false
      t.text :ns_endpoints, null: false
      t.string :ns_pubkey_hex, limit: 64, null: false
      t.text :lookup_secret_ct # encrypted via Rails encrypts
      t.string :direction, null: false, default: "mutual"
      t.string :status, null: false, default: "active"
      t.datetime :last_verified_at
      t.string :last_verify_status
      t.text :last_verify_detail
      t.timestamps

      t.index [ :zone_id, :domain ], unique: true, name: "idx_trusted_domains_zone_domain"
    end
  end
end
