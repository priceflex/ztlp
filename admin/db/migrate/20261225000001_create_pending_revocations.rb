# frozen_string_literal: true

# SEC-26: revocations whose remote commitment was never proven by an
# authenticated receipt stay here (confirmed = false) and are retried/verified
# until a signed read-back confirms them. A bare 0x06 ack is not a receipt.
class CreatePendingRevocations < ActiveRecord::Migration[7.1]
  def change
    create_table :pending_revocations do |t|
      t.bigint :zone_id, null: false
      t.string :ns_name, null: false
      t.text :reason # full revocation reason (no length limit)
      t.text :also_names # JSON array of extra names in the same REVOKE record
      t.boolean :confirmed, default: false, null: false
      t.datetime :confirmed_at
      t.timestamps
    end

    add_index :pending_revocations, [ :zone_id, :ns_name ], unique: true, name: "idx_pending_revocations_zone_name"
    add_index :pending_revocations, :confirmed, name: "idx_pending_revocations_confirmed"
    add_index :pending_revocations, :zone_id, name: "idx_pending_revocations_zone"
  end
end
