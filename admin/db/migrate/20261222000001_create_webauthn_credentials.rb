# frozen_string_literal: true

class CreateWebauthnCredentials < ActiveRecord::Migration[7.1]
  def change
    create_table :webauthn_credentials do |t|
      t.references :admin, null: false, foreign_key: true
      t.string :external_id, null: false
      t.text :public_key_pem, null: false
      t.string :nickname, null: false
      t.integer :sign_count, default: 0, null: false
      t.string :transports
      t.datetime :last_used_at
      t.timestamps
    end

    add_index :webauthn_credentials, :external_id, unique: true
    add_index :webauthn_credentials, [ :admin_id, :created_at ]
  end
end
