# frozen_string_literal: true

class CreateResourceAcls < ActiveRecord::Migration[7.1]
  def change
    create_table :resource_acls, charset: "utf8mb4", collation: "utf8mb4_unicode_ci" do |t|
      t.bigint :service_id, null: false
      t.string :path_pattern, null: false
      t.text :http_methods
      t.string :principal_type, null: false
      t.string :principal_name, null: false
      t.string :effect, null: false, default: "allow"
      t.integer :position, null: false, default: 0
      t.timestamps
    end

    add_index :resource_acls, :service_id, name: "idx_resource_acls_service"
    add_index :resource_acls, %i[service_id position], name: "idx_resource_acls_position"
    add_index :resource_acls, %i[service_id path_pattern principal_type principal_name effect],
              name: "idx_resource_acls_unique", unique: true
  end
end
