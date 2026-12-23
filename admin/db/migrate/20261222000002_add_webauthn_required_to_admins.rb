# frozen_string_literal: true

class AddWebauthnRequiredToAdmins < ActiveRecord::Migration[7.1]
  def change
    add_column :admins, :webauthn_required, :boolean, default: false, null: false
  end
end
