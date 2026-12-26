# frozen_string_literal: true

# SEC-141: API-client authentication used a credential shared by every
# client in a zone, so deactivating one client row could not enforce
# the documented per-client revocation policy while another client in
# the same zone remained active.
#
# Adds a per-client secret column. Each client gets an independently
# verifiable credential bound to its own identity; the authenticator
# verifies the signature against THAT client's secret (falling back to
# the legacy shared per-zone secret only while `secret_hex` is blank,
# so existing deployments keep working until operators rotate).
class AddSecretHexToApiClients < ActiveRecord::Migration[7.1]
  def change
    add_column :api_clients, :secret_hex, :string, null: true
    add_index :api_clients, :secret_hex, unique: true
  end
end
