# frozen_string_literal: true

# SEC-133: shared-machine protection used to depend solely on the
# editable `ssh_user` marker ("unmanaged"). An authenticated admin
# could overwrite it through the machine update route and turn a
# protected shared-infrastructure row into an ordinary machine.
#
# Adds a server-controlled boolean column so shared status survives
# any update that touches connection settings. Existing rows keep
# their marker-derived status via the backfill below.
class AddSharedInfrastructureToMachines < ActiveRecord::Migration[7.1]
  def change
    add_column :machines, :shared_infrastructure, :boolean, default: false, null: false

    # Backfill: rows seeded with the legacy marker are shared.
    reversible do |dir|
      dir.up do
        execute <<~SQL
          UPDATE machines SET shared_infrastructure = TRUE
          WHERE ssh_user = 'unmanaged'
        SQL
      end
    end

    add_index :machines, :shared_infrastructure
  end
end
