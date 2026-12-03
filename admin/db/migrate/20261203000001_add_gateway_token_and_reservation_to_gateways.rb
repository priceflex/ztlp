# frozen_string_literal: true

# docs/PLAN-gateway-tokens.md 4a/4b. All public or non-secret values:
# - gateway_token_ref / gateway_token_minted_at: fingerprint (Enrollment.token_ref_for(nonce)) of the
#   last single-use gateway token the install script carried, and when it was minted. Never the token.
# - expected_key_hex: the gateway's Ed25519 public key as pasted by the operator (backup path), used to
#   fill in `ztlp-bootstrap --allow-gateway <name>=<key>` and to spot a reservation for another key.
# - reservation_key_hex / reservation_checked_at: the public_key of the KEY record at the gateway's
#   name as Check now last saw it (nil = not reserved), and when.
class AddGatewayTokenAndReservationToGateways < ActiveRecord::Migration[7.1]
  def change
    change_table :gateways, bulk: true do |t|
      t.string :gateway_token_ref, limit: 32
      t.datetime :gateway_token_minted_at
      t.string :expected_key_hex, limit: 64
      t.string :reservation_key_hex, limit: 64
      t.datetime :reservation_checked_at
    end
  end
end
