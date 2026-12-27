# frozen_string_literal: true

# Admin Panel Phase 3B (spec §11): the SIGNED agent policy-pull endpoint.
#
#   GET /api/v1/devices/:node_id/policy
#
# A device pulls the zone policy it should run with. The request is
# authenticated with the DEVICE's own Ed25519 key (the one it presented at
# enrollment, stored as devices.signing_pubkey_hex):
#
#   signature = Ed25519("GET\n/api/v1/devices/<node_id>/policy\n<timestamp>\n")
#   headers:   X-ZTLP-Timestamp (unix seconds), X-ZTLP-Signature (hex)
#
# The timestamp must be within ±300 s (replay window). Unknown node, bad or
# missing signature, stale timestamp, disabled or revoked device are refused
# (401/403/404); a zone without a configured authority is 503.
#
# The RESPONSE is signed by the zone authority (zone.authority_seed_ct — the
# same key the NS signs device records with): the canonical policy JSON bytes
# are signed and returned alongside the zone's public key, so the device
# verifies the policy came from the real zone authority and not an on-path
# attacker (proto/src/agent/policy_pull.rs verifies exactly this shape).
#
# Machine-to-machine like the redeem endpoint: extends ActionController::Base
# directly (no admin session, no CSRF). Rack-attack does NOT throttle GETs
# (its `api/ip` throttle is POST-only); the Ed25519 signature + replay window
# are the request authentication.
class Api::DevicePoliciesController < ActionController::Base
  # Machine-to-machine JSON: the device's Ed25519 signature over the canonical
  # request string is the request authentication (no browser session, no CSRF).
  skip_forgery_protection

  # Replay window (±300 s), same budget as the enrollment redeem endpoint.
  MAX_TIMESTAMP_DRIFT = 300
  # Bumped whenever the policy SHAPE changes; agents reject versions they do
  # not understand.
  POLICY_VERSION = 1
  # Policy lifetime: how long a pulled policy may be honored before a fresh
  # pull is required (the agent's expiry check, policy_pull.rs).
  POLICY_TTL = 1.hour

  # GET /api/v1/devices/:node_id/policy
  def show
    device = Device.find_by(node_id_hex: params[:node_id].to_s)
    return render_error(:not_found, "device not found") if device.nil?
    return render_error(:unauthorized, "device has no signing key on file") if device.signing_pubkey_hex.blank?
    return render_error(:unauthorized, "request is not signed") unless signed_request?(device)
    return render_error(:forbidden, "device is disabled") if device.disabled?
    return render_error(:forbidden, "device is revoked") if device.revoked?

    zone = device.zone
    return render_error(:service_unavailable, "zone authority is not configured") unless zone.authority_configured?

    policy = build_policy(zone)
    canonical = Ztlp::Ed25519.canonical_json(policy)
    signature_hex = Ztlp::Ed25519.sign(seed_hex: zone.authority_seed_ct, message: canonical)
    signer_pubkey_hex = Ztlp::Ed25519.pubkey_hex(seed_hex: zone.authority_seed_ct)

    render json: {
      "policy" => JSON.parse(canonical),
      "signature_hex" => signature_hex,
      "signer_pubkey_hex" => signer_pubkey_hex
    }
  rescue Ztlp::Ed25519::SignError => e
    render_error(:service_unavailable, "zone authority key could not sign the policy: #{e.message}")
  end

  private

  # Verify the device's Ed25519 signature over the canonical request string:
  #   "GET\n/api/v1/devices/<node_id>/policy\n<timestamp>\n"
  # The timestamp header must be present, numeric and within the ±300 s replay
  # window; the signature header must be 128 hex chars and verify against the
  # device's stored signing key.
  def signed_request?(device)
    timestamp = request.headers["X-ZTLP-Timestamp"].to_s
    signature = request.headers["X-ZTLP-Signature"].to_s.downcase
    return false unless timestamp.match?(/\A\d{1,15}\z/)
    return false unless signature.match?(Ztlp::Ed25519::HEX64)
    return false if (Time.current.to_i - timestamp.to_i).abs > MAX_TIMESTAMP_DRIFT

    Ztlp::Ed25519.verify(pubkey_hex: device.signing_pubkey_hex,
                         message: canonical_request,
                         signature_hex: signature)
  end

  def canonical_request
    "GET\n/api/v1/devices/#{params[:node_id]}/policy\n#{request.headers["X-ZTLP-Timestamp"]}\n"
  end

  # The canonical policy document (spec §11 Phase 3): tunnel relays +
  # prefer_relay, DNS zones, pinned gateways, service allow-list. String keys
  # only — the canonical JSON is built by sorting keys, and the agent verifies
  # the exact bytes returned here.
  def build_policy(zone)
    issued_at = Time.now.to_i
    {
      "version" => POLICY_VERSION,
      "zone" => zone.name,
      "issued_at" => issued_at,
      "expires_at" => issued_at + POLICY_TTL.to_i,
      "tunnel" => {
        "relays" => Array(zone.relay_addrs),
        "prefer_relay" => false
      },
      "dns" => {
        "zones" => [ zone.name ]
      },
      "pinned_gateways" => pinned_gateways(zone),
      "service_allow_list" => service_allow_list(zone)
    }
  end

  # Gateway pins: every zone gateway that has both a node id and a Noise
  # signing pubkey on file (the agent pins gateways by static key, like
  # [gateway] pinned_keys in agent.toml).
  def pinned_gateways(zone)
    zone.gateways
        .where.not(node_id_hex: [ nil, "" ])
        .where.not(signing_pubkey_hex: [ nil, "" ])
        .order(:name)
        .map { |gw| { "node_id" => gw.node_id_hex, "signing_pubkey_hex" => gw.signing_pubkey_hex } }
  end

  # Service allow-list: every enabled service in the zone with its rendered
  # allow literals (same literals PolicyRenderer emits for the gateway, minus
  # the gateway binding — the agent only needs the names it may reach).
  def service_allow_list(zone)
    Service.joins(:gateway)
           .where(gateways: { zone_id: zone.id }, enabled: true)
           .order(:name)
           .includes(:policy_rules)
           .map do |svc|
      { "name" => svc.name,
        "allow" => svc.policy_rules.map(&:render).compact }
    end
  end

  def render_error(status, message)
    render json: { "error" => message }, status: status
  end
end
