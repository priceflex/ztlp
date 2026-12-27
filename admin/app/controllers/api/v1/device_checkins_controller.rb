# frozen_string_literal: true

# ADM-3A (Admin Panel Spec §11 Phase 3): the SIGNED fleet check-in endpoint.
#
# POST /api/v1/devices/:node_id/checkin
#
# An enrolled agent POSTs a small JSON body ({agent_version, platform,
# health}) signed with its Ed25519 enrollment key. The canonical signed
# message is:
#
#   "POST\n/api/v1/devices/<node_id>/checkin\n<timestamp>\n<sha256hex(body)>"
#
# with <timestamp> the Unix seconds sent in X-ZTLP-Timestamp and the hex
# Ed25519 signature in X-ZTLP-Signature, verified against the device's stored
# signing_pubkey_hex. ±300 s replay window.
#
# This is machine-to-machine (the agent, over the ZTLP tunnel), NOT a
# browser: it extends ActionController::Base directly (no admin session, no
# CSRF) and is rate-limited by rack-attack's `api/ip` throttle (10/min/IP).
#
# On success the device row gains last_seen_at, last_checkin_at,
# agent_version, platform and a bounded health_json (tunnels count,
# dns_healthy, ...).
#
# Refusals (all JSON, nothing written):
#   401 — missing/unsigned request, bad signature, stale timestamp,
#         malformed body
#   403 — device disabled or revoked, or no signing key stored
#   404 — unknown node_id
class Api::V1::DeviceCheckinsController < ActionController::Base
  # Machine-to-machine JSON: the device's Ed25519 signature over the canonical
  # request IS the authentication (there is no browser session or CSRF token).
  skip_forgery_protection

  # Timestamp tolerance (same ±300 s window as the signed redeem path).
  MAX_TIMESTAMP_DRIFT = 300
  # Bound on the health blob: the column is advisory telemetry, not a log.
  MAX_HEALTH_BYTES = 2048
  # Keys the health blob may carry (the agent's reported telemetry shape).
  HEALTH_KEYS = %w[tunnels dns_healthy cpu_percent mem_percent disk_free_mb uptime_secs].freeze

  def checkin
    device = Device.find_by(node_id_hex: params[:node_id].to_s.strip.downcase)
    return render json: { "error" => "not found" }, status: :not_found if device.nil?

    # Authentication FIRST (before any state that could be timing-observable):
    # the signature must verify against the device's stored enrollment key.
    timestamp = request.headers["X-ZTLP-Timestamp"].to_s.strip
    signature = request.headers["X-ZTLP-Signature"].to_s.strip
    return render_unauthorized("Missing X-ZTLP-Timestamp or X-ZTLP-Signature header.") if
      timestamp.empty? || signature.empty?

    raw = request.raw_post.to_s
    body = parse_body(raw)
    return render_unprocessable("Body must be a JSON object.") if body.nil?
    return render_unprocessable("health is not a JSON object.") unless health_ok?(body)

    # Device state BEFORE spending signature verification: a disabled,
    # revoked, or key-less device is refused (403) without verifying — and a
    # device with no stored signing key could never produce a verifying
    # signature anyway (fail closed, not open).
    return render_forbidden("Device is disabled.") if device.disabled?
    return render_forbidden("Device is revoked.") if device.revoked?
    return render_forbidden("Device has no signing key on file.") if device.signing_pubkey_hex.blank?

    # The signature covers the EXACT wire bytes: canonical message over the
    # raw body's sha256, so a body swap after signing is detected.
    message = canonical_message(raw, timestamp)
    unless Ztlp::Ed25519.verify(pubkey_hex: device.signing_pubkey_hex.to_s,
                                message: message, signature_hex: signature)
      return render_unauthorized("Signature does not verify.")
    end

    drift = (Time.current.to_i - timestamp.to_i).abs
    return render_unauthorized("Timestamp is stale (outside ±300 s).") if drift > MAX_TIMESTAMP_DRIFT

    now = Time.current
    updates = { last_seen_at: now, last_checkin_at: now }
    updates[:agent_version] = body["agent_version"].to_s.strip if body["agent_version"].present?
    updates[:platform] = body["platform"].to_s.strip if body["platform"].present?
    updates[:health_json] = Ztlp::Ed25519.canonical_json(health_blob(body)) if body.key?("health")
    device.update!(updates)

    AuditLog.record!("device.checkin", ip: request.remote_ip, status: "ok",
                     details: { device: device.name, node_id: device.node_id_hex,
                                agent_version: device.agent_version })
    render json: { "status" => "ok", "device" => device.ns_name }
  end

  private

  # The canonical signed message (must match the Rust agent's fleet_checkin
  # module byte for byte):
  #   "POST\n/api/v1/devices/<node_id>/checkin\n<timestamp>\n<sha256hex(body)>"
  def canonical_message(raw, timestamp)
    path = "/api/v1/devices/#{params[:node_id]}/checkin"
    "POST\n#{path}\n#{timestamp}\n#{Digest::SHA256.hexdigest(raw)}"
  end

  def parse_body(raw)
    return nil if raw.blank?

    data = JSON.parse(raw)
    data.is_a?(Hash) ? data : nil
  rescue JSON::ParserError
    nil
  end

  # health must be absent, a Hash, or small enough to store. Arrays/strings/
  # oversized blobs are refused rather than truncated silently.
  def health_ok?(body)
    health = body["health"]
    return true if health.nil?
    return false unless health.is_a?(Hash)

    Ztlp::Ed25519.canonical_json(health).bytesize <= MAX_HEALTH_BYTES
  end

  # Keep only the known telemetry keys (the agent's reported shape); an
  # unknown key is dropped, not stored.
  def health_blob(body)
    body["health"].slice(*HEALTH_KEYS)
  end

  def render_unauthorized(message)
    render json: { "error" => message }, status: :unauthorized
  end

  def render_forbidden(message)
    render json: { "error" => message }, status: :forbidden
  end

  def render_unprocessable(message)
    render json: { "error" => message }, status: :unprocessable_content
  end
end
