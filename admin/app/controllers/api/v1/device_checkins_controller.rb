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
# with <timestamp> the Unix seconds sent in X-Fleet-Timestamp and the hex
# Ed25519 signature in X-Fleet-Signature, verified against the device's stored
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
#
# ADM-3A R1: Header names use X-Fleet-* prefix (not X-ZTLP-*) because the
# hosted gateway runs --http-inject-headers which strips incoming X-ZTLP-*
# headers and adds its own timestamp/signature. Using a different prefix
# ensures agent check-ins survive gateway transit.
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
  # Column length ceilings for telemetry strings (devices.agent_version /
  # .platform are varchar(255) in MySQL).
  MAX_TELEMETRY_LEN = 255

  def checkin
    device = Device.find_by(node_id_hex: params[:node_id].to_s.strip.downcase)
    return render json: { "error" => "not found" }, status: :not_found if device.nil?

    # Authentication FIRST (before any state that could be timing-observable):
    # the signature must verify against the device's stored enrollment key.
    timestamp = request.headers["X-Fleet-Timestamp"].to_s.strip
    signature = request.headers["X-Fleet-Signature"].to_s.strip
    return render_unauthorized("Missing X-Fleet-Timestamp or X-Fleet-Signature header.") if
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

    # ADM-3A R1: monotonic replay guard — compare the request's SIGNED
    # timestamp against the device's last accepted check-in timestamp.
    # A captured request replayed after a newer one carries an older
    # timestamp and is refused 401 without writing anything. Equal
    # timestamps are also refused (>=): the same signed request replayed
    # within the ±300 s window cannot overwrite the accepted report.
    request_time = Time.zone.at(timestamp.to_i)
    if device.last_checkin_at.present? && device.last_checkin_at >= request_time
      return render_unauthorized("Stale replay (a newer check-in was already accepted).")
    end

    # ADM-3A R2: validate telemetry strings BEFORE writing anything. A 422
    # response must leave the device row completely untouched (no
    # last_checkin_at / last_seen_at / agent_version / platform write).
    updates = {}
    if body["agent_version"].present?
      version = body["agent_version"].to_s.strip
      if version.length > MAX_TELEMETRY_LEN
        return render_unprocessable("agent_version exceeds #{MAX_TELEMETRY_LEN} characters.")
      end
      updates[:agent_version] = version
    end
    if body["platform"].present?
      platform = body["platform"].to_s.strip
      if platform.length > MAX_TELEMETRY_LEN
        return render_unprocessable("platform exceeds #{MAX_TELEMETRY_LEN} characters.")
      end
      updates[:platform] = platform
    end

    # ADM-3A R2 (Greptile #1, P1): write the ordering timestamp, the received
    # timestamp and the telemetry in ONE conditional update — a single CAS
    # statement with no gap between the timestamp write and the telemetry
    # write. A concurrent check-in that advanced the row between the replay
    # guard above and this statement makes the WHERE clause match zero rows
    # (affected count 0), which we refuse. The previous split
    # (update_all timestamps + device.update! telemetry) let an older report
    # land under a newer last_checkin_at when it lost the race.
    #
    # last_checkin_at stores the agent's SIGNED timestamp (ordering only —
    # see the guard above). last_checkin_received_at stores the PANEL's wall
    # time and drives the Online/Offline badge, so a slow or fast agent clock
    # (±300 s skew tolerated at the edge) cannot shift the 15-minute window
    # (Greptile #2, P2).
    # ADM-3A R2 (CodeRabbit #2, Minor/Security): include device status in the
    # conditional update. An admin could disable or revoke the device between
    # the early status check (line 70-71) and this CAS. Without the status
    # filter the row still matches and the request writes telemetry + clocks +
    # audits success (200) despite the new status. Add .where.not(status:
    # %w[disabled revoked]) so a row that transitioned to disabled/revoked
    # mid-flight makes the WHERE match zero rows; the controller then re-reads
    # the device and returns 403 if it is now disabled/revoked (CodeRabbit
    # recommendation), otherwise retains the concurrent-check-in 401.
    now = Time.current
    request_ts = Time.zone.at(timestamp.to_i)
    checkin_columns = { last_seen_at: now, last_checkin_at: request_ts,
                        last_checkin_received_at: now }
    checkin_columns.merge!(updates) unless updates.empty?
    checkin_columns[:health_json] = Ztlp::Ed25519.canonical_json(health_blob(body)) if body["health"].is_a?(Hash)

    affected = Device.where(id: device.id)
                     .where("last_checkin_at IS NULL OR last_checkin_at < ?", request_ts)
                     .where.not(status: %w[disabled revoked])
                     .update_all(checkin_columns)
    if affected.zero?
      # Row advanced or status changed between the guard and the CAS:
      # re-read and refuse without writing.
      device.reload
      return render_forbidden("Device is disabled.") if device.disabled?
      return render_forbidden("Device is revoked.") if device.revoked?
      # Row timestamp advanced: refuse as a concurrent-check-in conflict.
      return render_unauthorized("Concurrent check-in detected (try again).")
    end

    # Build the audit details from REQUEST-LOCAL validated telemetry, not from
    # a reload. After a successful CAS the device row holds exactly what this
    # request wrote (update_all bypasses the in-memory instance, but the row
    # was just updated), so the audit correctly describes the telemetry THIS
    # request accepted. Re-reading the device would risk associating another
    # concurrent request's version with this request's audit event if that
    # other request committed between the CAS and the reload (CodeRabbit #3,
    # Minor/Data Integrity): request A writes T1+version V1, request B writes
    # T2+version V2, then A reloads and sees B's V2 but records it with A's
    # IP. Build audit from the local updates hash instead.
    audit_version = updates[:agent_version] || device.agent_version
    AuditLog.record!("device.checkin", ip: request.remote_ip, status: "ok",
                     details: { device: device.name, node_id: device.node_id_hex,
                                agent_version: audit_version })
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

  # health must be absent, null, or a small enough Hash. Null is treated as
  # absent (never crashes health_blob). Arrays/strings/oversized blobs are
  # refused rather than truncated silently.
  def health_ok?(body)
    health = body["health"]
    return true if health.nil? # explicit null treated as absent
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
