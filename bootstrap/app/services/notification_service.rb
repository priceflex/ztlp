# frozen_string_literal: true

require "net/http"
require "net/smtp"
require "json"
require "uri"
require "resolv"
require "ipaddr"

class NotificationService
  EVENTS = %w[
    alert_created alert_critical
    health_down health_degraded
    device_enrolled device_revoked
    user_created user_revoked user_suspended
    login_failed_lockout
  ].freeze

  # Main entry point: send notifications for an event to all matching channels
  def self.notify(event_type, network: nil, subject:, body:, severity: "info", details: {})
    channels = find_channels(event_type, network: network, severity: severity)
    channels.each do |channel|
      deliver(channel, event_type: event_type, subject: subject, body: body, details: details)
    end
  end

  # Send a test notification to a specific channel
  def self.test_channel(channel)
    deliver(
      channel,
      event_type: "test",
      subject: "🔔 ZTLP Test Notification",
      body: "This is a test notification from ZTLP Bootstrap sent at #{Time.current.strftime('%Y-%m-%d %H:%M UTC')}.",
      details: { test: true }
    )
  end

  private

  # --- SSRF protection for outbound HTTP ---

  # Resolve a URL to concrete IPs and reject anything that maps to
  # localhost, private ranges, link-local, multicast, or the 0.0.0.0/
  # :: "all interfaces" addresses.  Returns nil on success; raises
  # SecurityError on SSRF-adjacent targets.
  #
  # Webhook destinations are customer-configured (NotificationChannel
  # config is mutable per-tenant), so this intentionally does NOT use a
  # fixed domain allowlist -- any customer's arbitrary webhook receiver
  # is a legitimate target as long as it doesn't resolve to an internal
  # address.
  # SEC-139: validate the webhook URL and RETURN the validated addresses.
  # Callers MUST use the returned addresses for the connection — resolving
  # again after validation opens a DNS rebinding window where the second
  # resolution could return a different (internal) address.
  def self.validate_webhook_url!(url)
    uri = URI.parse(url)

    # Scheme must be http(s) — no file://, gopher://, etc. Checked BEFORE
    # the host-blank check below: a URL like file:///etc/passwd has a
    # nil host but a dangerous scheme, so this must run first or it's
    # bypassed entirely.
    unless %w[http https].include?(uri.scheme&.downcase)
      raise SecurityError, "Webhook URL scheme '#{uri.scheme}' is not allowed (only http/https)"
    end

    raise SecurityError, "Webhook URL has no host" if uri.host.nil? || uri.host.empty?

    # Fast path: if the literal host is a dotted-decimal or IPv6 address,
    # reject immediately — we do not accept bare IPs.
    if Resolv::IPv4::Regex.match?(uri.host) || Resolv::IPv6::Regex.match?(uri.host)
      raise SecurityError, "Webhook URL must use a domain name, not an IP address"
    end

    # DNS resolution — every A/AAAA record must be public.
    addrs = validated_addresses_for(uri.host)
    raise SecurityError, "Webhook host '#{uri.host}' did not resolve to any address" if addrs.empty?

    addrs.each do |ip|
      addr = IPAddr.new(ip)
      if addr.loopback? || addr.private? || addr.link_local? || unspecified?(addr) || multicast?(addr)
        raise SecurityError, "Webhook URL resolves to a private/internal address (#{ip})"
      end
    end

    # Return the validated addresses so the caller can pin the connection
    # to these exact IPs instead of re-resolving (SEC-139 DNS rebinding).
    addrs
  rescue URI::InvalidURIError => e
    raise SecurityError, "Invalid webhook URL: #{e.message}"
  rescue Resolv::ResolvError
    raise SecurityError, "Webhook host '#{uri&.host}' could not be resolved"
  end

  # SEC-139: resolve a hostname to its addresses ONCE and return them,
  # so validation and the delivery connection can share the same
  # resolution result instead of resolving twice (a rebinding attack
  # changes the answer between the two lookups).
  def self.validated_addresses_for(host)
    Resolv.getaddresses(host)
  rescue Resolv::ResolvError
    []
  end

  # IPAddr in this Ruby version has no #multicast?/#zero? — check the
  # ranges directly.
  # IPv4 multicast: 224.0.0.0/4. IPv6 multicast: ff00::/8.
  def self.multicast?(addr)
    if addr.ipv4?
      IPAddr.new("224.0.0.0/4").include?(addr)
    else
      IPAddr.new("ff00::/8").include?(addr)
    end
  end

  # "All interfaces" / unspecified address: 0.0.0.0 or ::
  def self.unspecified?(addr)
    addr == IPAddr.new(addr.ipv4? ? "0.0.0.0" : "::")
  end

  def self.find_channels(event_type, network: nil, severity: "info")
    channels = NotificationChannel.enabled

    # SEC-134: ownership filtering must never be skipped for a
    # network-owned event. When a network context is given, restrict to
    # that network's channels plus global (network-less) channels. When
    # no context is given, select ONLY global channels — an unscoped
    # request must not broaden delivery to every network's channels.
    if network
      channels = channels.for_network(network)
    else
      channels = channels.where(network_id: nil)
    end
    channels = channels.enabled

    channels.select do |ch|
      ch.matches_event?(event_type) && ch.matches_severity?(severity)
    end
  end

  def self.deliver(channel, event_type:, subject:, body:, details:)
    log = channel.notification_logs.create!(
      event_type: event_type,
      subject: subject,
      body: body,
      status: "pending"
    )

    case channel.channel_type
    when "email"
      deliver_email(channel, log, subject, body)
    when "webhook"
      deliver_webhook(channel, log, event_type, subject, body, details)
    when "slack"
      deliver_slack(channel, log, event_type, subject, body, details)
    end

    log.mark_sent!
    channel.record_success!
  rescue => e
    log&.mark_failed!(e.message)
    channel.record_error!(e.message)
  end

  def self.deliver_email(channel, _log, subject, body)
    config = channel.parsed_config
    recipients = Array(config["recipients"])
    raise "No recipients configured" if recipients.empty?

    from = config["from"] || "ztlp@localhost"
    smtp_server = config["smtp_server"] || "localhost"
    smtp_port = (config["smtp_port"] || 25).to_i
    smtp_user = config["smtp_user"]
    smtp_password = config["smtp_password"]

    boundary = "ZTLPBoundary#{SecureRandom.hex(16)}"
    html_body = email_html(subject, body)

    # SEC-137: device names (and other attacker-influenced values) can
    # contain CR/LF. Interpolating them raw into a Subject header lets
    # an attacker inject additional headers or terminate the header
    # block. Sanitize every single-line header value before use.
    safe_subject = sanitize_header_value(subject)
    safe_from = sanitize_header_value(from)
    safe_recipients = recipients.map { |r| sanitize_header_value(r) }

    message = <<~MSG
      From: ZTLP Bootstrap <#{safe_from}>
      To: #{safe_recipients.join(', ')}
      Subject: #{safe_subject}
      MIME-Version: 1.0
      Content-Type: multipart/alternative; boundary="#{boundary}"

      --#{boundary}
      Content-Type: text/plain; charset=UTF-8

      #{safe_subject}

      #{body}

      --
      ZTLP Bootstrap Notification System

      --#{boundary}
      Content-Type: text/html; charset=UTF-8

      #{html_body}

      --#{boundary}--
    MSG

    smtp = Net::SMTP.new(smtp_server, smtp_port, **smtp_tls_options(config, smtp_port))

    # SEC-138: never transmit SMTP credentials over an unencrypted
    # connection. The legacy code called `enable_starttls_auto`, which
    # silently falls back to plaintext when the server omits STARTTLS
    # from its capability response — leaking AUTH credentials. Instead:
    #
    #   * implicit TLS (port 465) → `tls: true` at construction;
    #   * STARTTLS (port 587) with credentials → `starttls: :always`,
    #     which raises SMTPUnsupportedCommand BEFORE authentication if
    #     the server cannot do STARTTLS, so no credential is ever sent
    #     in the clear;
    #   * no credentials → opportunistic STARTTLS on 587 (nothing
    #     secret to protect), plaintext elsewhere.
    if smtp_user.present? && smtp_password.present?
      smtp.start("localhost", smtp_user, smtp_password, :plain) do |s|
        safe_recipients.each { |r| s.send_message(message, safe_from, r) }
      end
    else
      smtp.start("localhost") do |s|
        safe_recipients.each { |r| s.send_message(message, safe_from, r) }
      end
    end
  end

  # SEC-138: TLS construction options for Net::SMTP.new. Credentials
  # force a REQUIRED encrypted channel (:always STARTTLS or implicit
  # TLS); without credentials we keep the historical opportunistic
  # behavior (auto STARTTLS on 587) since there is no secret to leak.
  def self.smtp_tls_options(config, smtp_port)
    has_creds = config["smtp_user"].present? && config["smtp_password"].present?

    case smtp_port
    when 465
      { tls: true }
    when 587
      has_creds ? { starttls: :always } : { starttls: :auto }
    else
      # Unknown port with credentials: refuse rather than risk
      # plaintext AUTH. No credentials: historical default (auto).
      raise "SMTP credentials require TLS: port #{smtp_port} is neither implicit-TLS (465) nor STARTTLS (587)" if has_creds
      {}
    end
  end

  # SEC-137: strip CR/LF (and NUL) from a value destined for a
  # single-line email header. Also collapse any residual control
  # characters that could terminate or extend the header block.
  def self.sanitize_header_value(value)
    value.to_s.gsub(/[\r\n\0]/, " ").squeeze(" ").strip
  end

  def self.deliver_webhook(channel, _log, event_type, subject, body, details)
    config = channel.parsed_config
    url = config["url"]
    raise "No webhook URL configured" if url.blank?

    # SEC-139: validate_webhook_url! returns the validated addresses.
    # Use those EXACT addresses for the connection — never re-resolve.
    validated_ips = validate_webhook_url!(url)

    method = (config["method"] || "POST").upcase
    headers = config["headers"] || { "Content-Type" => "application/json" }

    payload = {
      event: event_type,
      subject: subject,
      body: body,
      details: details,
      timestamp: Time.current.iso8601,
      source: "ztlp-bootstrap"
    }

    # SEC-139 (DNS rebinding): bind the connection to a validated IP
    # returned by validate_webhook_url! — the SAME resolution that was
    # checked for private addresses. Re-resolving here would open a
    # rebinding window where the second answer could be internal.
    uri = URI.parse(url)
    pinned_ip = validated_ips.first
    raise SecurityError, "Webhook host '#{uri.host}' did not resolve to any address" if pinned_ip.nil?

    # SEC-139: construct against the ORIGINAL hostname (so the Host
    # header, TLS SNI, and certificate verification all use it) and
    # pin the TCP connection to the validated IP via #ipaddr=. A
    # DNS answer that changes between validation and connect can no
    # longer redirect the request to an internal destination.
    http = Net::HTTP.new(uri.host, uri.port)
    http.ipaddr = pinned_ip
    http.use_ssl = (uri.scheme == "https")
    http.open_timeout = 10
    http.read_timeout = 10

    request = case method
              when "POST"
                Net::HTTP::Post.new(uri.request_uri)
              when "PUT"
                Net::HTTP::Put.new(uri.request_uri)
              else
                Net::HTTP::Post.new(uri.request_uri)
              end

    headers.each { |k, v| request[k] = v }
    request.body = payload.to_json

    response = http.request(request)
    raise "Webhook returned #{response.code}: #{response.body&.truncate(200)}" unless response.is_a?(Net::HTTPSuccess)
  end

  def self.deliver_slack(channel, _log, event_type, subject, body, _details)
    config = channel.parsed_config
    webhook_url = config["webhook_url"]
    raise "No Slack webhook URL configured" if webhook_url.blank?

    # SEC-139: validate returns the addresses; use them for connection.
    validated_ips = validate_webhook_url!(webhook_url)

    payload = {
      text: subject,
      blocks: [
        {
          type: "header",
          text: { type: "plain_text", text: "🔐 ZTLP Alert", emoji: true }
        },
        {
          type: "section",
          text: { type: "mrkdwn", text: "*#{subject}*\n#{body}" }
        },
        {
          type: "context",
          elements: [{
            type: "mrkdwn",
            text: "Event: `#{event_type}` | #{Time.current.strftime('%Y-%m-%d %H:%M UTC')}"
          }]
        }
      ]
    }

    # Add channel override if specified
    payload[:channel] = config["channel"] if config["channel"].present?

    # SEC-139: bind the Slack connection to the validated IP returned
    # by validate_webhook_url! — same resolution, no re-resolve.
    uri = URI.parse(webhook_url)
    pinned_ip = validated_ips.first
    raise SecurityError, "Slack webhook host '#{uri.host}' did not resolve to any address" if pinned_ip.nil?

    http = Net::HTTP.new(uri.host, uri.port)
    http.ipaddr = pinned_ip
    http.use_ssl = (uri.scheme == "https")
    http.open_timeout = 10
    http.read_timeout = 10

    request = Net::HTTP::Post.new(uri.request_uri)
    request["Content-Type"] = "application/json"
    request.body = payload.to_json

    response = http.request(request)
    raise "Slack webhook returned #{response.code}: #{response.body&.truncate(200)}" unless response.is_a?(Net::HTTPSuccess)
  end

  def self.email_html(subject, body)
    <<~HTML
      <!DOCTYPE html>
      <html>
      <head><meta charset="UTF-8"></head>
      <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 0; background-color: #f3f4f6;">
        <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
          <div style="background: linear-gradient(135deg, #6366f1, #4f46e5); border-radius: 8px 8px 0 0; padding: 24px; text-align: center;">
            <h1 style="color: white; margin: 0; font-size: 20px;">🔐 ZTLP Bootstrap</h1>
          </div>
          <div style="background: white; padding: 24px; border-radius: 0 0 8px 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1);">
            <h2 style="color: #1f2937; margin-top: 0;">#{ERB::Util.html_escape(subject)}</h2>
            <p style="color: #4b5563; line-height: 1.6;">#{ERB::Util.html_escape(body)}</p>
            <hr style="border: none; border-top: 1px solid #e5e7eb; margin: 20px 0;">
            <p style="color: #9ca3af; font-size: 12px; margin: 0;">
              This notification was sent by ZTLP Bootstrap.
            </p>
          </div>
        </div>
      </body>
      </html>
    HTML
  end
end
