class ApplicationController < ActionController::Base
  before_action :require_authentication
  helper_method :current_admin, :admin_signed_in?

  private

  def require_authentication
    unless current_admin
      store_intended_url
      redirect_to login_path, alert: "Please sign in to continue."
    end
  end

  def current_admin
    # Request-scoped memoization only. Deliberately NOT cached on
    # session[:admin_user_id]: `trusted_gateway_admin` writes the
    # resolved gateway admin into the session so later requests in the
    # same browser session reuse it — but gateway requests are stateless
    # machine calls, and persisting that identity made later cookie-only
    # requests in the same session inherit the gateway admin's role
    # (e.g. a read_only gateway identity surviving into a subsequent
    # cookie-session request).
    return @current_admin if defined?(@current_admin) && !@current_admin.nil?

    @current_admin = AdminUser.find_by(id: session[:admin_user_id])
    @current_admin ||= trusted_gateway_admin
    @current_admin ||= orchestrator_onboarding_admin
  end

  def trusted_gateway_admin
    return unless ActiveModel::Type::Boolean.new.cast(ENV["ZTLP_TRUST_GATEWAY_AUTH"])

    secret = ENV["ZTLP_GATEWAY_HEADER_SECRET"].to_s
    if secret.empty?
      ApplicationController.warn_gateway_secret_missing!
      return nil
    end

    status, payload = Ztlp::HeaderVerifier.verify_request(request.headers, secret: secret)
    if status != :ok
      Rails.logger.warn("[gateway-auth] rejected gateway header set: #{payload}")
      return nil
    end

    return unless payload["authenticated"].to_s == "1" || payload["authenticated"].to_s.downcase == "true"

    email = payload["admin-email"].to_s.downcase.strip
    return if email.blank?

    admin = AdminUser.find_by("LOWER(email) = ?", email)
    return unless admin && !admin.locked?

    # NOTE: intentionally NOT written to session[:admin_user_id].
    # Gateway requests are stateless machine calls; persisting the
    # resolved admin into the session let later cookie-only requests in
    # the same session inherit the gateway admin's identity/role.
    admin.record_login!(request.remote_ip)
    AuditLog.record(
      action: "admin_gateway_login",
      target: admin,
      status: "success",
      details: { email: admin.email, gateway: "ztlp" },
      ip_address: request.remote_ip
    )
    admin
  end

  # Log the "secret missing" warning at most once per process, so a
  # misconfigured deployment isn't drowned in repeated entries.
  def self.warn_gateway_secret_missing!
    @gateway_secret_warning_logged ||= begin
      Rails.logger.warn("[gateway-auth] disabled: ZTLP_GATEWAY_HEADER_SECRET not set")
      true
    end
  end

  def orchestrator_onboarding_admin
    return unless ENV["ZTLP_ORCHESTRATOR_ONBOARDING"] == "true"

    # [SAST: cpr-zkri fix] X-ZTLP-User was trusted with zero signature or
    # proxy verification — anyone able to reach this app (directly, or via
    # a gateway route not stripping client headers) could mint a fresh
    # super_admin account just by sending the header. Require the same
    # trusted-proxy shared-secret check that trusted_gateway_admin already
    # uses (ZTLP_GATEWAY_HEADER_SECRET via Ztlp::HeaderVerifier), so this
    # path only fires for requests actually signed by our own orchestrator/
    # gateway, never a bare client-supplied header.
    secret = ENV["ZTLP_GATEWAY_HEADER_SECRET"].to_s
    if secret.empty?
      ApplicationController.warn_gateway_secret_missing!
      return nil
    end

    status, payload = Ztlp::HeaderVerifier.verify_request(request.headers, secret: secret)
    if status != :ok
      Rails.logger.warn("[orchestrator-onboarding] rejected unverified onboarding header set: #{payload}")
      return nil
    end

    header_user = request.headers["X-ZTLP-User"].to_s.downcase.strip
    return if header_user.blank?

    existing = AdminUser.find_by(email: header_user)
    if existing
      admin = existing
    else
      # Never auto-mint super_admin from an onboarding header — an
      # orchestrator-provisioned account starts at the lowest privilege
      # role and must be explicitly promoted by an existing super_admin.
      admin = AdminUser.create!(
        email: header_user,
        name: header_user.split("@").first || "Orchestrator User",
        role: "read_only",
        password: SecureRandom.hex(16)
      )
      Rails.logger.info("[orchestrator-onboarding] auto-created read_only account for #{header_user}")
    end

    session[:admin_user_id] = admin.id
    admin
  end

  def admin_signed_in?
    current_admin.present?
  end

  def store_intended_url
    session[:intended_url] = request.fullpath if request.get?
  end

  def require_super_admin
    unless current_admin&.super_admin?
      redirect_to root_path, alert: "Not authorized."
    end
  end

  # ── Cross-origin state-change guard (SEC-31) ────────────────────────
  #
  # The gateway-auth JSON APIs skip CSRF protection on the theory that
  # the signed X-ZTLP-* headers are stronger than a CSRF token. That
  # holds for pure machine clients, but a browser form on an attacker
  # page can still reach a locally-forwarded Bootstrap listener and
  # submit url-encoded params; the gateway then injects the victim's
  # identity and Rails honors the request.
  #
  # Machine clients (curl, Z2LS) send no Origin header, so they are
  # unaffected. Browser-originated requests must present an Origin
  # whose scheme, host, and effective port match the request's own
  # scheme/host/port (i.e. the origin we served them on). A foreign
  # Origin is rejected with 403 before any state change happens.
  #
  # PR201 (origin check ignored scheme/port): compare the FULL origin,
  # not just the host. `http://127.0.0.1:9000` and `http://127.0.0.1:8000`
  # are different browser origins and must not both pass. The trusted
  # value is derived from the request itself — request.scheme accounts
  # for the gateway's X-Forwarded-* scheme rewriting, request.host and
  # request.port give the effective host/port Rails believes it is
  # serving.
  def reject_cross_origin_state_changes!
    origin = request.headers["Origin"].to_s.strip
    return if origin.empty? # machine clients — no browser context

    trusted_origin = begin
      "#{request.scheme}://#{request.host_with_port}"
    rescue StandardError
      nil
    end

    return if trusted_origin.present? && origin_caseless_eq?(origin, trusted_origin)

    render json: { error: "forbidden_origin" }, status: :forbidden
  end

  def origin_caseless_eq?(a, b)
    a.to_s.casecmp(b.to_s).zero?
  rescue ArgumentError
    false
  end
end
