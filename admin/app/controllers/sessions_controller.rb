# frozen_string_literal: true

# Ed25519 challenge-response login (spec §4.2). HTML + JSON.
class SessionsController < ApplicationController
  skip_before_action :require_sign_in
  skip_before_action :verify_authenticity_token, only: %i[challenge verify], if: -> { request.format.json? }

  # GET /login
  def new
    return redirect_to(root_path) if signed_in?

    @gateway = Ztlp::GatewayIdentity.verify(request.headers)
  end

  # POST /auth/challenge {pubkey_hex}
  def challenge
    pub = params[:pubkey_hex].to_s.strip.downcase
    admin = Admin.active.find_by(pubkey_hex: pub)
    # Do not reveal whether the key is known: always return a nonce-shaped answer.
    nonce = admin ? LoginChallenge.issue!(admin).nonce : SecureRandom.hex(32)
    payload = { nonce: nonce, expires_in: LoginChallenge::TTL.to_i, host: request.host,
                message: Ztlp::Ed25519.login_message(request.host, nonce) }
    respond_to do |f|
      f.json { render json: payload }
      f.html do
        @challenge = payload
        @pubkey_hex = pub
        render :new
      end
    end
  end

  # POST /auth/verify {pubkey_hex, nonce, signature}
  def verify
    pub = params[:pubkey_hex].to_s.strip.downcase
    admin = Admin.active.find_by(pubkey_hex: pub)
    ch = admin && LoginChallenge.live.find_by(admin: admin, nonce: params[:nonce].to_s)
    ok = ch && Ztlp::Ed25519.verify(pubkey_hex: pub, message: Ztlp::Ed25519.login_message(request.host, ch.nonce),
                                    signature_hex: params[:signature].to_s.strip.downcase)
    unless ok
      AuditLog.record!("auth.login_failed", ip: request.remote_ip, status: "error", details: { pubkey_hex: pub })
      respond_to do |f|
        f.json { render json: { error: "signature does not verify" }, status: :unauthorized }
        f.html { redirect_to login_path, alert: "Signature does not verify. Request a new challenge." }
      end
      return
    end
    ch.consume!
    # HW-3: when the account enforces WebAuthn (has credentials or webauthn_required) the
    # Ed25519 key alone must not start a browser session: issue the one-time URL but land on the
    # step-up page, where a real WebAuthn assertion (POST /webauthn_presence/verify) is required
    # before any page renders (enforcement lives in require_fresh_user_presence on the pages).
    if admin.webauthn_required? || admin.webauthn_credentials.any?
      raw = SessionToken.issue!(admin)
      AuditLog.record!("auth.login_stepup", admin: admin, ip: request.remote_ip)
      url = auth_session_url(raw)
      return respond_to do |f|
        f.json { render json: { stepup_required: true, login_url: url } }
        f.html { redirect_to url }
      end
    end
    raw = SessionToken.issue!(admin)
    AuditLog.record!("auth.login", admin: admin, ip: request.remote_ip)
    url = auth_session_url(raw)
    respond_to do |f|
      f.json { render json: { login_url: url } }
      f.html { redirect_to url }
    end
  end

  # GET /auth/session/:token  -> cookie session
  def exchange
    admin = SessionToken.redeem!(params[:token])
    return redirect_to(login_path, alert: "Login link expired or already used.") unless admin

    # HW-3: step-up gate. An admin that enforces WebAuthn (has credentials or
    # webauthn_required) must NOT get a full authenticated session here: store a
    # PENDING admin id and send the browser to /security_keys, where a real
    # WebAuthn assertion (POST /security_keys/presence_verify) promotes the
    # pending id to a full session[:admin_id]. While pending, current_admin is
    # nil, so every page/action that requires sign-in redirects to /login — the
    # panel cannot render without a verified assertion. Admins WITHOUT WebAuthn
    # take the unchanged path below (full sign-in, straight to the panel).
    if admin.webauthn_required? || admin.webauthn_credentials.any?
      reset_session
      session[:pending_webauthn_admin_id] = admin.id
      session[:started_at] = Time.current.to_i
      AuditLog.record!("auth.login_stepup", admin: admin, ip: request.remote_ip)
      return redirect_to(security_keys_path,
                         alert: "Verify your security key to finish signing in (step-up required).")
    end

    sign_in!(admin)
    AuditLog.record!("auth.login", admin: admin, ip: request.remote_ip)
    redirect_to root_path, notice: "Signed in as #{admin.display_name}."
  end

  def destroy
    audit!("auth.logout") if signed_in?
    reset_session
    session[:no_sso_until] = 5.minutes.from_now.to_i
    redirect_to login_path, notice: "Signed out. Tunnel sign-in is paused for 5 minutes."
  end
end
