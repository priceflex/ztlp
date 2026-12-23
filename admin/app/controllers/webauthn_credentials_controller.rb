# frozen_string_literal: true

# HW-3: Controller for WebAuthn credential management and presence verification.
#
# Two session shapes reach this controller:
#   1. A FULL authenticated session (current_admin present) — the normal
#      /security_keys management page plus in-session re-verification.
#   2. A PENDING step-up session (session[:pending_webauthn_admin_id] set, no
#      full session) — created by SessionsController#exchange when the admin
#      enforces WebAuthn. While pending, the admin may only touch the step-up
#      endpoints below; a successful presence_verify PROMOTES the pending id to
#      a full session[:admin_id] (sign_in!) so the panel becomes usable.
class WebauthnCredentialsController < ApplicationController
  # index is the step-up landing page: a pending session must be able to reach
  # it (it is where exchange redirects). The other step-up endpoints also skip
  # require_sign_in and accept a pending session via require_sign_in_or_pending.
  skip_before_action :require_sign_in, only: %i[index challenge presence_challenge presence_verify register destroy]
  before_action :require_sign_in_or_pending
  before_action :require_operator
  before_action :load_credential, only: %i[destroy]
  # HW-3: changing the enrolled keys is itself a security action. Once the admin
  # already has >=1 credential, adding or removing a key requires a fresh
  # presence assertion within the last 5 minutes. Bootstrapping the VERY FIRST
  # credential (credentials.empty?) stays allowed so a required account with no
  # key can still enroll one.
  before_action :require_fresh_presence_for_key_changes, only: %i[register destroy]

  # GET /security_keys
  def index
    @credentials = (current_admin || pending_webauthn_admin).webauthn_credentials.recent
    @stepup_pending = webauthn_stepup_pending?

    respond_to do |format|
      format.html
      format.json do
        render json: @credentials.as_json(only: %i[id nickname external_id sign_count last_used_at created_at])
      end
    end
  end

  # GET|POST /security_keys/challenge — enrollment challenge (register flow).
  def challenge
    admin = current_admin || pending_webauthn_admin
    return render json: { error: "no_admin" }, status: :forbidden unless admin

    WebauthnPresenceVerifier.issue_challenge!(session)

    respond_to do |format|
      format.json do
        render json: {
          challenge: session[:webauthn_challenge],
          rp_id: ENV.fetch("WEBAUTHN_RP_ID", "localhost"),
          user: {
            id: admin.id.to_s,
            name: admin.username,
            display_name: admin.display_name
          }
        }
      end
    end
  end

  # POST /security_keys/register — enroll a new credential from an attestation.
  def register
    admin = current_admin || pending_webauthn_admin
    return render json: { success: false, error: "no_admin" }, status: :forbidden unless admin

    result = WebauthnPresenceVerifier.verify_registration(
      session,
      registration_params.to_h.symbolize_keys,
      expected_origin
    )

    if result[:success]
      data = result[:data]
      credential = admin.webauthn_credentials.create!(
        external_id: data[:external_id],
        public_key_pem: data[:public_key_pem],
        nickname: params[:nickname].presence || "Security Key #{admin.webauthn_credentials.count + 1}",
        sign_count: data[:sign_count],
        transports: params[:transports]
      )

      audit_for(admin, "webauthn.registered", target: credential, details: { external_id: credential.external_id })

      respond_to do |format|
        format.json { render json: { success: true, credential: credential.slice(:id, :nickname, :created_at) } }
      end
    else
      audit_for(admin, "webauthn.register_failed", status: "denied", details: { reason: result[:reason] })

      respond_to do |format|
        format.json { render json: { success: false, error: result[:reason] }, status: :unprocessable_content }
      end
    end
  end

  # DELETE /security_keys/:id
  def destroy
    @credential.destroy!
    audit!("webauthn.removed", target: @credential, details: { external_id: @credential.external_id })

    respond_to do |format|
      format.json { render json: { success: true } }
    end
  end

  # POST /security_keys/presence_challenge — assertion challenge (verify flow).
  def presence_challenge
    WebauthnPresenceVerifier.issue_challenge!(session)

    respond_to do |format|
      format.json do
        render json: {
          challenge: session[:webauthn_challenge],
          rp_id: ENV.fetch("WEBAUTHN_RP_ID", "localhost"),
          timeout: 60_000 # 60 seconds
        }
      end
    end
  end

  # POST /security_keys/presence_verify — verify an assertion and (when the
  # session is pending) promote it to a full authenticated session.
  def presence_verify
    admin = current_admin || pending_webauthn_admin
    return render json: { success: false, error: "no_admin" }, status: :forbidden unless admin

    credential_id = params[:credential_id]
    credential = admin.webauthn_credentials.find_by(external_id: credential_id)
    return render json: { success: false, error: "credential_not_found" }, status: :not_found unless credential

    result = WebauthnPresenceVerifier.verify_assertion(
      session,
      credential,
      verification_params.to_h.symbolize_keys,
      expected_origin
    )

    if result[:success]
      # Mark the session as webauthn-verified for the 5-minute grace period.
      session[:webauthn_verified_at] = Time.current.to_i

      # HW-3: promote a PENDING step-up session to a full authenticated session.
      # The pending id becomes a real session[:admin_id]; the pending marker is
      # cleared so the admin is no longer in step-up limbo.
      promote_pending_to_full_session!(admin) if webauthn_stepup_pending?

      audit_for(admin, "webauthn.presence_verified", target: credential,
                                                       details: { sign_count: result[:data][:sign_count] })

      respond_to do |format|
        format.json { render json: { success: true, verified_until: (Time.current + 5.minutes).to_i } }
      end
    else
      audit_for(admin, "webauthn.presence_failed", status: "denied",
                                                    details: { reason: result[:reason], credential_id: credential_id })

      respond_to do |format|
        format.json { render json: { success: false, error: result[:reason] }, status: :unprocessable_content }
      end
    end
  end

  private

  # Accept either a full session or a pending step-up session; reject neither-
  # nor-nor with the normal sign-in redirect.
  def require_sign_in_or_pending
    return if signed_in? || webauthn_stepup_pending?

    redirect_to login_path, alert: "Please sign in."
  end

  # HW-3: gate key changes behind fresh presence once >=1 credential exists.
  # Bootstrapping the first credential (no credentials yet) is allowed.
  # CRITICAL SECURITY: a PENDING step-up session with existing credentials
  # cannot add another key — that would let a stolen Ed25519 login bypass
  # WebAuthn entirely by enrolling an attacker key.
  def require_fresh_presence_for_key_changes
    # Resolve the admin for both full and pending sessions.
    admin = current_admin || pending_webauthn_admin
    return unless admin

    # First-key bootstrap is always allowed (no credentials yet).
    return if admin.webauthn_credentials.empty?

    # PENDING sessions must complete presence_verify before adding keys.
    if webauthn_stepup_pending?
      render json: { success: false, error: "stepup_required" }, status: :forbidden
      return
    end

    # Full session: require fresh presence verification within 5 minutes.
    require_fresh_user_presence
  end

  # Promote a pending step-up session to a full authenticated session.
  def promote_pending_to_full_session!(admin)
    reset_session
    session[:admin_id] = admin.id
    session[:started_at] = Time.current.to_i
    session[:seen_at] = Time.current.to_i
    session[:webauthn_verified_at] = Time.current.to_i
    admin.update_columns(last_login_at: Time.current, last_login_ip: request.remote_ip)
  end

  # Audit helper that works for both full and pending sessions (audit! relies on
  # current_admin, which is nil while pending).
  def audit_for(admin, action, target: nil, status: "ok", details: nil)
    payload = (details || {}).to_h
    AuditLog.record!(action, admin: admin, target: target, status: status, details: payload, ip: request.remote_ip)
  end

  def load_credential
    # Resolve the admin for both full and pending sessions (HW-3 CodeRabbit
    # [5]: a pending step-up session with existing credentials must reach the
    # gate below — which then rejects the key change — not crash on nil).
    admin = current_admin || pending_webauthn_admin
    return render json: { error: "not_found" }, status: :not_found unless admin

    @credential = admin.webauthn_credentials.find(params[:id])
  rescue ActiveRecord::RecordNotFound
    render json: { error: "not_found" }, status: :not_found
  end

  def expected_origin
    # In production, derive from request host
    "#{request.protocol}#{request.host_with_port}"
  end

  def registration_params
    params.permit(:client_data, :authenticator_data, :attestation)
  end

  def verification_params
    params.permit(:client_data, :authenticator_data, :signature)
  end
end
