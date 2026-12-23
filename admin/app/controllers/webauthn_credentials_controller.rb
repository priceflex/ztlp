# frozen_string_literal: true

# HW-3: Controller for WebAuthn credential management and presence verification
class WebauthnCredentialsController < ApplicationController
  before_action :require_sign_in
  before_action :require_operator
  before_action :load_credential, only: %i[destroy]

  # GET /security_keys
  def index
    @credentials = current_admin.webauthn_credentials.recent

    respond_to do |format|
      format.html
      format.json do
        render json: @credentials.as_json(only: %i[id nickname external_id sign_count last_used_at created_at])
      end
    end
  end

  # POST /security_keys/challenge
  def challenge
    if request.get? || request.post?
      WebauthnPresenceVerifier.issue_challenge!(session)

      respond_to do |format|
        format.json do
          render json: {
            challenge: session[:webauthn_challenge],
            rp_id: ENV.fetch("WEBAUTHN_RP_ID", "localhost"),
            user: {
              id: current_admin.id.to_s,
              name: current_admin.username,
              display_name: current_admin.display_name
            }
          }
        end
      end
    end
  end

  # POST /security_keys/register
  def register
    result = WebauthnPresenceVerifier.verify_registration(
      session,
      registration_params.to_h.symbolize_keys,
      expected_origin
    )

    if result[:success]
      data = result[:data]
      credential = current_admin.webauthn_credentials.create!(
        external_id: data[:external_id],
        public_key_pem: data[:public_key_pem],
        nickname: params[:nickname].presence || "Security Key #{current_admin.webauthn_credentials.count + 1}",
        sign_count: data[:sign_count],
        transports: params[:transports]
      )

      audit!("webauthn.registered", target: credential, details: { external_id: credential.external_id })

      respond_to do |format|
        format.json { render json: { success: true, credential: credential.slice(:id, :nickname, :created_at) } }
      end
    else
      audit!("webauthn.register_failed", status: "denied", details: { reason: result[:reason] })

      respond_to do |format|
        format.json { render json: { success: false, error: result[:reason] }, status: :unprocessable_entity }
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

  # POST /webauthn_presence/challenge
  def presence_challenge
    WebauthnPresenceVerifier.issue_challenge!(session)

    respond_to do |format|
      format.json do
        render json: {
          challenge: session[:webauthn_challenge],
          timeout: 60_000 # 60 seconds
        }
      end
    end
  end

  # POST /webauthn_presence/verify
  def presence_verify
    # Get the credential being used
    credential_id = params[:credential_id]
    credential = current_admin.webauthn_credentials.find_by(external_id: credential_id)

    unless credential
      return render json: { success: false, error: "credential_not_found" }, status: :not_found
    end

    result = WebauthnPresenceVerifier.verify_assertion(
      session,
      credential,
      verification_params.to_h.symbolize_keys,
      expected_origin
    )

    if result[:success]
      # Mark session as webauthn-verified for grace period
      session[:webauthn_verified_at] = Time.current.to_i

      audit!("webauthn.presence_verified", target: credential, details: { sign_count: result[:data][:sign_count] })

      respond_to do |format|
        format.json { render json: { success: true, verified_until: (Time.current + 5.minutes).to_i } }
      end
    else
      audit!("webauthn.presence_failed", status: "denied", details: { reason: result[:reason], credential_id: credential_id })

      respond_to do |format|
        format.json { render json: { success: false, error: result[:reason] }, status: :unprocessable_entity }
      end
    end
  end

  private

  def load_credential
    @credential = current_admin.webauthn_credentials.find(params[:id])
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
