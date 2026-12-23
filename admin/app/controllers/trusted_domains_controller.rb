# frozen_string_literal: true

class TrustedDomainsController < ApplicationController
  before_action :set_trusted_domain, only: %i[edit update destroy test_trust rotate_secret toggle_status]
  before_action :require_operator, only: %i[new create edit update destroy test_trust rotate_secret toggle_status export_bundle]
  # HW-3: federation trust changes are cross-zone security actions -> require fresh WebAuthn user
  # presence within 5 minutes (transparent no-op when the admin has no credentials and
  # webauthn_required is false). create/update cover adding and editing a trust key
  # (including the bundle-import path handled inside create); destroy/rotate_secret/
  # toggle_status cover removal, key rotation and status changes.
  before_action :require_fresh_user_presence, only: %i[create update destroy rotate_secret toggle_status]

  TRUSTED_DOMAIN_FIELDS = %i[domain ns_endpoints_text ns_pubkey_hex direction].freeze

  def index
    @trusted_domains = @zone.trusted_domains.order(:domain)
  end

  def new
    @trusted_domain = @zone.trusted_domains.build
  end

  def create
    # Handle bundle import submissions before requiring trusted_domain params
    if params[:bundle].present?
      begin
        bundle_data = Ztlp::TrustBundle.parse(params[:bundle])
        @trusted_domain = @zone.trusted_domains.build(
          domain: bundle_data[:domain],
          ns_endpoints: bundle_data[:ns_endpoints].join(","),
          ns_pubkey_hex: bundle_data[:ns_pubkey_hex]
        )
      rescue Ztlp::TrustBundle::InvalidBundle => e
        flash.now[:alert] = "Invalid bundle: #{e.message}"
        @trusted_domain = @zone.trusted_domains.build
        return render :new, status: :unprocessable_content
      end
    else
      @trusted_domain = @zone.trusted_domains.build(trusted_domain_params)
    end

    if @trusted_domain.save
      audit!("trusted_domain.create", target: @trusted_domain, details: { domain: @trusted_domain.domain })
      publish_trust_to_ns
      redirect_to trusted_domains_path, notice: "Trusted domain #{@trusted_domain.domain} created."
    else
      render :new, status: :unprocessable_content
    end
  end

  def edit
  end

  def update
    if @trusted_domain.update(trusted_domain_params)
      audit!("trusted_domain.update", target: @trusted_domain, details: { domain: @trusted_domain.domain })
      publish_trust_to_ns
      redirect_to trusted_domains_path, notice: "Trusted domain #{@trusted_domain.domain} updated."
    else
      render :edit, status: :unprocessable_content
    end
  end

  def destroy
    domain = @trusted_domain.domain
    @trusted_domain.destroy!
    audit!("trusted_domain.destroy", details: { domain: domain })
    publish_trust_to_ns
    redirect_to trusted_domains_path, notice: "Trusted domain #{domain} deleted."
  end

  def test_trust
    result = Ztlp::TrustedDomainVerifier.new(@trusted_domain).call
    if result[:status] == "skipped"
      # The domain's configuration changed during the probe: last_verify_* is stale,
      # so do not audit it and do not display it.
      redirect_to trusted_domains_path, alert: "Trust test skipped: domain configuration changed while probing."
    else
      audit!("trusted_domain.test_trust", target: @trusted_domain,
                                         details: { status: result[:status] })
      redirect_to trusted_domains_path, notice: "Trust test complete: #{result[:detail]}"
    end
  end

  def rotate_secret
    @trusted_domain.rotate_secret!
    audit!("trusted_domain.rotate_secret", target: @trusted_domain)
    publish_trust_to_ns
    redirect_to trusted_domains_path, notice: "Lookup secret rotated."
  end

  def toggle_status
    new_status = params[:status]
    unless %w[active paused revoked].include?(new_status)
      return redirect_to trusted_domains_path, alert: "Invalid status."
    end

    @trusted_domain.update!(status: new_status)
    audit!("trusted_domain.toggle_status", target: @trusted_domain, details: { status: new_status })
    publish_trust_to_ns
    redirect_to trusted_domains_path, notice: "Status changed to #{new_status}."
  end

  def export_bundle
    secret = SecureRandom.hex(32)
    bundle = Ztlp::TrustBundle.export(zone: @zone, lookup_secret: secret)
    audit!("trusted_domain.export_bundle", details: { zone: @zone.name })

    respond_to do |format|
      format.html do
        render plain: bundle, content_type: "text/plain"
      end
    end
  end

  private

  def set_trusted_domain
    @trusted_domain = @zone.trusted_domains.find(params[:id])
  end

  def trusted_domain_params
    params.require(:trusted_domain).permit(*TRUSTED_DOMAIN_FIELDS)
  end

  # Publish signed TRUST configuration to NS for all trusted domains in this zone.
  # Per FED-2 spec: publish on create, update, destroy, rotate_secret, toggle_status.
  # Enqueued (not run inline) so a slow/failed NS write cannot block the HTTP request;
  # the failure surfaces on the next redirect (the 6-hourly republish retries).
  def publish_trust_to_ns
    RepublishNsJob.perform_later(zone_id: @zone.id)
  rescue StandardError => e
    # Enqueue failure is the only thing that can surface here; the recurring job still retries.
    # Every caller of publish_trust_to_ns redirects, so flash[:alert] (not flash.now) survives it.
    Rails.logger.warn("Failed to enqueue NS trust publication: #{e.message}")
    flash[:alert] = "Trust configuration saved, but NS publication could not be queued. The republish cycle will retry."
  end
end
