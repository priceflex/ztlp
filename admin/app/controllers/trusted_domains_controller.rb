# frozen_string_literal: true

class TrustedDomainsController < ApplicationController
  before_action :set_trusted_domain, only: %i[edit update destroy test_trust rotate_secret toggle_status]
  before_action :require_operator, only: %i[new create edit update destroy test_trust rotate_secret toggle_status export_bundle]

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
    Ztlp::TrustedDomainVerifier.new(@trusted_domain).call
    audit!("trusted_domain.test_trust", target: @trusted_domain,
                                       details: { status: @trusted_domain.last_verify_status })
    redirect_to trusted_domains_path, notice: "Trust test complete: #{@trusted_domain.last_verify_detail}"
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
  def publish_trust_to_ns
    # For now, trigger a republish cycle to synchronize NS with current trusted_domains state.
    # This ensures NS is aware of all active/paused/revoked trust relationships.
    Ztlp::Republisher.run(@zone, admin: current_admin)
  rescue StandardError => e
    # Surface publication failures rather than reporting success.
    Rails.logger.warn("Failed to publish trust config to NS: #{e.message}")
    flash.now[:alert] = "Trust configuration saved, but NS publication failed. The republish cycle will retry."
  end
end
