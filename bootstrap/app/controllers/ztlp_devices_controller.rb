# frozen_string_literal: true

class ZtlpDevicesController < ApplicationController
  VALID_STATUSES = %w[pending enrolled revoked orphaned].freeze

  before_action :set_network
  before_action :set_device, only: [:show, :destroy]
  # SEC-38: revoking a device is a write action — read_only accounts
  # must not be able to revoke enrollment devices.
  before_action :require_write_access, only: [:destroy]

  def index
    @devices = @network.ztlp_devices.includes(:ztlp_user, :machine).order(:name)
    @devices = @devices.where(ztlp_user_id: params[:user_id]) if params[:user_id].present?
    @devices = @devices.where(status: params[:status]) if params[:status].present? && VALID_STATUSES.include?(params[:status])
  end

  def show
  end

  def destroy
    reason = params[:reason] || "Revoked via Bootstrap UI"
    @device.revoke!(reason: reason)
    AuditLog.record(
      action: "ztlp_device_revoke",
      target: @device,
      details: { name: @device.name, reason: reason, network: @network.name }
    )
    redirect_to network_ztlp_devices_path(@network), notice: "Device '#{@device.name}' revoked."
  end

  private

  def set_network
    @network = Network.find(params[:network_id])
  end

  # SEC-38: deny write access to read_only users.
  def require_write_access
    if current_admin&.read_only?
      redirect_to network_ztlp_devices_path(@network),
        alert: "You don't have permission to revoke devices."
    end
  end

  def set_device
    @device = @network.ztlp_devices.find(params[:id])
  end
end
