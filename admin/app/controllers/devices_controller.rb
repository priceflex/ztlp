# frozen_string_literal: true

# Slice 8a: Devices directory — read side (spec Slice 8).
#
# Index: segmented status filter (all/enrolled/pending/revoked), columns
# name (mono ns_name) / platform / owner (link to the user page) /
# key source + assurance badge / agent version / last seen / status.
# Row -> drawer (show).
#
# Show: identity (node id, noise pubkey — fingerprints shown, full values
# copyable via data-act=copy), owner link, assurance, and the Revoke form
# (reason required). No create form: devices come from enrollment redeem
# (Slice 10) or the reconcile import (Slice 12); the page says so.
#
# This slice is the READ side only. Revoke and Assign owner land in the
# sub-slices 8b/8c per the slice queue; until then the Revoke form's
# endpoint exists (route + action) and is tested, and Assign owner is a
# plain link to the user's page (no form, no fake button).
class DevicesController < ApplicationController
  before_action :set_device, only: %i[show disable enable revoke assign_owner]
  before_action :require_write_access, only: %i[disable enable assign_owner]
  before_action :require_operator, only: %i[revoke]
  # HW-3: device revoke is permanent in the NS (cannot be lifted) -> require fresh WebAuthn
  # user presence within 5 minutes (transparent no-op when the admin has no credentials and
  # webauthn_required is false).
  before_action :require_fresh_user_presence, only: %i[revoke]

  FILTERS = [ %w[all All], %w[enrolled Enrolled], %w[pending Pending],
              %w[disabled Disabled], %w[revoked Revoked] ].freeze

  def index
    @status = FILTERS.map(&:first).include?(params[:status]) ? params[:status] : "all"
    # ADM-3A: optional fleet target version (?target_version=) drives the
    # drift indicator. Empty/absent = no drift comparison (honest: the panel
    # does not guess a target).
    @target_version = params[:target_version].to_s.strip

    scope = @zone.devices.includes(:user).order(:name)
    scope = scope.where(status: @status) unless @status == "all"
    @devices = scope
  end

  def show
    @target_version = params[:target_version].to_s.strip
    render layout: false if drawer_request?
  end

  # -------------------------------------------------- slice 8b: revoke
  #
  # Operator decision 2026-10-22 (Slice 6c, extended to devices): a
  # revocation is PERMANENT in the NS — a revoked name can never be
  # re-registered. One REVOKE record names this device. Security action:
  # if the NS write fails, NOTHING changes in the DB (no status stamp, no
  # revoked_at), the alert says so, and the audit row is `failed`.
  # Reversible (slice 3; helpdesk may do it): the DEVICE record is republished without an owner
  # (group:/role: rules stop matching) and the owner's USER record without the device; a policy
  # file drops rules that name it. Only an enrolled device can be disabled.
  def disable
    unless @device.enrolled?
      return redirect_to device_path(@device), alert: "Only an enrolled device can be disabled (this one is #{@device.status})."
    end

    @device.update!(status: "disabled")
    warning = republish_device(@device)
    audit!("device.disable", target: @device, details: { name: @device.name, published: warning.nil? })
    redirect_to device_path(@device), notice: "#{@device.name} disabled.", alert: warning
  end

  def enable
    return redirect_to device_path(@device), notice: "#{@device.name} is not disabled." unless @device.disabled?

    @device.update!(status: "enrolled")
    warning = republish_device(@device)
    audit!("device.enable", target: @device, details: { name: @device.name, published: warning.nil? })
    redirect_to device_path(@device), notice: "#{@device.name} enabled.", alert: warning
  end

  def revoke
    if @device.status == "revoked"
      audit!("device.revoke", target: @device, status: "skipped",
                              details: { name: @device.name, reason: "already_revoked" })
      return redirect_to device_path(@device),
                         alert: "#{@device.name} is already revoked."
    end

    reason = params[:reason].to_s.strip
    if reason.blank?
      flash.now[:alert] = "A reason is required to revoke a device."
      return render :show, status: :unprocessable_content
    end

    begin
      # node_id in the same record: the NS refuses any later registration carrying it, so a
      # stolen key cannot come back under a different device name.
      Ztlp::Publisher.revoke!(@zone, name: @device.ns_name, also: [ @device.node_id_hex ].compact,
                                     target: @device, reason: reason, admin: current_admin)
    rescue Ztlp::NsClient::UnconfirmedReceipt
      # SEC-26: the ack was not proven by an authenticated read-back. The
      # revocation may not have committed: nothing changes, the row stays
      # pending for the retry, and the admin is told it is NOT revoked.
      audit!("device.revoke", target: @device, status: "failed",
                              details: { name: @device.name, result: "unconfirmed_receipt" })
      return redirect_to device_path(@device),
                         alert: "#{@device.name} was NOT revoked: the name server ack was not confirmed by an authenticated read-back. Nothing changed; the revocation is queued for retry."
    rescue Ztlp::NsClient::NsError => e
      audit!("device.revoke", target: @device, status: "failed",
                               details: { name: @device.name, result: format("0x%02X %s", e.code, e.reason) })
      return redirect_to device_path(@device),
                         alert: format("%s was NOT revoked: the name server refused (0x%02X %s). Nothing changed.",
                                        @device.name, e.code, e.reason)
    end

    @device.update!(status: "revoked", revoked_at: Time.current)
    audit!("device.revoke", target: @device, status: "ok",
                           details: { name: @device.name, reason: reason })
    # Drop it from the owner's USER devices[] now (the revocation already stands, so save-and-warn).
    warning = nil
    if @device.user
      begin
        Ztlp::Publisher.publish_user!(@device.user, admin: current_admin)
      rescue Ztlp::NsClient::NsError => e
        warning = format("Revoked, but the owner's record was not republished (0x%02X %s). " \
                         "The 6-hourly republish will retry.", e.code, e.reason)
      end
    end
    redirect_to device_path(@device), alert: warning,
                notice: "#{@device.name} revoked permanently. It can never re-enroll under this name or key."
  end

  # ------------------------------------------------- slice 8b: assign_owner
  #
  # Spec Slice 8: the owner select publishes the DEVICE record plus BOTH
  # users' `devices[]` — three records in order: device, new owner user,
  # old owner user (the new owner's devices[] must gain the device name and
  # the old owner's must lose it; order matters only in that the DEVICE
  # write stands before the user records are re-published).
  # Fail-closed: if the DEVICE write is refused by the NS, NOTHING changes
  # in the DB (the old ownership stands in the NS too). After the device
  # write stands, the two user republishes are save-and-warn (the
  # ownership change already happened; the 6-hourly republish retries).
  # Spec Slice 8: Assign owner publishes DEVICE + both USERs' devices[].
  # - revoked devices cannot be reassigned (their name is permanently revoked in the NS);
  # - a PENDING device has no NS record yet (and devices[] lists enrolled only): DB change only;
  # - an ENROLLED device: the new owner is set IN MEMORY first so the DEVICE record carries it;
  #   the DB row is saved only after the NS accepts (fail-closed); then both USER records are
  #   republished save-and-warn.
  def assign_owner
    if @device.status == "revoked"
      return redirect_to device_path(@device), alert: "#{@device.name} is revoked; it cannot be reassigned."
    end

    raw = params[:user_id].to_s.strip
    target = raw.empty? ? nil : @zone.users.find_by(id: raw)
    if target.nil? && !raw.empty?
      audit!("device.assign_owner", target: @device, status: "skipped",
                                    details: { name: @device.name, reason: "unknown_user" })
      return redirect_to device_path(@device), alert: "No such user."
    end

    if target&.status == "revoked"
      return redirect_to device_path(@device), alert: "#{target.display_name} is revoked and cannot own devices."
    end

    old_user = @device.user
    if target == old_user
      return redirect_to device_path(@device),
                         notice: target ? "#{target.display_name} is already the owner." : "The device has no owner."
    end

    @device.user = target
    if @device.status == "enrolled"
      begin
        Ztlp::Publisher.publish_device!(@device, admin: current_admin)
      rescue Ztlp::NsClient::NsError => e
        @device.restore_attributes
        audit!("device.assign_owner", target: @device, status: "failed",
                                      details: { name: @device.name, result: format("0x%02X %s", e.code, e.reason) })
        return redirect_to device_path(@device),
                           alert: format("%s was NOT reassigned: the name server refused (0x%02X %s). Nothing changed.",
                                         @device.name, e.code, e.reason)
      end
    end
    @device.save!
    audit!("device.assign_owner", target: @device, status: "ok",
                                  details: { name: @device.name, from: old_user&.ns_name, to: target&.ns_name })

    warnings = []
    if @device.status == "enrolled"
      [ target, old_user ].compact.each do |u|
        Ztlp::Publisher.publish_user!(u, admin: current_admin)
      rescue Ztlp::NsClient::NsError => e
        warnings << format("%s's record was not republished (0x%02X %s).", u.display_name, e.code, e.reason)
      end
    end
    warnings << "The 6-hourly republish will retry." if warnings.any?
    notice = old_user ? "Owner changed: #{old_user.display_name} → #{target ? target.display_name : "Unassigned"}."
                      : "Owner set: #{target.display_name}."
    redirect_to device_path(@device), notice: notice, alert: warnings.any? ? warnings.join(" ") : nil
  end

  private

  def republish_device(device)
    failure = nil
    [ [ :publish_device!, device ], ([ :publish_user!, device.user ] if device.user) ].compact.each do |method, record|
      Ztlp::Publisher.public_send(method, record, admin: current_admin)
    rescue Ztlp::NsClient::NsError => e
      failure ||= e
    end
    return nil unless failure

    format("Saved, but not published to the name server (0x%02X %s). The 6-hourly republish will retry.",
           failure.code, failure.reason)
  end

  def set_device
    # Scoped lookup: a device id from another zone 404s (same rule as users/groups).
    @device = @zone.devices.find(params[:id])
  end

  def drawer_request? = request.headers["X-Drawer"] == "1"

  # The Revoke form posts here with a `reason` field (read side: the form
  # exists on the show page; the action above is the 8b contract).
  def revoke_form_action
    revoke_device_path(@device)
  end
end
