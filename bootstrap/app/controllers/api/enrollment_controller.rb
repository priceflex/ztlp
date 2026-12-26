# frozen_string_literal: true

module Api
  class EnrollmentController < BaseController
    # POST /api/enrollment/confirm
    # Called by the CLI after successful enrollment to update token usage.
    #
    # Params:
    #   token_id: the hex token identifier
    #   node_id:  the enrolled device's NodeID (hex)
    #   name:     the enrolled device name (FQDN)
    def confirm
      token = EnrollmentToken.lock("FOR UPDATE NOWAIT").find_by(token_id: params[:token_id])

      unless token
        render json: { error: "Token not found" }, status: :not_found
        return
      end

      unless token.usable?
        render json: { error: "Token is no longer usable", status: token.status }, status: :unprocessable_entity
        return
      end

      if params[:node_id].blank?
        render json: { error: "node_id is required" }, status: :unprocessable_entity
        return
      end

      # SEC-32: enrollment confirmation must never reassign device
      # ownership. Check BEFORE consuming the token so a rejected
      # attempt can't burn a use either.
      #
      # PR201: the revoked-device check previously happened OUTSIDE the
      # transaction, so a concurrent revoke between this read and the
      # transaction could be undone by the later unconditional
      # `device.status = "enrolled"`. Move the check INSIDE the same
      # protected transaction and add a guard against overwriting a
      # revocation.
      device = nil
      rejection = nil # [error message, status] when the tx rolls back

      EnrollmentToken.transaction do
        # SEC-132: Re-check token usability INSIDE the transaction to
        # prevent a concurrent confirmation from exhausting the token
        # between the initial check and this consumption. If use! fails
        # (token no longer usable), reject the entire transaction
        # without persisting any device.
        unless token.use!
          rejection = ["Token is no longer usable", :unprocessable_entity]
          raise ActiveRecord::Rollback
        end

        device_name = params[:name].presence || "device-#{params[:node_id][0..7]}"

        # Lock the device row within the transaction so concurrent
        # revocations cannot slip in between the check and the update.
        device = token.network.ztlp_devices.lock("FOR UPDATE NOWAIT")
                                       .find_by(node_id: params[:node_id])

        if device&.persisted?
          if device.status == "revoked"
            # A concurrent revoke won the race — refuse to re-enroll.
            rejection = ["Device is revoked and cannot be re-enrolled", :forbidden]
            raise ActiveRecord::Rollback
          end

          if device.ztlp_user_id.present? &&
             token.ztlp_user_id.present? &&
             device.ztlp_user_id != token.ztlp_user_id
            rejection = [
              "Device is already enrolled under a different owner; not authorized to reassign it",
              :forbidden
            ]
            raise ActiveRecord::Rollback
          end
        end

        if device
          device.name = device_name if params[:name].present?
          device.status = "enrolled"
          device.enrolled_at ||= Time.current
          # Only assign user if the token relation exists and is set, and
          # the device does not already have an owner (see SEC-32 above).
          if device.ztlp_user_id.blank? &&
             token.respond_to?(:ztlp_user_id) && token.ztlp_user_id.present?
            device.ztlp_user_id = token.ztlp_user_id
          end

          # PR201: guard against overwriting a revocation that raced in
          # after the check above but before this save.
          if device.status == "revoked"
            rejection = ["Device is revoked and cannot be re-enrolled", :forbidden]
            raise ActiveRecord::Rollback
          end

          device.save!
        else
          device = token.network.ztlp_devices.new(node_id: params[:node_id])
          device.name = device_name
          device.status = "enrolled"
          device.enrolled_at = Time.current
          if token.respond_to?(:ztlp_user_id) && token.ztlp_user_id.present?
            device.ztlp_user_id = token.ztlp_user_id
          end
          device.save!
        end

        AuditLog.record(
          action: "enrollment_confirmed",
          target: device,
          details: { token_id: token.token_id, node_id: device.node_id }
        )
      end

      if rejection
        render json: { error: rejection.first }, status: rejection.last
        return
      end

      render json: {
        status: "confirmed",
        token_id: token.token_id,
        current_uses: token.current_uses,
        max_uses: token.max_uses,
        exhausted: token.exhausted?,
        device_id: device.id,
        device_name: device.name
      }
    end
  end
end
