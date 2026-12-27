# frozen_string_literal: true

# ADM-2B: enrollment invitation emails.
#
# EnrollmentMailer.invitation(enrollment, include_token: false) sends the
# enrollment instructions to the linked user's email. The token URI is only
# included when the operator explicitly opts in (include_token: true) AND the
# enrollment still carries one (token_uri_ct).
#
# SMTP_ADDRESS configured -> the mailer delivers (test: ActionMailer::Base.deliveries).
# SMTP_ADDRESS unset      -> EnrollmentMailer.configured? is false; the
#                            controller no-ops with a flash warning and never
#                            raises.
class EnrollmentMailer < ApplicationMailer
  helper_method :time_until_expiration

  # True when SMTP_ADDRESS is set (the delivery seam is configured).
  def self.configured?
    ENV.fetch("SMTP_ADDRESS", "").strip.present?
  end

  # Send an enrollment invitation to the linked user.
  # Returns nil when the user has no email (the controller flashes a warning).
  def invitation(enrollment, include_token: false)
    user = enrollment.user
    return nil if user&.email.blank?

    @enrollment = enrollment
    @user = user
    @zone = enrollment.zone
    @include_token = include_token && enrollment.token_uri_ct.present?
    @token_uri = @include_token ? enrollment.token_uri_ct : nil

    mail(to: user.email,
         from: ENV.fetch("SMTP_FROM", "noreply@example.ztlp"),
         subject: "You're invited to join #{@zone.name}") do |format|
      format.text { render :invitation }
      format.html { render :invitation }
    end
  end

  private

  # Human-readable expiration time (e.g. "23 hours", "2 days").
  def time_until_expiration
    return "unknown" unless @enrollment.expires_at

    delta = @enrollment.expires_at - Time.current
    return "expired" if delta.negative?

    hours = (delta / 1.hour).round
    return "#{hours} hour#{'s' if hours != 1}" if hours < 48

    days = (delta / 1.day).round
    "#{days} day#{'s' if days != 1}"
  end
end
