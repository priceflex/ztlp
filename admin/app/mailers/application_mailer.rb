# frozen_string_literal: true

# ADM-2B: base mailer class for the ZTLP admin panel.
class ApplicationMailer < ActionMailer::Base
  default from: ENV.fetch("SMTP_FROM", "noreply@example.ztlp")
  layout "mailer"
end
