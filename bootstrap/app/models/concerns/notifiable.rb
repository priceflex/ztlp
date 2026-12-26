# frozen_string_literal: true

# Provides notification hooks for models that should trigger
# notifications on certain lifecycle events.
module Notifiable
  extend ActiveSupport::Concern

  private

  def notify_event(event_type, subject:, body:, severity: "info", details: {})
    # SEC-134: Resolve the network explicitly so network-owned events
    # (user revocation/suspension, device revocation, alert creation,
    # health checks) always forward their owning network to
    # NotificationService.find_channels. HealthCheck has no direct
    # network association — resolve it via machine.network.
    #
    # Without this, a nil network context causes find_channels to skip
    # ownership filtering and deliver to another network's channels.
    network = resolve_notification_network
    NotificationService.notify(
      event_type,
      network: network,
      subject: subject,
      body: body,
      severity: severity,
      details: details
    )
  rescue => e
    Rails.logger.error("[Notifiable] Failed to send notification: #{e.message}")
  end

  # Subclasses override to provide their owning network. Default: use
  # the `network` association when present, else resolve via machine.
  def resolve_notification_network
    return network if respond_to?(:network) && network.present?
    return machine&.network if respond_to?(:machine) && machine.present?
    nil
  end
end
