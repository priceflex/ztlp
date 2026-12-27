# frozen_string_literal: true

# A service exposed on a gateway. The gateway's allow-list entries are its
# policy rules (decision 7); the default is deny.
class Service < ApplicationRecord
  ASSURANCE_LEVELS = (1..4).freeze

  belongs_to :gateway
  has_many :policy_rules, dependent: :destroy
  has_many :resource_acls, dependent: :destroy
  # The edit form also edits the gateway's settings (one gateway per service, slice 4).
  accepts_nested_attributes_for :gateway, update_only: true

  validates :name, presence: true, length: { maximum: 63 },
                   format: { with: Admin::USERNAME, message: "must be a lowercase DNS label" },
                   uniqueness: { scope: :gateway_id }
  # SEC-123: the gateway reserves the policy name "default" as its FALLBACK
  # authorization (PolicyEngine.authorize? consults it when no per-service
  # entry matches). A regular service named "default" would silently widen the
  # fallback: its rules would apply to every backend whose policy entry was
  # omitted (disabled service, no allow rules), so the panel reserves the name
  # for every gateway kind.
  validate :name_is_not_reserved
  validates :min_assurance, inclusion: { in: ASSURANCE_LEVELS }
  # host:port (optional http(s):// scheme, IPv6 in brackets). It is interpolated into the rendered
  # gateway policy and the --forward flag, so no whitespace/newlines/markup can ever get in.
  BACKEND_FORMAT = %r{\A(?:https?://)?(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})|\[[0-9A-Fa-f:]+\]):\d{1,5}\z}
  validates :backend, format: { with: BACKEND_FORMAT, message: "must be host:port" }, allow_blank: true

  def ztlp_name = "#{name}.#{gateway.zone.name}"

  # SEC-123: the gateway reserves the policy name "default" for its FALLBACK
  # authorization. An ordinary service with that name would silently widen the
  # fallback for every backend whose policy entry was omitted, so the name is
  # rejected on create and on rename for every gateway kind.
  #
  # SEC-123 (legacy rows): a service row ALREADY named "default" (created
  # before this reservation existed) must stay manageable — the panel cannot
  # rename it (ServicesController#update strips :name) and disabling it runs
  # update!(enabled: false). Only the rename INTO "default" is refused; the
  # legacy row itself keeps its name and stays editable/disablable so an
  # operator can retire it through the panel.
  def name_is_not_reserved
    return if name.blank? || name != "default"
    return if persisted? && name_was == "default" # legacy row: keep it manageable

    errors.add(:name, "is reserved by the gateway as the fallback policy name and cannot be used for a service")
  end
end
