class Machine < ApplicationRecord
  belongs_to :network
  has_many :deployments, dependent: :destroy
  has_many :health_checks, dependent: :destroy
  has_many :alerts, dependent: :destroy
  has_many :ztlp_devices, dependent: :nullify

  encrypts :ssh_private_key_ciphertext
  encrypts :ssh_password_ciphertext

  validates :hostname, presence: true, uniqueness: { scope: :network_id }
  validates :ip_address, presence: true, uniqueness: { scope: :network_id },
    format: { with: /\A(\d{1,3}\.){3}\d{1,3}\z/, message: "must be a valid IPv4 address" }
  validates :ssh_port, numericality: { in: 1..65535 }
  validates :ssh_user, presence: true
  validates :ssh_auth_method, inclusion: { in: %w[key password agent] }
  validates :status, inclusion: { in: %w[pending provisioning ready error offline] }
  validates :roles, presence: { message: "must have at least one role assigned" }

  validate :validate_roles

  scope :ready, -> { where(status: "ready") }
  scope :with_role, ->(role) { where("roles LIKE ?", "%#{role}%") }

  VALID_ROLES = %w[ns relay gateway].freeze

  # Marker for machines auto-seeded by Ztlp::EnsureSharedMachines (the
  # shared production NS + Relay every tenant Network gets on first boot).
  #
  # SEC-133: shared status is stored in the server-controlled
  # `shared_infrastructure` column (migration 20261225000000) so an
  # ordinary machine update can no longer strip protection by
  # overwriting the editable `ssh_user` marker. The literal
  # `ssh_user == "unmanaged"` marker is retained ONLY as a creation-time
  # default for legacy callers that predate the column.
  SHARED_SSH_USER = "unmanaged"

  before_validation :default_shared_infrastructure_from_marker, on: :create

  def shared?
    shared_infrastructure?
  end

  # SEC-133: once a row is shared, its shared/infrastructure identity
  # fields are immutable through ordinary updates. Called from
  # MachinesController#update; raises so the attempt is loud rather
  # than silently dropped.
  SHARED_IMMUTABLE_FIELDS = %i[ssh_user ssh_port ssh_auth_method roles
                               ssh_private_key_ciphertext ssh_password_ciphertext
                               gateway_backends gateway_policies].freeze

  def enforce_shared_immutability!(attrs)
    return unless shared? && attrs.present?

    # Greptile #8: compare submitted values with stored values, only
    # reject fields that are actually CHANGED. The edit form always
    # submits ssh_user, ssh_port, ssh_auth_method, and roles even when
    # unchanged — rejecting submitted KEYS would block legitimate edits
    # (e.g. changing only the hostname).
    attempted = attrs.keys.map(&:to_sym) & SHARED_IMMUTABLE_FIELDS
    # A blank credential field means "keep the stored value" (see SEC-43)
    # and is not an attempted change.
    attempted -= SHARED_IMMUTABLE_FIELDS.select do |f|
      f.to_s.end_with?("_ciphertext") && attrs[f].blank?
    end

    # Filter to only fields whose values actually differ from stored.
    changed = attempted.select do |field|
      submitted = attrs[field]
      stored = public_send(field)
      # Normalize for comparison: nil and "" are equivalent for string fields.
      submitted.to_s != stored.to_s
    end

    return if changed.empty?

    raise ArgumentError, "shared infrastructure machine fields are immutable: #{changed.join(', ')}"
  end

  def role_list
    roles.split(",").map(&:strip).reject(&:empty?)
  end

  def role_list=(list)
    self.roles = Array(list).map(&:strip).reject(&:empty?).join(",")
  end

  def has_role?(role)
    role_list.include?(role.to_s)
  end

  def ready?
    status == "ready"
  end

  def latest_deployment_for(component)
    deployments.where(component: component).order(created_at: :desc).first
  end

  def all_components_deployed?
    role_list.all? do |role|
      dep = latest_deployment_for(role)
      dep&.status == "success"
    end
  end

  def latest_health_check_for(component)
    health_checks.where(component: component).order(checked_at: :desc).first
  end

  def health_status
    checks = role_list.map { |role| latest_health_check_for(role) }.compact
    return "unknown" if checks.empty?
    return "down" if checks.any?(&:down?)
    return "degraded" if checks.any?(&:degraded?)
    "healthy"
  end

  def health_summary
    role_list.each_with_object({}) do |role, hash|
      check = latest_health_check_for(role)
      hash[role] = check ? { status: check.status, checked_at: check.checked_at, metrics: check.parsed_metrics } : { status: "unknown", checked_at: nil, metrics: {} }
    end
  end

  private

  # SEC-133: derive the shared_infrastructure flag from the legacy
  # `ssh_user == "unmanaged"` marker for creation-time defaults. Only
  # derive the flag when the caller did not set it explicitly (the
  # attribute is unchanged from the DB default). This keeps the
  # EnsureSharedMachines seeder, fixtures, and API clients — which
  # all predate the column and rely on the marker — working without
  # change, while letting an explicit `shared_infrastructure:
  # true/false` assignment win.
  def default_shared_infrastructure_from_marker
    return if shared_infrastructure_changed?
    self.shared_infrastructure = ssh_user == SHARED_SSH_USER
  end

  def validate_roles
    invalid = role_list - VALID_ROLES
    if invalid.any?
      errors.add(:roles, "contains invalid roles: #{invalid.join(', ')}. Valid roles: #{VALID_ROLES.join(', ')}")
    end
  end
end
