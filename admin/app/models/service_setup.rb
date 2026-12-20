# frozen_string_literal: true

# The Add Service form (PLAN-services-wizard-and-helpdesk.md slice 4): one page that creates a
# planned gateway, its service and a starting access rule in one transaction. Nothing is published
# and nothing runs anywhere; the service page then shows the gateway install script (slice 5).
class ServiceSetup
  include ActiveModel::Model
  include ActiveModel::Attributes

  PROTOCOLS = %w[http tcp].freeze
  # No "user" choice: Rust gateways check the DEVICE, so a user rule never matches (use a group).
  ACCESS = %w[none any group device role].freeze

  attribute :fqdn, :string
  attribute :host_note, :string
  attribute :backend, :string
  attribute :protocol, :string, default: "http"
  attribute :inject_headers, :boolean, default: true
  attribute :access, :string, default: "none"
  attribute :access_group_id, :integer
  attribute :access_device_id, :integer
  attribute :access_role, :string
  attribute :description, :string
  attribute :min_assurance, :integer, default: 1
  # Advanced
  attribute :bind_port, :integer, default: 23_097
  attribute :ns_server, :string
  attribute :relay_addr, :string
  attribute :max_sessions, :integer, default: 100
  attribute :punch, :boolean, default: true
  attribute :image_tag, :string
  attribute :subject_map_text, :string
  # F-6: Opt-in new group suggestions
  attribute :create_new_groups, :boolean, default: false
  attr_accessor :new_group_names

  attr_reader :service, :gateway, :zone

  validates :fqdn, presence: true
  validates :backend, presence: true
  validates :protocol, inclusion: { in: PROTOCOLS }
  validates :access, inclusion: { in: ACCESS }
  validate :name_in_a_zone
  validate :access_subject_present
  validate :new_group_names_valid

  def label = @label

  # Runs every validation (own, gateway, service) so one submit shows every problem.
  def save
    @fqdn_resolved = false
    resolve_name
    build_records
    own_ok = valid?
    gw_ok = @gateway.valid?
    svc_ok = @service.valid?
    copy_errors(@gateway, "Gateway")
    copy_errors(@service, "Service", skip: %i[gateway])
    return false unless own_ok && gw_ok && svc_ok && errors.empty?

    Gateway.transaction do
      # F-6: Create opted-in new groups FIRST (before gateway/service) so we can rollback cleanly
      new_groups = (create_new_groups && access == "group") ? create_opted_in_groups : []

      @gateway.save!
      @service.gateway = @gateway
      @service.save!

      # Build rules: existing group + any new groups (or legacy single rule)
      rules = starting_rules(new_groups)
      rules&.each(&:save!)
    end
    true
  rescue ActiveRecord::RecordInvalid => e
    errors.add(:base, e.record.errors.full_messages.to_sentence)
    false
  rescue ActiveRecord::RecordNotUnique
    errors.add(:base, "A service, gateway, or group with that name was just created in this zone; pick a different name")
    false
  end

  private

  def resolve_name
    self.fqdn = fqdn.to_s.strip.downcase
    @zone = Ztlp::ServiceRegistrar.zone_for(fqdn)
    @label = @zone && Ztlp::ServiceRegistrar.label_for(fqdn, @zone)
  end

  def build_records
    headers = protocol == "http" && inject_headers
    zone = @zone || Zone.default
    @gateway = Gateway.new(
      zone: zone, name: @label || "invalid", kind: "rust_listen", status: "planned",
      host_note: host_note.to_s.strip.presence, bind_port: bind_port, max_sessions: max_sessions,
      punch: punch, inject_headers: headers, policy_file: true,
      header_secret_ct: (Gateway.new_header_secret if headers),
      ns_server: ns_server.to_s.strip.presence, relay_addr: relay_addr.to_s.strip.presence,
      image_tag: image_tag.to_s.strip.presence, subject_map_text: subject_map_text
    )
    @service = Service.new(gateway: @gateway, name: @label || "invalid", backend: backend.to_s.strip,
                           protocol: protocol, min_assurance: min_assurance, description: description.to_s.strip.presence)
  end

  # F-6: Create the opted-in new groups (only when create_new_groups && access == "group")
  def create_opted_in_groups
    return [] unless new_group_names.present?

    names = Array(new_group_names).map(&:to_s).map(&:strip).reject(&:blank?).uniq
    names.filter_map do |name|
      Group.create!(zone: @zone, name: name)
    end
  end

  # F-6: Build policy rules: legacy existing group + any new groups (group mode only)
  # Other access modes (any/device/role) unchanged from the original behavior.
  def starting_rules(new_groups = [])
    return legacy_starting_rule if access != "group"

    rules = []
    position = 0

    # Existing group (legacy access_group_id)
    if access_group_id.present?
      rules << @service.policy_rules.build({ subject_type: "group", subject_id: access_group_id, position: position })
      position += 1
    end

    # New groups
    new_groups.each do |grp|
      rules << @service.policy_rules.build({ subject_type: "group", subject_id: grp.id, position: position })
      position += 1
    end

    rules
  end

  # Original single-rule behavior for non-group access modes (unchanged, backwards-compat).
  def legacy_starting_rule
    attrs = case access
    when "any" then { subject_type: "any" }
    when "device" then { subject_type: "device", subject_id: access_device_id }
    when "role" then { subject_type: "role", subject_value: access_role }
    end
    attrs && [ @service.policy_rules.build(attrs.merge(position: 0)) ]
  end

  def name_in_a_zone
    return if fqdn.blank?

    if @zone.nil?
      errors.add(:fqdn, "#{fqdn} is in no zone this panel knows (add the zone first)")
    elsif @label.nil?
      errors.add(:fqdn, "must be one label inside #{@zone.name} (e.g. www.#{@zone.name})")
    elsif @zone.gateways.exists?(name: @label)
      errors.add(:fqdn, "#{fqdn} already exists: open it from the Services list")
    end
  end

  def access_subject_present
    return unless @zone

    if access == "group"
      # CodeRabbit (Major, PR #168): a foreign-zone access_group_id must be rejected
      # on its own, even when opted-in new group names also pass the check below.
      if access_group_id.present? && !@zone.groups.exists?(id: access_group_id)
        errors.add(:access_group_id, "is not a group in this zone")
        return
      end
      return if @zone.groups.exists?(id: access_group_id)
      return if opted_in_new_groups.any?

      errors.add(:access, "pick the group that may reach this service")
    elsif access == "device"
      errors.add(:access, "pick the device that may reach this service") unless @zone.devices.where.not(status: "revoked").exists?(id: access_device_id)
    elsif access == "role"
      errors.add(:access, "pick the role that may reach this service") unless User::ROLES.include?(access_role)
    end
  end

  # F-6: Validate new group names when opted in (format, uniqueness in zone, no dupes among themselves)
  def new_group_names_valid
    return unless create_new_groups && access == "group"
    names = Array(new_group_names).map(&:to_s).map(&:strip).reject(&:blank?)
    return if names.empty?

    seen = []
    names.each do |name|
      unless name.match?(Admin::USERNAME)
        errors.add(:new_group_names, "'#{name}' must be a lowercase DNS label (a-z, 0-9, hyphen)")
        next
      end
      if seen.include?(name)
        errors.add(:new_group_names, "'#{name}' is listed twice")
        next
      end
      seen << name
      if @zone && @zone.groups.exists?(name: name)
        errors.add(:new_group_names, "'#{name}' is already taken in this zone")
      end
    end
  end

  # The opted-in (non-blank) new group names; also used by the form to re-render inputs.
  def opted_in_new_groups
    return [] unless create_new_groups
    Array(new_group_names).map(&:to_s).map(&:strip).reject(&:blank?)
  end

  # F-6: Suggested group names derived from the fqdn label (e.g. billing -> billing-users, billing-admins)
  def self.suggested_group_names(fqdn)
    return [] if fqdn.blank?
    label = fqdn.to_s.strip.downcase.split(".").first
    return [] if label.blank?
    [ "#{label}-users", "#{label}-admins" ]
  end

  def copy_errors(record, prefix, skip: [])
    record.errors.each do |err|
      next if skip.include?(err.attribute)
      next if err.attribute == :name && !errors[:fqdn].empty? # already explained on the full name

      errors.add(:base, "#{prefix} #{err.attribute.to_s.humanize(capitalize: false)} #{err.message}")
    end
  end
end
