# frozen_string_literal: true

# A narrow per-service ACL attached to a rendered service policy. This model
# deliberately keeps the principal as a normalized name; PolicyRenderer turns it
# into the existing group:/user:/role: gateway literal.
class ResourceAcl < ApplicationRecord
  PRINCIPAL_TYPES = %w[group user role].freeze
  EFFECTS = %w[allow deny].freeze
  HTTP_METHODS = %w[GET POST PUT PATCH DELETE OPTIONS HEAD].freeze
  PATH_PATTERN = %r{\A/[A-Za-z0-9._~!$&'()*+,;=:@/%-]*\z}
  PRINCIPAL_NAME = /\A[a-z0-9][a-z0-9._@-]{0,254}\z/

  belongs_to :service

  before_validation :normalize_attributes
  validates :path_pattern, presence: true, length: { maximum: 2048 },
                           format: { with: PATH_PATTERN, message: "must be an absolute safe path" }
  validate :path_has_no_traversal
  validates :principal_type, inclusion: { in: PRINCIPAL_TYPES }
  validates :principal_name, presence: true, length: { maximum: 255 },
                             format: { with: PRINCIPAL_NAME, message: "must be a safe principal name" }
  validates :effect, inclusion: { in: EFFECTS }
  validates :position, numericality: { only_integer: true, greater_than_or_equal_to: 0 }
  validate :http_methods_are_safe
  validate :principal_exists_in_service_zone
  validate :principal_is_unique_for_rule

  def http_methods
    raw = read_attribute(:http_methods)
    return [] if raw.blank?

    parsed = raw.is_a?(String) ? JSON.parse(raw) : raw
    Array(parsed).map { |method| method.to_s.strip.upcase }.reject(&:empty?)
  rescue JSON::ParserError
    []
  end

  def http_methods=(values)
    super(Array(values).map { |method| method.to_s.strip.upcase }.reject(&:empty?).presence&.to_json)
  end

  def principal_literal
    case principal_type
    when "group" then "group:#{group&.ns_name || principal_name}"
    when "user" then "user:#{user&.ns_name || principal_name}"
    else "role:#{principal_name}"
    end
  end

  private

  def normalize_attributes
    self.path_pattern = path_pattern.to_s.strip
    self.principal_type = principal_type.to_s.strip.downcase
    self.principal_name = principal_name.to_s.strip.downcase
    self.effect = effect.to_s.strip.downcase
  end

  def path_has_no_traversal
    return if path_pattern.blank?
    return unless path_pattern.split("/").include?("..") || path_pattern.match?(%r{%2e%2e}i)

    errors.add(:path_pattern, "must not contain path traversal")
  end

  def http_methods_are_safe
    invalid = http_methods - HTTP_METHODS
    errors.add(:http_methods, "contains unsupported methods") if invalid.any?
  end

  def principal_exists_in_service_zone
    zone = service&.gateway&.zone
    return if zone.nil?

    case principal_type
    when "group"
      errors.add(:principal_name, "must be a group in this zone") unless zone.groups.exists?(name: principal_name)
    when "user"
      errors.add(:principal_name, "must be a user in this zone") unless zone.users.exists?(username: principal_name)
    when "role"
      errors.add(:principal_name, "must be a panel role") unless User::ROLES.include?(principal_name)
    end
  end

  def principal_is_unique_for_rule
    scope = ResourceAcl.where(service_id: service_id, path_pattern: path_pattern,
                              principal_type: principal_type, principal_name: principal_name,
                              effect: effect)
    scope = scope.where.not(id: id) if persisted?
    errors.add(:base, "is already configured") if scope.exists?
  end

  def group
    @group ||= service&.gateway&.zone&.groups&.find_by(name: principal_name)
  end

  def user
    @user ||= service&.gateway&.zone&.users&.find_by(username: principal_name)
  end
end
