# frozen_string_literal: true

require "net/http"
require "uri"
require "json"

# jwt is only needed by GoogleWorkspaceProvider; require lazily so the service
# loads even when the gem is not yet installed (e.g. test environments using
# FakeProvider doubles).
begin
  require "jwt"
rescue LoadError
  # jwt will be required on first use by GoogleWorkspaceProvider#access_token
end

module Ztlp
  # Provider-pluggable directory synchronization for one zone. Providers return
  # normalized user/group hashes; this service owns idempotent upserts, group
  # membership reconciliation, deprovisioning, audit and the safety cap.
  class IdpSync
    MAX_DEPROVISION_RATIO = 0.5
    MAX_PAGINATION_PAGES = 200

    class Error < StandardError; end
    class UnsafeDeprovision < Error; end
    class ProviderError < Error; end

    attr_reader :zone, :provider

    # Greptile #10: the job carries a provider IDENTIFIER, not a live object.
    # Build the provider here from Rails credentials so nothing sensitive is
    # ever placed in the job payload.
    def self.build_provider(provider_id)
      config = Rails.application.credentials.dig(:idp, provider_id.to_s)
      raise ProviderError, "no IdP credentials configured for #{provider_id}" if config.blank?

      case provider_id.to_s
      when "entra_id"
        EntraIdProvider.new(tenant_id: config[:tenant_id], client_id: config[:client_id],
                            client_secret: config[:client_secret])
      when "google_workspace"
        GoogleWorkspaceProvider.new(subject: config[:subject], scope: config[:scope],
                                    private_key: config[:private_key])
      else
        raise ProviderError, "unknown IdP provider #{provider_id}"
      end
    end

    def initialize(zone:, provider:, now: Time.current)
      @zone = zone
      @provider = provider
      @now = now
    end

    def sync(admin: nil, dry_run: false, force: false)
      directory = fetch_directory
      users = normalize_users(directory[:users])
      groups = normalize_groups(directory[:groups])
      validate_directory!(users, groups)

      changes = plan_changes(users, groups)
      assert_deprovision_safety!(changes, force: force)

      if dry_run
        audit(admin, "dry_run", changes)
        return summary(changes)
      end

      republish = false
      ActiveRecord::Base.transaction do
        apply_group_changes(changes)
        apply_user_changes(changes)
        apply_deprovisioning(changes)
        republish = true
      end
      audit(admin, "completed", changes)
      # Greptile #11/#12: publish after ALL access-bearing changes (users, groups,
      # memberships, deprovisioning), not only when accounts were disabled. Disabled
      # users get an explicit restrictive publish too (Republisher skips them).
      publish_sync_result(changes) if republish
      summary(changes)
    end

    private

    def fetch_directory
      result = provider.fetch_directory
      raise ProviderError, "provider returned no directory" unless result.is_a?(Hash)

      { users: Array(result[:users]), groups: Array(result[:groups]) }
    rescue ProviderError
      raise
    rescue StandardError => e
      raise ProviderError, "provider fetch failed: #{e.class}"
    end

    def normalize_users(rows)
      rows.filter_map do |row|
        next unless row.is_a?(Hash)

        email = row[:email].to_s.strip.downcase
        external_id = row[:external_id].to_s.strip
        next if email.empty? && external_id.empty?

        username = username_for(row[:username].presence || row[:userPrincipalName].presence || email)
        {
          external_id: external_id.presence || email,
          username: username,
          email: email.presence,
          display_name: row[:display_name].to_s.strip.presence,
          first_name: row[:first_name].to_s.strip.presence,
          last_name: row[:last_name].to_s.strip.presence,
          active: ActiveModel::Type::Boolean.new.cast(row.fetch(:active, true)),
          group_names: normalized_group_names(row)
        }
      end
    end

    def normalize_groups(rows)
      rows.filter_map do |row|
        next unless row.is_a?(Hash)

        external_id = row[:external_id].to_s.strip
        name = username_for(row[:name].presence || external_id)
        next if name.empty?

        { external_id: external_id.presence || name, name: name }
      end.uniq { |group| group[:name] }
    end

    # Greptile #13: produce names the strict DNS-label validations on User/Group
    # accept: dots and underscores are not valid DNS label characters, so they
    # become hyphens and the result is trimmed to a single label.
    def username_for(value)
      value.to_s.split("@").first.to_s.downcase
           .gsub(/[^a-z0-9]+/, "-")
           .gsub(/-{2,}/, "-").gsub(/\A-+|-+\z/, "")
           .slice(0, 63).to_s
    end

    def normalized_group_names(row)
      values = Array(row[:group_ids].presence || row[:groups].presence)
      values.filter_map do |value|
        name = username_for(value)
        name.presence
      end.uniq
    end

    def validate_directory!(users, groups)
      duplicate_users = users.map { |user| user[:username] }.reject(&:empty?).tally.select { |_, count| count > 1 }.keys
      duplicate_groups = groups.map { |group| group[:name] }.tally.select { |_, count| count > 1 }.keys
      raise ProviderError, "directory contains duplicate usernames" if duplicate_users.any?
      raise ProviderError, "directory contains duplicate groups" if duplicate_groups.any?
    end

    def plan_changes(users, groups)
      existing_users = zone.users.index_by(&:username)
      # Greptile #3: index by provider + external ID so a renamed account (same
      # external ID, new email/username) updates its existing row instead of
      # creating a duplicate while the original stays active.
      existing_by_external = zone.users.each_with_object({}) do |user, memo|
        external_id = idp_external_id(user)
        next if external_id.blank? || !managed_by_this_provider?(user)

        memo[external_id] = user
      end
      existing_groups = zone.groups.index_by(&:name)
      active_ids = users.select { |user| user[:active] }.map { |user| user[:external_id] }
      disabled_ids = users.reject { |user| user[:active] }.map { |user| user[:external_id] }
      known_external_ids = zone.users.filter_map { |user| idp_external_id(user) }
      # Users in the panel with an IdP external_id that is NOT in the current response
      # have been removed from the IdP and should be disabled.
      # Users explicitly marked inactive in the response should also be disabled.
      # Greptile #4: incoming inactive accounts (including new ones without prior
      # metadata) join the disable plan so first syncs deprovision correctly.
      all_inactive_ids = disabled_ids + (known_external_ids - active_ids - disabled_ids)

      {
        users: users.map do |user|
          existing = existing_by_external[user[:external_id]] || existing_users[user[:username]]
          { user: user, existing: existing, action: user_action(existing, user) }
        end,
        groups: groups.map do |group|
          existing = existing_groups[group[:name]]
          { group: group, existing: existing, action: existing ? :updated : :created }
        end,
        disabled: zone.users.where(status: %w[invited active])
                      .select { |u| idp_external_id(u).in?(all_inactive_ids) },
        managed: known_external_ids.any? || users.any?
      }
    end

    def user_action(existing, user)
      return :created unless existing
      return :unchanged if existing.revoked?
      return :reactivated if existing.disabled? && user[:active]

      existing.active? ? :updated : :unchanged
    end

    def idp_external_id(user)
      return nil if user.attrs_json.blank?

      parsed = JSON.parse(user.attrs_json)
      parsed.is_a?(Hash) ? parsed.dig("idp", "external_id") : nil
    rescue JSON::ParserError
      nil
    end

    def idp_provider_name(user)
      return nil if user.attrs_json.blank?

      parsed = JSON.parse(user.attrs_json)
      parsed.is_a?(Hash) ? parsed.dig("idp", "provider") : nil
    rescue JSON::ParserError
      nil
    end

    # Greptile #3: only treat a stored external ID as authoritative for THIS
    # provider; IDs from a different IdP must not match incoming rows.
    def managed_by_this_provider?(user)
      idp_provider_name(user) == provider.class.name.demodulize.underscore
    end

    def assert_deprovision_safety!(changes, force:)
      return if force || !changes[:managed]

      active_count = zone.users.where(status: %w[invited active]).count
      disabled_count = changes[:disabled].size
      return if active_count.zero? || disabled_count <= (active_count * MAX_DEPROVISION_RATIO).floor

      audit(nil, "refused", changes, reason: "mass_deprovision_guard", active_count: active_count)
      raise UnsafeDeprovision, "refusing to disable #{disabled_count} of #{active_count} active users"
    end

    def apply_group_changes(changes)
      @groups_by_name = {}
      # Greptile #6: memberships carry group object IDs; resolve them through
      # each group's external ID instead of treating IDs as display names.
      @groups_by_external_id = {}
      changes[:groups].each do |change|
        group = change[:existing] || zone.groups.new(name: change[:group][:name])
        group.description = "Synchronized from IdP" unless group.persisted?
        group.save!
        @groups_by_name[group.name] = group
        @groups_by_external_id[change[:group][:external_id]] = group
      end
    end

    def apply_user_changes(changes)
      @users_by_username = {}
      changes[:users].each do |change|
        user = change[:existing] || zone.users.new(username: change[:user][:username])
        user.assign_attributes(user_attributes(change[:user], user))
        # Greptile #5: a disabled user returning as active must actually become
        # active (only the NS-revoked guard blocks it), not just invited users.
        if change[:user][:active] && user.status != "active" && !user.ns_revoked?
          user.status = "active"
        end
        user.save!
        @users_by_username[user.username] = user
      end

      # Only reconcile memberships when the directory actually returned groups.
      # An empty groups list means "no group data in this response", not "remove all".
      return if changes[:groups].empty?

      changes[:users].select { |change| change[:user][:active] }.each do |change|
        user = @users_by_username[change[:user][:username]]
        desired = desired_groups_for(change[:user])
        # Greptile #1: reconcile memberships even when the desired list is empty
        # so access removed at the provider is dropped locally.
        user.group_memberships.where.not(group_id: desired.map(&:id)).destroy_all
        desired.each { |group| GroupMembership.find_or_create_by!(group: group, user: user) }
      end
    end

    # Greptile #6: resolve a directory membership value through the group's
    # external ID first, then fall back to the normalized name.
    def desired_groups_for(user)
      user[:group_names].filter_map do |value|
        @groups_by_external_id[value] || @groups_by_name[value]
      end
    end

    def apply_deprovisioning(changes)
      changes[:disabled].each do |user|
        user.group_memberships.destroy_all
        user.update!(status: "disabled")
      end
    end

    def user_attributes(user, existing)
      attrs = {
        email: user[:email], display_name: user[:display_name], first_name: user[:first_name],
        last_name: user[:last_name], kind: "person"
      }.compact_blank
      attrs[:attrs_json] = idp_metadata(existing, user)
      attrs
    end

    def idp_metadata(existing, user)
      metadata = existing&.attrs_json.present? ? JSON.parse(existing.attrs_json) : {}
      metadata = {} unless metadata.is_a?(Hash)
      metadata["idp"] = {
        "provider" => provider.class.name.demodulize.underscore,
        "external_id" => user[:external_id],
        "synced_at" => @now.iso8601
      }
      metadata.to_json
    rescue JSON::ParserError
      { "idp" => { "provider" => provider.class.name.demodulize.underscore,
                   "external_id" => user[:external_id], "synced_at" => @now.iso8601 } }.to_json
    end

    # Greptile #11/#12: one publish pass after the transaction covering every
    # access-bearing change. Disabled users are published explicitly because
    # Republisher only rewrites ACTIVE users and would leave their stale role
    # records live on the name server.
    def publish_sync_result(changes)
      changed_group_ids = changes[:groups].map { |change| change[:existing]&.id }.compact
      republished_users = []
      changes[:users].each do |change|
        user = @users_by_username[change[:user][:username]]
        next unless user

        publish_or_warn { Ztlp::Publisher.publish_user!(user) }
        republished_users << user
      end
      changes[:disabled].each do |user|
        publish_or_warn { Ztlp::Publisher.publish_user!(user.reload) }
      end
      # Publish groups that were created/updated in this sync, plus any group
      # whose membership changed (users were added/removed).
      affected_group_ids = changed_group_ids + GroupMembership.where(user: republished_users).distinct.pluck(:group_id)
      affected_group_ids.uniq.each do |gid|
        group = Group.find_by(id: gid)
        publish_or_warn { Ztlp::Publisher.publish_group!(group) } if group
      end
      RepublishNsJob.perform_later(zone_id: zone.id)
    end

    def publish_or_warn
      yield
    rescue Ztlp::NsClient::NsError => e
      Rails.logger.warn("idp sync: NS publish failed (0x#{format('%02X', e.code)}); recurring republish will retry")
    end

    def summary(changes)
      {
        zone_id: zone.id,
        users: changes[:users].map { |change| { username: change[:user][:username], action: change[:action] } },
        groups: changes[:groups].map { |change| { name: change[:group][:name], action: change[:action] } },
        disabled: changes[:disabled].map { |user| { id: user.id, username: user.username } }
      }
    end

    def audit(admin, result, changes, reason: nil, active_count: nil)
      details = {
        result: result,
        zone_id: zone.id,
        users: changes[:users].size,
        groups: changes[:groups].size,
        disabled: changes[:disabled].size
      }
      details[:reason] = reason if reason
      details[:active_count] = active_count if active_count
      AuditLog.record!("idp.sync", admin: admin, target: zone,
                       status: result == "refused" ? "refused" : "ok", details: details)
    end
  end

  # Microsoft Entra ID Graph directory adapter. Network and credential details
  # stay here so IdpSync can be tested with any normalized provider double.
  class EntraIdProvider
    BASE_URL = "https://graph.microsoft.com/v1.0"
    PAGE_SIZE = 999

    def initialize(tenant_id:, client_id:, client_secret:, scope: nil)
      @tenant_id = tenant_id
      @client_id = client_id
      @client_secret = client_secret
      @scope = scope
    end

    def fetch_directory
      token = access_token
      # Greptile #2: follow pagination for users, groups and group members so
      # later pages are not silently treated as removed from the directory.
      users = get_all_json("/users?$top=#{PAGE_SIZE}" \
                           "&$select=id,displayName,givenName,surname,userPrincipalName,mail,accountEnabled", token)
      groups = get_all_json("/groups?$top=#{PAGE_SIZE}&$select=id,displayName", token)
      memberships = group_memberships(groups, token)
      {
        users: users.map { |user| entra_user(user, memberships) },
        groups: groups.map { |group| { external_id: group["id"], name: group["displayName"] } }
      }
    end

    private

    attr_reader :tenant_id, :client_id, :client_secret, :scope

    def access_token
      uri = URI("https://login.microsoftonline.com/#{tenant_id}/oauth2/v2.0/token")
      response = Net::HTTP.post_form(uri, {
        "client_id" => client_id,
        "client_secret" => client_secret,
        "scope" => scope || "https://graph.microsoft.com/.default",
        "grant_type" => "client_credentials"
      })
      json_response(response, "Entra token request failed").fetch("access_token")
    end

    def get_json(path, token)
      uri = URI("#{BASE_URL}#{path}")
      json_response(request(Net::HTTP::Get.new(uri), uri, token), "Entra request failed").fetch("value", [])
    end

    # Greptile #2: walk @odata.nextLink until exhausted (capped for safety).
    def get_all_json(path, token)
      rows = []
      url = "#{BASE_URL}#{path}"
      IdpSync::MAX_PAGINATION_PAGES.times do
        uri = URI(url)
        body = json_response(request(Net::HTTP::Get.new(uri), uri, token), "Entra request failed")
        rows.concat(Array(body["value"]))
        next_link = body["@odata.nextLink"]
        break if next_link.blank?

        url = next_link
      end
      rows
    end

    def group_memberships(groups, token)
      groups.flat_map do |group|
        rows = get_all_json("/groups/#{group.fetch("id")}/members?$top=#{PAGE_SIZE}&$select=id", token)
        rows.map { |member| member.merge("group_id" => group["id"]) }
      end
    end

    def request(req, uri, token)
      req["Authorization"] = "Bearer #{token}"
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true
      http.start { |connection| connection.request(req) }
    end

    def json_response(response, message)
      raise IdpSync::ProviderError, message unless response.is_a?(Net::HTTPSuccess)

      JSON.parse(response.body)
    end

    def entra_user(user, memberships)
      {
        external_id: user["id"],
        email: user["userPrincipalName"].presence || user["mail"],
        display_name: user["displayName"],
        first_name: user["givenName"],
        last_name: user["surname"],
        active: user.fetch("accountEnabled", true),
        # Greptile #7: only this user's own memberships, never the whole
        # directory's membership rows.
        group_ids: memberships.select { |member| member["@odata.type"] == "#microsoft.graph.user" }
                              .select { |member| member["id"] == user["id"] }
                              .map { |member| member["group_id"] }
      }
    end
  end

  # Google Workspace Directory API adapter.
  class GoogleWorkspaceProvider
    BASE_URL = "https://admin.googleapis.com/admin/directory/v1"

    def initialize(subject:, scope:, private_key:)
      @subject = subject
      @scope = scope
      @private_key = private_key
    end

    def fetch_directory
      token = access_token
      users = list_json("#{BASE_URL}/users", token, "users").map { |user| google_user(user) }
      groups = list_json("#{BASE_URL}/groups", token, "groups")
      # Greptile #8: Google user rows do not carry group memberships, so fetch
      # each group's members and attach the matching group IDs to the user.
      attach_group_memberships(users, groups, token)
      {
        users: users,
        groups: groups.map { |group| { external_id: group["id"], name: group["name"] } }
      }
    end

    private

    attr_reader :subject, :scope, :private_key

    def access_token
      now = Time.now.to_i
      assertion = JWT.encode({ iss: subject, scope: scope, aud: "https://oauth2.googleapis.com/token",
                               exp: now + 3600, iat: now }, private_key, "RS256")
      response = Net::HTTP.post_form(URI("https://oauth2.googleapis.com/token"),
                                     { "grant_type" => "urn:ietf:params:oauth:grant-type:jwt-bearer",
                                       "assertion" => assertion })
      json_response(response, "Google token request failed").fetch("access_token")
    end

    def list_json(url, token, key)
      rows = []
      loop do
        uri = URI(url)
        response = Net::HTTP.start(uri.host, uri.port, use_ssl: true) do |http|
          http.get(uri.request_uri, "Authorization" => "Bearer #{token}")
        end
        body = json_response(response, "Google request failed")
        rows.concat(Array(body[key]))
        break if body["nextPageToken"].blank?

        separator = url.include?("?") ? "&" : "?"
        url = "#{url}#{separator}pageToken=#{URI.encode_www_form_component(body["nextPageToken"])}"
      end
      rows
    end

    def json_response(response, message)
      raise IdpSync::ProviderError, message unless response.is_a?(Net::HTTPSuccess)

      JSON.parse(response.body)
    end

    # Greptile #8: Google user rows do not carry group memberships, so fetch
    # each group's members and attach the matching group IDs to the user.
    def google_user(user, token)
      name = user["name"].is_a?(Hash) ? user["name"] : {}
      {
        external_id: user["id"],
        email: user["primaryEmail"],
        display_name: name["fullName"],
        first_name: name["givenName"],
        last_name: name["familyName"],
        active: user.fetch("suspended", false) == false,
        groups: []
      }
    end

    def attach_group_memberships(users, groups, token)
      by_email = users.index_by { |user| user[:email].to_s.downcase }
      groups.each do |group|
        members = list_json("#{BASE_URL}/groups/#{group["id"]}/members", token, "members")
        members.each do |member|
          email = member["email"].to_s.downcase
          user = by_email[email]
          next unless user

          user[:groups] |= [ group["id"] ]
        end
      end
    end
  end
end
