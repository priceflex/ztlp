# frozen_string_literal: true

module Ztlp
  # Renders gateway policy for the parsers that actually exist today. Rust uses a
  # line-based policy.toml with only default/services/name/allow; ACL data is kept
  # in comments so it is visible to operators but cannot become an unrecognized
  # policy directive. Elixir keeps its existing single environment representation.
  class PolicyRenderer
    SAFE_LITERAL = /\A[A-Za-z0-9*._@:-]+\z/
    SAFE_SERVICE = /\A[A-Za-z0-9._-]+\z/
    SAFE_PATH = %r{\A/[A-Za-z0-9._~!$&'()*+,;=:@/%-]*\z}
    SAFE_METHOD = /\A[A-Z]+\z/

    def self.render(gateway)
      apps = gateway.services.where(enabled: true).order(:name).includes(:policy_rules, :resource_acls).to_a
      gateway.kind == "elixir" ? render_elixir(gateway, apps) : render_toml(gateway, apps)
    end

    def self.apps_for_group(gateway, group)
      rule_app_ids = PolicyRule.where(subject_type: "group", subject_value: group.ns_name).select(:service_id)
      gateway.services.where(id: rule_app_ids).order(:name).to_a
    end

    class << self
      private

      def literals(app)
        all = app.policy_rules.sort_by { |rule| [ rule.position.to_i, rule.id ] }.map(&:render).compact
        all.partition { |literal| literal.match?(SAFE_LITERAL) }
      end

      def forward_flag(app)
        return nil unless app.backend.to_s.match?(Service::BACKEND_FORMAT)

        "--forward #{app.name}:#{app.backend.to_s.sub(%r{\Ahttps?://}, "")}"
      end

      def label(gateway)
        gateway.name.to_s.match?(SAFE_SERVICE) ? gateway.name : "(unsafe name)"
      end

      def render_toml(gateway, apps)
        lines = [
          "# policy.toml for gateway #{label(gateway)} (ztlp listen --policy)",
          "# Rule changes need a gateway restart; group membership changes are live.",
          "default = \"deny\""
        ]
        apps.each do |app|
          lines << ""
          unless app.name.match?(SAFE_SERVICE)
            lines << "# OMITTED service with an unsafe name"
            next
          end
          safe, omitted = literals(app)
          lines << "# #{app.ztlp_name}" << "[[services]]" << "name = \"#{app.name}\""
          lines << "allow = [#{safe.map { |literal| "\"#{literal}\"" }.join(", ")}]"
          flag = forward_flag(app)
          lines << "# #{flag}" if flag
          omitted.each { lines << "# OMITTED unsafe rule literal (fix the rule)" }
          lines.concat(resource_acl_comments(app))
        end
        "#{lines.join("\n")}\n"
      end

      def resource_acl_comments(app)
        app.resource_acls.sort_by { |acl| [ acl.position.to_i, acl.id ] }.flat_map do |acl|
          render_resource_acl(app, acl)
        end
      end

      def render_resource_acl(app, acl)
        return [ "# OMITTED unsafe resource ACL (fix the rule)" ] unless safe_resource_acl?(app, acl)

        [
          "# resource ACL service=\"#{app.name}\"",
          "#   path=\"#{acl.path_pattern}\" methods=[#{acl.http_methods.map { |m| "\"#{m}\"" }.join(", ")}]",
          "#   principal=#{acl.principal_literal} effect=#{acl.effect}"
        ]
      end

      def safe_resource_acl?(app, acl)
        app.name.match?(SAFE_SERVICE) &&
          acl.path_pattern.to_s.match?(SAFE_PATH) &&
          acl.principal_literal.match?(SAFE_LITERAL) &&
          acl.effect.in?(%w[allow deny]) &&
          acl.http_methods.all? { |method| method.match?(SAFE_METHOD) }
      end

      def render_elixir(gateway, apps)
        entries = []
        notes = []
        apps.each do |app|
          next notes << "# OMITTED service with an unsafe name" unless app.name.match?(SAFE_SERVICE)

          safe, omitted = literals(app)
          safe.each { |literal| entries << "#{literal}:#{app.name}" }
          omitted.each { notes << "# OMITTED unsafe rule literal (fix the rule) on #{app.name}" }
          notes << "# #{app.name}: no rules (denied)" if safe.empty?
          resource_acl_comments(app).each { |line| notes << line }
        end
        [
          "# Elixir gateway #{label(gateway)}: set in its environment, then restart it.",
          *notes,
          "ZTLP_GATEWAY_POLICIES=#{entries.join(",")}"
        ].join("\n") + "\n"
      end
    end
  end
end
