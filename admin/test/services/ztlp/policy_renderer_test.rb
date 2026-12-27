# frozen_string_literal: true

# Slice 9a (reviewed 2026-10-23): Ztlp::PolicyRenderer must emit what the REAL gateways parse.
#
# rust_listen = `ztlp listen --policy policy.toml`, parsed by proto/src/policy.rs `from_toml`: a
#   LINE-BASED parser that reads only `default = "…"`, `[[services]]`, `name = "<service>"` and a
#   single-line `allow = [ … ]`; every other line is ignored. elixir renders one
#   ZTLP_GATEWAY_POLICIES line. The Rust policy parser has no per-resource ACL schema, so ACLs are
#   rendered as safe comments and never allowed to alter the existing service policy output.
require "test_helper"

class PolicyRendererTest < ActiveSupport::TestCase
  module RustPolicyPort
    def self.extract_string_value(line)
      eq = line.index("=") or return nil
      val = line[(eq + 1)..].strip
      val.start_with?('"') && val.end_with?('"') && val.length >= 2 ? val[1...-1] : nil
    end

    def self.extract_string_array(line)
      eq = line.index("=") or return nil
      val = line[(eq + 1)..].strip
      return nil unless val.start_with?("[") && val.end_with?("]")

      val[1...-1].split(",").map { |s| s.strip.delete_prefix('"').delete_suffix('"') }.reject(&:empty?)
    end

    def self.parse(content)
      rules = {}
      default_allow = false
      current = nil
      allow = []
      content.each_line do |raw|
        line = raw.strip
        next if line.empty? || line.start_with?("#")

        if line.start_with?("default")
          v = extract_string_value(line)
          default_allow = (v == "allow") if v
        elsif line == "[[services]]"
          rules[current] = allow if current
          current = nil
          allow = []
        elsif line.start_with?("name")
          v = extract_string_value(line)
          current = v if v
        elsif line.start_with?("allow")
          a = extract_string_array(line)
          allow = a if a
        end
      end
      rules[current] = allow if current
      [ default_allow, rules ]
    end
  end

  def elixir_parse(env_line)
    value = env_line.delete_prefix("ZTLP_GATEWAY_POLICIES=")
    value.split(",").reject(&:empty?).filter_map do |entry|
      parts = entry.start_with?("role:", "group:") ? entry.split(":", 3) : entry.split(":", 2)
      if entry.start_with?("role:", "group:")
        parts.size == 3 ? [ parts[2], "#{parts[0]}:#{parts[1]}" ] : nil
      else
        parts.size == 2 ? [ parts[1], parts[0] ] : nil
      end
    end.group_by(&:first).transform_values { |values| values.map(&:last) }
  end

  setup do
    @zone = Zone.primary
    @gw = @zone.gateways.create!(name: "web", kind: "rust_listen")
    @app1 = @gw.services.create!(name: "comms", enabled: true, min_assurance: 3,
                                     backend: "10.0.0.5:8080", protocol: "http")
    @app2 = @gw.services.create!(name: "vault", enabled: false)
    @alice = @zone.users.create!(username: "alice", display_name: "Alice Anderson", role: "tech", status: "active")
    @eng = @zone.groups.create!(name: "eng")
    @dev = @zone.devices.create!(name: "alice-mac")
  end

  test "a gateway with no services still renders an explicit default deny" do
    empty = @zone.gateways.create!(name: "quiet", kind: "rust_listen")
    default_allow, rules = RustPolicyPort.parse(Ztlp::PolicyRenderer.render(empty))
    refute default_allow
    assert_equal({}, rules)
  end

  test "rust_listen renders one service per enabled app using the forward name" do
    @app1.policy_rules.create!(subject_type: "group", subject_id: @eng.id, position: 0)
    @app1.policy_rules.create!(subject_type: "role", subject_value: "tech", position: 1)
    @app1.policy_rules.create!(subject_type: "user", subject_id: @alice.id, position: 2)
    @app1.policy_rules.create!(subject_type: "device", subject_id: @dev.id, position: 3)
    out = Ztlp::PolicyRenderer.render(@gw)
    default_allow, rules = RustPolicyPort.parse(out)
    refute default_allow
    assert_equal({ "comms" => [ "group:eng.groups.test.ztlp", "role:tech", "alice.users.test.ztlp",
                                "alice-mac.test.ztlp" ] }, rules)
    assert_includes out, "# --forward comms:10.0.0.5:8080"
  end

  test "rust_listen keeps an enabled app with no rules as an explicit empty allow" do
    _default_allow, rules = RustPolicyPort.parse(Ztlp::PolicyRenderer.render(@gw))
    assert_equal({ "comms" => [] }, rules)
  end

  test "rust_listen renders any as the universal pattern" do
    @app1.policy_rules.create!(subject_type: "any")
    _default_allow, rules = RustPolicyPort.parse(Ztlp::PolicyRenderer.render(@gw))
    assert_equal [ "*" ], rules["comms"]
  end

  test "unsafe policy literals are omitted fail-closed" do
    @app1.policy_rules.create!(subject_type: "role", subject_value: "tech", position: 0)
         .update_column(:subject_value, "tech\", \"*")
    @app1.policy_rules.create!(subject_type: "role", subject_value: "admin", position: 1)
    out = Ztlp::PolicyRenderer.render(@gw)
    _default_allow, rules = RustPolicyPort.parse(out)
    assert_equal [ "role:admin" ], rules["comms"]
    assert_includes out, "# OMITTED unsafe rule literal"
  end

  test "a deleted group still renders its pinned subject value" do
    ghost = @zone.groups.create!(name: "ghost")
    @app1.policy_rules.create!(subject_type: "group", subject_id: ghost.id)
    ghost.destroy!
    _default_allow, rules = RustPolicyPort.parse(Ztlp::PolicyRenderer.render(@gw))
    assert_equal [ "group:ghost.groups.test.ztlp" ], rules["comms"]
  end

  test "elixir renders the gateway policy line the parser reads back exactly" do
    @gw.update!(kind: "elixir")
    @app1.policy_rules.create!(subject_type: "user", subject_id: @alice.id, position: 0)
    @app1.policy_rules.create!(subject_type: "group", subject_id: @eng.id, position: 1)
    @app1.policy_rules.create!(subject_type: "role", subject_value: "admin", position: 2)
    out = Ztlp::PolicyRenderer.render(@gw)
    line = out.lines.map(&:strip).find { |l| l.start_with?("ZTLP_GATEWAY_POLICIES=") }
    assert line
    assert_equal({ "comms" => [ "alice.users.test.ztlp", "group:eng.groups.test.ztlp", "role:admin" ] },
                 elixir_parse(line))
    refute_includes out, "vault"
  end

  test "a backend newline cannot inject an allow line" do
    @app1.update_column(:backend, "10.0.0.5:80\nallow = [\"*\"]")
    @app1.policy_rules.create!(subject_type: "role", subject_value: "admin")
    out = Ztlp::PolicyRenderer.render(@gw)
    _default_allow, rules = RustPolicyPort.parse(out)
    assert_equal [ "role:admin" ], rules["comms"]
    refute_match(/^allow = \["\*"\]/, out)
  end

  test "resource ACLs render as safe comments without changing the gateway service policy" do
    @app1.resource_acls.create!(path_pattern: "/admin/*", http_methods: [ "GET", "POST" ],
                                principal_type: "group", principal_name: "eng", effect: "allow", position: 0)
    @app1.resource_acls.create!(path_pattern: "/admin/*", http_methods: [ "DELETE" ],
                                principal_type: "user", principal_name: "alice", effect: "deny", position: 1)
    @app1.policy_rules.create!(subject_type: "any", position: 0)

    out = Ztlp::PolicyRenderer.render(@gw)
    assert_includes out, "# resource ACL service=\"comms\""
    assert_includes out, "#   path=\"/admin/*\" methods=[\"GET\", \"POST\"]"
    assert_includes out, "#   principal=group:eng.groups.test.ztlp effect=allow"
    assert_includes out, "#   principal=user:alice.users.test.ztlp effect=deny"
    assert_outside_policy_lines(out, [ "*" ])
  end

  test "resource ACLs remain comments when the normal policy is empty" do
    @app1.resource_acls.create!(path_pattern: "/admin/*", principal_type: "role",
                                principal_name: "admin", effect: "allow")
    out = Ztlp::PolicyRenderer.render(@gw)
    default_allow, rules = RustPolicyPort.parse(out)
    refute default_allow
    assert_equal({ "comms" => [] }, rules)
  end

  test "unsafe ACL fields are omitted and never inject policy lines" do
    good = @app1.resource_acls.create!(path_pattern: "/admin/*", http_methods: [ "GET" ],
                                       principal_type: "group", principal_name: "eng", effect: "allow")
    bad = @app1.resource_acls.create!(path_pattern: "/x", http_methods: [ "GET" ],
                                      principal_type: "user", principal_name: "alice", effect: "allow")
    good.update_columns(path_pattern: "/admin/*\nallow = [\"*\"]")
    bad.update_columns(principal_name: "alice\n[[services]]\nname = \"evil\"")

    out = Ztlp::PolicyRenderer.render(@gw)
    assert_includes out, "# OMITTED unsafe resource ACL"
    refute_match(/^name = "evil"$/, out)
    refute_match(/^allow = \["\*"\]$/, out)
    assert_outside_policy_lines(out, [])
  end

  private

  def assert_outside_policy_lines(content, expected)
    _default_allow, rules = RustPolicyPort.parse(content)
    assert_equal({ "comms" => expected }, rules)
  end
end
