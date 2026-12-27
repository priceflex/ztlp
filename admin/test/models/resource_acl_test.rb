# frozen_string_literal: true

require "test_helper"

class ResourceAclTest < ActiveSupport::TestCase
  setup do
    @zone = Zone.primary
    @gw = @zone.gateways.create!(name: "acl-web", kind: "rust_listen")
    @service = @gw.services.create!(name: "files", enabled: true, backend: "127.0.0.1:8080")
    @group = @zone.groups.create!(name: "eng")
    @user = @zone.users.create!(username: "alice", status: "active")
  end

  test "accepts normalized allow and deny rules" do
    allow = @service.resource_acls.create!(
      path_pattern: "/admin/*", http_methods: [ "get", "post" ],
      principal_type: "group", principal_name: "Eng", effect: "allow"
    )
    deny = @service.resource_acls.create!(
      path_pattern: "/admin/delete", http_methods: [ "DELETE" ],
      principal_type: "user", principal_name: "alice", effect: "deny"
    )

    assert allow.persisted?
    assert_equal [ "GET", "POST" ], allow.reload.http_methods
    assert_equal "group", allow.principal_type
    assert_equal "eng", allow.principal_name
    assert_equal "deny", deny.effect
  end

  test "rejects traversal, newline and quote injection in path patterns" do
    [
      "/files/../admin", "/files/..", "../admin", "/files/%2e%2e/admin",
      "/files\nallow = [\"*\"]", "/files\" ]"
    ].each do |path|
      acl = @service.resource_acls.new(
        path_pattern: path, principal_type: "role", principal_name: "admin"
      )
      refute acl.valid?, path.inspect
      assert acl.errors[:path_pattern].any?, path.inspect
    end
  end

  test "rejects unsafe HTTP methods, principals and effects" do
    bad_methods = @service.resource_acls.new(
      path_pattern: "/a", http_methods: [ "GET\nOPTIONS" ], principal_type: "role", principal_name: "admin"
    )
    refute bad_methods.valid?
    assert bad_methods.errors[:http_methods].any?

    bad_principal = @service.resource_acls.new(
      path_pattern: "/a", principal_type: "admin", principal_name: "root"
    )
    refute bad_principal.valid?
    assert bad_principal.errors[:principal_type].any?

    bad_effect = @service.resource_acls.new(
      path_pattern: "/a", principal_type: "role", principal_name: "admin", effect: "maybe"
    )
    refute bad_effect.valid?
    assert bad_effect.errors[:effect].any?
  end

  test "normalizes role, group and user principals to safe literals" do
    assert_equal "role:admin", @service.resource_acls.create!(
      path_pattern: "/a", principal_type: "role", principal_name: "ADMIN"
    ).principal_literal
    assert_equal "group:#{@group.ns_name}", @service.resource_acls.create!(
      path_pattern: "/b", principal_type: "group", principal_name: @group.name
    ).principal_literal
    assert_equal "user:#{@user.ns_name}", @service.resource_acls.create!(
      path_pattern: "/c", principal_type: "user", principal_name: @user.username
    ).principal_literal
  end

  test "requires a principal name that exists in the service zone" do
    # @user ("alice") already exists in setup
    assert @service.resource_acls.new(
      path_pattern: "/a", principal_type: "user", principal_name: "alice"
    ).valid?

    other = Zone.create!(name: "other.ztlp", ns_addr: "127.0.0.1:23097")
    other.users.create!(username: "bob", status: "active")
    refute @service.resource_acls.new(
      path_pattern: "/b", principal_type: "user", principal_name: "bob"
    ).valid?
  end
end
