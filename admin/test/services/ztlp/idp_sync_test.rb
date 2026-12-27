# frozen_string_literal: true

require "test_helper"
require "active_job/test_helper"

class IdpSyncTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper
  class FakeProvider
    attr_reader :calls

    def initialize(users:, groups:, error: nil)
      @users = users
      @groups = groups
      @error = error
      @calls = 0
    end

    def fetch_directory
      @calls += 1
      raise @error if @error
      { users: @users, groups: @groups }
    end
  end

  setup do
    @zone = Zone.create!(name: "idp.ztlp", ns_addr: "127.0.0.1:23096")
    @admin, _seed = make_admin(username: "sync-admin")
  end

  test "normalizes Entra and Google payloads and upserts memberships" do
    provider = FakeProvider.new(
      users: [
        { external_id: "entra-1", email: "ALICE@EXAMPLE.ZTLP", display_name: "Alice",
          first_name: "Alice", last_name: "A", active: true, group_ids: [ "engineering" ] },
        { external_id: "google-1", email: "bob@example.ztlp", display_name: "Bob",
          active: true, groups: [ "sales" ] }
      ],
      groups: [ { external_id: "eng", name: "Engineering" },
                { external_id: "sales", name: "Sales" } ]
    )

    result = Ztlp::IdpSync.new(zone: @zone, provider: provider).sync(admin: @admin)

    assert_equal %i[created created], result[:users].map { |u| u[:action] }
    assert_equal [ "alice", "bob" ], @zone.users.order(:username).map(&:username)
    assert_equal [ "engineering", "sales" ], @zone.groups.order(:name).map(&:name)
    assert_equal [ "alice" ], @zone.groups.find_by(name: "engineering").users.map(&:username)
    assert_equal [ "bob" ], @zone.groups.find_by(name: "sales").users.map(&:username)
    assert_equal 1, provider.calls
  end

  test "disabled and removed IdP users are disabled and lose group memberships" do
    alice = @zone.users.create!(username: "alice", status: "active", email: "alice@example.ztlp",
                                    attrs_json: { "idp" => { "external_id" => "alice-id" } }.to_json)
    bob = @zone.users.create!(username: "bob", status: "active", email: "bob@example.ztlp",
                                  attrs_json: { "idp" => { "external_id" => "bob-id" } }.to_json)
    carol = @zone.users.create!(username: "carol", status: "active",
                                    attrs_json: { "idp" => { "external_id" => "carol-id" } }.to_json)
    group = @zone.groups.create!(name: "eng")
    [ alice, bob, carol ].each { |user| group.users << user }

    provider = FakeProvider.new(
      users: [
        { external_id: "alice-id", email: "alice@example.ztlp", active: false },
        { external_id: "bob-id", email: "bob@example.ztlp", active: true },
        { external_id: "carol-id", email: "carol@example.ztlp", active: true }
      ],
      groups: []
    )
    result = Ztlp::IdpSync.new(zone: @zone, provider: provider).sync(admin: @admin)
    assert_equal %w[alice], result[:disabled].map { |u| u[:username] }

    assert_equal "disabled", alice.reload.status
    assert_equal "active", bob.reload.status
    assert_equal "active", carol.reload.status
    refute group.reload.users.exists?(id: alice.id)
    assert group.users.exists?(id: bob.id)
    assert group.users.exists?(id: carol.id)
    assert_enqueued_with(job: RepublishNsJob, args: [ { zone_id: @zone.id } ])
  end

  test "refuses mass deprovisioning unless force is set" do
    users = Array.new(3) do |i|
      @zone.users.create!(username: "user#{i}", status: "active",
                              attrs_json: { "idp" => { "external_id" => "user#{i}-id" } }.to_json)
    end
    provider = FakeProvider.new(users: [], groups: [])

    assert_raises(Ztlp::IdpSync::UnsafeDeprovision) do
      Ztlp::IdpSync.new(zone: @zone, provider: provider).sync(admin: @admin)
    end
    assert_equal %w[active active active], users.map { |u| u.reload.status }

    result = Ztlp::IdpSync.new(zone: @zone, provider: provider).sync(admin: @admin, force: true)
    assert_equal 3, result[:disabled].size
    assert_equal %w[disabled disabled disabled], users.map { |u| u.reload.status }
  end

  test "dry-run reports changes without writing or scheduling a republish" do
    @zone.users.create!(username: "alice", status: "active", email: "alice@example.ztlp",
                            attrs_json: { "idp" => { "external_id" => "alice-id" } }.to_json)
    @zone.users.create!(username: "bob", status: "active",
                            attrs_json: { "idp" => { "external_id" => "bob-id" } }.to_json)
    provider = FakeProvider.new(
      users: [
        { external_id: "alice-id", email: "alice@example.ztlp", active: false },
        { external_id: "bob-id", email: "bob@example.ztlp", active: true }
      ],
      groups: []
    )

    result = Ztlp::IdpSync.new(zone: @zone, provider: provider).sync(admin: @admin, dry_run: true)
    assert_equal [ "alice" ], result[:disabled].map { |u| u[:username] }
    assert_equal "active", @zone.users.find_by(username: "alice").status
  end

  test "an empty IdP response is treated as unsafe rather than a successful full wipe" do
    @zone.users.create!(username: "alice", status: "active",
                            attrs_json: { "idp" => { "external_id" => "alice-id" } }.to_json)
    @zone.users.create!(username: "bob", status: "active",
                            attrs_json: { "idp" => { "external_id" => "bob-id" } }.to_json)
    provider = FakeProvider.new(users: [], groups: [])

    assert_raises(Ztlp::IdpSync::UnsafeDeprovision) do
      Ztlp::IdpSync.new(zone: @zone, provider: provider).sync(admin: @admin)
    end
  end

  test "records idp.sync audit entries for successful and refused syncs" do
    provider = FakeProvider.new(users: [], groups: [])
    @zone.users.create!(username: "alice", status: "active",
                            attrs_json: { "idp" => { "external_id" => "alice-id" } }.to_json)
    @zone.users.create!(username: "bob", status: "active",
                            attrs_json: { "idp" => { "external_id" => "bob-id" } }.to_json)

    assert_raises(Ztlp::IdpSync::UnsafeDeprovision) do
      Ztlp::IdpSync.new(zone: @zone, provider: provider).sync(admin: @admin)
    end
    audit = AuditLog.where(action: "idp.sync").order(:id).last
    assert_equal "refused", audit.details["result"]
    assert_equal "mass_deprovision_guard", audit.details["reason"]

    Ztlp::IdpSync.new(zone: @zone, provider: provider).sync(admin: @admin, force: true)
    audit = AuditLog.where(action: "idp.sync").order(:id).last
    assert_equal "ok", audit.status
    assert_equal "completed", audit.details["result"]
  end
end
