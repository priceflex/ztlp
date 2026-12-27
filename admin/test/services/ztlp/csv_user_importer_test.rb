# frozen_string_literal: true

# ADM-2B: Ztlp::CsvUserImporter — CSV bulk user import (preview + commit).
#
# CSV columns: username,display_name,email,role,groups (groups semicolon-separated).
# Rules pinned here:
#   - every row is validated; the first bad row rejects the whole import (no partial writes)
#   - invalid usernames / roles / duplicate usernames / unknown groups are errors
#   - CSV formula injection: a cell starting with = + - @ (or tab/CR) is rejected
#   - max rows cap (MAX_ROWS) rejects oversize files
#   - dry-run (preview) creates nothing; commit creates users + group memberships
#   - commit enqueues RepublishNsJob for the zone (async, never synchronous NS writes)
require "test_helper"

class CsvUserImporterTest < ActiveSupport::TestCase
  include ActiveJob::TestHelper

  setup do
    @zone = Zone.primary
    @eng = @zone.groups.create!(name: "eng")
    @sales = @zone.groups.create!(name: "sales")
    @admin, = make_admin
  end

  def csv(*rows)
    ([ "username,display_name,email,role,groups" ] + rows).join("\n")
  end

  # ---------------------------------------------------------------- parse

  test "parse extracts header and rows" do
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,alice@example.com,user,eng",
      "bob,Bob Brown,bob@example.com,tech,sales;eng"
    )).call

    assert result.valid?, result.errors.inspect
    assert_equal 2, result.rows.size
    assert_equal "alice", result.rows.first[:username]
    assert_equal %w[eng], result.rows.first[:groups]
    assert_equal %w[sales eng], result.rows.last[:groups]
  end

  test "parse accepts empty optional columns" do
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,,user,"
    )).call

    assert result.valid?, result.errors.inspect
    row = result.rows.first
    assert_nil row[:email]
    assert_empty row[:groups]
  end

  test "parse rejects a missing or wrong header" do
    bad = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: "name,email\nalice,a@b.c").call
    refute bad.valid?
    assert_includes bad.errors.join(" "), "header"

    wrong = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv).call # header only, no rows
    assert wrong.valid?
    assert_empty wrong.rows
  end

  # ---------------------------------------------------------------- validation

  test "invalid username is rejected with a row error" do
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "Alice,Alice Anderson,alice@example.com,user,"
    )).call

    refute result.valid?
    assert_equal 0, result.rows.size # invalid rows are not included in rows
    assert_includes result.row_errors.first, "username"
  end

  test "invalid role is rejected" do
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,alice@example.com,superuser,"
    )).call

    refute result.valid?
    assert_includes result.row_errors.first, "role"
  end

  test "duplicate username inside the CSV is rejected" do
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,alice@example.com,user,",
      "alice,Alice Again,alice2@example.com,user,"
    )).call

    refute result.valid?
    assert_includes result.row_errors.join(" "), "duplicate"
  end

  test "username that already exists in the zone is rejected" do
    @zone.users.create!(username: "alice", display_name: "Alice")

    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,alice@example.com,user,"
    )).call

    refute result.valid?
    assert_includes result.row_errors.join(" "), "already exists"
  end

  test "unknown group is rejected" do
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,alice@example.com,user,marketing"
    )).call

    refute result.valid?
    assert_includes result.row_errors.join(" "), "marketing"
  end

  test "groups from another zone are rejected" do
    other = Zone.create!(name: "other.ztlp", ns_addr: "127.0.0.1:23096")
    other.groups.create!(name: "remote")

    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,alice@example.com,user,remote"
    )).call

    refute result.valid?
    assert_includes result.row_errors.join(" "), "remote"
  end

  test "formula injection cells are rejected" do
    [ "=cmd", "+cmd", "-cmd", "@cmd", "\tcmd" ].each do |evil|
      result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
        "alice,#{evil},alice@example.com,user,"
      )).call

      refute result.valid?, "expected #{evil.inspect} to be rejected"
      assert_includes result.row_errors.join(" "), "formula"
    end
  end

  test "oversize CSV is rejected by the row cap" do
    rows = Array.new(Ztlp::CsvUserImporter::MAX_ROWS + 1) do |i|
      "user#{i},User #{i},u#{i}@example.com,user,"
    end
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(*rows)).call

    refute result.valid?
    assert_includes result.errors.join(" "), "rows"
  end

  test "malformed CSV (wrong column count) is rejected" do
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: "username,display_name\nalice\n").call

    refute result.valid?
    assert result.errors.any? || result.row_errors.any?
  end

  test "oversize username (over the model limit) is a row error, not a crash" do
    long = "a" * 64 # User.username allows at most 63
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "#{long},Too Long,toolong@example.com,user,"
    )).call

    refute result.valid?
    assert_includes result.row_errors.join(" "), "63"
  end

  test "username that makes an oversized ns_name is a row error" do
    # ns_name = "<username>.users.<zone.name>" must stay within User::NS_NAME_MAX (255).
    # Zone DNS labels max 63 chars; a 63-char label + a 63-char label + ".users." + a
    # 63-char username pushes it past the cap (the model would reject it at create!
    # time; preview must catch it first).
    long_zone = Zone.create!(name: "#{'z' * 63}.#{"y" * 63}.#{"x" * 63}.ztlp",
                             ns_addr: "127.0.0.1:23096")
    username = "a" * 63
    result = Ztlp::CsvUserImporter.new(zone: long_zone, csv_text: csv(
      "#{username},Long Zone,uz@example.com,user,"
    )).call

    refute result.valid?
    assert_includes result.row_errors.join(" "), "ns_name"
  end

  test "headers with surrounding whitespace still map their column values" do
    # " email " (untrimmed) must NOT silently drop the email/groups values.
    padded = "username,display_name, email ,role, groups \nalice,Alice Anderson,alice@example.com,user,eng\n"
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: padded).call

    assert result.valid?, result.errors.inspect
    row = result.rows.first
    assert_equal "alice@example.com", row[:email]
    assert_equal %w[eng], row[:groups]
  end

  # ---------------------------------------------------------------- commit

  test "dry-run creates nothing" do
    assert_difference "User.count", 0 do
      importer = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
        "alice,Alice Anderson,alice@example.com,user,eng"
      ), commit: false)
      result = importer.call
      # dry-run: result is valid but we don't commit (commit: false would raise)
      # just verify no users were created
    end
    assert_empty GroupMembership.where(group: @eng).pluck(:user_id)
  end

  test "commit creates invited users with email and group memberships" do
    assert_difference "User.count", 2 do
      importer = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
        "alice,Alice Anderson,alice@example.com,user,eng",
        "bob,Bob Brown,bob@example.com,tech,sales;eng"
      ), commit: true)
      result = importer.call
      importer.commit!(result) if result.valid?
    end

    alice = @zone.users.find_by(username: "alice")
    assert_equal "Alice Anderson", alice.display_name
    assert_equal "alice@example.com", alice.reload.email
    assert_equal "user", alice.role
    assert_equal "invited", alice.status # imported users start invited, like the form
    assert_equal "alice.users.#{@zone.name}", alice.ns_name
    assert alice.groups.include?(@eng)

    bob = @zone.users.find_by(username: "bob")
    assert_equal "tech", bob.role
    assert_equal %w[sales eng].sort, bob.groups.map(&:name).sort
  end

  test "commit enqueues RepublishNsJob for the zone" do
    assert_difference "ActiveJob::Base.queue_adapter.enqueued_jobs.size", 1 do
      importer = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
        "alice,Alice Anderson,alice@example.com,user,"
      ), commit: true)
      result = importer.call
      importer.commit!(result) if result.valid?
    end

    job = ActiveJob::Base.queue_adapter.enqueued_jobs.last
    assert_equal "RepublishNsJob", job["job_class"]
    assert_equal @zone.id, job.fetch("arguments").first.fetch("zone_id")
  end

  test "dry-run enqueues nothing" do
    assert_no_difference "ActiveJob::Base.queue_adapter.enqueued_jobs.size" do
      importer = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
        "alice,Alice Anderson,alice@example.com,user,"
      ), commit: false)
      importer.call # parse + validate, but don't commit
    end
  end

  test "commit is all-or-nothing when one row is invalid" do
    assert_no_difference "User.count" do
      importer = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
        "alice,Alice Anderson,alice@example.com,user,",
        "bad user,Bad Person,bad@example.com,user,"
      ), commit: true)
      result = importer.call
      importer.commit!(result) if result.valid?
    end
  end

  test "email format is validated per row" do
    result = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,not-an-email,user,"
    )).call

    refute result.valid?
    assert_includes result.row_errors.join(" "), "email"
  end

  test "preview and commit results report the same row count" do
    preview = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,alice@example.com,user,eng",
      "bob,Bob Brown,bob@example.com,tech,"
    )).call
    committed = Ztlp::CsvUserImporter.new(zone: @zone, csv_text: csv(
      "alice,Alice Anderson,alice@example.com,user,eng",
      "bob,Bob Brown,bob@example.com,tech,"
    ), commit: true).call

    assert preview.valid?
    assert committed.valid?
    assert_equal preview.rows.size, committed.rows.size
  end
end
