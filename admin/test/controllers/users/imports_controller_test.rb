# frozen_string_literal: true

# ADM-2B: Users::ImportsController — CSV bulk user import (preview + commit).
#
# GET  /users/import        the upload form (operator only)
# POST /users/import        preview (dry-run): parses + validates, creates nothing
# POST /users/import/commit commits a previously parsed import (re-parses the same text)
#
# Operator-only (require_operator!): helpdesk and read_only are forbidden.
require "test_helper"

class ImportsControllerTest < ActionDispatch::IntegrationTest
  setup do
    @zone = Zone.primary
    @eng = @zone.groups.create!(name: "eng")
  end

  def sign_in_as_role(role)
    admin, seed = make_admin(role: role, username: "#{role.tr('_', '-')}-imp")
    sign_in_as(admin, seed)
    admin
  end

  CSV = "username,display_name,email,role,groups\nalice,Alice Anderson,alice@example.com,user,eng\n"

  # ---------------------------------------------------------------- access

  test "helpdesk cannot open the import page" do
    sign_in_as_role("helpdesk")
    get "/users/import"
    assert_response :forbidden
  end

  test "read_only cannot open the import page" do
    sign_in_as_role("read_only")
    get "/users/import"
    assert_response :forbidden
  end

  test "operator sees the import form linked from the users index" do
    sign_in_as_role("admin")
    get "/users"
    assert_response :success
    assert_select "a[href=?]", "/users/import"
  end

  # ---------------------------------------------------------------- preview

  test "preview parses and validates without creating users" do
    sign_in_as_role("super_admin")
    assert_no_difference "User.count" do
      post "/users/import", params: { csv_text: CSV }
    end
    assert_response :success
    assert_includes response.body, "alice"
    assert_includes response.body, "Alice Anderson"
  end

  test "preview reports row errors and creates nothing" do
    sign_in_as_role("super_admin")
    bad = "username,display_name,email,role,groups\nAlice,Bad Name,alice@example.com,user,\n"
    assert_no_difference "User.count" do
      post "/users/import", params: { csv_text: bad }
    end
    assert_response :success
    assert_includes response.body, "username"
  end

  test "preview with empty text says so" do
    sign_in_as_role("super_admin")
    post "/users/import", params: { csv_text: "" }
    assert_response :success
    assert_includes response.body, "CSV is empty"
  end

  # ---------------------------------------------------------------- commit

  test "commit creates the invited users and audits" do
    admin = sign_in_as_role("super_admin")
    assert_difference "User.count", 1 do
      post "/users/import/commit", params: { csv_text: CSV }
    end
    assert_redirected_to "/users"
    follow_redirect!
    assert_equal "invited", @zone.users.find_by(username: "alice").status
    assert AuditLog.where(action: "user.import", status: "ok").any?
  end

  test "commit of an invalid CSV creates nothing and re-renders the errors" do
    sign_in_as_role("super_admin")
    bad = "username,display_name,email,role,groups\nalice,Alice,alice@example.com,superuser,\n"
    assert_no_difference "User.count" do
      post "/users/import/commit", params: { csv_text: bad }
    end
    assert_response :unprocessable_entity
    assert_includes response.body, "role"
  end

  test "commit enqueues RepublishNsJob for the zone" do
    sign_in_as_role("super_admin")
    assert_difference "ActiveJob::Base.queue_adapter.enqueued_jobs.size", 1 do
      post "/users/import/commit", params: { csv_text: CSV }
    end
    job = ActiveJob::Base.queue_adapter.enqueued_jobs.last
    assert_equal "RepublishNsJob", job["job_class"]
    assert_equal @zone.id, job.fetch("arguments").first.fetch("zone_id")
  end

  test "commit of a second identical CSV is rejected (username already exists)" do
    sign_in_as_role("super_admin")
    post "/users/import/commit", params: { csv_text: CSV }
    assert_redirected_to "/users"

    assert_no_difference "User.count" do
      post "/users/import/commit", params: { csv_text: CSV }
    end
    assert_response :unprocessable_entity
    assert_includes response.body, "already exists"
  end

  test "users index links to the import page for operators only" do
    sign_in_as_role("helpdesk")
    get "/users"
    assert_response :success
    assert_select "a[href=?]", "/users/import", count: 0
  end
end
