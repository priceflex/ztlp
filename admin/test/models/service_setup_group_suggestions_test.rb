# frozen_string_literal: true

# F-6: Test-first for opt-in group suggestions on Add Service form
# Tests cover:
# 1. Existing groups (legacy access_group_id still works, no new groups created)
# 2. Opt-in to 1 suggested new group
# 3. Opt-in to 2 suggested new groups
# 4. Combining existing + 1 new group
# 5. Default unchecked (NO silent creation!)
# 6. Duplicate/invalid names -> validation error + rollback
# 7. Controller rendering + form fields
require "test_helper"

class ServiceSetupGroupSuggestionsTest < ActionDispatch::IntegrationTest
  setup do
    @zone = Zone.primary
    @zone.update!(ns_addr: "203.0.113.10:23096", relay_addrs: [ "203.0.113.10:23095" ])
    @staff = @zone.groups.create!(name: "staff")
    @admin_grp = @zone.groups.create!(name: "admins")
    @alice = @zone.users.create!(username: "alice", display_name: "Alice", status: "active")
  end

  def as_admin
    admin, seed = make_admin(role: "super_admin", username: "superadmin-1")
    sign_in_as(admin, seed)
  end

  def base_params(**over)
    { fqdn: "billing.#{@zone.name}", host_note: "Box 203.0.113.50", backend: "127.0.0.1:8080",
      protocol: "http", inject_headers: "1", access: "group" }.merge(over)
  end

  # Test 1: Legacy single group selection still works, no new groups
  test "legacy access_group_id works without creating new groups" do
    as_admin
    assert_no_difference -> { Group.count } do
      post services_path, params: { setup: base_params(
        access_group_id: @staff.id
      ) }
    end
    svc = Service.find_by(name: "billing")
    assert svc
    rule = svc.policy_rules.sole
    assert_equal [ "group", @staff.id ], [ rule.subject_type, rule.subject_id ]
  end

  # Test 2: Opt into ONE suggested new group
  test "opt-in to one new group creates it and wires rule" do
    as_admin
    assert_difference -> { Group.count } => 1 do
      post services_path, params: { setup: base_params(
        access_group_id: @staff.id,
        new_group_names: [ "billing-users" ],
        create_new_groups: "1"
      ) }
    end

    new_grp = Group.find_by(name: "billing-users")
    assert new_grp
    assert_equal @zone.id, new_grp.zone_id

    svc = Service.find_by(name: "billing")
    # 2 rules: one for existing staff, one for new billing-users
    rules = svc.policy_rules.order(:position).to_a
    assert_equal 2, rules.count
    assert_equal [ "group", @staff.id ], [ rules[0].subject_type, rules[0].subject_id ]
    assert_equal [ "group", new_grp.id ], [ rules[1].subject_type, rules[1].subject_id ]
  end

  # Test 3: Opt into TWO suggested new groups
  test "opt-in to two new groups creates both and wires rules" do
    as_admin
    assert_difference -> { Group.count } => 2 do
      post services_path, params: { setup: base_params(
        access_group_id: @staff.id,
        new_group_names: [ "billing-users", "billing-admins" ],
        create_new_groups: "1"
      ) }
    end

    users_grp = Group.find_by(name: "billing-users")
    admins_grp = Group.find_by(name: "billing-admins")
    assert users_grp
    assert admins_grp

    svc = Service.find_by(name: "billing")
    # 3 rules: staff + 2 new groups
    rules = svc.policy_rules.where(subject_type: "group").order(:position).to_a
    assert_equal 3, rules.count

    subject_ids = rules.map(&:subject_id)
    assert_includes subject_ids, @staff.id
    assert_includes subject_ids, users_grp.id
    assert_includes subject_ids, admins_grp.id
  end

  # Test 4: Existing group + one new group
  test "combine existing and one new group" do
    as_admin
    assert_difference -> { Group.count } => 1 do
      post services_path, params: { setup: base_params(
        access_group_id: @admin_grp.id,
        new_group_names: [ "billing-extra" ],
        create_new_groups: "1"
      ) }
    end

    new_grp = Group.find_by(name: "billing-extra")
    assert new_grp

    svc = Service.find_by(name: "billing")
    rules = svc.policy_rules.where(subject_type: "group").to_a
    assert_equal 2, rules.count
    assert_includes rules.map(&:subject_id), @admin_grp.id
    assert_includes rules.map(&:subject_id), new_grp.id
  end

  # Test 5: Default unchecked = NO silent creation
  test "unchecked suggestions create no groups even if names filled" do
    as_admin
    assert_no_difference -> { Group.count } do
      post services_path, params: { setup: base_params(
        access_group_id: @staff.id,
        new_group_names: [ "billing-x", "billing-y" ],
        create_new_groups: "0"  # explicitly NOT opted in
      ) }
    end

    assert_nil Group.find_by(name: "billing-x")
    assert_nil Group.find_by(name: "billing-y")
    svc = Service.find_by(name: "billing")
    assert_equal 1, svc.policy_rules.count
  end

  # Test 6a: Duplicate existing name -> error + rollback
  test "duplicate group name causes error and full rollback" do
    as_admin
    initial_groups = Group.count
    initial_gateways = Gateway.count
    initial_services = Service.count

    assert_no_difference -> { Group.count } do
      assert_no_difference -> { Gateway.count } do
        assert_no_difference -> { Service.count } do
          post services_path, params: { setup: base_params(
            access_group_id: @staff.id,
            new_group_names: [ "staff" ],  # collision!
            create_new_groups: "1"
          ) }
        end
      end
    end

    assert_response :unprocessable_content
    # Verify error message shown
    assert_select ".err", text: /staff.*taken/i
  end

  # Test 6b: Invalid format -> error
  test "invalid group name format causes validation error" do
    as_admin
    assert_no_difference -> { Group.count } do
      post services_path, params: { setup: base_params(
        access_group_id: @staff.id,
        new_group_names: [ "INVALID SPACES" ],
        create_new_groups: "1"
      ) }
    end

    assert_response :unprocessable_content
    assert_select ".err", text: /lowercase DNS label/i
  end

  # Test 6c: Two identical new names -> error
  test "two identical new group names cause error" do
    as_admin
    assert_no_difference -> { Group.count } do
      post services_path, params: { setup: base_params(
        access_group_id: @staff.id,
        new_group_names: [ "same-name", "same-name" ],
        create_new_groups: "1"
      ) }
    end

    assert_response :unprocessable_content
    assert_select ".err", /same-name/
  end

  # Test 7: Controller renders form with new fields
  test "form renders opt-in suggestion inputs" do
    as_admin
    get new_service_path
    assert_response :success

    # Must have legacy field
    assert_select "select[name='setup[access_group_id]']"

    # Must have new opt-in fields
    assert_select "input[type='checkbox'][name='setup[create_new_groups]']"
    assert_select "input[type='text'][name='setup[new_group_names][]']", minimum: 2
  end

  # Test 8: Suggested group names derived from fqdn label
  test "ServiceSetup.suggested_group_names derives from fqdn label" do
    assert_equal [ "billing-users", "billing-admins" ], ServiceSetup.suggested_group_names("billing.example.ztlp")
    assert_equal [ "www-users", "www-admins" ], ServiceSetup.suggested_group_names("www.example.ztlp")
    assert_empty ServiceSetup.suggested_group_names("")
    assert_empty ServiceSetup.suggested_group_names(nil)
  end

  # Test 9 (CodeRabbit Major fix): foreign-zone access_group_id must be rejected
  # even when valid opted-in new group names are also supplied
  test "foreign-zone access_group_id rejected even with valid new groups" do
    as_admin

    # Create a second zone with its own group
    foreign_zone = Zone.create!(name: "foreign.test", ns_addr: "203.0.113.20:23096")
    foreign_group = foreign_zone.groups.create!(name: "foreign-staff")

    # Attempt to submit with foreign access_group_id + valid new group name
    assert_no_difference -> { Group.count } do
      post services_path, params: { setup: base_params(
        access_group_id: foreign_group.id,  # belongs to foreign_zone, not @zone
        new_group_names: [ "billing-users" ],
        create_new_groups: "1"
      ) }
    end

    # Must show validation error on access_group_id
    assert_response :unprocessable_content
    assert_select ".err", text: /not a group in this zone/i

    # Verify NO groups were created (transaction rolled back)
    assert_nil Group.find_by(name: "billing-users")
  end

  # Test 10 (CodeRabbit stability fix): concurrent duplicate group creation -> RecordNotUnique rescue
  test "concurrent duplicate group name shows clean error instead of 500" do
    as_admin

    # Pre-create the group that will be submitted
    existing = @zone.groups.create!(name: "race-users")

    # Submit the same name again; the second insert will violate the unique index
    # and raise RecordNotUnique instead of RecordInvalid
    assert_no_difference -> { Group.count } do
      post services_path, params: { setup: base_params(
        new_group_names: [ "race-users" ],
        create_new_groups: "1"
      ) }
    end

    # Must show a clean error message, not a 500
    assert_response :unprocessable_content
    assert_select ".err", text: /already taken|just created/i
  end
end
