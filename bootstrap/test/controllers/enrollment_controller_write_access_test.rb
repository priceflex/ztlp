# frozen_string_literal: true

require "test_helper"

# SEC-33: Read-only users can issue enrollment credentials via the
# alternate EnrollmentController#create route (POST /networks/:id/enrollment).
# TokensController#create already has require_write_access; this route did not.
class EnrollmentControllerWriteAccessTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  test "read_only user cannot create an enrollment token via the alternate route" do
    sign_in_as(@readonly)

    assert_no_difference "EnrollmentToken.count" do
      post network_enrollment_index_path(@network), params: {
        expires_in: "48h", max_uses: 5, notes: "should be blocked"
      }
    end

    assert_redirected_to network_enrollment_index_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot create a token with custom roles or notes" do
    sign_in_as(@readonly)

    assert_no_difference "EnrollmentToken.count" do
      post network_enrollment_index_path(@network), params: {
        roles: "admin", notes: "privilege escalation attempt"
      }
    end

    assert_redirected_to network_enrollment_index_path(@network)
  end

  test "admin user can still create an enrollment token" do
    sign_in_as(@admin)

    assert_difference "EnrollmentToken.count", 1 do
      post network_enrollment_index_path(@network)
    end

    assert_redirected_to network_enrollment_index_path(@network)
  end

  test "read_only user can still view the enrollment index" do
    sign_in_as(@readonly)
    get network_enrollment_index_path(@network)
    assert_response :success
  end
end