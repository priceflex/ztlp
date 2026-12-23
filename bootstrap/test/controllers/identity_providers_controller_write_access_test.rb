# frozen_string_literal: true

require "test_helper"

# Integration tests for the read_only write-access guard on
# IdentityProvidersController (SEC-10 / CWE-862). Read-only admins
# must not be able to create, update, or delete identity-provider
# configurations that enrollment trusts. Write-capable admins
# (admin, super_admin) keep full access.
class IdentityProvidersControllerWriteAccessTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @identity_provider = identity_providers(:google_idp)
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  # -- read_only user must be blocked from all mutating actions --

  test "read_only user is blocked from create" do
    sign_in_as(@readonly)
    assert_no_difference "IdentityProvider.count" do
      post network_identity_providers_path(@network), params: {
        identity_provider: {
          name: "Blocked IdP",
          provider_type: "google_oauth2",
          client_id: "blocked-client",
          client_secret: "blocked-secret",
          allowed_domains: "blocked.example",
          role_default: "user",
          enabled: true
        }
      }
    end
    assert_redirected_to network_identity_providers_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user is blocked from update" do
    sign_in_as(@readonly)
    patch network_identity_provider_path(@network, @identity_provider), params: {
      identity_provider: { name: "hacked", client_secret: "stolen-secret" }
    }
    assert_redirected_to network_identity_providers_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
    @identity_provider.reload
    assert_equal "Google Workspace", @identity_provider.name
    assert_equal "google-secret-encrypted", @identity_provider.client_secret_ciphertext
  end

  test "read_only user is blocked from disabling a provider via update" do
    sign_in_as(@readonly)
    patch network_identity_provider_path(@network, @identity_provider), params: {
      identity_provider: { enabled: false }
    }
    assert_redirected_to network_identity_providers_path(@network)
    assert @identity_provider.reload.enabled
  end

  test "read_only user is blocked from destroy" do
    sign_in_as(@readonly)
    assert_no_difference "IdentityProvider.count" do
      delete network_identity_provider_path(@network, @identity_provider)
    end
    assert_redirected_to network_identity_providers_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  # -- read_only user can still read --

  test "read_only user can view index" do
    sign_in_as(@readonly)
    get network_identity_providers_path(@network)
    assert_response :success
  end

  test "read_only user can view show" do
    sign_in_as(@readonly)
    get network_identity_provider_path(@network, @identity_provider)
    assert_response :success
  end

  # -- write-capable admins can still mutate --

  test "regular admin can create" do
    sign_in_as(@admin)
    assert_difference "IdentityProvider.count", 1 do
      post network_identity_providers_path(@network), params: {
        identity_provider: {
          name: "Admin IdP",
          provider_type: "google_oauth2",
          client_id: "admin-client",
          client_secret: "admin-secret"
        }
      }
    end
    assert_redirected_to network_identity_provider_path(@network, IdentityProvider.last)
  end

  test "regular admin can update" do
    sign_in_as(@admin)
    patch network_identity_provider_path(@network, @identity_provider), params: {
      identity_provider: { name: "Updated by Admin" }
    }
    assert_redirected_to network_identity_provider_path(@network, @identity_provider)
    assert_equal "Updated by Admin", @identity_provider.reload.name
  end

  test "regular admin can destroy" do
    sign_in_as(@admin)
    assert_difference "IdentityProvider.count", -1 do
      delete network_identity_provider_path(@network, @identity_provider)
    end
    assert_redirected_to network_identity_providers_path(@network)
  end

  test "super_admin can create" do
    sign_in_as(admin_users(:super_admin))
    assert_difference "IdentityProvider.count", 1 do
      post network_identity_providers_path(@network), params: {
        identity_provider: {
          name: "SuperAdmin IdP",
          provider_type: "google_oauth2",
          client_id: "super-client",
          client_secret: "super-secret"
        }
      }
    end
  end
end