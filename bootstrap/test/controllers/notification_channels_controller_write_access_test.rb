# frozen_string_literal: true

require "test_helper"

# SEC-37: Read-only accounts can change notification delivery settings.
# NotificationChannelsController had no write-role guard on any action.
class NotificationChannelsControllerWriteAccessTest < ActionDispatch::IntegrationTest
  setup do
    @network = networks(:office)
    @channel = notification_channels(:email_channel)
    @readonly = admin_users(:read_only_admin)
    @admin = admin_users(:regular_admin)
  end

  def sign_in_as(admin_user)
    post login_path, params: { email: admin_user.email, password: "password123" }
  end

  test "read_only user cannot create a notification channel" do
    sign_in_as(@readonly)

    assert_no_difference "NotificationChannel.count" do
      post network_notification_channels_path(@network), params: {
        notification_channel: { name: "Blocked", channel_type: "email", severity_filter: "all" },
        config: { recipients: "x@example.com" }
      }
    end

    assert_redirected_to network_notification_channels_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot update a notification channel" do
    sign_in_as(@readonly)

    patch network_notification_channel_path(@network, @channel), params: {
      notification_channel: { name: "Hijacked", channel_type: "webhook" },
      config: { url: "https://evil.example.com/hook" }
    }

    assert_redirected_to network_notification_channels_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)

    @channel.reload
    assert_not_equal "Hijacked", @channel.name
  end

  test "read_only user cannot destroy a notification channel" do
    sign_in_as(@readonly)

    assert_no_difference "NotificationChannel.count" do
      delete network_notification_channel_path(@network, @channel)
    end

    assert_redirected_to network_notification_channels_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot send a test notification" do
    sign_in_as(@readonly)

    NotificationService.expects(:test_channel).never

    post test_network_notification_channel_path(@network, @channel)

    assert_redirected_to network_notification_channels_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)
  end

  test "read_only user cannot toggle a notification channel" do
    sign_in_as(@readonly)

    assert @channel.enabled?
    post toggle_network_notification_channel_path(@network, @channel)

    assert_redirected_to network_notification_channels_path(@network)
    follow_redirect!
    assert_match(/permission/i, response.body)

    @channel.reload
    assert @channel.enabled?, "channel must remain enabled"
  end

  test "admin user can still create and toggle channels" do
    sign_in_as(@admin)

    assert_difference "NotificationChannel.count", 1 do
      post network_notification_channels_path(@network), params: {
        notification_channel: { name: "Admin Channel", channel_type: "email", severity_filter: "all" },
        config: { recipients: "admin@example.com" }
      }
    end

    post toggle_network_notification_channel_path(@network, @channel)
    @channel.reload
    assert_not @channel.enabled?
  end

  test "read_only user can still view channels and logs" do
    sign_in_as(@readonly)

    get network_notification_channels_path(@network)
    assert_response :success

    get network_notification_channel_path(@network, @channel)
    assert_response :success

    get logs_network_notification_channels_path(@network)
    assert_response :success
  end
end