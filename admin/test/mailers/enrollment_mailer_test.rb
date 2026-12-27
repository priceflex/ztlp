# frozen_string_literal: true

# ADM-2B: EnrollmentMailer — enrollment invitation emails.
#
# EnrollmentMailer.invitation(enrollment, include_token: false) sends the
# enrollment instructions to the linked user's email. The token URI is only
# included when the operator explicitly opts in (include_token: true) AND the
# enrollment still carries one (token_uri_ct).
#
# SMTP_ADDRESS configured -> the mailer delivers (test: deliveries).
# SMTP_ADDRESS unset      -> EnrollmentMailer.configured? is false; the
#                            controller no-ops with a flash warning and never
#                            raises.
require "test_helper"

class EnrollmentMailerTest < ActionMailer::TestCase
  setup do
    @zone = Zone.primary
    @admin, = make_admin
    @user = @zone.users.create!(username: "alice", display_name: "Alice Anderson",
                                email: "alice@example.com", status: "invited")
    @enrollment = @zone.enrollments.create!(
      kind: "user_device", user: @user, device_name: "alice-mbp",
      embed_relay_secret: true, max_uses: 1, status: "pending",
      code: "ABCDEFGH", token_id: "aa" * 16, created_by_admin: @admin,
      expires_at: 23.hours.from_now
    )
    ActionMailer::Base.deliveries.clear
  end

  teardown do
    ENV.delete("SMTP_ADDRESS")
    ENV.delete("SMTP_FROM")
  end

  test "configured? reflects SMTP_ADDRESS" do
    refute EnrollmentMailer.configured?

    ENV["SMTP_ADDRESS"] = "smtp.example.ztlp:587"
    assert EnrollmentMailer.configured?
  end

  test "invitation renders text and html parts" do
    mail = EnrollmentMailer.invitation(@enrollment).deliver_now

    assert_equal 1, ActionMailer::Base.deliveries.size
    assert_equal [ "alice@example.com" ], mail.to
    assert mail.text_part.present?
    assert mail.html_part.present?
    body = mail.text_part.body.to_s
    assert_includes body, @zone.name
    assert_includes body, @enrollment.code
    assert_includes body, "alice-mbp"
  end

  test "invitation never includes the token URI by default" do
    @enrollment.update_column(:token_uri_ct, "ztlp://secret-token-value")
    mail = EnrollmentMailer.invitation(@enrollment).deliver_now

    refute_includes mail.text_part.body.to_s, "ztlp://secret-token-value"
    refute_includes mail.html_part.body.to_s, "ztlp://secret-token-value"
  end

  test "invitation includes the token URI only when explicitly opted in" do
    @enrollment.update_column(:token_uri_ct, "ztlp://secret-token-value")
    mail = EnrollmentMailer.invitation(@enrollment, include_token: true).deliver_now

    assert_includes mail.text_part.body.to_s, "ztlp://secret-token-value"
    assert_includes mail.html_part.body.to_s, "ztlp://secret-token-value"
  end

  test "invitation without a token URI still renders the instructions" do
    mail = EnrollmentMailer.invitation(@enrollment, include_token: true).deliver_now

    assert_equal 1, ActionMailer::Base.deliveries.size
    refute_includes mail.text_part.body.to_s, "ztlp://"
  end

  test "invitation for a user without email returns nil" do
    no_email = @zone.users.create!(username: "carol", display_name: "Carol", email: nil)
    enrollment = @zone.enrollments.create!(
      kind: "user_device", user: no_email, status: "pending",
      code: "JKLMNOPQ", token_id: "bb" * 16, created_by_admin: @admin
    )

    # ActionMailer messages are lazy: deliver_now must run so this test actually
    # covers the no-op (the guard returns nil before mail(), so nothing is
    # delivered and nothing raises even if the guard were removed).
    EnrollmentMailer.invitation(enrollment).deliver_now
    assert_empty ActionMailer::Base.deliveries
  end

  test "invitation from address defaults to the panel address" do
    ENV["SMTP_FROM"] = "panel@example.ztlp"
    mail = EnrollmentMailer.invitation(@enrollment).deliver_now

    assert_equal [ "panel@example.ztlp" ], mail.from
  end
end
