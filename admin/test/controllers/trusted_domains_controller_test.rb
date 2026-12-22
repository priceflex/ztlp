# frozen_string_literal: true

require "test_helper"

class TrustedDomainsControllerTest < ActionDispatch::IntegrationTest
  setup do
    @admin, seed = make_admin
    @zone = Zone.create!(name: "primary.ztlp", ns_addr: "127.0.0.1:23096", ns_pubkey_hex: "d" * 64)
    sign_in_as(@admin, seed)
    @trusted_domain = TrustedDomain.create!(
      zone: @zone,
      domain: "partner.example.ztlp",
      ns_endpoints: "203.0.113.10:23096",
      ns_pubkey_hex: "a" * 64,
      direction: "mutual",
      status: "active"
    )
  end

  test "index lists trusted domains for current zone" do
    get trusted_domains_path
    assert_response :success
    assert_select "td", text: @trusted_domain.domain
  end

  test "new renders form" do
    get new_trusted_domain_path
    assert_response :success
  end

  test "create with valid params" do
    assert_difference("TrustedDomain.count", 1) do
      post trusted_domains_path, params: {
        trusted_domain: {
          domain: "newpartner.example.ztlp",
          ns_endpoints_text: "203.0.113.20:23096",
          ns_pubkey_hex: "b" * 64,
          direction: "outbound"
        }
      }
    end
    assert_redirected_to trusted_domains_path
  end

  test "create with invalid params re-renders form" do
    assert_no_difference("TrustedDomain.count") do
      post trusted_domains_path, params: {
        trusted_domain: {
          domain: @zone.name, # same as zone name, should fail
          ns_endpoints_text: "203.0.113.20:23096",
          ns_pubkey_hex: "b" * 64
        }
      }
    end
    assert_response :unprocessable_content
  end

  test "edit renders form" do
    get edit_trusted_domain_path(@trusted_domain)
    assert_response :success
  end

  test "update with valid params" do
    patch trusted_domain_path(@trusted_domain), params: {
      trusted_domain: {
        ns_endpoints_text: "203.0.113.30:23096,203.0.113.31:23096"
      }
    }
    assert_redirected_to trusted_domains_path
    assert_equal "203.0.113.30:23096,203.0.113.31:23096", @trusted_domain.reload.ns_endpoints
  end

  test "create enqueues RepublishNsJob for the zone" do
    assert_difference "ActiveJob::Base.queue_adapter.enqueued_jobs.size", 1 do
      post trusted_domains_path, params: {
        trusted_domain: {
          domain: "newpartner.example.ztlp",
          ns_endpoints_text: "203.0.113.20:23096",
          ns_pubkey_hex: "b" * 64,
          direction: "outbound"
        }
      }
    end
    assert_redirected_to trusted_domains_path
    job = ActiveJob::Base.queue_adapter.enqueued_jobs.last
    assert_equal "RepublishNsJob", job["job_class"]
    # The test adapter serializes kwargs as {"arguments" => [...], "argument_keys" => [...]}.
    assert_equal @zone.id, job.fetch("arguments").first.fetch("zone_id")
  end

  test "publish failure sets flash alert (not flash.now) across the redirect" do
    # Enqueue failure is the only path that can raise here; prove the alert survives the redirect.
    RepublishNsJob.stubs(:perform_later).raises(ActiveJob::EnqueueError.new("queue unavailable"))

    assert_difference("TrustedDomain.count", 1) do
      post trusted_domains_path, params: {
        trusted_domain: {
          domain: "newpartner.example.ztlp",
          ns_endpoints_text: "203.0.113.20:23096",
          ns_pubkey_hex: "b" * 64,
          direction: "outbound"
        }
      }
    end

    assert_redirected_to trusted_domains_path
    follow_redirect!
    assert_match(/NS publication could not be queued/, flash[:alert])
  end

  test "destroy removes trusted domain" do
    assert_difference("TrustedDomain.count", -1) do
      delete trusted_domain_path(@trusted_domain)
    end
    assert_redirected_to trusted_domains_path
  end

  test "test_trust triggers verifier" do
    # Use mocha to stub the verifier.
    Ztlp::TrustedDomainVerifier.any_instance.stubs(:call).returns({ status: "verified", detail: "2/2 NS reachable and verified" })

    post test_trust_trusted_domain_path(@trusted_domain)

    assert_redirected_to trusted_domains_path
    assert_match(/Trust test complete: 2\/2 NS reachable and verified/, flash[:notice])
  end

  test "test_trust with skipped verification shows alert" do
    # Simulate a concurrent config change during the probe.
    Ztlp::TrustedDomainVerifier.any_instance.stubs(:call).returns({ status: "skipped", detail: "skipped: configuration changed during probe" })

    post test_trust_trusted_domain_path(@trusted_domain)

    assert_redirected_to trusted_domains_path
    assert_match(/Trust test skipped: domain configuration changed while probing/, flash[:alert])
  end

  test "rotate_secret updates secret" do
    old_secret = @trusted_domain.lookup_secret_ct
    post rotate_secret_trusted_domain_path(@trusted_domain)

    assert_redirected_to trusted_domains_path
    assert_not_equal old_secret, @trusted_domain.reload.lookup_secret_ct
  end

  test "toggle_status to paused" do
    post toggle_status_trusted_domain_path(@trusted_domain), params: { status: "paused" }
    assert_redirected_to trusted_domains_path
    assert @trusted_domain.reload.paused?
  end

  test "toggle_status to revoked" do
    post toggle_status_trusted_domain_path(@trusted_domain), params: { status: "revoked" }
    assert_redirected_to trusted_domains_path
    assert @trusted_domain.reload.revoked?
  end

  test "toggle_status rejects invalid status" do
    post toggle_status_trusted_domain_path(@trusted_domain), params: { status: "invalid" }
    assert_redirected_to trusted_domains_path
    assert_equal "active", @trusted_domain.reload.status
  end

  test "export_bundle returns bundle text" do
    post export_bundle_trusted_domains_path
    assert_response :success
    assert_match(/^ztlp-trust-v1:/, response.body)
  end

  test "cross-zone isolation: cannot access other zone's trusted domain" do
    other_zone = Zone.create!(name: "secondary.ztlp", ns_addr: "127.0.0.1:23097", ns_pubkey_hex: "e" * 64)
    other_td = TrustedDomain.create!(
      zone: other_zone,
      domain: "other.example.ztlp",
      ns_endpoints: "203.0.113.50:23096",
      ns_pubkey_hex: "c" * 64
    )

    # Should not be visible in our zone's list.
    get trusted_domains_path
    assert_response :success
    assert_select "td", text: @trusted_domain.domain
    refute_match(/#{other_td.domain}/, response.body)

    # Should not be editable.
    get edit_trusted_domain_path(other_td)
    assert_response :not_found
  end
end
