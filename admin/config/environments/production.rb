# frozen_string_literal: true

require "active_support/core_ext/integer/time"

Rails.application.configure do
  # ADM-2B: enrollment invitation emails. SMTP_ADDRESS configures the delivery
  # seam; when it is unset EnrollmentMailer.configured? is false and the
  # controller no-ops with a flash warning instead of raising.
  #
  # TLS is REQUIRED (Greptile review): :plain login credentials must never
  # travel in the clear.
  #   - enable_starttls: :always — delivery raises when the server does not
  #     advertise STARTTLS (fail closed; no plaintext fallback).
  #   - implicit TLS (port 465 SMTPS): set SMTP_TLS=1 — then the connection is
  #     wrapped in TLS from the first byte (enable_starttls must stay off, the
  #     two are mutually exclusive in the mail gem).
  smtp_tls = ENV["SMTP_TLS"].to_s == "1"
  config.action_mailer.delivery_method = :smtp
  config.action_mailer.smtp_settings = {
    address: ENV.fetch("SMTP_ADDRESS", nil).to_s.split(":").first,
    port: Integer(ENV.fetch("SMTP_PORT", "587")),
    user_name: ENV.fetch("SMTP_USER_NAME", nil),
    password: ENV.fetch("SMTP_PASSWORD", nil),
    authentication: :plain
  }.merge(smtp_tls ? { tls: true } : { enable_starttls: :always }).compact_blank
  config.action_mailer.default_url_options = { host: ENV.fetch("ZTLP_PANEL_PUBLIC_HOST", "localhost") }
  # Settings specified here will take precedence over those in config/application.rb.

  # Code is not reloaded between requests.
  config.enable_reloading = false

  # Eager load code on boot. This eager loads most of Rails and
  # your application in memory, allowing both threaded web servers
  # and those relying on copy on write to perform better.
  # Rake tasks automatically ignore this option for performance.
  config.eager_load = true

  # Full error reports are disabled and caching is turned on.
  config.consider_all_requests_local = false
  config.action_controller.perform_caching = true

  # Ensures that a master key has been made available in ENV["RAILS_MASTER_KEY"], config/master.key, or an environment
  # key such as config/credentials/production.key. This key is used to decrypt credentials (and other encrypted files).
  # config.require_master_key = true

  # Disable serving static files from `public/`, relying on NGINX/Apache to do so instead.
  # config.public_file_server.enabled = false

  # Enable serving of images, stylesheets, and JavaScripts from an asset server.
  # config.asset_host = "http://assets.example.com"

  # Specifies the header that your server uses for sending files.
  # config.action_dispatch.x_sendfile_header = "X-Sendfile" # for Apache
  # config.action_dispatch.x_sendfile_header = "X-Accel-Redirect" # for NGINX

  # Assume all access to the app is happening through a SSL-terminating reverse proxy.
  # Can be used together with config.force_ssl for Strict-Transport-Security and secure cookies.
  # config.assume_ssl = true

  # Force all access to the app over SSL, use Strict-Transport-Security, and use secure cookies.
  config.force_ssl = ENV["FORCE_SSL"] == "true"
  config.assume_ssl = ENV["FORCE_SSL"] == "true"

  # Log to STDOUT by default
  config.logger = ActiveSupport::Logger.new($stdout)
                                       .tap { |logger| logger.formatter = ::Logger::Formatter.new }
                                       .then { |logger| ActiveSupport::TaggedLogging.new(logger) }

  # Prepend all log lines with the following tags.
  config.log_tags = [ :request_id ]

  # "info" includes generic and useful information about system operation, but avoids logging too much
  # information to avoid inadvertent exposure of personally identifiable information (PII). If you
  # want to log everything, set the level to "debug".
  config.log_level = ENV.fetch("RAILS_LOG_LEVEL", "info")

  # Use a different cache store in production.
  # config.cache_store = :mem_cache_store

  # Use a real queuing backend for Active Job (and separate queues per environment).
  # config.active_job.queue_adapter = :resque
  # Durable jobs: enqueued rows are worked by the `jobs` container (bin/jobs -> solid_queue:start),
  # which also runs config/recurring.yml.
  config.active_job.queue_adapter = :solid_queue
  # config.active_job.queue_name_prefix = "admin_production"

  # Enable locale fallbacks for I18n (makes lookups for any locale fall back to
  # the I18n.default_locale when a translation cannot be found).
  config.i18n.fallbacks = true

  # Don't log any deprecations.
  config.active_support.report_deprecations = false

  # Do not dump schema after migrations.
  config.active_record.dump_schema_after_migration = false

  # Enable DNS rebinding protection and other `Host` header attacks.
  # config.hosts = [
  #   "example.com",     # Allow requests from example.com
  #   /.*\.example\.com/ # Allow requests from subdomains like `www.example.com`
  # ]
  # Skip DNS rebinding protection for the default health check endpoint.
  # config.host_authorization = { exclude: ->(request) { request.path == "/up" } }
end
