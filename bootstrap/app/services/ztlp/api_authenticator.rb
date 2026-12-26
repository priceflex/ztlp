# frozen_string_literal: true

# Ztlp::ApiAuthenticator — verifies a request against the ZTLP-secured
# per-zone HMAC contract.
#
# This is the request-time half of the BS-PR-2 API auth design (see
# the bootstrap workstream in `~/hermes_session_handoff.md`). The
# allowlist half lives in the `ApiClient` model.
#
# ## Contract (v1)
#
# Caller sets the following request headers:
#
#     X-ZTLP-Zone:      <zone-id, e.g. "acme.ztlp">
#     X-ZTLP-Client:    <api_clients.name, e.g. "z2ls.acme">
#     X-ZTLP-Timestamp: <unix-seconds, integer>
#     X-ZTLP-Nonce:     <32-char hex, unique per request>
#     X-ZTLP-Signature: <hex HMAC-SHA256 over the canonical message>
#
# Canonical signed message (newline-joined):
#
#     METHOD\n
#     PATH\n
#     X-ZTLP-Zone\n
#     X-ZTLP-Client\n
#     X-ZTLP-Timestamp\n
#     X-ZTLP-Nonce\n
#     SHA256_HEX(body)
#
# `METHOD` is upper-cased. `PATH` is request path + query string
# (matches `request.fullpath`). `SHA256_HEX(body)` is the lower-case
# hex digest of the raw request body (empty string → digest of `""`).
#
# The HMAC key is the per-zone primary secret returned by the same
# resolution rule the gateway uses
# (`ZTLP_HMAC_SECRET_<UPCASE_SLUGIFIED_ZONE>` env var, first
# comma-separated entry). This keeps Bootstrap, gateway, and relay
# all reading from the same secret store.
#
# ## Why this design
#
# * **No API keys.** Per Steve's brief — the credential is the
#   per-zone HMAC secret already in use elsewhere in the stack.
# * **Replay protection** via the 5-minute timestamp window. Without
#   it an intercepted request could be re-sent indefinitely.
# * **Body integrity** via the body-digest line. Without it an
#   attacker could swap the POST body of an in-flight signed request.
# * **`(zone, name)` allowlist on top of HMAC.** Mathematically the
#   HMAC alone is enough; the allowlist gives operators a kill
#   switch ("revoke this client") without needing to rotate the
#   per-zone secret.
#
# ## What this does NOT do
#
# * No mTLS. The HMAC is the only credential.
# * No request-rate limiting. That belongs in Rack::Attack at the
#   controller layer (BS-PR-3 will add it for `POST /api/v1/enrollment_tokens`).
# * No Ed25519 path. The `api_clients.ed25519_pubkey` column is
#   reserved for a future BS-PR-7+ variant; v1 ignores it.
module Ztlp
  class ApiAuthenticator
    # Replay window — accept timestamps within ±5 minutes of "now".
    # Tighter is more secure but trips up clients whose clock drifts;
    # 5 minutes is the same window the relay's V1/V2 GATEWAY_REGISTER
    # path uses.
    DEFAULT_CLOCK_SKEW_SECONDS = 300

    # Nonce cache — used nonces are stored here with a TTL covering the
    # FULL acceptance interval of the signed timestamp (clock skew on
    # both sides plus inclusive boundary), so a nonce stays claimed
    # until the request it belongs to is definitively outside the
    # window in which it could be accepted.  This prevents replay
    # attacks (CWE-840) within the accepted time window.
    # Key format: "api_auth:nonce:<canonical-ts>:<nonce>"
    # The canonical timestamp (rounded to the second) is part of the
    # key to avoid cross-contamination when a client re-signs the same
    # logical request with a fresh nonce at a different second.
    NONCE_CACHE_PREFIX = "api_auth:nonce:"

    # SEC-143: extra retention beyond the clock-skew window so a nonce
    # is still claimed at the inclusive boundary moment when a request
    # signed at now-skew is re-presented at now+skew (total span
    # 2*skew). Without this margin a replay landing in the last second
    # of the acceptance window could slip through after the claim
    # expired.
    NONCE_RETENTION_MARGIN_SECONDS = 60

    # Concrete error classes the controller can rescue from.
    Result = Struct.new(:ok?, :client, :reason, keyword_init: true) do
      def self.success(client) = new(ok?: true,  client: client, reason: nil)
      def self.failure(reason) = new(ok?: false, client: nil,    reason: reason)
    end

    def initialize(request, clock_skew: DEFAULT_CLOCK_SKEW_SECONDS, now: Time.current)
      @request = request
      @clock_skew = clock_skew
      @now = now
    end

    # Verify the request. Returns a `Result` struct — `.ok?` is the
    # high-level signal; `.client` is the authenticated `ApiClient`
    # row; `.reason` is a short symbol useful for log emission but NOT
    # for response bodies (don't leak it to the caller — return a
    # generic 401).
    def authenticate
      zone      = header("X-ZTLP-Zone")
      client    = header("X-ZTLP-Client")
      ts_raw    = header("X-ZTLP-Timestamp")
      nonce     = header("X-ZTLP-Nonce")
      provided  = header("X-ZTLP-Signature")

      return Result.failure(:missing_header) if [zone, client, ts_raw, nonce, provided].any?(&:blank?)

      ts = Integer(ts_raw, exception: false)
      return Result.failure(:bad_timestamp) if ts.nil?

      return Result.failure(:expired_timestamp) if (ts - @now.to_i).abs > @clock_skew

      # Replay protection — atomically claim the nonce. SEC-143: the
      # old flow was check-then-write (exists? -> mark), a race two
      # concurrent requests could both pass. Claiming BEFORE verifying
      # the signature is safe here: a request with a bad signature is
      # rejected anyway, and its nonce being burned prevents an
      # attacker from keeping a valid nonce warm. Atomic add is the
      # single source of truth for the race.
      return Result.failure(:replayed_nonce) unless claim_nonce!(nonce, ts)

      api_client = ApiClient.find_active(zone: zone, name: client)
      return Result.failure(:unknown_client) unless api_client

      # SEC-141: bind the credential to the authenticated client's own
      # identity. When the client row carries a per-client secret
      # (secret_hex), verify the signature against THAT secret — not the
      # shared per-zone secret — so deactivating this client row actually
      # revokes its access even while other clients in the same zone
      # remain active. Legacy rows without a per-client secret fall back
      # to the shared zone secret (documented migration path: rotate).
      secret = if api_client.signing_secret.present?
                 api_client.signing_secret
               else
                 resolve_zone_secret(zone)
               end
      return Result.failure(:no_zone_secret) if secret.blank?

      expected = compute_hmac(secret, ts: ts, nonce: nonce, zone: zone, client: client)

      unless secure_compare(expected, provided)
        return Result.failure(:bad_signature)
      end

      api_client.touch_last_used!
      Result.success(api_client)
    end

    # Public helper: same canonical signing rule the authenticator
    # verifies against. Useful for tests + for the Z2LS-side signing
    # docs in `docs/enrollment_token_lifecycle.md` (and the BS-PR-6
    # runbook).
    def self.canonical_signing_string(method:, path:, zone:, client:, timestamp:, nonce:, body:)
      body_digest = Digest::SHA256.hexdigest(body.to_s)

      [
        method.to_s.upcase,
        path.to_s,
        zone.to_s,
        client.to_s,
        timestamp.to_s,
        nonce.to_s,
        body_digest
      ].join("\n")
    end

    # Public helper for tests + for Z2LS clients in Ruby land.
    def self.sign(method:, path:, zone:, client:, timestamp:, nonce:, body:, secret:)
      msg = canonical_signing_string(
        method: method, path: path, zone: zone,
        client: client, timestamp: timestamp, nonce: nonce,
        body: body
      )

      OpenSSL::HMAC.hexdigest("SHA256", secret, msg)
    end

    # Public helper: zone → env var name. Same rule as
    # `ZtlpGateway.HmacSecrets.slugify_zone/1` and
    # `ZtlpRelay.HmacSecrets.slugify_zone/1`.
    def self.slugify_zone(zone)
      zone.to_s.upcase.gsub(/[^A-Z0-9]+/, "_").sub(/\A_/, "").sub(/_\z/, "")
    end

    # SEC-142: collision-free zone → env var name. The legacy
    # `slugify_zone` collapses every non-alphanumeric run to a single
    # underscore, so distinct zone names like "acme.ztlp" and
    # "acme-ztlp" (or "acme.ztlp" vs "acme_ztlp") map to the SAME
    # selector and would share a credential. This variant keeps the
    # legacy rule for compatibility but appends a short digest of the
    # EXACT zone name whenever the legacy slug is ambiguous — i.e. when
    # more than one distinct zone could produce it.
    #
    # For the common case (a single zone per slug) the result is
    # identical to `slugify_zone`, so existing deployments keep their
    # env var names. When a collision exists, the affected zones get
    # distinct selectors and the operator must configure both.
    def self.unambiguous_zone_slug(zone, known_zones: nil)
      legacy = slugify_zone(zone)
      return legacy if known_zones.nil?

      # Count how many distinct known zones collapse to this legacy slug.
      collisions = known_zones.count { |z| slugify_zone(z) == legacy }
      return legacy if collisions <= 1

      # Ambiguous: append a digest suffix derived from the exact zone.
      digest = Digest::SHA256.hexdigest(zone.to_s)[0, 8]
      "#{legacy}_#{digest}"
    end

    # Resolve the per-zone primary secret. Reads the same env var the
    # gateway and relay read. First comma-separated entry is primary;
    # we accept hex (64 chars) and raw, matching the gateway's
    # decoding rules. (`base64:` prefix support is omitted in v1 —
    # add it when an operator actually needs it.)
    #
    # SEC-142: when multiple configured zones collapse to the same
    # legacy slug, resolve through the exact zone name so distinct
    # zones never share a credential selector.
    def self.resolve_zone_secret(zone)
      env_key = zone_secret_env_key(zone)
      raw = ENV[env_key]
      return nil if raw.blank?

      primary = raw.split(",").first.to_s.strip
      return nil if primary.empty?

      if primary.length == 64 && primary.match?(/\A[0-9a-fA-F]+\z/)
        [primary].pack("H*")
      else
        primary
      end
    end

    # SEC-142: the env var name for a zone's secret. Uses the legacy
    # slug when unambiguous; otherwise a digest-suffixed variant so
    # colliding zones select distinct credentials.
    def self.zone_secret_env_key(zone)
      "ZTLP_HMAC_SECRET_#{unambiguous_zone_slug(zone, known_zones: configured_zone_names)}"
    end

    # SEC-142: the set of zone names this process knows about, used to
    # detect slug collisions. Sources: every Network row's zone plus
    # every ApiClient row's zone. Cached per-process; the cache resets
    # whenever a Network or ApiClient row is created/destroyed so a
    # newly-added zone is detected without a restart.
    #
    # Greptile #10: the cache is per-process, and the model callbacks
    # only clear the LOCAL process. With WEB_CONCURRENCY > 1, other
    # workers keep the stale list. To bound the staleness window we
    # cache with a short TTL (ZONE_CACHE_TTL_SECONDS) instead of
    # indefinitely — workers re-read the zone list at most every TTL
    # seconds, so a newly-added colliding zone is picked up by all
    # workers within that window even without shared invalidation.
    ZONE_CACHE_TTL_SECONDS = 60

    def self.configured_zone_names
      return @configured_zone_names if @configured_zone_names && zone_cache_fresh?

      names = Network.distinct.pluck(:zone).compact
      names.concat(ApiClient.distinct.pluck(:zone).compact)
      @configured_zone_names = names.uniq
      @zone_cache_written_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      @configured_zone_names
    rescue StandardError
      []
    end

    # SEC-142: invalidate the cached zone list (called from model
    # callbacks and from tests).
    def self.reset_configured_zone_names!
      @configured_zone_names = nil
      @zone_cache_written_at = nil
    end

    def self.zone_cache_fresh?
      return false unless @zone_cache_written_at

      (Process.clock_gettime(Process::CLOCK_MONOTONIC) - @zone_cache_written_at) < ZONE_CACHE_TTL_SECONDS
    end

    private

    def header(name)
      # `request.headers[]` accepts the literal HTTP header name; in
      # tests we may receive a hash directly.
      if @request.respond_to?(:headers)
        @request.headers[name]
      else
        @request[name]
      end
    end

    def body_for_digest
      if @request.respond_to?(:raw_post)
        @request.raw_post
      elsif @request.respond_to?(:body)
        body = @request.body.read
        @request.body.rewind if @request.body.respond_to?(:rewind)
        body
      else
        ""
      end
    end

    def request_method
      @request.request_method.to_s.upcase
    end

    def request_path
      # Use `fullpath` so query strings are included.
      @request.fullpath
    end

    def compute_hmac(secret, ts:, nonce:, zone:, client:)
      self.class.sign(
        method: request_method,
        path: request_path,
        zone: zone,
        client: client,
        timestamp: ts,
        nonce: nonce,
        body: body_for_digest,
        secret: secret
      )
    end

    def resolve_zone_secret(zone)
      self.class.resolve_zone_secret(zone)
    end

    # Constant-time string compare — uses ActiveSupport's wrapper if
    # available (ships with Rails 7.1) and falls back to a manual
    # loop for symmetry.
    def secure_compare(a, b)
      return false if a.nil? || b.nil? || a.bytesize != b.bytesize

      ActiveSupport::SecurityUtils.secure_compare(a, b)
    end

    # ── Replay protection helpers ─────────────────────────────────

    def nonce_cache_key(nonce, ts)
      "#{NONCE_CACHE_PREFIX}#{ts}:#{nonce}"
    end

    # SEC-143: atomically claim a nonce. Returns true if this caller
    # won the claim (nonce was previously unused), false if the nonce
    # was already claimed.
    #
    # Uses Rails.cache#add, which is atomic add-if-absent on every
    # Rails cache store (memcached, Redis, SQL, in-memory). This closes
    # the check-then-write race the old exists?/write pair had: two
    # concurrent requests presenting the same nonce can no longer both
    # pass — exactly one wins the add.
    #
    # TTL (SEC-143): the claim must outlive the FULL acceptance window
    # of the signed timestamp. A request signed at `ts` is accepted
    # while |now - ts| <= skew, i.e. from now = ts-skew to now = ts+skew
    # (inclusive). The claim is written at now (which may be as early as
    # ts-skew), so it must survive until ts+skew — that is up to
    # 2*@clock_skew seconds from write time. The extra
    # NONCE_RETENTION_MARGIN_SECONDS covers boundary rounding and
    # clock drift between the request signer and this process.
    #
    # Test-environment fallback: the test suite configures Rails.cache
    # as a NullStore (no-op read/write), which does not implement
    # `add`. Rather than silently disabling replay protection in test,
    # fall back to an in-process store so the race window is still
    # closed within a single test process — the semantics the
    # controller tests exercise.
    #
    # NOTE (SEC-143 / Greptile #3): the in-process fallback is only
    # safe within a single process. When running with WEB_CONCURRENCY > 1,
    # configure a SHARED cache store (Redis, Memcached, SQL) so all
    # workers see the same nonce claims. The fallback exists for the
    # test env (NullStore) and single-process development only.
    def claim_nonce!(nonce, ts)
      # The claim must survive from now (write time) until ts + clock_skew
      # (the last moment the request is still acceptable). Since now can be
      # as early as ts - clock_skew, the TTL must be up to 2*clock_skew.
      # We compute the exact remaining window: (ts + clock_skew) - now.
      remaining_window = (ts + @clock_skew) - @now.to_i
      ttl = [remaining_window + NONCE_RETENTION_MARGIN_SECONDS, @clock_skew + NONCE_RETENTION_MARGIN_SECONDS].max

      store = Rails.cache
      if store.respond_to?(:add)
        # `add` returns nil (or false) when the key already exists, and
        # the stored value when the add succeeded.
        result = store.add(nonce_cache_key(nonce, ts), 1, expires_in: ttl)
        # Normalize: some stores return nil/false on collision, truthy
        # on success. Treat any falsey result as "already claimed".
        !result.nil? && result != false
      else
        fallback_claim!(nonce_cache_key(nonce, ts), ttl)
      end
    end

    # In-process nonce claim used when the configured cache store does
    # not support atomic `add` (e.g. ActiveSupport::Cache::NullStore in
    # the test env). Mutex-guarded so concurrent requests within the
    # process still cannot both win the claim. The store is CLASS-level
    # because the controller constructs a fresh authenticator per
    # request — an instance-level store would never see a prior claim.
    def fallback_claim!(key, ttl)
      self.class.fallback_claim!(key, ttl)
    end

    def self.fallback_claim!(key, ttl)
      @fallback_mutex ||= Mutex.new
      @fallback_mutex.synchronize do
        @fallback_store ||= {}
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        @fallback_store.delete_if { |_k, exp| exp <= now }
        return false if @fallback_store.key?(key)

        @fallback_store[key] = now + ttl
        true
      end
    end

    # Test hook: clear the in-process fallback nonce store.
    def self.reset_fallback_nonce_store!
      @fallback_mutex&.synchronize { @fallback_store&.clear }
    end

    # Kept for backward compatibility / debugging. Prefer claim_nonce!.
    def nonce_used?(nonce, ts)
      Rails.cache.read(nonce_cache_key(nonce, ts))
    end

    # Kept for backward compatibility / debugging. Prefer claim_nonce!.
    def mark_nonce_used!(nonce, ts)
      Rails.cache.write(nonce_cache_key(nonce, ts), 1, expires_in: @clock_skew + NONCE_RETENTION_MARGIN_SECONDS)
    end
  end
end
