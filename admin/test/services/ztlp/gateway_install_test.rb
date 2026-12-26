# frozen_string_literal: true

# Slice 5 of PLAN-services-wizard-and-helpdesk.md: the gateway install script.
#
# One copy-paste block a person runs (as root) on the gateway's box. It writes the same shape every
# production gateway runs today (compose, host networking, uid 1000, /data with a persistent QUIC
# cert, ZTLP_HMAC_SECRET_<ZONE> from .env), creates the identity inside the image only if there is
# none, and starts it. Secrets live ONLY in the .env block (mode 600), never in the compose file.
require "test_helper"
require "open3"

class GatewayInstallTest < ActiveSupport::TestCase
  RELAY = "relay-secret-NOT-hex_value"
  HEADER = "ab" * 32

  setup do
    @zone = Zone.primary
    @zone.update!(ns_addr: "203.0.113.10:23096", relay_addrs: [ "203.0.113.10:23095" ])
    @gw = @zone.gateways.create!(name: "www", kind: "rust_listen", status: "planned", host_note: "box",
                                 bind_port: 23_098, max_sessions: 50, punch: false, inject_headers: true,
                                 header_secret_ct: HEADER, policy_file: true,
                                 subject_map: [ "#{'cd' * 32}=steve" ])
    @svc = @gw.services.create!(name: "www", backend: "http://172.20.0.2:80", protocol: "http")
    @svc.policy_rules.create!(subject_type: "role", subject_value: "tech", position: 0)
  end

  def script(**kw) = Ztlp::GatewayInstall.script(@gw, relay_secret: RELAY, header_secret: HEADER, **kw)

  test "the script is valid bash and stops on the first error" do
    out, status = Open3.capture2e("bash", "-n", stdin_data: script)
    assert status.success?, "bash -n: #{out}"
    assert_match(/\Aset -euo pipefail$/, script.lines.grep(/\Aset /).first.to_s)
  end

  test "it installs into one directory per service name" do
    assert_includes script, "DIR=/opt/ztlp-gateway-www-#{@zone.name.tr('.', '-')}"
  end

  test "secrets appear only in the .env block, never in the compose file" do
    compose = Ztlp::GatewayInstall.compose(@gw)
    assert_not_includes compose, RELAY
    assert_not_includes compose, HEADER
    env_block = script[/cat > \.env <<'ZTLP_ENV'\n(.*?)\nZTLP_ENV/m, 1]
    assert_includes env_block, "#{Ztlp::ServiceRegistrar.relay_env_var(@zone)}=#{RELAY}"
    assert_includes env_block, "GATEWAY_HEADER_SECRET=#{HEADER}"
    assert_equal 1, script.scan(RELAY).size
    # SEC-122: the header secret appears exactly ONCE in the script — in the .env
    # block. At runtime it is extracted into a protected secret file via grep,
    # so the secret value itself does not appear a second time in the script text.
    # (The gateway command line carries only the file path, never the value.)
    assert_equal 1, script.scan(HEADER).size
    assert_includes script, "chmod 600 .env"
  end

  # SEC-122: the header-signing secret must never become a process argument
  # (ps//proc/<pid>/cmdline are world-readable on hosts permitting
  # cross-user inspection). The compose passes --header-hmac-secret-file with
  # the secret-file path DIRECTLY (not a Compose-interpolated env var, which
  # the generated .env never defines); the secret lives in a mode-600 file
  # mounted read-only at /run/secrets.
  test "SEC-122: the header secret rides a secret file, never the command line" do
    c = Ztlp::GatewayInstall.compose(@gw)
    assert_includes c, "- --header-hmac-secret-file"
    assert_includes c, "- #{Ztlp::GatewayInstall::HEADER_SECRET_FILE}"
    assert_not_includes c, "--header-hmac-secret\n", "the inline secret flag must be gone"
    assert_not_includes c, HEADER, "the secret value must never appear in the compose file"
    assert_includes c, "ZTLP_HEADER_SECRET_FILE: #{Ztlp::GatewayInstall::HEADER_SECRET_FILE}"
    assert_includes c, "- ./secrets:/run/secrets:ro"

    s = script
    assert_includes s, 'mkdir -p "$DIR/secrets"'
    assert_includes s, "grep -m1 '^GATEWAY_HEADER_SECRET=' .env | cut -d= -f2-"
    assert_includes s, '> "$DIR/secrets/ztlp_header_hmac_secret"'
    assert_includes s, 'chmod 600 "$DIR/secrets/ztlp_header_hmac_secret"'
    assert_includes s, 'chown -R 1000:1000 "$DIR/secrets"'
    # CodeRabbit #11: the gateway reads the secret file only at startup, so the
    # install script must force-recreate the container at the final up step —
    # `docker compose up -d` alone does not recreate an unchanged container.
    assert_includes s, "docker compose up -d --force-recreate"
    # Greptile P1: no `docker compose restart` before docker-compose.yml is
    # written — a fresh host would abort the script before keygen/enrollment.
    refute_includes s, "docker compose restart"
    # The command line carries only the file path.
    args = compose_args
    assert_includes args, "--header-hmac-secret-file"
    i = args.index("--header-hmac-secret-file")
    assert_equal Ztlp::GatewayInstall::HEADER_SECRET_FILE, args[i + 1]
    refute_includes args, HEADER
  end

  test "the compose file carries every parameter, production shape" do
    @gw.update!(image_tag: "ztlp-gateway-rust:v#{Ztlp::GatewayInstall::HEADER_SECRET_FILE_MIN_VERSION}")
    c = Ztlp::GatewayInstall.compose(@gw)
    [ "image: ztlp-gateway-rust:v#{Ztlp::GatewayInstall::HEADER_SECRET_FILE_MIN_VERSION}", "network_mode: host", 'user: "1000:1000"', "ZTLP_QUIC_CERT_DIR: /data/quic-cert",
      "#{Ztlp::ServiceRegistrar.relay_env_var(@zone)}: \"${#{Ztlp::ServiceRegistrar.relay_env_var(@zone)}}\"",
      "- ./data:/data", 'entrypoint: ["ztlp"]', "- listen", "- --gateway", "- 0.0.0.0:23098", "- /data/identity.json",
      "- www:172.20.0.2:80", "- 203.0.113.10:23096", "- 203.0.113.10:23095", "- --service-name", "- --zone",
      "- #{@zone.name}", "- --ns-register-name", "- www.#{@zone.name}", "- --max-sessions", "- \"50\"",
      "- --policy", "- /data/policy.toml", "- --no-punch", "- --http-inject-headers",
      "- --header-hmac-secret-file", "- #{Ztlp::GatewayInstall::HEADER_SECRET_FILE}",
      "- --admin-pubkey-email", "- \"#{'cd' * 32}=steve\"" ].each do |line|
      assert_includes c, line, "compose is missing #{line}"
    end
  end

  test "optional flags follow the settings" do
    @gw.update!(punch: true, inject_headers: false, header_secret_ct: nil, subject_map: nil, relay_addr: nil, policy_file: true)
    @zone.update!(relay_addrs: nil)
    c = Ztlp::GatewayInstall.compose(@gw)
    %w[--no-punch --http-inject-headers --header-hmac-secret-file --admin-pubkey-email --relay].each do |flag|
      assert_not_includes c, "- #{flag}\n", "#{flag} must be absent"
    end
    assert_not_includes Ztlp::GatewayInstall.script(@gw, relay_secret: RELAY, header_secret: nil), "GATEWAY_HEADER_SECRET"
  end

  test "the rendered policy goes to data/policy.toml" do
    assert_includes script, "cat > data/policy.toml <<'ZTLP_POLICY'"
    assert_includes script, 'allow = ["role:tech"]'
  end

  test "identity is created inside the image only when missing, then ownership and start" do
    s = script
    assert_match(%r{\[ -s data/identity\.json \] \|\| docker run --rm --user 0:0 -v "\$DIR/data:/data" --entrypoint ztlp "\$IMAGE" keygen --output /data/identity\.json}, s)
    assert s.index("keygen") < s.index("chown -R 1000:1000 data")
    assert s.index("chown -R 1000:1000 data") < s.index("docker compose up -d")
  end

  test "a missing image is explained instead of a docker error" do
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the docker pull/build fallback, not the secret-file gate.
    @gw.update!(image_tag: "registry.example.com/ztlp-gateway:1.2", inject_headers: false)
    assert_match(/docker image inspect "\$IMAGE" .*\|\| docker pull "\$IMAGE" \|\| \{/, script)
    assert_includes script, "load it on this box first"
  end

  # Gap 2 of the whoami UI walkthrough: ztlp-gateway-rust:<tag> is not on any registry, so a fresh box
  # could not get the default image. The script now builds it from the public GitHub release.
  test "the default image is built from the GitHub release when the box does not have it" do
    @gw.update!(image_tag: nil)
    s = script
    v = Gateway.default_image[/:(v[\d.]+)\z/, 1]
    assert_includes s, "https://github.com/priceflex/ztlp/releases/download/#{v}"
    assert_includes s, %(PKG="ztlp-#{v}-$ARCH-unknown-linux-gnu")
    assert_includes s, %("#{"https://github.com/priceflex/ztlp/releases/download/#{v}"}/$PKG.tar.gz")
    assert_includes s, "SHA256SUMS.txt"
    assert_match(/sha256sum -c/, s)
    assert_match(/x86_64\|amd64\) ARCH=x86_64/, s)
    assert_match(/aarch64\|arm64\) ARCH=aarch64/, s)
    assert_includes s, "FROM ubuntu:24.04"
    assert_match(/docker build .*"\$IMAGE"/, s)
    refute_match(/docker pull/, s, "there is nothing to pull for the panel's own image")
  end

  test "the release build only runs when the image is missing" do
    @gw.update!(image_tag: nil)
    s = script
    assert_match(/if ! docker image inspect "\$IMAGE" >\/dev\/null 2>&1; then\n.*Building/m, s)
  end

  test "a custom image is still pulled, never built from GitHub" do
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the docker pull vs GitHub build, not the secret-file gate.
    @gw.update!(image_tag: "registry.example.com/ztlp-gateway:1.2", inject_headers: false)
    s = script
    assert_match(/docker pull "\$IMAGE"/, s)
    refute_includes s, "github.com/priceflex/ztlp/releases"
  end

  test "the script with the release build is valid bash" do
    @gw.update!(image_tag: nil)
    out, status = Open3.capture2e("bash", "-n", stdin_data: script)
    assert status.success?, out
  end

  test "the policy update block has no secrets and restarts only the gateway" do
    u = Ztlp::GatewayInstall.policy_update_script(@gw)
    assert_not_includes u, RELAY
    assert_not_includes u, HEADER
    assert_includes u, "cat > data/policy.toml <<'ZTLP_POLICY'"
    assert_includes u, "docker compose restart"
    out, status = Open3.capture2e("bash", "-n", stdin_data: u)
    assert status.success?, out
  end

  test "the app side gets the same header secret and the audience" do
    assert_equal "ZTLP_GATEWAY_HEADER_SECRET=#{HEADER}\nZTLP_GATEWAY_AUDIENCE=www\n",
                 Ztlp::GatewayInstall.app_env(@gw, header_secret: HEADER)
  end

  test "prerequisites: the zone relay secret and a backend on every service" do
    assert_includes Ztlp::GatewayInstall.missing(@gw), "the #{@zone.name} relay secret is not set in the panel"
    @zone.update!(relay_secret_ct: RELAY)
    assert_empty Ztlp::GatewayInstall.missing(@gw.reload)
    @svc.update!(backend: nil)
    assert_includes Ztlp::GatewayInstall.missing(@gw.reload), "service www has no backend"
  end

  test "values that could break out of the heredoc are refused" do
    assert_raises(Ztlp::GatewayInstall::Unsafe) do
      Ztlp::GatewayInstall.script(@gw, relay_secret: "x\nZTLP_ENV\nrm -rf /", header_secret: HEADER)
    end
  end

  # Issue #128: the gateway verifies NS record signatures when it is given the zone's NS key.
  NS_KEY = "5a" * 32

  def compose_args = Ztlp::GatewayInstall.compose(@gw).lines.grep(/\A\s+- /).map { |l| l.strip.delete_prefix("- ").delete('"') }

  test "pins the zone's NS key on a gateway release that supports --ns-key" do
    @zone.update!(ns_pubkey_hex: NS_KEY)
    # Use an image at/above HEADER_SECRET_FILE_MIN_VERSION so the secret-file gate
    # does not fire; this test is specifically about the --ns-key gate.
    @gw.update!(image_tag: "ztlp-gateway-rust:v#{Ztlp::GatewayInstall::HEADER_SECRET_FILE_MIN_VERSION}")
    args = compose_args
    i = args.index("--ns-key")
    assert i, "expected --ns-key in #{args.inspect}"
    assert_equal NS_KEY, args[i + 1]
  end

  test "never passes --ns-key to an older release: it would refuse to start" do
    @zone.update!(ns_pubkey_hex: NS_KEY)
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the --ns-key gate, not the secret-file gate.
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.36.0", inject_headers: false)
    refute_includes compose_args, "--ns-key"
  end

  test "no --ns-key for v0.37.x: those releases were tagged before the flag existed" do
    @zone.update!(ns_pubkey_hex: NS_KEY)
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the --ns-key gate, not the secret-file gate.
    @gw.update!(inject_headers: false)
    %w[v0.37.0 v0.37.1 v0.37.2].each do |v|
      @gw.update!(image_tag: "ztlp-gateway-rust:#{v}")
      refute_includes compose_args, "--ns-key", "#{v} rejects --ns-key and would not start"
    end
  end

  # SEC-25: a configured NS key must never be silently dropped. An unknown
  # (custom) image without an explicit capability statement stops generation.
  test "SEC-25: a custom image with an unknown version and a configured NS key stops generation" do
    @zone.update!(ns_pubkey_hex: NS_KEY)
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the --ns-key gate, not the secret-file gate.
    @gw.update!(image_tag: "registry.example/gw:latest", inject_headers: false)
    # SEC-25/SEC-29: establish the no-opt-in condition explicitly. If the test
    # process inherits ZTLP_GATEWAY_CUSTOM_NS_KEY=1, compose_args emits
    # --ns-key instead of raising, and this assertion fails. Save, remove,
    # restore in ensure so the test is independent of the surrounding env.
    old = ENV["ZTLP_GATEWAY_CUSTOM_NS_KEY"]
    ENV.delete("ZTLP_GATEWAY_CUSTOM_NS_KEY")
    err = assert_raises(Ztlp::GatewayInstall::Unsafe) { compose_args }
    assert_match(/ns-key/, err.message)
    assert_match(/ZTLP_GATEWAY_CUSTOM_NS_KEY/, err.message)
  ensure
    old.nil? ? ENV.delete("ZTLP_GATEWAY_CUSTOM_NS_KEY") : ENV["ZTLP_GATEWAY_CUSTOM_NS_KEY"] = old
  end

  test "SEC-25: an explicitly confirmed custom build gets --ns-key" do
    @zone.update!(ns_pubkey_hex: NS_KEY)
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the --ns-key gate, not the secret-file gate.
    @gw.update!(image_tag: "registry.example/gw:latest", inject_headers: false)
    old = ENV["ZTLP_GATEWAY_CUSTOM_NS_KEY"]
    ENV["ZTLP_GATEWAY_CUSTOM_NS_KEY"] = "1"
    args = compose_args
    i = args.index("--ns-key")
    assert i, "expected --ns-key in #{args.inspect}"
    assert_equal NS_KEY, args[i + 1]
  ensure
    old.nil? ? ENV.delete("ZTLP_GATEWAY_CUSTOM_NS_KEY") : ENV["ZTLP_GATEWAY_CUSTOM_NS_KEY"] = old
  end

  test "SEC-25: the same custom image still installs when the zone has no NS key" do
    @zone.update!(ns_pubkey_hex: nil)
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the --ns-key gate, not the secret-file gate.
    @gw.update!(image_tag: "registry.example/gw:latest", inject_headers: false)
    refute_includes compose_args, "--ns-key"
  end

  test "no --ns-key for a custom image whose version is unknown" do
    @zone.update!(ns_pubkey_hex: nil)
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the --ns-key gate, not the secret-file gate.
    @gw.update!(image_tag: "registry.example/gw:latest", inject_headers: false)
    refute_includes compose_args, "--ns-key"
  end

  test "no --ns-key when the zone has no NS key yet" do
    @zone.update!(ns_pubkey_hex: nil)
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the --ns-key gate, not the secret-file gate.
    @gw.update!(image_tag: "ztlp-gateway-rust:v#{Ztlp::GatewayInstall::NS_KEY_MIN_VERSION}", inject_headers: false)
    refute_includes compose_args, "--ns-key"
  end

  test "a malformed zone NS key is refused, not written into the compose file" do
    @zone.update_columns(ns_pubkey_hex: "zz; rm -rf /")
    # Use inject_headers: false so the header-secret-file gate does not fire;
    # this test is specifically about the NS-key validation, not the secret-file gate.
    @gw.update!(image_tag: "ztlp-gateway-rust:v#{Ztlp::GatewayInstall::NS_KEY_MIN_VERSION}", inject_headers: false)
    refute_includes compose_args, "--ns-key"
  end

  # CodeRabbit #2/#12a: the --header-hmac-secret-file flag only exists in
  # releases at/above HEADER_SECRET_FILE_MIN_VERSION. An older release (or an
  # unconfirmed custom image) rejects the unknown flag and would not start, so
  # generation stops with a clear error instead of emitting a broken command.
  #
  # NOTE: the version gate only applies when the gateway injects headers.
  # Most of these tests use inject_headers: true fixtures, so the gate fires.
  test "CodeRabbit #2: a header-injecting install on an older release stops generation" do
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.40.1")
    err = assert_raises(Ztlp::GatewayInstall::Unsafe) { compose_args }
    assert_match(/header-hmac-secret-file/, err.message)
    assert_match(/v#{Regexp.escape(Ztlp::GatewayInstall::HEADER_SECRET_FILE_MIN_VERSION)}/, err.message)
  end

  test "CodeRabbit #2: the flag IS emitted on a release at or above the minimum" do
    @gw.update!(image_tag: "ztlp-gateway-rust:v#{Ztlp::GatewayInstall::HEADER_SECRET_FILE_MIN_VERSION}")
    args = compose_args
    assert_includes args, "--header-hmac-secret-file"
    i = args.index("--header-hmac-secret-file")
    assert_equal Ztlp::GatewayInstall::HEADER_SECRET_FILE, args[i + 1]
  end

  test "CodeRabbit #2: a non-header gateway on an old image is unaffected" do
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.36.0", inject_headers: false)
    c = Ztlp::GatewayInstall.compose(@gw)
    refute_includes c, "--header-hmac-secret-file"
  end

  test "CodeRabbit #2: a custom image needs an explicit opt-in for the secret-file flag" do
    @gw.update!(image_tag: "registry.example/gw:latest", inject_headers: true)
    old = ENV["ZTLP_GATEWAY_CUSTOM_HEADER_SECRET_FILE"]
    ENV.delete("ZTLP_GATEWAY_CUSTOM_HEADER_SECRET_FILE")
    err = assert_raises(Ztlp::GatewayInstall::Unsafe) { compose_args }
    assert_match(/ZTLP_GATEWAY_CUSTOM_HEADER_SECRET_FILE/, err.message)

    ENV["ZTLP_GATEWAY_CUSTOM_HEADER_SECRET_FILE"] = "1"
    args = compose_args
    assert_includes args, "--header-hmac-secret-file"
  ensure
    old.nil? ? ENV.delete("ZTLP_GATEWAY_CUSTOM_HEADER_SECRET_FILE") : ENV["ZTLP_GATEWAY_CUSTOM_HEADER_SECRET_FILE"] = old
  end

  test "the default image supports the secret-file flag" do
    assert Gem::Version.new(Gateway.default_image[/:(v[\d.]+)\z/, 1].delete_prefix("v")) >=
           Gem::Version.new(Ztlp::GatewayInstall::HEADER_SECRET_FILE_MIN_VERSION),
           "Gateway.default_image must be a release that accepts --header-hmac-secret-file"
  end
end
