# frozen_string_literal: true

# docs/PLAN-gateway-tokens.md 4a: the install script registers the gateway's name with a one-time
# gateway token (`ztlp gateway enroll`) before it starts the gateway. On images without that
# subcommand (or a zone without an enrollment secret) the script keeps today's shape and prints the
# gateway's key with the filled-in `ztlp-bootstrap --allow-gateway` backup command.
require "test_helper"
require "open3"
require "tmpdir"

class GatewayInstallTokenTest < ActiveSupport::TestCase
  RELAY = "relay-secret-NOT-hex_value"
  HEADER = "ab" * 32
  ENROLL_SECRET = "07" * 32

  setup do
    @zone = Zone.primary
    @zone.update!(ns_addr: "203.0.113.10:23096", relay_addrs: [ "203.0.113.10:23095" ], relay_secret_ct: RELAY,
                  enrollment_secret_ct: ENROLL_SECRET)
    # SEC-122: header-injecting installs require an image that accepts
    # --header-hmac-secret-file (v0.41.0+). v0.41.0 is also above the
    # `ztlp gateway enroll` minimum (v0.39.0), so the enroll path still works.
    @gw = @zone.gateways.create!(name: "www", kind: "rust_listen", status: "planned", inject_headers: true,
                                 header_secret_ct: HEADER, policy_file: true,
                                 image_tag: "ztlp-gateway-rust:v#{Ztlp::GatewayInstall::HEADER_SECRET_FILE_MIN_VERSION}")
    @gw.services.create!(name: "www", backend: "172.20.0.2:80", protocol: "http")
  end

  def token = @token ||= Ztlp::TokenMinter.to_uri(Ztlp::TokenMinter.mint(@zone, bound_name: @gw.ns_name, expires_at: 1.hour.from_now))
  def script(**kw) = Ztlp::GatewayInstall.script(@gw, relay_secret: RELAY, header_secret: HEADER, **kw)

  test "the enroll gate needs a release image at or above the first one with `ztlp gateway enroll`" do
    assert_equal "0.39.0", Ztlp::GatewayInstall::GATEWAY_ENROLL_MIN_VERSION
    assert Ztlp::GatewayInstall.gateway_enroll?(@gw)
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.39.1")
    assert Ztlp::GatewayInstall.gateway_enroll?(@gw)
    # v0.38.0 was tagged before `ztlp gateway enroll` merged: its script would call a missing subcommand.
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.38.0")
    refute Ztlp::GatewayInstall.gateway_enroll?(@gw), "v0.38.0 has no `ztlp gateway enroll`"
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.37.2")
    refute Ztlp::GatewayInstall.gateway_enroll?(@gw)
    @gw.update!(image_tag: "registry.example/gw:latest")
    refute Ztlp::GatewayInstall.gateway_enroll?(@gw), "custom image: version unknown"
  end

  test "the enroll gate needs a well-formed zone enrollment secret" do
    @zone.update!(enrollment_secret_ct: nil)
    refute Ztlp::GatewayInstall.gateway_enroll?(@gw.reload)
    @zone.update!(enrollment_secret_ct: "zz" * 32)
    refute Ztlp::GatewayInstall.gateway_enroll?(@gw.reload)
  end

  test "with a token: written through a quoted heredoc, enrolled before start, shredded on both paths" do
    s = script(gateway_token: token)
    assert_includes s, "cat > data/gateway.token <<'ZTLP_TOKEN'\n#{token}\nZTLP_TOKEN\n"
    assert_equal 1, s.scan(token).size
    assert_includes s, "chmod 600 data/gateway.token"
    enroll = %(if ! docker run --rm --network host --user 1000:1000 -v "$DIR/data:/data" --entrypoint ztlp "$IMAGE" gateway enroll ) +
             %(--token-file /data/gateway.token --key /data/identity.json --name www.#{@zone.name} --ns-server 203.0.113.10:23096; then)
    assert_includes s, enroll
    assert_equal 1, s.scan("shred -u data/gateway.token 2>/dev/null || rm -f data/gateway.token").size
    assert_equal 2, s.scan(/^\s*ztlp_drop_token$/).size, "shredded on both docker outcomes"
    assert s.index(%(trap '[ -n "$ZTLP_TOKEN_DONE" ] || ztlp_drop_token)) < s.index("cat > data/gateway.token"),
           "cleanup is armed before the write"
    assert_match(/^\s*ztlp_drop_token\n\s*ZTLP_TOKEN_DONE=1\n/, s, "cleanup disarmed once this run removed its token")
    assert_includes s, "Nothing was started"
    assert_match(/Nothing was started.*" >&2\n\s*exit 1\nfi\n/, s)

    keygen = s.index("keygen --output /data/identity.json")
    tok = s.index("cat > data/gateway.token")
    chown = s.index("chown -R 1000:1000 data")
    run = s.index("gateway enroll")
    up = s.index("docker compose up -d")
    assert keygen < tok, "identity first"
    assert tok < chown, "the token must be readable by uid 1000 inside the container"
    assert chown < run
    assert run < up, "the gateway starts only after the name is registered"
    assert s.index("chmod 600 .env") < up
    refute_includes s, "--allow-gateway", "no backup block when the script enrolls"
  end

  test "the script with a token is valid bash" do
    out, status = Open3.capture2e("bash", "-n", stdin_data: script(gateway_token: token))
    assert status.success?, out
  end

  # Runs the generated enroll block (CodeRabbit #149) in a tmp dir with stub docker/chown on PATH.
  # An earlier EXIT handler (the release build's) is installed first and must still run.
  def run_enroll_block(docker_rc: 0, chown_rc: 0, after: "")
    block = Ztlp::GatewayInstall.send(:enroll_step, @gw, token)
    Dir.mktmpdir do |dir|
      bin = File.join(dir, "bin")
      FileUtils.mkdir_p([ bin, File.join(dir, "data") ])
      # The script cds into $DIR (not exported), so the stub writes relative to the working directory.
      File.write(File.join(bin, "docker"), "#!/bin/sh\nprintf '%s\\n' \"$@\" > docker-args\n" \
                                           "cp data/gateway.token seen-token\nexit #{docker_rc}\n")
      File.write(File.join(bin, "chown"), "#!/bin/sh\nexit #{chown_rc}\n")
      FileUtils.chmod(0o755, [ File.join(bin, "docker"), File.join(bin, "chown") ])
      prelude = "set -euo pipefail\nDIR=#{dir}\nIMAGE=img\ncd \"$DIR\"\numask 077\ntrap 'touch \"$DIR/prev-exit-ran\"' EXIT\n"
      out, status = Open3.capture2e({ "PATH" => "#{bin}:#{ENV.fetch('PATH')}" }, "bash", "-c", prelude + block + after)
      yield dir, out, status
    end
  end

  test "the token never outlives the enroll step, whatever fails" do
    run_enroll_block do |dir, out, status|
      assert status.success?, out
      assert_equal "#{token}\n", File.read(File.join(dir, "seen-token")), "docker saw the token"
      refute File.exist?(File.join(dir, "data", "gateway.token")), "shredded after enroll"
      assert File.exist?(File.join(dir, "prev-exit-ran")), "the earlier EXIT handler still runs"
    end
    run_enroll_block(docker_rc: 3) do |dir, out, status|
      refute status.success?
      assert_includes out, "Nothing was started"
      refute File.exist?(File.join(dir, "data", "gateway.token"))
      assert File.exist?(File.join(dir, "prev-exit-ran"))
    end
    run_enroll_block(chown_rc: 1) do |dir, _out, status|
      refute status.success?, "set -e stops at the failed chown"
      refute File.exist?(File.join(dir, "seen-token")), "enroll never ran"
      refute File.exist?(File.join(dir, "data", "gateway.token")), "the token is removed on the early exit too"
      assert File.exist?(File.join(dir, "prev-exit-ran"))
    end
  end

  # CodeRabbit #149: install A waits (sleep 8) after its enroll while install B, in the same directory,
  # writes its own token. A's EXIT handler must not delete B's token.
  test "after a successful enroll the EXIT handler leaves a later install's token alone" do
    run_enroll_block(after: "printf 'later\\n' > data/gateway.token\n") do |dir, out, status|
      assert status.success?, out
      assert_equal "#{token}\n", File.read(File.join(dir, "seen-token")), "docker saw this install's token"
      assert_equal "later\n", File.read(File.join(dir, "data", "gateway.token")), "the later token survives"
      assert File.exist?(File.join(dir, "prev-exit-ran")), "the earlier EXIT handler still runs"
    end
  end

  test "a hostile name server address reaches ztlp as one argument and runs nothing" do
    @zone.update_column(:ns_addr, "203.0.113.10:23096;touch pwned $(touch pwned2) `touch pwned3`")
    @gw.reload
    run_enroll_block do |dir, out, status|
      assert status.success?, out
      args = File.read(File.join(dir, "docker-args")).split("\n")
      assert_equal @zone.ns_addr, args[args.index("--ns-server") + 1]
      assert_equal "--ns-server", args[-2]
      %w[pwned pwned2 pwned3].each { |f| refute File.exist?(File.join(dir, f)), f }
    end
  end

  test "a bracketed IPv6 name server address stays one argument" do
    @gw.update!(ns_server: "[2001:db8::10]:23096")
    run_enroll_block do |dir, out, status|
      assert status.success?, out
      args = File.read(File.join(dir, "docker-args")).split("\n")
      assert_equal "[2001:db8::10]:23096", args[args.index("--ns-server") + 1]
    end
  end

  test "a token that is not a ztlp://enroll URI is refused" do
    [ "ztlp://enroll/abc\nZTLP_TOKEN\nrm -rf /", "https://example/x", "ztlp://enroll/#{'A' * 39}",
      "ztlp://enroll/#{'A' * 50}=", "ztlp://enroll/#{'A' * 50} x" ].each do |bad|
      assert_raises(Ztlp::GatewayInstall::Unsafe, bad.inspect) { script(gateway_token: bad) }
    end
  end

  test "without a token: today's script plus the key and the filled-in backup command" do
    # Older image: no --header-hmac-secret-file support, so headers are off for this script test.
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.37.2", inject_headers: false)
    s = script
    refute_includes s, "gateway enroll"
    refute_includes s, "gateway.token"
    assert_includes s, "sudo ./ztlp-bootstrap --allow-gateway www.#{@zone.name}=${GW_KEY}"
    assert_includes s, "or paste the key on this service's page in the panel."
    assert s.index("keygen --output") < s.index("GW_KEY=")
    assert s.index("GW_KEY=") < s.index("docker compose up -d")
    out, status = Open3.capture2e("bash", "-n", stdin_data: s)
    assert status.success?, out
  end

  test "the backup block reads the key keygen writes and never fails the script" do
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.37.2", inject_headers: false)
    block = script[/^GW_KEY=.*?or paste the key on this service's page in the panel\."\n/m]
    assert block, "backup block not found"
    key = "5f9412dd" + "0a" * 28
    Dir.mktmpdir do |dir|
      FileUtils.mkdir_p(File.join(dir, "data"))
      File.write(File.join(dir, "data", "identity.json"), JSON.pretty_generate(
        node_id: "11" * 16, static_private_key: "22" * 32, static_public_key: "33" * 32,
        ed25519_seed: "44" * 32, ed25519_public_key: key
      ))
      out, status = Open3.capture2e("bash", "-c", "set -euo pipefail\n#{block}", chdir: dir)
      assert status.success?, out
      assert_includes out, "Gateway key: #{key}"
      assert_includes out, "sudo ./ztlp-bootstrap --allow-gateway www.#{@zone.name}=#{key}"

      File.write(File.join(dir, "data", "identity.json"), "{}")
      out, status = Open3.capture2e("bash", "-c", "set -euo pipefail\n#{block}", chdir: dir)
      assert status.success?, out
      assert_includes out, "Gateway key: <not found: open data/identity.json and copy ed25519_public_key>"
    end
  end

  # Releases before v0.37.1 do not read keygen's ed25519_seed: `ztlp listen` makes a NEW signing key on
  # first start, so the key keygen printed is not the one the name server must reserve.
  test "an image older than v0.37.1 does not print keygen's key as the reservation key" do
    @gw.update!(image_tag: "ztlp-gateway-rust:v0.36.0", inject_headers: false)
    s = script
    refute_includes s, "--allow-gateway www.#{@zone.name}=${GW_KEY}"
    assert_match(/creates its signing key on first start/, s)
    out, status = Open3.capture2e("bash", "-n", stdin_data: s)
    assert status.success?, out
  end
end
