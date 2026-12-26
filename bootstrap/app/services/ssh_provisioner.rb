# frozen_string_literal: true

require "net/ssh"
require "net/scp"
require "tempfile"
require "ipaddr"

# Provisions machines via SSH: installs Docker, deploys ZTLP components,
# generates configs, and manages containers.
#
# Handles non-root SSH users by detecting sudo availability and prefixing
# privileged commands automatically. Images are transferred via docker save/load
# over SCP when not available on a registry.
class SshProvisioner
  class ProvisionError < StandardError; end

  DOCKER_IMAGES = {
    "ns"      => "priceflex/ztlp-ns",
    "relay"   => "priceflex/ztlp-relay",
    "gateway" => "priceflex/ztlp-gateway"
  }.freeze

  CONTAINER_NAMES = {
    "ns"      => "ztlp-ns",
    "relay"   => "ztlp-relay",
    "gateway" => "ztlp-gateway"
  }.freeze

  ZTLP_PORTS = {
    "ns"      => { udp: 23096, metrics: 9103 },
    "relay"   => { udp: 23095, mesh: 23096, metrics: 9101 },
    # Main gateway listener (prod): UDP 23097
    "gateway" => { udp: 23097, metrics: 9102 }
  }.freeze

  # Gateway sidecar ports — each machine gets a gateway for ZTLP-native metrics access.
  # Different roles use different ports so the relay can distinguish between
  # its own local gateway and remote gateways when forwarding HELLO packets.
  GATEWAY_SIDECAR_PORT = 23097          # Default (NS and dedicated gateway machines)
  GATEWAY_SIDECAR_RELAY_PORT = 23099    # Relay machines use a separate port

  # Returns the gateway sidecar port for a given machine based on its roles.
  def self.gateway_port_for(machine)
    machine.role_list.include?("relay") ? GATEWAY_SIDECAR_RELAY_PORT : GATEWAY_SIDECAR_PORT
  end

  attr_reader :machine, :deployment, :log_lines

  def initialize(machine, deployment: nil, tls_config: {})
    @machine = machine
    @deployment = deployment
    @tls_config = (tls_config || {}).with_indifferent_access
    @log_lines = []
    @sudo_prefix = nil
  end

  # Full provisioning: check connectivity, install Docker, deploy component
  def provision!(component)
    @deployment ||= machine.deployments.create!(
      component: component,
      status: "running",
      started_at: Time.current,
      docker_image: "#{DOCKER_IMAGES[component]}:latest"
    )

    machine.update!(status: "provisioning")
    log "Starting provisioning of #{component} on #{machine.hostname} (#{machine.ip_address})"

    with_ssh do |ssh|
      check_connectivity(ssh)
      detect_sudo(ssh)
      ensure_docker(ssh)
      load_or_pull_image(ssh, component)
      generate_and_upload_config(ssh, component)
      start_container(ssh, component)
      verify_health(ssh, component)

      # Deploy gateway sidecar for metrics access via ZTLP
      if %w[ns relay].include?(component)
        deploy_gateway_sidecar(ssh, component)
      end
    end

    deployment.finish!("success")
    machine.update!(status: "ready", last_error: nil, last_health_check_at: Time.current)
    audit!("deploy", status: "success", details: { component: component })
    log "✅ Provisioning complete for #{component}"
    true
  rescue StandardError => e
    log "❌ Provisioning failed: #{e.message}"
    deployment&.update!(status: "failed", finished_at: Time.current)
    deployment&.append_log("ERROR: #{e.message}")
    deployment&.save
    machine.update!(status: "error", last_error: e.message)
    audit!("deploy", status: "failure", details: { component: component, error: e.message })
    raise ProvisionError, e.message
  end

  # Test SSH connectivity only
  def test_connection!
    with_ssh do |ssh|
      check_connectivity(ssh)
    end
    audit!("ssh_test", status: "success")
    true
  rescue StandardError => e
    audit!("ssh_test", status: "failure", details: { error: e.message })
    raise ProvisionError, "SSH connection failed: #{e.message}"
  end

  # Check if Docker is installed on remote
  def check_docker
    with_ssh do |ssh|
      result = exec_remote(ssh, "docker --version 2>/dev/null")
      result[:exit_status] == 0
    end
  rescue StandardError
    false
  end

  private

  # Prefix a command with sudo if needed (non-root user)
  def sudo(cmd)
    @sudo_prefix ? "#{@sudo_prefix} #{cmd}" : cmd
  end

  def with_ssh(&block)
    options = ssh_options
    log "Connecting to #{machine.ssh_user}@#{machine.ip_address}:#{machine.ssh_port}"

    Net::SSH.start(machine.ip_address, machine.ssh_user, **options) do |ssh|
      yield ssh
    end
  ensure
    if @key_tempfile
      @key_tempfile.unlink rescue nil
      @key_tempfile = nil
    end
  end

  def ssh_options
    opts = {
      port: machine.ssh_port,
      non_interactive: true,
      timeout: 30
    }

    case machine.ssh_auth_method
    when "key"
      key_data = machine.ssh_private_key_ciphertext
      raise ProvisionError, "No SSH key configured" if key_data.blank?
      @key_tempfile = Tempfile.new("ztlp_ssh_key")
      @key_tempfile.write(key_data)
      @key_tempfile.close
      File.chmod(0o600, @key_tempfile.path)
      opts[:keys] = [@key_tempfile.path]
      opts[:keys_only] = true
    when "password"
      password = machine.ssh_password_ciphertext
      raise ProvisionError, "No SSH password configured" if password.blank?
      opts[:password] = password
    when "agent"
      # [CWE-284 oih-twuq] forward_agent exposes the Bootstrap process's
      # SSH-agent signing authority to whatever host we connect to for the
      # lifetime of the session -- it doesn't leak the private key file,
      # but the remote host CAN ask the agent to sign challenges for
      # connections to OTHER systems that trust the same identity. Machine
      # records (including ip_address) are user/admin editable, so without
      # a restriction here, a user could point a machine at an
      # attacker-controlled SSH server and have Bootstrap forward its
      # agent authority there -- a signing oracle for lateral access.
      #
      # This tool provisions ZTLP infrastructure, which is expected to
      # live on private/internal networks -- restrict agent forwarding to
      # RFC1918/private-range destinations only, mirroring the same
      # "don't trust user-controlled network destinations without an
      # allowlist" pattern already used for webhook URLs
      # (NotificationService.validate_webhook_url!). A machine that
      # genuinely needs to be reached over the public internet should use
      # key or password auth instead, neither of which grants this kind
      # of blanket delegated signing authority to the remote host.
      unless private_ssh_destination?(machine.ip_address)
        raise ProvisionError,
          "SSH agent forwarding is only allowed to private/internal network addresses " \
          "(machine #{machine.hostname} has ip_address=#{machine.ip_address}). " \
          "Use key or password authentication for machines reachable over the public internet."
      end
      opts[:forward_agent] = true
    end

    opts
  end

  # Is this address in a private/internal range that's safe to forward our
  # SSH agent's signing authority to? [CWE-284 oih-twuq]
  def private_ssh_destination?(ip_address)
    addr = IPAddr.new(ip_address)
    addr.loopback? || addr.private? || addr.link_local?
  rescue IPAddr::Error
    false
  end

  def check_connectivity(ssh)
    log "Checking connectivity..."
    result = exec_remote(ssh, "echo 'ztlp-bootstrap-ok' && uname -a")
    unless result[:stdout].include?("ztlp-bootstrap-ok")
      raise ProvisionError, "Connectivity check failed"
    end
    log "Connected: #{result[:stdout].lines.last&.strip}"
  end

  # Detect whether we need sudo and if it's available
  def detect_sudo(ssh)
    result = exec_remote(ssh, "id -u")
    uid = result[:stdout].strip.to_i

    if uid == 0
      @sudo_prefix = nil
      log "Running as root"
    else
      # Check if sudo is available and passwordless
      result = exec_remote(ssh, "sudo -n true 2>/dev/null && echo 'sudo-ok'")
      if result[:stdout].include?("sudo-ok")
        @sudo_prefix = "sudo"
        log "Running as #{machine.ssh_user} with sudo"
      else
        raise ProvisionError, "User '#{machine.ssh_user}' is not root and cannot sudo without password. " \
          "Add '#{machine.ssh_user} ALL=(ALL) NOPASSWD:ALL' to /etc/sudoers or connect as root."
      end
    end
  end

  def ensure_docker(ssh)
    log "Checking Docker installation..."
    result = exec_remote(ssh, "#{sudo('docker')} --version 2>/dev/null")

    if result[:exit_status] != 0
      log "Docker not found, installing..."
      install_docker(ssh)
    else
      log "Docker already installed: #{result[:stdout].strip}"
      machine.update!(docker_installed: true)
    end

    # Verify Docker daemon is running
    result = exec_remote(ssh, "#{sudo('docker')} info --format '{{.ServerVersion}}' 2>/dev/null")
    if result[:exit_status] != 0
      log "Starting Docker daemon..."
      exec_remote(ssh, sudo("systemctl start docker 2>/dev/null || service docker start 2>/dev/null"))
      sleep 3
      result = exec_remote(ssh, "#{sudo('docker')} info --format '{{.ServerVersion}}' 2>/dev/null")
      raise ProvisionError, "Docker daemon failed to start" if result[:exit_status] != 0
    end
    log "Docker daemon running: v#{result[:stdout].strip}"
  end

  def install_docker(ssh)
    # Use a single shell script to avoid sudo+redirect issues.
    # When sudo wraps individual commands, shell redirects (>) run as
    # the unprivileged user and fail to write to /etc. A heredoc script
    # run under sudo -E bash avoids this.
    script = <<~'BASH'
      set -e
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y -qq curl ca-certificates gnupg
      install -m 0755 -d /etc/apt/keyrings
      curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --batch --yes --dearmor -o /etc/apt/keyrings/docker.gpg
      chmod a+r /etc/apt/keyrings/docker.gpg
      echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" > /etc/apt/sources.list.d/docker.list
      apt-get update -qq
      apt-get install -y -qq docker-ce docker-ce-cli containerd.io
      systemctl enable docker
      systemctl start docker
    BASH

    log "Installing Docker via script..."
    result = exec_remote(ssh, "#{sudo('bash')} << 'DOCKER_INSTALL_EOF'\n#{script}DOCKER_INSTALL_EOF")

    if result[:exit_status] != 0
      raise ProvisionError, "Docker install failed:\n#{result[:stderr]}"
    end

    # Add SSH user to docker group so subsequent commands can run without sudo
    if @sudo_prefix
      exec_remote(ssh, sudo("usermod -aG docker #{machine.ssh_user}"))
      log "Added #{machine.ssh_user} to docker group"
    end

    machine.update!(docker_installed: true)
    log "Docker installed successfully"
  end

  # Try to pull from registry; if that fails, transfer via SCP
  def load_or_pull_image(ssh, component)
    image = "#{DOCKER_IMAGES[component]}:latest"

    # First try pulling from registry
    log "Attempting to pull image #{image}..."
    result = exec_remote(ssh, sudo("docker pull #{image} 2>&1"))

    if result[:exit_status] == 0
      log "Image pulled from registry"
      return
    end

    log "Registry pull failed, transferring image via SCP..."
    transfer_image(ssh, component)
  end

  # Transfer a pre-saved image tar to the remote machine via SCP and load it
  def transfer_image(ssh, component)
    image = "#{DOCKER_IMAGES[component]}:latest"

    # Look for pre-saved image tar (gzipped or plain)
    tar_path = find_image_tar(component)
    raise ProvisionError, "No image tar found for #{component}. " \
      "Save it with: docker save #{image} | gzip > /ztlp-images/ztlp-#{component}.tar.gz" unless tar_path

    tar_size = File.size(tar_path)
    compressed = tar_path.end_with?(".gz")
    log "Found image tar: #{tar_path} (#{(tar_size / 1024.0 / 1024.0).round(1)} MB#{compressed ? ', gzipped' : ''})"

    # SCP the tar to remote
    remote_tar = "/tmp/ztlp-#{component}-image.tar#{compressed ? '.gz' : ''}"
    log "Uploading image to remote (this may take a few minutes)..."

    ssh_opts = ssh_options
    Net::SCP.upload!(machine.ip_address, machine.ssh_user,
      tar_path, remote_tar, ssh: ssh_opts)

    # Load on remote (decompress if needed)
    log "Loading image on remote..."
    # Use sudo bash -c to ensure sudo covers the entire pipeline
    load_cmd = if compressed
      sudo("bash -c 'gunzip -c #{remote_tar} | docker load'")
    else
      sudo("bash -c 'docker load < #{remote_tar}'")
    end

    result = exec_remote(ssh, load_cmd)
    if result[:exit_status] != 0
      raise ProvisionError, "Failed to load Docker image: #{result[:stderr]}"
    end

    # Clean up remote tar
    exec_remote(ssh, "rm -f #{remote_tar}")

    log "Image #{image} loaded on remote"
  end

  # Search for a pre-saved image tar file in known locations
  def find_image_tar(component)
    search_paths = [
      "/ztlp-images/ztlp-#{component}.tar.gz",
      "/ztlp-images/ztlp-#{component}.tar",
      "/tmp/ztlp-images/ztlp-#{component}.tar.gz",
      "/tmp/ztlp-images/ztlp-#{component}.tar",
      Rails.root.join("tmp", "ztlp-#{component}.tar.gz").to_s,
      Rails.root.join("tmp", "ztlp-#{component}.tar").to_s
    ]

    search_paths.find { |p| File.exist?(p) }
  end

  def generate_and_upload_config(ssh, component)
    config = generate_config(component)
    # SEC-40: never persist the enrollment secret in deployment history.
    # Store a redacted snapshot — the real config still goes to the
    # remote host below; only the stored copy is masked.
    deployment&.update!(config_generated: redact_config_snapshot(config))

    remote_dir = "/etc/ztlp"
    config_path = "#{remote_dir}/#{component}.env"

    log "Uploading config to #{config_path}..."
    exec_remote(ssh, sudo("mkdir -p #{remote_dir}"))
    exec_remote(ssh, sudo("tee #{config_path} > /dev/null << 'ZTLP_CONFIG_EOF'\n#{config}\nZTLP_CONFIG_EOF"))
    exec_remote(ssh, sudo("chmod 600 #{config_path}"))
    log "Config uploaded"
  end

  def generate_config(component)
    network = machine.network
    ns_machines = network.ns_machines
    relay_machines = network.relay_machines

    config_output = case component
    when "ns"
      # [SAST: wdx-svfn fix] Previously always generated `false` here,
      # meaning every Bootstrap-provisioned NS defaulted to OPEN
      # registration unless an operator manually fixed it post-deploy.
      # SEC-41: fail CLOSED. An NS with no enrollment secret would
      # accept unauthenticated registrations, so provisioning an NS
      # without a configured secret is a hard error instead of
      # silently emitting REQUIRE_REGISTRATION_AUTH=false.
      secret = network.enrollment_secret
      if secret.blank?
        raise ProvisionError,
          "Cannot provision NS for zone #{network.zone}: enrollment secret is missing. " \
          "Generate one on the Network record first — registration auth is required " \
          "and provisioning fails closed rather than allowing unauthenticated registration."
      end
      lines = [
        "ZTLP_NS_ZONE=#{network.zone}",
        "ZTLP_NS_PORT=#{ZTLP_PORTS['ns'][:udp]}",
        "ZTLP_NS_STORAGE_MODE=ram_copies",
        "ZTLP_NS_LOG_FORMAT=json",
        "ZTLP_METRICS_PORT=#{ZTLP_PORTS['ns'][:metrics]}",
        "ZTLP_NS_REQUIRE_REGISTRATION_AUTH=true"
      ]
      lines << "ZTLP_ENROLLMENT_SECRET=#{secret}"
      peers = ns_machines.reject { |m| m.id == machine.id }
      if peers.any?
        peer_list = peers.map { |m| "ztlp_ns@#{m.ip_address}" }.join(",")
        lines << "ZTLP_NS_CLUSTER_PEERS=#{peer_list}"
      end
      lines.join("\n")

    when "relay"
      lines = [
        "ZTLP_RELAY_PORT=#{ZTLP_PORTS['relay'][:udp]}",
        "ZTLP_RELAY_MESH_PORT=#{ZTLP_PORTS['relay'][:mesh]}",
        "ZTLP_RELAY_LOG_FORMAT=json",
        "ZTLP_METRICS_PORT=#{ZTLP_PORTS['relay'][:metrics]}"
      ]
      if ns_machines.any?
        lines << "ZTLP_NS_SERVER=#{ns_machines.first.ip_address}:#{ZTLP_PORTS['ns'][:udp]}"
      end
      peers = relay_machines.reject { |m| m.id == machine.id }
      if peers.any?
        peer_list = peers.map { |m| "#{m.ip_address}:#{ZTLP_PORTS['relay'][:mesh]}" }.join(",")
        lines << "ZTLP_RELAY_MESH_PEERS=#{peer_list}"
      end
      # Configure gateway forwarding: relay forwards HELLOs to its LOCAL gateway
      # sidecar only. Remote gateways (NS, dedicated gateway machines) are reached
      # directly by clients — the relay's round-robin pick_gateway() can't distinguish
      # which gateway a client intended, so listing remote gateways here causes
      # HELLOs to be mis-routed (the known v0.9.10 bug).
      lines << "ZTLP_RELAY_GATEWAYS=127.0.0.1:#{GATEWAY_SIDECAR_RELAY_PORT}"
      lines.join("\n")

    when "gateway"
      lines = [
        "ZTLP_GATEWAY_PORT=#{ZTLP_PORTS['gateway'][:udp]}",
        "ZTLP_GATEWAY_LOG_FORMAT=json",
        "ZTLP_METRICS_PORT=#{ZTLP_PORTS['gateway'][:metrics]}"
      ]
      if ns_machines.any?
        lines << "ZTLP_NS_SERVER=#{ns_machines.first.ip_address}:#{ZTLP_PORTS['ns'][:udp]}"
      end
      if relay_machines.any?
        lines << "ZTLP_RELAY_SERVER=#{relay_machines.first.ip_address}:#{ZTLP_PORTS['relay'][:udp]}"
      end
      # Add backends and policies from machine configuration
      if machine.gateway_backends.present?
        backends = machine.gateway_backends.strip.split("\n").map(&:strip).reject(&:empty?).join(",")
        lines << "ZTLP_GATEWAY_BACKENDS=#{backends}"
      end
      if machine.gateway_policies.present?
        policies = machine.gateway_policies.strip.split("\n").map(&:strip).reject(&:empty?).join(",")
        lines << "ZTLP_GATEWAY_POLICIES=#{policies}"
      end
      lines.join("\n")
    else
      raise ProvisionError, "Unknown component: #{component}"
    end

    # Append TLS configuration env vars from wizard
    tls_lines = []
    if @tls_config["internal_tls"]
      tls_lines << "ZTLP_GATEWAY_TLS_ENABLED=true" if component == "gateway"
    end
    if @tls_config["oracle_mode"]
      tls_lines << "ZTLP_CA_MODE=oracle" if component == "ns"
    end
    if @tls_config["cert_validity_days"].to_i > 0
      tls_lines << "ZTLP_CERT_VALIDITY_DAYS=#{@tls_config["cert_validity_days"]}" if component == "ns"
    end

    if tls_lines.any?
      config_output + "\n" + tls_lines.join("\n")
    else
      config_output
    end
  end

  def start_container(ssh, component)
    container_name = CONTAINER_NAMES[component]
    image = "#{DOCKER_IMAGES[component]}:latest"
    ports = ZTLP_PORTS[component]

    # Stop existing container if running
    log "Stopping existing container #{container_name} (if any)..."
    exec_remote(ssh, sudo("docker rm -f #{container_name} 2>/dev/null"))

    # Relay uses host networking so it can reach the local gateway sidecar
    # at 127.0.0.1:23099 (sidecar also runs on host network).
    # Gateway uses host networking to reach localhost services (e.g., kamal-proxy on port 80).
    use_host_network = %w[relay gateway].include?(component)

    # Build docker run command
    if use_host_network
      port_flags = ""
      network_flag = "--network host"
    else
      port_flags = ports.map do |proto, port|
        case proto
        when :udp then "-p #{port}:#{port}/udp"
        when :tcp then "-p #{port}:#{port}/tcp"
        when :mesh then "-p #{port}:#{port}/udp"
        when :metrics then "-p #{port}:#{port}/tcp"
        end
      end.join(" ")
      network_flag = ""
    end

    # Add volume for NS data persistence
    volume_flag = component == "ns" ? "-v ztlp-ns-data:/app/data" : ""

    cmd = [
      "docker run -d",
      "--name #{container_name}",
      "--restart unless-stopped",
      "--env-file /etc/ztlp/#{component}.env",
      network_flag,
      port_flags,
      volume_flag,
      "--log-driver json-file --log-opt max-size=50m --log-opt max-file=3",
      image
    ].reject(&:blank?).join(" ")

    log "Starting container #{container_name}..."
    result = exec_remote(ssh, sudo(cmd))
    if result[:exit_status] != 0
      raise ProvisionError, "Failed to start #{container_name}: #{result[:stderr]}"
    end

    container_id = result[:stdout].strip[0..11]
    deployment&.update!(container_id: container_id)
    log "Container started: #{container_id}"
  end

  def verify_health(ssh, component)
    container_name = CONTAINER_NAMES[component]
    log "Verifying container health..."

    # Wait a moment for startup
    sleep 3

    result = exec_remote(ssh, sudo("docker inspect --format '{{.State.Running}}' #{container_name}"))
    unless result[:stdout].strip == "true"
      logs = exec_remote(ssh, sudo("docker logs --tail 30 #{container_name} 2>&1"))
      raise ProvisionError, "Container not running. Logs:\n#{logs[:stdout]}"
    end

    # Check the port is listening
    port = ZTLP_PORTS[component].values.first
    result = exec_remote(ssh, "ss -tuln | grep :#{port} || true")
    log "Port check: #{result[:stdout].strip.presence || 'binding...'}"
    log "Container #{container_name} is running"
  end

  # Deploy a ZTLP gateway sidecar alongside NS/relay for ZTLP-native metrics access.
  # This allows Bootstrap to query metrics through the encrypted ZTLP overlay instead
  # of requiring open TCP ports or SSH tunnels.
  def deploy_gateway_sidecar(ssh, primary_component)
    log "Deploying gateway sidecar for ZTLP metrics access..."

    # Load gateway image (pull from registry or transfer via SCP)
    result = exec_remote(ssh, sudo("docker images --format '{{.Repository}}:{{.Tag}}' | grep ztlp-gateway || true"))
    if result[:stdout].strip.empty?
      begin
        load_or_pull_image(ssh, "gateway")
      rescue ProvisionError => e
        log "⚠ Gateway image not available: #{e.message}. Build with: docker build -f gateway/Dockerfile -t priceflex/ztlp-gateway ."
        return
      end
    end

    # Generate gateway sidecar config — proxies metrics to localhost.
    # Relay machines use a different port (23099) so the relay's HELLO forwarding
    # can distinguish between local and remote gateways.
    metrics_port = ZTLP_PORTS[primary_component][:metrics]
    network = machine.network
    ns_machines = network.ns_machines
    sidecar_port = self.class.gateway_port_for(machine)

    sidecar_config = [
      "ZTLP_GATEWAY_PORT=#{sidecar_port}",
      "ZTLP_GATEWAY_LOG_FORMAT=json",
      "ZTLP_GATEWAY_BACKENDS=metrics:127.0.0.1:#{metrics_port}",
      "ZTLP_GATEWAY_POLICIES=*:metrics"  # Allow any authenticated identity
    ]
    if ns_machines.any?
      sidecar_config << "ZTLP_GATEWAY_NS_HOST=#{ns_machines.first.ip_address}"
      sidecar_config << "ZTLP_GATEWAY_NS_PORT=#{ZTLP_PORTS['ns'][:udp]}"
    end
    config_content = sidecar_config.join("\n")

    # Upload config
    config_path = "/etc/ztlp/gateway-sidecar.env"
    exec_remote(ssh, sudo("tee #{config_path} > /dev/null << 'ZTLP_CONFIG_EOF'\n#{config_content}\nZTLP_CONFIG_EOF"))
    exec_remote(ssh, sudo("chmod 600 #{config_path}"))

    # Stop existing sidecar if running
    exec_remote(ssh, sudo("docker rm -f ztlp-gateway-sidecar 2>/dev/null"))

    # Start gateway sidecar — uses host network so it can reach localhost metrics
    cmd = [
      "docker run -d",
      "--name ztlp-gateway-sidecar",
      "--restart unless-stopped",
      "--network host",
      "--env-file #{config_path}",
      "--log-driver json-file --log-opt max-size=10m --log-opt max-file=2",
      "priceflex/ztlp-gateway:latest"
    ].join(" ")

    result = exec_remote(ssh, sudo(cmd))
    if result[:exit_status] != 0
      log "⚠ Gateway sidecar failed to start: #{result[:stderr].strip}. Metrics will use SSH fallback."
      return
    end

    container_id = result[:stdout].strip[0..11]
    log "Gateway sidecar started: #{container_id} (port #{sidecar_port}/UDP → metrics:#{metrics_port})"

    # Register the gateway in NS for service discovery
    svc_name = "metrics.#{machine.hostname}.#{network.zone}"
    log "Gateway sidecar provides: #{svc_name}"
  rescue StandardError => e
    # Don't fail the main deployment if sidecar fails
    log "⚠ Gateway sidecar deployment failed: #{e.message}. Metrics will use SSH fallback."
  end

  def exec_remote(ssh, command, timeout: 60)
    stdout = +""
    stderr = +""
    exit_status = nil

    channel = ssh.open_channel do |ch|
      ch.exec(command) do |_, success|
        raise ProvisionError, "Failed to execute: #{command}" unless success

        ch.on_data { |_, data| stdout << data }
        ch.on_extended_data { |_, _, data| stderr << data }
        ch.on_request("exit-status") { |_, buf| exit_status = buf.read_long }
      end
    end

    channel.wait

    # Force UTF-8 encoding for log storage (SSH output may be ASCII-8BIT)
    stdout.force_encoding("UTF-8").scrub!("?")
    stderr.force_encoding("UTF-8").scrub!("?")

    deployment&.append_log("$ #{redact_secrets_in_text(command)}")
    deployment&.append_log(redact_secrets_in_text(stdout)) if stdout.present?
    deployment&.append_log(redact_secrets_in_text(stderr)) if stderr.present?
    deployment&.save

    { stdout: stdout, stderr: stderr, exit_status: exit_status || 0 }
  end

  def log(message)
    # SEC-40: redact secrets before anything is persisted to the
    # deployment log or the Rails logger.
    #
    # SEC-140: machine hostnames (and other admin-controlled fields)
    # can contain CR/LF. Interpolating them into a single-line log
    # record lets an attacker forge additional log lines (log
    # injection). Escape line breaks in every message BEFORE it is
    # persisted or emitted so each log event stays one record.
    safe_msg = escape_log_newlines(redact_secrets_in_text(message.to_s.encode("UTF-8", invalid: :replace, undef: :replace, replace: "?")))
    @log_lines << "[#{Time.current.strftime('%H:%M:%S')}] #{safe_msg}"
    deployment&.append_log(safe_msg)
    deployment&.save
    Rails.logger.info("[SshProvisioner] #{safe_msg}")
  end

  # SEC-140: replace CR and LF with a visible escape sequence so a
  # multi-line value can never break the one-record-per-line boundary
  # of the text log or the deployment log.
  def escape_log_newlines(text)
    text.to_s.gsub("\r", "\\r").gsub("\n", "\\n")
  end

  # SEC-40: enrollment secrets must never appear in deployment history
  # (config_generated snapshots, deploy logs) — those are rendered to any
  # authenticated viewer, including read_only accounts. Redact the
  # network's enrollment secret (and SSH key material) wherever it shows
  # up in text we store or log. The real secret still travels to the
  # remote host inside the config upload; only the stored/logged copies
  # are masked.
  REDACTED_PLACEHOLDER = "[REDACTED]"

  def redact_secrets_in_text(text)
    return text if text.blank?

    secrets = sensitive_values
    secrets.each do |secret|
      next if secret.nil? || secret.to_s.length < 8 # avoid masking short/common strings

      text = text.gsub(secret.to_s, REDACTED_PLACEHOLDER)
    end
    text
  end

  def redact_config_snapshot(config)
    return config if config.blank?

    secret = machine.network&.enrollment_secret
    return config if secret.blank?

    config.gsub("ZTLP_ENROLLMENT_SECRET=#{secret}",
                "ZTLP_ENROLLMENT_SECRET=#{REDACTED_PLACEHOLDER}")
  end

  # Values that must never be persisted in plaintext: the network's
  # enrollment secret and this machine's SSH key/password material.
  def sensitive_values
    values = []
    values << machine.network&.enrollment_secret
    values << machine.ssh_private_key_ciphertext
    values << machine.ssh_password_ciphertext
    values.compact
  end

  def audit!(action, status: "success", details: nil)
    AuditLog.record(
      action: action,
      target: machine,
      status: status,
      details: (details || {}).merge(
        machine: machine.hostname,
        ip: machine.ip_address,
        network: machine.network.name
      ),
      ip_address: machine.ip_address
    )
  end
end
