class MachinesController < ApplicationController
  before_action :set_network
  before_action :set_machine, only: [:show, :edit, :update, :destroy, :provision, :test_connection, :health_check, :check_ztlp_tunnel]
  # Prevent read_only users from mutating machines or triggering SSH
  # operations. Both `super_admin` and `admin` roles may perform these
  # actions; `read_only` is blocked by this guard.
  before_action :require_write_access, only: [:create, :update, :destroy, :provision, :test_connection, :health_check, :check_ztlp_tunnel]
  # Block destructive / SSH-driven actions on shared-infrastructure machines
  # (auto-seeded by Ztlp::EnsureSharedMachines for the production NS+Relay).
  # `update` is allowed for descriptive fields only; SEC-133 additionally
  # enforces field-level immutability inside #update via
  # Machine#enforce_shared_immutability! so the protection-marker
  # (`ssh_user` / `shared_infrastructure`) can never be overwritten.
  before_action :block_if_shared, only: [:destroy, :provision, :test_connection]
  def index
    @machines = @network.machines.includes(:deployments)
  end

  def show
    @deployments = @machine.deployments.recent.limit(20)
  end

  def new
    @machine = @network.machines.new(ssh_port: 22, ssh_user: "root", ssh_auth_method: "key")
  end

  def create
    @machine = @network.machines.new(machine_params)

    if @machine.save
      AuditLog.record(action: "machine_add", target: @machine, details: {
        hostname: @machine.hostname, ip: @machine.ip_address, roles: @machine.roles
      })
      redirect_to network_machine_path(@network, @machine), notice: "Machine '#{@machine.hostname}' added."
    else
      render :new, status: :unprocessable_entity
    end
  end

  def edit
  end

  def update
    # SEC-43: the edit form never renders the stored key, so a blank key
    # field on update means "keep the existing credential", not "wipe it".
    # A non-blank submission still replaces it.
    attrs = machine_params
    if attrs[:ssh_private_key_ciphertext].blank? && @machine.ssh_private_key_ciphertext.present?
      attrs = attrs.except(:ssh_private_key_ciphertext)
    end
    if attrs[:ssh_password_ciphertext].blank? && @machine.ssh_password_ciphertext.present?
      attrs = attrs.except(:ssh_password_ciphertext)
    end

    # SEC-133: shared-infrastructure machines keep their shared identity
    # fields immutable. The protection marker (`ssh_user`) and the
    # server-controlled `shared_infrastructure` flag are not part of the
    # permitted params, but defense-in-depth: reject any attempted change
    # to the immutable field set BEFORE persisting.
    begin
      @machine.enforce_shared_immutability!(attrs)
    rescue ArgumentError => e
      redirect_to network_machine_path(@network, @machine), alert: e.message
      return
    end

    if @machine.update(attrs)
      redirect_to network_machine_path(@network, @machine), notice: "Machine updated."
    else
      render :edit, status: :unprocessable_entity
    end
  end

  def destroy
    hostname = @machine.hostname
    @machine.destroy
    redirect_to network_machines_path(@network), notice: "Machine '#{hostname}' removed."
  end

  # POST /networks/:network_id/machines/:id/provision
  def provision
    component = params[:component]
    unless Machine::VALID_ROLES.include?(component)
      redirect_to network_machine_path(@network, @machine), alert: "Invalid component: #{component}"
      return
    end

    messages = []

    begin
      provisioner = SshProvisioner.new(@machine)
      provisioner.provision!(component)
      messages << "#{component} deployed successfully!"

      # Auto-register Bootstrap with NS after deploying an NS machine
      if component == "ns"
        begin
          registrar = NsRegistrar.new(@network)
          result = registrar.register!
          messages << "Registered Bootstrap with NS (#{result[:name]})"
          AuditLog.record(action: "ns_register_bootstrap", target: @network, details: result)
        rescue NsRegistrar::RegistrationError => e
          messages << "NS registration skipped: #{e.message}"
        end
      end

      # Auto-run health check after successful deploy
      begin
        checker = HealthChecker.new(@machine)
        results = checker.check_all
        healthy = results.count { |r| r.status == "healthy" }
        messages << "Health: #{healthy}/#{results.count} healthy"
      rescue StandardError => e
        messages << "Health check skipped: #{e.message}"
      end

      redirect_to network_machine_path(@network, @machine), notice: messages.join(" · ")
    rescue SshProvisioner::ProvisionError => e
      redirect_to network_machine_path(@network, @machine), alert: "Deploy failed: #{e.message}"
    end
  end

  # POST /networks/:network_id/machines/:id/test_connection
  def test_connection
    begin
      SshProvisioner.new(@machine).test_connection!
      redirect_to network_machine_path(@network, @machine), notice: "SSH connection successful!"
    rescue SshProvisioner::ProvisionError => e
      redirect_to network_machine_path(@network, @machine), alert: e.message
    end
  end

  # POST /networks/:network_id/machines/:id/check_ztlp_tunnel
  def check_ztlp_tunnel
    result = ZtlpConnectivity.check(@machine)

    @machine.update!(
      ztlp_tunnel_reachable: result.reachable,
      ztlp_tunnel_latency_ms: result.latency_ms,
      ztlp_tunnel_error: result.error,
      ztlp_tunnel_checked_at: Time.current
    )

    if result.reachable
      redirect_to network_machine_path(@network, @machine),
                  notice: "ZTLP tunnel: ✅ Connected (#{result.latency_ms}ms)"
    else
      redirect_to network_machine_path(@network, @machine),
                  alert: "ZTLP tunnel: ❌ #{result.error}"
    end
  end

  # POST /networks/:network_id/machines/:id/health_check
  def health_check
    checker = HealthChecker.new(@machine)
    @results = checker.check_all

    healthy = @results.select { |r| r.status == "healthy" }
    if healthy.count == @results.count
      redirect_to network_machine_path(@network, @machine), notice: "All components healthy!"
    else
      unhealthy = @results.reject { |r| r.status == "healthy" }.map { |r| "#{r.component}: #{r.status} — #{r.error_message || 'unknown'}" }
      redirect_to network_machine_path(@network, @machine), alert: "Issues found: #{unhealthy.join('; ')}"
    end
  end

  private

  def set_network
    @network = Network.find(params[:network_id])
  end

  def set_machine
    @machine = @network.machines.find(params[:id])
  end

  # Deny write access to read_only users. Matches the pattern in
  # PoliciesController: super_admin and admin roles are allowed through,
  # read_only is redirected with an alert.
  def require_write_access
    if current_admin&.read_only?
      redirect_to network_machines_path(@network), alert: "You don't have permission to modify machines."
    end
  end

  # Guard against mutation on shared production NS + Relay machine rows.
  # These machines are managed by ztlp.net's EnsureSharedMachines seeder.
  # Blocking destroy prevents breaking enrollment (token-mint depends on
  # `network.ns_machines.first`). Blocking provision/SSH avoids deploying
  # from a tenant container with no SSH access. Blocking update prevents
  # drift in IP, roles, SSH creds, gateway config. Blocking health_check
  # and check_ztlp_tunnel avoids noisy writes from a tenant context that
  # can't reach the shared infra anyway.
  def block_if_shared
    return unless @machine&.shared?

    redirect_to network_machine_path(@network, @machine),
      alert: "#{@machine.hostname} is shared production infrastructure managed by ztlp.net and cannot be removed or re-provisioned from this dashboard. Deleting it would break enrollment for this network."
  end

  def machine_params
    params.require(:machine).permit(
      :hostname, :ip_address, :ssh_port, :ssh_user,
      :ssh_auth_method, :ssh_private_key_ciphertext, :ssh_password_ciphertext,
      :roles, :notes, :gateway_backends, :gateway_policies
    )
  end

  # SEC-133: the shared_infrastructure flag is server-controlled — it is
  # NEVER accepted from machine params, so an update cannot clear shared
  # protection. The marker fields remain permitted for non-shared rows
  # (operators legitimately configure their own machines) but the
  # model-level enforce_shared_immutability! guard rejects changes on
  # shared rows.
end
