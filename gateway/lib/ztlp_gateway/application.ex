defmodule ZtlpGateway.Application do
  @moduledoc """
  OTP Application for the ZTLP Gateway.

  Starts the supervision tree in dependency order:

      ZtlpGateway.Application
      ├── ZtlpGateway.Stats              (counters — no deps)
      ├── ZtlpGateway.AuditLog           (ETS table — no deps)
      ├── ZtlpGateway.SessionRegistry    (ETS table — no deps)
      ├── ZtlpGateway.HeaderSigner.NonceCache (ETS nonce cache)
      ├── ZtlpGateway.PolicyEngine       (loads config — depends on Config module)
      ├── ZtlpGateway.NsClient           (UDP client for ZTLP-NS queries — optional)
      ├── ZtlpGateway.SessionSupervisor  (DynamicSupervisor for Session GenServers)
      ├── ZtlpGateway.Listener           (UDP socket — starts last, depends on everything)
      └── ZtlpGateway.ServiceRegistrar   (NS service registration — periodic)

  The Identity cache is initialized as a side effect during app start
  (it's a plain ETS table, not a GenServer).

  ## Restart Strategy

  `:one_for_one` — if any child crashes, only that child restarts.
  The Listener restarting won't affect existing sessions.
  The SessionSupervisor crashing would lose all sessions (acceptable
  for the prototype; production would use `:rest_for_one`).
  """

  use Application

  require Logger

  @impl true
  def start(_type, _args) do
    # Load YAML config before starting supervision tree.
    # [SEC-154 fix] If an existing config file fails to parse or validate,
    # STOP startup instead of continuing with compiled defaults (which would
    # retain sample web/SSH routes and allowlists).
    case ZtlpGateway.YamlConfig.load_and_apply() do
      :ok ->
        # Initialize the identity cache (ETS table, not a supervised process)
        ZtlpGateway.Identity.init_cache()

        children =
          [
            ZtlpGateway.Stats,
            ZtlpGateway.StatsReporter,
            ZtlpGateway.MetricsServer,
            ZtlpGateway.AuditLog,
            ZtlpGateway.AuditCollector,
            ZtlpGateway.AuditCollectorServer,
            ZtlpGateway.SessionRegistry,
            ZtlpGateway.HeaderSigner.NonceCache,
            ZtlpGateway.PolicyEngine,
            ZtlpGateway.NsClient,
            ZtlpGateway.BackendPool,
            {DynamicSupervisor, strategy: :one_for_one, name: ZtlpGateway.SessionSupervisor},
          ] ++ udp_listener_children() ++ quic_children() ++ [
            ZtlpGateway.RelayRegistrar,
            ZtlpGateway.ServiceRegistrar,
            ZtlpGateway.CertProvisioner,
            ZtlpGateway.AdminDashboard
          ] ++ tls_children()

        opts = [strategy: :one_for_one, name: ZtlpGateway.Supervisor]
        result = Supervisor.start_link(children, opts)

        # Run post-startup validation (after supervision tree is running)
        case result do
          {:ok, _pid} ->
            Task.start(fn -> ZtlpGateway.HeaderSigner.validate_secret!() end)
          _ ->
            :ok
        end

        result

      {:error, errors} ->
        Logger.error(
          "[ztlp-gateway] Fatal: configuration failed to load — gateway will not start.\n" <>
            Enum.map_join(errors, "\n", &("  - " <> &1))
        )

        {:error, {:config_error, errors}}
    end
  end

  # Legacy raw-UDP ZTLP listener (0x5A37 magic). Set ZTLP_GATEWAY_UDP_ENABLED=false
  # to run a QUIC-only gateway (avoids bad_magic log spam when both would
  # otherwise want port 23097).
  defp udp_listener_children do
    case System.get_env("ZTLP_GATEWAY_UDP_ENABLED") do
      v when v in ["0", "false", "FALSE", "no"] -> []
      _ -> [ZtlpGateway.Listener]
    end
  end

  # QUIC (msquic/quicer) listener — ALPN ztlp/1, ZTLP magic-framed Noise_XX
  # inside QUIC. Enabled with ZTLP_GATEWAY_QUIC_ENABLED=true.
  defp quic_children do
    if ZtlpGateway.Quic.Listener.enabled?() do
      [{ZtlpGateway.Quic.Listener, [name: ZtlpGateway.Quic.Listener]}]
    else
      []
    end
  end

  defp tls_children do
    if ZtlpGateway.Config.get(:tls_enabled) do
      opts = [
        port: ZtlpGateway.Config.get(:tls_port),
        certfile: ZtlpGateway.Config.get(:tls_cert_file),
        keyfile: ZtlpGateway.Config.get(:tls_key_file),
        cacertfile: ZtlpGateway.Config.get(:tls_ca_cert_file),
        acceptors: ZtlpGateway.Config.get(:tls_acceptors),
        require_client_cert: ZtlpGateway.Config.get(:tls_mtls_required)
      ]

      [
        ZtlpGateway.CertCache,
        ZtlpGateway.SniRouter,
        {ZtlpGateway.TlsListener, opts}
      ]
    else
      []
    end
  end
end
