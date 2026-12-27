defmodule ZtlpRelay.Application do
  @moduledoc """
  OTP Application for the ZTLP Relay.

  Starts the supervision tree:

      ZtlpRelay.Application
      ├── ZtlpRelay.Stats
      ├── ZtlpRelay.SessionRegistry
      ├── ZtlpRelay.SessionSupervisor (DynamicSupervisor)
      ├── ZtlpRelay.RelayRegistry        (mesh mode only)
      ├── ZtlpRelay.MeshManager           (mesh mode only)
      └── ZtlpRelay.UdpListener

  Mesh components are only started when `ZTLP_RELAY_MESH=true` or
  `config :ztlp_relay, mesh_enabled: true`.
  """

  use Application

  @impl true
  def start(_type, _args) do
    # Load YAML config before starting supervision tree
    # SECURITY (SEC-200): Propagate configuration errors and stop startup
    # when the selected configuration is invalid, preventing listeners from
    # opening with default restrictions when an operator-supplied config fails.
    case ZtlpRelay.YamlConfig.load_and_apply() do
      {:error, errors} ->
        require Logger

        Logger.error(
          "[ztlp-relay] FATAL: Configuration validation failed. Relay will not start. Errors:\n" <>
            Enum.map_join(errors, "\n", &"  - " <> &1)
        )

        # SECURITY (SEC-200): Return {:error, ...} to prevent OTP from starting
        # the supervision tree. Previously this returned {:stop, ...} which only
        # ended the case expression, allowing execution to fall through and start
        # listeners with default restrictions even when the operator-supplied
        # config failed validation.
        {:error, {:config_validation_failed, errors}}

      :ok ->
        base_children = [
          ZtlpRelay.Stats,
          ZtlpRelay.Drain,
          ZtlpRelay.SignalHandler,
          ZtlpRelay.StatsReporter,
          ZtlpRelay.MetricsServer,
          ZtlpRelay.SessionRegistry,
          {DynamicSupervisor, strategy: :one_for_one, name: ZtlpRelay.SessionSupervisor}
        ]

        mesh_children =
          if ZtlpRelay.Config.mesh_enabled?() do
            ns_children =
              if ZtlpRelay.Config.ns_server() do
                [ZtlpRelay.NsClient]
              else
                []
              end

            [ZtlpRelay.RelayRegistry, ZtlpRelay.ForwardingTable] ++
              ns_children ++ [ZtlpRelay.MeshManager]
          else
            []
          end

        # GatewayForwarder is always started to support both static config
        # (ZTLP_RELAY_GATEWAYS) and dynamic registration from gateways.
        gateway_children = [ZtlpRelay.GatewayForwarder]

        # VIP TCP termination components (only when VIP mode is enabled)
        vip_children =
          if ZtlpRelay.Config.vip_enabled?() do
            [ZtlpRelay.VipServiceTable, ZtlpRelay.VipTcpTerminator]
          else
            []
          end

        children = base_children ++ mesh_children ++ gateway_children ++ vip_children ++ [ZtlpRelay.UdpListener]

        opts = [strategy: :one_for_one, name: ZtlpRelay.Supervisor]

        # Initialize stats and necessary ETS tables on application start.
        # Replay tables live under the application master (outside UdpListener)
        # so accepted registrations/routes stay rejected across listener restarts.
        for table <- [
              :ztlp_forwarded_sessions,
              :ztlp_relay_gateway_replays,
              :ztlp_relay_client_route_replays
            ] do
          if :ets.info(table, :name) == :undefined do
            :ets.new(table, [:named_table, :public, :set, read_concurrency: true])
          end
        end

        # Initialize V3 auth nonce/replay cache
        ZtlpRelay.AuthV3.ensure_tables()

        Supervisor.start_link(children, opts)
    end
  end
end
