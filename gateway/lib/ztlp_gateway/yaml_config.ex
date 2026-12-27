defmodule ZtlpGateway.YamlConfig do
  @moduledoc """
  YAML configuration loader and validator for the ZTLP Gateway.

  Reads a YAML config file, validates it against the gateway schema,
  and writes validated values to the OTP application environment
  so the existing `ZtlpGateway.Config` module picks them up seamlessly.

  ## Config File Resolution

  1. `ZTLP_GATEWAY_CONFIG` environment variable
  2. `/etc/ztlp/gateway.yaml`
  3. No file → use defaults (don't crash)
  """

  require Logger

  @default_path "/etc/ztlp/gateway.yaml"

  @spec load_and_apply() :: :ok | {:error, [String.t()]}
  def load_and_apply do
    path = config_path()

    case read_config(path) do
      {:ok, :empty} ->
        Logger.info("[ztlp-gateway] Config file empty or not found, using defaults")
        :ok

      {:ok, raw_map} ->
        case validate(raw_map) do
          {:ok, config} ->
            apply_to_app_env(config)
            Logger.info("[ztlp-gateway] Config loaded from #{path}")
            :ok

          {:error, errors} ->
            # [SEC-154 fix] Startup must STOP when an existing config file fails
            # validation. Previously the error was logged but startup continued
            # with compiled/default settings, leaving sample web/SSH routes and
            # allowlists active instead of the intended (empty) configuration.
            Logger.error(
              "[ztlp-gateway] Config validation failed for #{path} — refusing to start:\n" <>
                Enum.map_join(errors, "\n", &("  - " <> &1))
            )

            {:error, errors}
        end

      {:error, :not_found} ->
        Logger.info("[ztlp-gateway] No config file found (checked #{path}), using defaults")
        :ok

      {:error, reason} ->
        Logger.error("[ztlp-gateway] Failed to read config #{path}: #{inspect(reason)}")
        {:error, ["Failed to read config file: #{inspect(reason)}"]}
    end
  end

  @spec load(String.t()) :: {:ok, map()} | {:error, [String.t()]}
  def load(path) do
    case read_config(path) do
      {:ok, :empty} -> {:ok, %{}}
      {:ok, raw_map} -> validate(raw_map)
      {:error, reason} -> {:error, ["Failed to read config: #{inspect(reason)}"]}
    end
  end

  @spec validate(map()) :: {:ok, map()} | {:error, [String.t()]}
  def validate(raw) when is_map(raw) do
    errors = []
    config = %{}

    # These keys are ALSO set from env vars by config/runtime.exs
    # (ZTLP_GATEWAY_PORT, ZTLP_GATEWAY_SESSION_TIMEOUT_MS, ZTLP_GATEWAY_MAX_SESSIONS,
    # ZTLP_NS_SERVER) before this module runs. Pass `nil` defaults so an ABSENT
    # yaml key leaves the env-derived value alone instead of clobbering it with
    # the built-in default (Config.get/1 already applies the same defaults when
    # neither source sets the key). Pinned by yaml_config_env_precedence_test.exs.
    {config, errors} = validate_field(config, errors, raw, "port", :port, :integer, nil, 1..65535)
    {config, errors} = validate_field(config, errors, raw, "session_timeout", :session_timeout_ms, :duration, nil, nil)
    {config, errors} = validate_field(config, errors, raw, "max_sessions", :max_sessions, :integer, nil, 1..1_000_000)

    # NS section
    {config, errors} = case Map.get(raw, "ns", %{}) do
      ns when is_map(ns) ->
        {config, errors} = validate_field(config, errors, ns, "host", :ns_server_host, :ip_address, nil, nil)
        {config, errors} = validate_field(config, errors, ns, "port", :ns_server_port, :integer, nil, 1..65535)
        validate_field(config, errors, ns, "query_timeout", :ns_query_timeout_ms, :duration, nil, nil)
      nil -> {config, errors}
      other -> {config, ["ns: expected a map, got: #{inspect(other)}" | errors]}
    end

    # Backends section (list of maps)
    {config, errors} = case Map.get(raw, "backends", []) do
      backends when is_list(backends) ->
        validated_backends = Enum.map(backends, fn b ->
          case b do
            b when is_map(b) ->
              base = %{
                name: Map.get(b, "name", "default"),
                host: Map.get(b, "host", "127.0.0.1"),
                port: Map.get(b, "port", 8080)
              }

              # TLS-specific backend fields
              base
              |> maybe_put(:auth_mode, parse_auth_mode(Map.get(b, "auth_mode")))
              |> maybe_put(:min_assurance, parse_assurance(Map.get(b, "min_assurance")))
              |> maybe_put(:hostnames, Map.get(b, "hostnames"))
              |> maybe_put(:required_groups, Map.get(b, "required_groups"))

            _ -> b
          end
        end)
        {Map.put(config, :backends, validated_backends), errors}
      other -> {config, ["backends: expected a list, got: #{inspect(other)}" | errors]}
    end

    # Policies section (list of maps)
    {config, errors} = case Map.get(raw, "policies", []) do
      policies when is_list(policies) ->
        validated_policies = 
          policies
          |> Enum.with_index()
          |> Enum.map(fn {p, idx} ->
            case p do
              p when is_map(p) ->
                action_val = Map.get(p, "action", "allow")
                
                # [PR #223 review #3] Validate action is a string before converting to atom
                case action_val do
                  action when is_binary(action) ->
                    %{
                      zone: Map.get(p, "zone", "*"),
                      action: String.to_atom(action),
                      backends: Map.get(p, "backends", [])
                    }
                  other ->
                    # Return validation error for non-string action values
                    %{
                      zone: Map.get(p, "zone", "*"),
                      action: action_val,
                      backends: Map.get(p, "backends", []),
                      validation_error: "policies[#{idx}]: action must be a string, got: #{inspect(other)}"
                    }
                end
              _ -> p
            end
          end)
        {Map.put(config, :policies, validated_policies), errors}
      other -> {config, ["policies: expected a list, got: #{inspect(other)}" | errors]}
    end

    # Circuit breaker section
    {config, errors} = case Map.get(raw, "circuit_breaker", %{}) do
      cb when is_map(cb) ->
        {config, errors} = validate_field(config, errors, cb, "enabled", :circuit_breaker_enabled, :boolean, true, nil)
        {config, errors} = validate_field(config, errors, cb, "failure_threshold", :circuit_breaker_failure_threshold, :integer, 5, 1..1000)
        validate_field(config, errors, cb, "cooldown", :circuit_breaker_cooldown_ms, :duration, 30_000, nil)
      nil -> {config, errors}
      other -> {config, ["circuit_breaker: expected a map, got: #{inspect(other)}" | errors]}
    end

    # TLS section
    {config, errors} = case Map.get(raw, "tls", %{}) do
      tls when is_map(tls) ->
        {config, errors} = validate_field(config, errors, tls, "enabled", :tls_enabled, :boolean, false, nil)
        {config, errors} = validate_field(config, errors, tls, "port", :tls_port, :integer, 8443, 1..65535)
        {config, errors} = validate_field(config, errors, tls, "acceptors", :tls_acceptors, :integer, 10, 1..1000)
        {config, errors} = validate_field(config, errors, tls, "cert_file", :tls_cert_file, :string, nil, nil)
        {config, errors} = validate_field(config, errors, tls, "key_file", :tls_key_file, :string, nil, nil)
        {config, errors} = validate_field(config, errors, tls, "ca_cert_file", :tls_ca_cert_file, :string, nil, nil)
        {config, errors} = validate_field(config, errors, tls, "mtls_required", :tls_mtls_required, :boolean, false, nil)
        {config, errors} = validate_field(config, errors, tls, "mtls_optional", :tls_mtls_optional, :boolean, true, nil)

        # cert_source: internal | acme | manual
        {config, errors} = case Map.get(tls, "cert_source") do
          nil -> {Map.put(config, :tls_cert_source, :internal), errors}
          val when val in ["internal", "acme", "manual"] ->
            {Map.put(config, :tls_cert_source, String.to_atom(val)), errors}
          val when is_atom(val) and val in [:internal, :acme, :manual] ->
            {Map.put(config, :tls_cert_source, val), errors}
          other ->
            {config, ["tls.cert_source: expected 'internal', 'acme', or 'manual', got: #{inspect(other)}" | errors]}
        end

        # min_version: "1.2" or "1.3"
        {config, errors} = case Map.get(tls, "min_version") do
          nil -> {Map.put(config, :tls_min_version, :"tlsv1.2"), errors}
          "1.2" -> {Map.put(config, :tls_min_version, :"tlsv1.2"), errors}
          "1.3" -> {Map.put(config, :tls_min_version, :"tlsv1.3"), errors}
          other ->
            {config, ["tls.min_version: expected '1.2' or '1.3', got: #{inspect(other)}" | errors]}
        end

        # mTLS sub-section (newer nested format, complements flat mtls_required/mtls_optional)
        # Only override tls_mtls_required if explicitly set in the mtls sub-section
        {config, errors} = case Map.get(tls, "mtls") do
          mtls when is_map(mtls) ->
            {config, errors} = validate_field(config, errors, mtls, "enabled", :tls_mtls_enabled, :boolean, true, nil)
            case Map.get(mtls, "required") do
              nil -> {config, errors}
              _ -> validate_field(config, errors, mtls, "required", :tls_mtls_required, :boolean, false, nil)
            end
          nil -> {config, errors}
          other -> {config, ["tls.mtls: expected a map, got: #{inspect(other)}" | errors]}
        end

        # Header signing sub-section
        {config, errors} = case Map.get(tls, "header_signing", %{}) do
          hs when is_map(hs) ->
            {config, errors} = validate_field(config, errors, hs, "enabled", :header_signing_enabled, :boolean, false, nil)
            {config, errors} = validate_field(config, errors, hs, "secret", :header_signing_secret, :string, nil, nil)
            {config, errors} = validate_field(config, errors, hs, "secret_env", :header_signing_secret_env, :string, nil, nil)
            validate_field(config, errors, hs, "timestamp_window_seconds", :header_signing_timestamp_window, :integer, 60, 1..3600)
          nil -> {config, errors}
          other -> {config, ["tls.header_signing: expected a map, got: #{inspect(other)}" | errors]}
        end

        {config, errors}
      nil -> {config, errors}
      other -> {config, ["tls: expected a map, got: #{inspect(other)}" | errors]}
    end

    # Component auth section
    {config, errors} = case Map.get(raw, "component_auth", %{}) do
      ca when is_map(ca) ->
        {config, errors} = validate_field(config, errors, ca, "enabled", :component_auth_enabled, :boolean, false, nil)
        {config, errors} = validate_field(config, errors, ca, "identity_key_file", :component_auth_identity_key_file, :string, nil, nil)
        case Map.get(ca, "allowed_keys") do
          nil -> {config, errors}
          keys when is_list(keys) ->
            case ZtlpGateway.ComponentAuth.parse_allowed_keys(keys) do
              {:ok, parsed} -> {Map.put(config, :component_auth_allowed_keys, parsed), errors}
              {:error, msg} -> {config, ["component_auth.allowed_keys: #{msg}" | errors]}
            end
          other -> {config, ["component_auth.allowed_keys: expected a list, got: #{inspect(other)}" | errors]}
        end
      nil -> {config, errors}
      other -> {config, ["component_auth: expected a map, got: #{inspect(other)}" | errors]}
    end

    case errors do
      [] -> {:ok, config}
      _ -> {:error, Enum.reverse(errors)}
    end
  end

  @spec apply_to_app_env(map()) :: :ok
  def apply_to_app_env(config) do
    Enum.each(config, fn {key, value} ->
      Application.put_env(:ztlp_gateway, key, value)
    end)
  end

  # ── Internal ──────────────────────────────────────────────────────────

  defp config_path do
    System.get_env("ZTLP_GATEWAY_CONFIG") || @default_path
  end

  defp read_config(path) do
    case File.read(path) do
      {:ok, ""} -> {:ok, :empty}
      {:ok, content} ->
        case ZtlpGateway.YamlParser.parse(content) do
          {:ok, result} when is_map(result) -> {:ok, result}
          {:ok, nil} -> {:ok, :empty}
          {:ok, _} -> {:error, "YAML root must be a mapping"}
          {:error, reason} -> {:error, reason}
        end
      {:error, :enoent} -> {:error, :not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  defp validate_field(config, errors, source, yaml_key, config_key, type, default, constraint) do
    case Map.get(source, yaml_key) do
      nil ->
        if default != nil, do: {Map.put(config, config_key, default), errors}, else: {config, errors}
      value ->
        case coerce(value, type, constraint, yaml_key) do
          {:ok, v} -> {Map.put(config, config_key, v), errors}
          {:error, msg} -> {config, [msg | errors]}
        end
    end
  end

  defp coerce(value, :integer, range, key) do
    case to_int(value) do
      {:ok, n} ->
        if range && n not in range,
          do: {:error, "#{key}: must be between #{range.first} and #{range.last}, got: #{n}"},
          else: {:ok, n}
      :error -> {:error, "#{key}: expected an integer, got: #{inspect(value)}"}
    end
  end

  defp coerce(value, :boolean, _c, key) do
    case value do
      v when v in [true, false] -> {:ok, v}
      "true" -> {:ok, true}
      "false" -> {:ok, false}
      _ -> {:error, "#{key}: expected true or false, got: #{inspect(value)}"}
    end
  end

  defp coerce(value, :duration, _c, key) do
    case parse_duration_ms(value) do
      {:ok, ms} -> {:ok, ms}
      :error -> {:error, "#{key}: invalid duration '#{inspect(value)}', expected e.g. '300s', '5m', '1h'"}
    end
  end

  defp coerce(value, :string, _c, _key) when is_binary(value), do: {:ok, value}
  defp coerce(value, :string, _c, key),
    do: {:error, "#{key}: expected a string, got: #{inspect(value)}"}

  defp coerce(value, :ip_address, _c, key) when is_binary(value) do
    case :inet.parse_address(String.to_charlist(value)) do
      {:ok, addr} -> {:ok, addr}
      {:error, _} -> {:error, "#{key}: invalid IP address '#{value}'"}
    end
  end
  defp coerce(value, :ip_address, _c, _key) when is_tuple(value), do: {:ok, value}
  defp coerce(value, :ip_address, _c, key),
    do: {:error, "#{key}: expected an IP address string, got: #{inspect(value)}"}

  defp parse_duration_ms(value) when is_integer(value) and value >= 0, do: {:ok, value}
  defp parse_duration_ms(value) when is_binary(value) do
    case Regex.run(~r/^(\d+)(ms|s|m|h)$/, value) do
      [_, n, "ms"] -> {:ok, String.to_integer(n)}
      [_, n, "s"] -> {:ok, String.to_integer(n) * 1_000}
      [_, n, "m"] -> {:ok, String.to_integer(n) * 60_000}
      [_, n, "h"] -> {:ok, String.to_integer(n) * 3_600_000}
      nil ->
        case Integer.parse(value) do
          {n, ""} when n >= 0 -> {:ok, n}
          _ -> :error
        end
    end
  end
  defp parse_duration_ms(_), do: :error

  defp to_int(n) when is_integer(n), do: {:ok, n}
  defp to_int(s) when is_binary(s) do
    case Integer.parse(s) do
      {n, ""} -> {:ok, n}
      _ -> :error
    end
  end
  defp to_int(_), do: :error

  # ── TLS Backend Helpers ───────────────────────────────────────────

  defp parse_auth_mode(nil), do: nil
  defp parse_auth_mode("passthrough"), do: :passthrough
  defp parse_auth_mode("identity"), do: :identity
  defp parse_auth_mode("enforce"), do: :enforce
  defp parse_auth_mode(val) when is_atom(val), do: val
  defp parse_auth_mode(_), do: :passthrough

  defp parse_assurance(nil), do: nil
  defp parse_assurance("hardware"), do: :hardware
  defp parse_assurance("device-bound"), do: :device_bound
  defp parse_assurance("device_bound"), do: :device_bound
  defp parse_assurance("software"), do: :software
  defp parse_assurance("unknown"), do: :unknown
  defp parse_assurance(val) when is_atom(val), do: val
  defp parse_assurance(_), do: nil

  defp maybe_put(map, _key, nil), do: map
  defp maybe_put(map, key, value), do: Map.put(map, key, value)
end
