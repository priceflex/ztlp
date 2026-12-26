defmodule ZtlpNs.YamlConfig do
  @moduledoc """
  YAML configuration loader and validator for ZTLP-NS.

  Reads a YAML config file, validates it against the NS schema,
  and writes validated values to the OTP application environment.

  ## Config File Resolution

  1. `ZTLP_NS_CONFIG` environment variable
  2. `/etc/ztlp/ns.yaml`
  3. No file → use defaults (don't crash)
  """

  require Logger

  @default_path "/etc/ztlp/ns.yaml"

  @spec load_and_apply() :: :ok | {:error, [String.t()]}
  def load_and_apply do
    path = config_path()

    case read_config(path) do
      {:ok, :empty} ->
        Logger.info("[ztlp-ns] Config file empty or not found, using defaults")
        :ok

      {:ok, raw_map} ->
        case validate(raw_map) do
          {:ok, config} ->
            apply_to_app_env(config)
            Logger.info("[ztlp-ns] Config loaded from #{path}")
            :ok

          {:error, errors} ->
            Logger.error("[ztlp-ns] Config validation failed:\n" <>
              Enum.map_join(errors, "\n", &("  - " <> &1)))
            {:error, errors}
        end

      {:error, :not_found} ->
        Logger.info("[ztlp-ns] No config file found (checked #{path}), using defaults")
        :ok

      {:error, reason} ->
        Logger.error("[ztlp-ns] Failed to read config #{path}: #{inspect(reason)}")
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

    {config, errors} = validate_field(config, errors, raw, "port", :port, :integer, 23096, 1..65535)
    {config, errors} = validate_field(config, errors, raw, "max_records", :max_records, :integer, 100_000, 1..10_000_000)

    {config, errors} = case Map.get(raw, "storage_mode") do
      nil -> {Map.put(config, :storage_mode, :disc_copies), errors}
      "disc" -> {Map.put(config, :storage_mode, :disc_copies), errors}
      "ram" -> {Map.put(config, :storage_mode, :ram_copies), errors}
      other -> {config, ["storage_mode: must be 'disc' or 'ram', got: '#{other}'" | errors]}
    end

    {config, errors} = case Map.get(raw, "mnesia_dir") do
      nil -> {config, errors}
      dir when is_binary(dir) -> {Map.put(config, :mnesia_dir, String.to_charlist(dir)), errors}
      other -> {config, ["mnesia_dir: expected a string, got: #{inspect(other)}" | errors]}
    end

    {config, errors} = case Map.get(raw, "bootstrap_urls") do
      nil -> {Map.put(config, :bootstrap_urls, ["https://bootstrap.ztlp.org/.well-known/ztlp-relays.json"]), errors}
      urls when is_list(urls) ->
        if Enum.all?(urls, &is_binary/1) do
          {Map.put(config, :bootstrap_urls, urls), errors}
        else
          {config, ["bootstrap_urls: expected a list of strings" | errors]}
        end
      other -> {config, ["bootstrap_urls: expected a list, got: #{inspect(other)}" | errors]}
    end

    # Rate limit section
    {config, errors} = case Map.get(raw, "rate_limit") do
      rl when is_map(rl) ->
        {config, errors} = validate_field(config, errors, rl, "queries_per_second", :rate_limit_queries_per_second, :integer, 100, 1..1_000_000)
        validate_field(config, errors, rl, "burst", :rate_limit_burst, :integer, 200, 1..10_000_000)
      nil ->
        {config, errors} = validate_field(config, errors, %{}, "queries_per_second", :rate_limit_queries_per_second, :integer, 100, 1..1_000_000)
        validate_field(config, errors, %{}, "burst", :rate_limit_burst, :integer, 200, 1..10_000_000)
      other -> {config, ["rate_limit: expected a map, got: #{inspect(other)}" | errors]}
    end

    # Cluster section
    {config, errors} = case Map.get(raw, "cluster") do
      cl when is_map(cl) ->
        case Map.get(cl, "seed_nodes") do
          nil ->
            {Map.put(config, :seed_nodes, []), errors}

          nodes when is_list(nodes) ->
            if Enum.all?(nodes, &is_binary/1) do
              atoms = Enum.map(nodes, &String.to_atom/1)
              {Map.put(config, :seed_nodes, atoms), errors}
            else
              {config, ["cluster.seed_nodes: expected a list of strings" | errors]}
            end

          other ->
            {config, ["cluster.seed_nodes: expected a list, got: #{inspect(other)}" | errors]}
        end

      nil ->
        {Map.put(config, :seed_nodes, []), errors}

      other ->
        {config, ["cluster: expected a map, got: #{inspect(other)}" | errors]}
    end

    # TLS section
    {config, errors} = case Map.get(raw, "tls", %{}) do
      tls when is_map(tls) ->
        {config, errors} = validate_field(config, errors, tls, "enabled", :tls_enabled, :boolean, false, nil)
        {config, errors} = validate_field(config, errors, tls, "cert_file", :tls_cert_file, :string, nil, nil)
        {config, errors} = validate_field(config, errors, tls, "key_file", :tls_key_file, :string, nil, nil)
        validate_field(config, errors, tls, "ca_cert_file", :tls_ca_cert_file, :string, nil, nil)
      nil -> {config, errors}
      other -> {config, ["tls: expected a map, got: #{inspect(other)}" | errors]}
    end

    # Component auth section
    {config, errors} =
      case Map.get(raw, "component_auth", %{}) do
        ca when is_map(ca) ->
          {config, errors} = validate_field(config, errors, ca, "enabled", :component_auth_enabled, :boolean, false, nil)
          {config, errors} = validate_field(config, errors, ca, "identity_key_file", :component_auth_identity_key_file, :string, nil, nil)

          {config, errors} =
            case Map.get(ca, "allowed_keys") do
              nil ->
                {config, errors}

              keys when is_list(keys) ->
                case ZtlpNs.ComponentAuth.parse_allowed_keys(keys) do
                  {:ok, parsed} -> {Map.put(config, :component_auth_allowed_keys, parsed), errors}
                  {:error, msg} -> {config, ["component_auth.allowed_keys: #{msg}" | errors]}
                end

              other ->
                {config, ["component_auth.allowed_keys: expected a list, got: #{inspect(other)}" | errors]}
            end

          # [SEC-167][CR-158] Support allowed_ips for namespace read gating.
          # The demo config uses allowed_keys (public keys for component auth),
          # but server.ex:558-565 reads component_allowlist (IP tuples). This
          # wires the YAML config into the server's gate so demo/ns-config.yaml
          # doesn't reject every query when component_auth.enabled=true.
          {config, errors} =
            case Map.get(ca, "allowed_ips") do
              nil ->
                {config, errors}

              ips when is_list(ips) ->
                # Validate each item is a binary before converting to charlist.
                # YAML items like true, null, or integers would crash String.to_charlist/1.
                # Use Enum.find_index to distinguish an invalid null item from no invalid items.
                case Enum.find_index(ips, &(!is_binary(&1))) do
                  nil ->
                    # All items are valid strings, proceed with IP parsing.
                    parsed_ips =
                      Enum.flat_map(ips, fn ip_str ->
                        case :inet.parse_address(String.to_charlist(ip_str)) do
                          {:ok, ip_tuple} -> [ip_tuple]
                          {:error, _} -> []
                        end
                      end)

                    {Map.put(config, :component_allowlist, parsed_ips), errors}

                  bad_index ->
                    bad_item = Enum.at(ips, bad_index)
                    {config,
                     ["component_auth.allowed_ips: expected a list of IP strings, got non-string item: #{inspect(bad_item)}" | errors]}
                end

              other ->
                {config,
                 ["component_auth.allowed_ips: expected a list of IP strings, got: #{inspect(other)}" | errors]}
            end

          {config, errors}

        nil ->
          {config, errors}

        other ->
          {config, ["component_auth: expected a map, got: #{inspect(other)}" | errors]}
      end

    case errors do
      [] -> {:ok, config}
      _ -> {:error, Enum.reverse(errors)}
    end
  end

  @spec apply_to_app_env(map()) :: :ok
  def apply_to_app_env(config) do
    Enum.each(config, fn {key, value} ->
      Application.put_env(:ztlp_ns, key, value)
    end)
  end

  # ── Internal ──────────────────────────────────────────────────────────

  defp config_path do
    System.get_env("ZTLP_NS_CONFIG") || @default_path
  end

  defp read_config(path) do
    case File.read(path) do
      {:ok, ""} -> {:ok, :empty}
      {:ok, content} ->
        case ZtlpNs.YamlParser.parse(content) do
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

  defp coerce(value, :string, _c, _key) when is_binary(value), do: {:ok, value}
  defp coerce(value, :string, _c, key),
    do: {:error, "#{key}: expected a string, got: #{inspect(value)}"}

  defp to_int(n) when is_integer(n), do: {:ok, n}
  defp to_int(s) when is_binary(s) do
    case Integer.parse(s) do
      {n, ""} -> {:ok, n}
      _ -> :error
    end
  end
  defp to_int(_), do: :error
end
