defmodule ZtlpGateway.PolicyHotReload do
  @moduledoc """
  Policy hot-reload support for the ZTLP Gateway.

  Provides functionality to reload policy rules from YAML configuration
  without restarting the gateway. Works with ConfigWatcher to detect
  configuration file changes and apply policy updates atomically.

  ## Policy Rule Format

  Policy rules in YAML use the `zone`/`backends` format:

      policies:
        - zone: "*.ops.ztlp"
          action: "allow"
          backends:
            - "web"
            - "ssh"

  These are converted to runtime policy rules as:

      %{service: "web", allow: ["*.ops.ztlp"]}
      %{service: "ssh", allow: ["*.ops.ztlp"]}

  ## Hot-Reload Behavior

  - New rules are added or updated via `PolicyEngine.put_rule/2`
  - Rules for backends no longer in the config are removed
  - Invalid YAML or malformed policies are rejected (fail-closed)
  - The PolicyEngine is updated atomically (all rules applied before returning)

  ## Integration

  ConfigWatcher detects file changes and calls `apply_policies/1` with the
  parsed policy list. This module converts and applies them to PolicyEngine.
  """

  require Logger

  @doc """
  Apply a list of validated policy configurations to the PolicyEngine.

  Takes the policy list from YamlConfig.validate/1 (format:
  `[%{zone: String.t(), action: atom(), backends: [String.t()]}]`) and
  converts it to PolicyEngine rules (format: `%{service: String.t(), allow: term()}`).

  ## Returns

  - `{:ok, changes}` where changes is a list of `{service, :added | :updated | :removed}` tuples
  - `{:error, reason}` if the policy list is malformed

  ## Examples

      iex> policies = [%{zone: "*.ops.ztlp", action: :allow, backends: ["web", "ssh"]}]
      iex> {:ok, changes} = ZtlpGateway.PolicyHotReload.apply_policies(policies)
      iex> length(changes) == 2  # web and ssh both added
      true
  """
  @spec apply_policies([map()]) :: {:ok, [{String.t(), :added | :updated | :removed}]} | {:error, String.t()}
  def apply_policies(policies) when is_list(policies) do
    try do
      # Convert YAML policy format to runtime policy format
      runtime_policies = convert_policies(policies)

      # Get current rules
      current_rules = ZtlpGateway.PolicyEngine.rules()
      current_services = MapSet.new(current_rules, fn {svc, _} -> svc end)

      # Build new service set
      new_services = MapSet.new(runtime_policies, fn %{service: svc} -> svc end)

      # Apply changes
      changes = []

      # Add or update new rules
      changes = Enum.reduce(runtime_policies, changes, fn %{service: svc, allow: allow}, acc ->
        change_type = if MapSet.member?(current_services, svc), do: :updated, else: :added
        ZtlpGateway.PolicyEngine.put_rule(svc, allow)
        [{svc, change_type} | acc]
      end)

      # Remove rules for services no longer in config
      removed_services = MapSet.difference(current_services, new_services)
      changes = Enum.reduce(removed_services, changes, fn svc, acc ->
        ZtlpGateway.PolicyEngine.delete_rule(svc)
        [{svc, :removed} | acc]
      end)

      {:ok, Enum.reverse(changes)}
    rescue
      e ->
        Logger.error("[PolicyHotReload] Failed to apply policies: #{inspect(e)}")
        {:error, "Failed to apply policies: #{Exception.message(e)}"}
    end
  end

  @doc """
  Convert YAML policy format to runtime policy format.

  YAML format:
      [%{zone: "*.ops.ztlp", action: :allow, backends: ["web", "ssh"]}]

  Runtime format:
      [%{service: "web", allow: ["*.ops.ztlp"]},
       %{service: "ssh", allow: ["*.ops.ztlp"]}]

  ## Returns

  List of `%{service: String.t(), allow: :all | [String.t()]}` maps.

  ## Examples

      iex> policies = [%{zone: "*", action: :allow, backends: ["web"]}]
      iex> ZtlpGateway.PolicyHotReload.convert_policies(policies)
      [%{service: "web", allow: :all}]
  """
  @spec convert_policies([map()]) :: [map()]
  def convert_policies(policies) when is_list(policies) do
    policies
    |> Enum.flat_map(fn policy ->
      case policy do
        %{zone: zone, action: :allow, backends: backends} when is_list(backends) ->
          # For each backend, create a rule with the zone as the allow list
          Enum.map(backends, fn backend ->
            # Convert zone to allow pattern
            allow = convert_zone_to_allow(zone)
            %{service: backend, allow: allow}
          end)

        _ ->
          # Skip malformed policies
          Logger.warning("[PolicyHotReload] Skipping malformed policy: #{inspect(policy)}")
          []
      end
    end)
  end

  defp convert_zone_to_allow("*"), do: :all
  defp convert_zone_to_allow(zone) when is_binary(zone), do: [zone]
  defp convert_zone_to_allow(_), do: []
end
