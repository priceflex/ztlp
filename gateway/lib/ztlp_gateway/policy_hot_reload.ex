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

  - New rules are added or updated via `PolicyEngine.replace_rules/2`
  - Rules for backends no longer in the config are removed
  - The complete rule set is published atomically — readers never see a
    partially-applied policy (no intermediate window where a missing rule
    falls through to a more permissive `default`)
  - Malformed entries (including `action: "deny"`, which the engine cannot
    represent) reject the ENTIRE list before any rule changes, so the
    last-known-good policy remains active
  - An explicitly empty list (`policies: []`) is valid and clears all rules;
    an OMITTED `policies` key never triggers a reload (the caller checks
    for key presence before calling `apply_policies/1`)

  ## Environment Precedence

  When `ZTLP_GATEWAY_POLICIES` is set, it is the effective policy source
  (same precedence as `Config.get(:policies)/1`). YAML policy changes are
  ignored with a warning — they must not replace stricter environment rules.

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

  The replacement is atomic: readers never observe a partially-applied
  policy set. When `ZTLP_GATEWAY_POLICIES` is set it is the effective
  policy source (same precedence as `Config.get(:policies)/1`) and the
  YAML list is ignored with a warning — YAML must not silently replace
  stricter environment-defined rules.

  Malformed entries (non-list `backends`, unknown `action`, invalid zone)
  reject the ENTIRE list before any rule is touched, so the last-known-good
  policy remains in effect. An explicitly empty list is valid and clears
  all rules.

  ## Returns

  - `{:ok, changes}` where changes is a list of `{service, :added | :updated | :removed}` tuples
  - `{:error, reason}` if the policy list is malformed or the engine is unavailable

  ## Examples

      iex> policies = [%{zone: "*.ops.ztlp", action: :allow, backends: ["web", "ssh"]}]
      iex> {:ok, changes} = ZtlpGateway.PolicyHotReload.apply_policies(policies)
      iex> length(changes) == 2  # web and ssh both added
      true
  """
  @spec apply_policies([map()]) :: {:ok, [{String.t(), :added | :updated | :removed}]} | {:error, String.t()}
  def apply_policies(policies) when is_list(policies) do
    # Environment precedence: ZTLP_GATEWAY_POLICIES wins over YAML, exactly
    # like Config.get(:policies). Applying the YAML list here would replace
    # (or delete) the environment-selected rules.
    if env_policies_override?() do
      Logger.warning(
        "[PolicyHotReload] ZTLP_GATEWAY_POLICIES is set; ignoring YAML policy list " <>
          "(environment rules take precedence — same as Config.get(:policies))"
      )

      {:ok, []}
    else
      apply_runtime_policies(policies)
    end
  end

  # ZTLP_GATEWAY_POLICIES set (and non-empty) — environment is the policy source.
  defp env_policies_override? do
    case System.get_env("ZTLP_GATEWAY_POLICIES") do
      nil -> false
      "" -> false
      _ -> true
    end
  end

  defp apply_runtime_policies(policies) do
    try do
      # 1. Validate + convert the COMPLETE list first. Any malformed entry
      #    (including deny actions, which the engine cannot represent)
      #    rejects the whole replacement — the last-known-good policy stays
      #    active. Nothing is mutated before this succeeds.
      runtime_policies =
        case convert_policies(policies) do
          {:ok, rules} -> rules
          {:error, reason} -> throw({:malformed, reason})
        end

      # 2. Read current rules and compute the full target rule set.
      current_rules = ZtlpGateway.PolicyEngine.rules()
      current_services = MapSet.new(current_rules, fn {svc, _} -> svc end)
      new_services = MapSet.new(runtime_policies, fn %{service: svc} -> svc end)

      # 3. Publish atomically: stage every put/delete as one transaction so
      #    readers never see an intermediate policy (no window where a
      #    missing rule falls through to a newer, more permissive default).
      case ZtlpGateway.PolicyEngine.replace_rules(
             Enum.map(runtime_policies, fn %{service: svc, allow: allow} ->
               change_type = if MapSet.member?(current_services, svc), do: :updated, else: :added
               {svc, allow, change_type}
             end),
             MapSet.to_list(MapSet.difference(current_services, new_services))
           ) do
        {:ok, changes_list} -> {:ok, changes_list}
        {:error, reason} -> {:error, reason}
      end
    rescue
      e ->
        Logger.error("[PolicyHotReload] Failed to apply policies: #{inspect(e)}")
        {:error, "Failed to apply policies: #{Exception.message(e)}"}
    catch
      {:malformed, reason} ->
        Logger.error("[PolicyHotReload] Rejecting malformed policy list: #{reason}")
        {:error, reason}
    end
  end

  @doc """
  Convert YAML policy format to runtime policy format.

  YAML format:
      [%{zone: "*.ops.ztlp", action: :allow, backends: ["web", "ssh"]}]

  Runtime format:
      [%{service: "web", allow: ["*.ops.ztlp"]},
       %{service: "ssh", allow: ["*.ops.ztlp"]}]

  Entries for the same service are combined into ONE rule (a service may
  appear in several allow entries; writing one rule per entry would let
  the last write overwrite the others and revoke earlier zones). A
  `zone: "*"` entry covers all other patterns for that service (`:all`).

  ## Returns

  - `{:ok, [%{service: String.t(), allow: :all | [String.t()]}]}` when every
    entry is valid
  - `{:error, reason}` when ANY entry is malformed (deny action, non-list
    backends, invalid zone) — callers must reject the whole list and keep
    the last-known-good policy rather than silently dropping entries.

  ## Examples

      iex> policies = [%{zone: "*", action: :allow, backends: ["web"]}]
      iex> ZtlpGateway.PolicyHotReload.convert_policies(policies)
      {:ok, [%{service: "web", allow: :all}]}
  """
  @spec convert_policies([map()]) :: {:ok, [map()]} | {:error, String.t()}
  def convert_policies(policies) when is_list(policies) do
    try do
      # Validate EVERY entry up front; collect per-service allow patterns.
      # The accumulator is {by_service_map, index} where index is the
      # current policy's 0-based position (errors report the position of
      # the entry that failed, not the previous one).
      {by_service, _index} =
        Enum.reduce(policies, {%{}, 0}, fn policy, {acc, index} ->
          case policy do
            %{zone: zone, action: :allow, backends: backends}
            when is_list(backends) ->
              allow = convert_zone_to_allow(zone, index)

              new_acc =
                Enum.reduce(backends, acc, fn backend, acc2 ->
                  unless is_binary(backend) and String.trim(backend) != "" do
                    throw(
                      {:malformed,
                       "policies[#{index}]: backends must contain non-empty strings, got: #{inspect(backend)}"}
                    )
                  end

                  Map.update(acc2, backend, allow, fn existing ->
                    merge_allow_patterns(existing, allow)
                  end)
                end)

              {new_acc, index + 1}

            %{action: action} = _policy when action == :deny ->
              throw(
                {:malformed,
                 "policies[#{index}]: deny rules are not supported by the policy engine — " <>
                   "remove the entry or replace it with an explicit allow rule"}
              )

            other ->
              throw(
                {:malformed,
                 "policies[#{index}]: expected %{zone: String.t(), action: :allow, backends: [String.t()]}, got: #{inspect(other)}"}
              )
          end
        end)

      rules =
        by_service
        |> Enum.map(fn
          # Wildcard zone stays :all; specific zone(s) become a list of patterns
          {service, :all} -> %{service: service, allow: :all}
          {service, patterns} -> %{service: service, allow: List.wrap(patterns)}
        end)
        |> Enum.sort_by(& &1.service)

      {:ok, rules}
    catch
      {:malformed, reason} -> {:error, reason}
    end
  end

  # Merge an additional zone pattern into an existing allow list.
  # :all (wildcard zone) subsumes every other pattern; a repeated identical
  # pattern is kept once. Patterns are stored as bare strings or :all —
  # normalize any list-wrapped legacy values before merging.
  defp merge_allow_patterns(:all, _new), do: :all
  defp merge_allow_patterns(_existing, :all), do: :all

  defp merge_allow_patterns(existing, new) do
    existing = List.wrap(existing)
    new = List.wrap(new)
    Enum.uniq(existing ++ new)
  end

  defp convert_zone_to_allow("*", _index), do: :all

  defp convert_zone_to_allow(zone, index) when is_binary(zone) do
    trimmed = String.trim(zone)

    if trimmed == "" do
      throw({:malformed, "policies[#{index}]: zone must be a non-empty string, got: #{inspect(zone)}"})
    end

    trimmed
  end

  defp convert_zone_to_allow(zone, index) do
    throw({:malformed, "policies[#{index}]: zone must be a string, got: #{inspect(zone)}"})
  end
end
