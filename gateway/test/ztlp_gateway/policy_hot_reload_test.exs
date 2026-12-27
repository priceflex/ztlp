defmodule ZtlpGateway.PolicyHotReloadTest do
  use ExUnit.Case, async: false

  alias ZtlpGateway.{PolicyEngine, PolicyHotReload, ConfigWatcher}

  @moduletag :config_watcher

  # App env keys the tests mutate through ConfigWatcher / apply_to_app_env.
  # [PR #223 review #12] Snapshot these in setup and restore them in on_exit
  # so tests do not leak settings (`:port`, `:backends`, YAML-shaped
  # `:policies`, `:runtime_policies`) into later tests — without restore,
  # suite results depend on execution order.
  @tracked_env_keys [
    :port,
    :backends,
    :policies,
    :runtime_policies,
    :default_policy,
    :zone,
    :relay,
    :stun,
    :nat,
    :admin_users,
    :log_level
  ]

  setup do
    # Clean up any existing rules
    for {svc, _} <- PolicyEngine.rules() do
      PolicyEngine.delete_rule(svc)
    end

    # Snapshot application settings (value == nil means "key was absent").
    original_env =
      Map.new(@tracked_env_keys, fn key ->
        {key, Application.get_env(:ztlp_gateway, key)}
      end)

    original_rules =
      Map.new(PolicyEngine.rules(), fn {svc, allow} -> {svc, allow} end)

    # Create temp directory for config files
    tmp_dir = Path.join(System.tmp_dir!(), "ztlp_policy_hot_reload_test_#{:rand.uniform(1_000_000)}")
    File.mkdir_p!(tmp_dir)
    config_path = Path.join(tmp_dir, "gateway.yaml")

    on_exit(fn ->
      File.rm_rf!(tmp_dir)

      # Restore application settings (delete keys that were absent before).
      for {key, value} <- original_env do
        if is_nil(value) do
          Application.delete_env(:ztlp_gateway, key)
        else
          Application.put_env(:ztlp_gateway, key, value)
        end
      end

      # Clean up rules after test and restore the original rule set.
      for {svc, _} <- PolicyEngine.rules() do
        PolicyEngine.delete_rule(svc)
      end

      for {svc, allow} <- original_rules do
        PolicyEngine.put_rule(svc, allow)
      end
    end)

    %{tmp_dir: tmp_dir, config_path: config_path}
  end

  describe "convert_policies/1" do
    test "converts wildcard zone to :all" do
      policies = [%{zone: "*", action: :allow, backends: ["web", "api"]}]
      assert {:ok, result} = PolicyHotReload.convert_policies(policies)

      assert length(result) == 2
      assert %{service: "web", allow: :all} in result
      assert %{service: "api", allow: :all} in result
    end

    test "converts specific zone to allow list" do
      policies = [%{zone: "*.ops.ztlp", action: :allow, backends: ["ssh"]}]
      assert {:ok, result} = PolicyHotReload.convert_policies(policies)

      assert length(result) == 1
      assert %{service: "ssh", allow: ["*.ops.ztlp"]} in result
    end

    test "handles multiple policy entries" do
      policies = [
        %{zone: "*.ops.ztlp", action: :allow, backends: ["web"]},
        %{zone: "admin.ztlp", action: :allow, backends: ["ssh"]}
      ]
      assert {:ok, result} = PolicyHotReload.convert_policies(policies)

      assert length(result) == 2
      assert %{service: "web", allow: ["*.ops.ztlp"]} in result
      assert %{service: "ssh", allow: ["admin.ztlp"]} in result
    end

    test "combines allow patterns for the same service into one rule" do
      # [PR #223 review #18] Two allow entries targeting the same service
      # must merge into ONE rule — writing them separately would let the
      # last write overwrite the other and revoke earlier zones.
      policies = [
        %{zone: "*.ops.ztlp", action: :allow, backends: ["web"]},
        %{zone: "*.dev.ztlp", action: :allow, backends: ["web"]}
      ]
      assert {:ok, result} = PolicyHotReload.convert_policies(policies)

      assert length(result) == 1
      assert %{service: "web", allow: patterns} = hd(result)
      assert "*.ops.ztlp" in patterns
      assert "*.dev.ztlp" in patterns
    end

    test "wildcard zone subsumes other patterns for the service" do
      policies = [
        %{zone: "*.ops.ztlp", action: :allow, backends: ["web"]},
        %{zone: "*", action: :allow, backends: ["web"]}
      ]
      assert {:ok, result} = PolicyHotReload.convert_policies(policies)

      assert [%{service: "web", allow: :all}] = result
    end

    # [PR #223 review #20] A malformed entry must REJECT the whole list —
    # silently dropping it would delete rules for services the conversion
    # no longer produced, contradicting the documented promise to keep the
    # last-known-good policy.
    test "rejects malformed policies instead of skipping them" do
      policies = [
        %{zone: "*.ops.ztlp", action: :allow, backends: ["web"]},
        %{invalid: true},
        %{zone: "admin.ztlp", action: :allow, backends: ["api"]}
      ]

      assert {:error, reason} = PolicyHotReload.convert_policies(policies)
      assert reason =~ "policies[1]"
    end

    # [PR #223 review #19] Deny entries are valid YAML (validation preserves
    # action: :deny) but the engine cannot represent them. Dropping a deny
    # silently is NOT fail-closed (a deny + wildcard allow would become
    # allow-all), so the conversion must reject the list.
    test "rejects deny policies instead of silently dropping them" do
      policies = [
        %{zone: "blocked.ztlp", action: :deny, backends: ["web"]},
        %{zone: "*", action: :allow, backends: ["web"]}
      ]

      assert {:error, reason} = PolicyHotReload.convert_policies(policies)
      assert reason =~ "deny"
    end

    test "rejects non-list backends" do
      policies = [%{zone: "*.ops.ztlp", action: :allow, backends: "web"}]
      assert {:error, reason} = PolicyHotReload.convert_policies(policies)
      assert reason =~ "backends"
    end
  end

  describe "apply_policies/1" do
    test "adds new rules to PolicyEngine" do
      policies = [%{zone: "*.ops.ztlp", action: :allow, backends: ["web"]}]

      assert {:ok, changes} = PolicyHotReload.apply_policies(policies)
      assert {"web", :added} in changes
      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")
      refute PolicyEngine.authorize?("node1.dev.ztlp", "web")
    end

    test "updates existing rules" do
      # Start with one rule
      PolicyEngine.put_rule("web", ["*.ops.ztlp"])

      # Update it
      policies = [%{zone: "*.dev.ztlp", action: :allow, backends: ["web"]}]
      assert {:ok, changes} = PolicyHotReload.apply_policies(policies)
      assert {"web", :updated} in changes

      # Old pattern should no longer work
      refute PolicyEngine.authorize?("node1.ops.ztlp", "web")
      # New pattern should work
      assert PolicyEngine.authorize?("node1.dev.ztlp", "web")
    end

    test "removes rules for services no longer in config" do
      # Start with two rules
      PolicyEngine.put_rule("web", :all)
      PolicyEngine.put_rule("api", :all)

      # Apply config with only one
      policies = [%{zone: "*", action: :allow, backends: ["web"]}]
      assert {:ok, changes} = PolicyHotReload.apply_policies(policies)
      assert {"api", :removed} in changes

      assert PolicyEngine.authorize?("anyone", "web")
      refute PolicyEngine.authorize?("anyone", "api")
    end

    test "converts wildcard to :all correctly" do
      policies = [%{zone: "*", action: :allow, backends: ["public"]}]

      assert {:ok, _changes} = PolicyHotReload.apply_policies(policies)
      assert PolicyEngine.authorize?("anyone.at.all", "public")
      assert PolicyEngine.authorize?("", "public")
    end

    # [PR #223 review #20] A malformed list must be rejected BEFORE any
    # mutation: existing rules stay intact and the caller gets an error.
    test "rejects malformed list without touching existing rules" do
      PolicyEngine.put_rule("web", ["*.ops.ztlp"])

      policies = [
        %{zone: "*.ops.ztlp", action: :allow, backends: ["web"]},
        "not-a-map"
      ]

      assert {:error, reason} = PolicyHotReload.apply_policies(policies)
      assert reason =~ "policies[1]"

      # Existing rule untouched (last-known-good retained)
      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")
    end
  end

  describe "integration with ConfigWatcher" do
    test "policy updates take effect on config reload", %{config_path: config_path} do
      # Initial config with web service
      initial_yaml = """
      port: 23097

      policies:
        - zone: "*.ops.ztlp"
          action: "allow"
          backends:
            - "web"
      """

      File.write!(config_path, initial_yaml)

      # Start ConfigWatcher under the DEFAULT name so ConfigWatcher.reload/0 works.
      # The watcher now applies policy hot-reload automatically on reload.
      start_supervised!(
        {ConfigWatcher, [config_path: config_path, poll_interval_ms: 60_000, name: ConfigWatcher]}
      )

      # Verify initial policy is loaded automatically by the watcher
      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")
      refute PolicyEngine.authorize?("node1.dev.ztlp", "web")

      # Update config
      updated_yaml = """
      port: 23098

      policies:
        - zone: "*.dev.ztlp"
          action: "allow"
          backends:
            - "web"
            - "api"
      """

      Process.sleep(100)
      File.write!(config_path, updated_yaml)

      # Trigger reload — ConfigWatcher automatically applies policy changes
      {:ok, _changes} = ConfigWatcher.reload()

      # Old pattern should no longer work
      refute PolicyEngine.authorize?("node1.ops.ztlp", "web")
      # New patterns should work
      assert PolicyEngine.authorize?("node1.dev.ztlp", "web")
      assert PolicyEngine.authorize?("node1.dev.ztlp", "api")
    end

    test "invalid YAML on reload keeps last-known-good policy", %{config_path: config_path} do
      # Start with a valid config
      valid_yaml = """
      port: 23097

      policies:
        - zone: "*.ops.ztlp"
          action: "allow"
          backends:
            - "web"
      """

      File.write!(config_path, valid_yaml)

      start_supervised!(
        {ConfigWatcher, [config_path: config_path, poll_interval_ms: 60_000, name: ConfigWatcher]}
      )

      # Initial policy applied
      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")

      # Write malformed YAML (unmatched quote)
      Process.sleep(100)
      File.write!(config_path, "port: 23098\npolicies: [\n  - zone: \"unterminated\n")

      # Reload should fail validation — but NOT crash the gateway
      result = ConfigWatcher.reload()
      assert match?({:error, _}, result)

      # Last-known-good policy must still be in effect (fail-safe)
      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")
    end

    # [PR #223 review #16] A duplicate `policies` key must be rejected by the
    # parser (YAML 1.2 requires unique keys) — otherwise the second key
    # silently replaces the first and an empty list wipes every rule.
    test "duplicate policies key is rejected before any rule mutation", %{
      config_path: config_path
    } do
      valid_yaml = """
      port: 23097

      policies:
        - zone: "*.ops.ztlp"
          action: "allow"
          backends:
            - "web"
      """

      File.write!(config_path, valid_yaml)

      start_supervised!(
        {ConfigWatcher, [config_path: config_path, poll_interval_ms: 60_000, name: ConfigWatcher]}
      )

      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")

      # Same file with a duplicate `policies` key: the second (empty) list
      # must NOT be applied — the parser rejects the document.
      duplicate_yaml = """
      port: 23098

      policies:
        - zone: "*.ops.ztlp"
          action: "allow"
          backends:
            - "web"
      policies: []
      """

      Process.sleep(100)
      File.write!(config_path, duplicate_yaml)

      result = ConfigWatcher.reload()
      assert match?({:error, _}, result)

      # Last-known-good policy retained (fail-safe)
      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")
    end

    # [PR #223 review #16b] An omitted `policies` key must NOT trigger a
    # reload — editing an unrelated key should leave the rules untouched.
    test "omitted policies key does not clear existing rules", %{config_path: config_path} do
      valid_yaml = """
      port: 23097

      policies:
        - zone: "*.ops.ztlp"
          action: "allow"
          backends:
            - "web"
      """

      File.write!(config_path, valid_yaml)

      start_supervised!(
        {ConfigWatcher, [config_path: config_path, poll_interval_ms: 60_000, name: ConfigWatcher]}
      )

      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")

      # Edit an unrelated key only — no `policies` key in the new file.
      no_policies_yaml = """
      port: 23098
      """

      Process.sleep(100)
      File.write!(config_path, no_policies_yaml)

      {:ok, _changes} = ConfigWatcher.reload()

      # Rules untouched — the watcher must not treat "key absent" as "clear all"
      assert PolicyEngine.authorize?("node1.ops.ztlp", "web")
    end
  end
end