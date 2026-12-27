defmodule ZtlpGateway.PolicyHotReloadTest do
  use ExUnit.Case, async: false

  alias ZtlpGateway.{PolicyEngine, PolicyHotReload, ConfigWatcher}

  @moduletag :config_watcher

  setup do
    # Clean up any existing rules
    for {svc, _} <- PolicyEngine.rules() do
      PolicyEngine.delete_rule(svc)
    end

    # Create temp directory for config files
    tmp_dir = Path.join(System.tmp_dir!(), "ztlp_policy_hot_reload_test_#{:rand.uniform(1_000_000)}")
    File.mkdir_p!(tmp_dir)
    config_path = Path.join(tmp_dir, "gateway.yaml")

    on_exit(fn ->
      File.rm_rf!(tmp_dir)
      # Clean up rules after test
      for {svc, _} <- PolicyEngine.rules() do
        PolicyEngine.delete_rule(svc)
      end
    end)

    %{tmp_dir: tmp_dir, config_path: config_path}
  end

  describe "convert_policies/1" do
    test "converts wildcard zone to :all" do
      policies = [%{zone: "*", action: :allow, backends: ["web", "api"]}]
      result = PolicyHotReload.convert_policies(policies)

      assert length(result) == 2
      assert %{service: "web", allow: :all} in result
      assert %{service: "api", allow: :all} in result
    end

    test "converts specific zone to allow list" do
      policies = [%{zone: "*.ops.ztlp", action: :allow, backends: ["ssh"]}]
      result = PolicyHotReload.convert_policies(policies)

      assert length(result) == 1
      assert %{service: "ssh", allow: ["*.ops.ztlp"]} in result
    end

    test "handles multiple policy entries" do
      policies = [
        %{zone: "*.ops.ztlp", action: :allow, backends: ["web"]},
        %{zone: "admin.ztlp", action: :allow, backends: ["ssh"]}
      ]
      result = PolicyHotReload.convert_policies(policies)

      assert length(result) == 2
      assert %{service: "web", allow: ["*.ops.ztlp"]} in result
      assert %{service: "ssh", allow: ["admin.ztlp"]} in result
    end

    test "skips malformed policies" do
      policies = [
        %{zone: "*.ops.ztlp", action: :allow, backends: ["web"]},
        %{invalid: true},
        %{zone: "admin.ztlp", action: :allow, backends: ["api"]}
      ]
      result = PolicyHotReload.convert_policies(policies)

      # Should skip the malformed one and process the valid ones
      assert length(result) == 2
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
  end
end
