defmodule ZtlpNs.DemoTrustAnchorConsistencyTest do
  @moduledoc """
  Regression guard for the DEF CON demo compose files.

  The gateway only trusts NS records whose signer matches
  `ZTLP_GATEWAY_TRUST_ANCHORS`. Operators generate `demo/ns-registration.key`
  locally (never committed to the public repository) and mount it read-only
  via `ZTLP_NS_IDENTITY_KEY_FILE`.
  """
  use ExUnit.Case, async: true

  @repo Path.expand("../../..", __DIR__)
  @key_file "demo/ns-registration.key"
  @gw_key_file "demo/gateway-identity.key"
  @compose_files [
    "demo/defcon-cloud-compose.yml",
    "demo/defcon-laptop-compose.yml",
    "demo/defcon-demo-compose.yml"
  ]

  # Returns true when `git ls-files --error-unmatch <path>` succeeds, i.e.
  # the path is TRACKED in the repository index. We check tracked-ness, not
  # local existence: operators following demo/CLOUD-QUICKSTART.md generate
  # these key files in their working tree, and `mix test` must not fail just
  # because a (correctly gitignored) local key is present.
  defp tracked?(repo, path) do
    {output, code} =
      System.cmd("git", ["ls-files", "--error-unmatch", path],
        cd: repo,
        stderr_to_stdout: true
      )

    {tracked?, _} =
      case code do
        0 -> {true, output}
        _ -> {false, output}
      end

    tracked?
  end

  test "demo private identity keys are not committed to the repository" do
    refute tracked?(@repo, @key_file),
           "#{@key_file} must not be tracked by git (generate at deploy time; see demo/CLOUD-QUICKSTART.md)"

    refute tracked?(@repo, @gw_key_file),
           "#{@gw_key_file} must not be tracked by git (generate at deploy time; see demo/CLOUD-QUICKSTART.md)"
  end

  for compose <- @compose_files do
    test "#{compose}: mounts ns-registration.key and configures ZTLP_GATEWAY_TRUST_ANCHORS" do
      path = Path.join(@repo, unquote(compose))
      body = File.read!(path)

      assert body =~ ~r/ZTLP_GATEWAY_TRUST_ANCHORS:\s*"defcon\.ztlp:(?:[0-9a-f]{64}|\$\{[^}]+\})"/,
             "no defcon.ztlp trust anchor in #{unquote(compose)}"

      assert body =~ ~r/ZTLP_NS_IDENTITY_KEY_FILE:\s*"\/data\/ns-registration\.key"/,
             "#{unquote(compose)}: ns service must set ZTLP_NS_IDENTITY_KEY_FILE"

      assert body =~ ~r/\.\/ns-registration\.key:\/data\/ns-registration\.key:ro/,
             "#{unquote(compose)}: ns service must mount ./ns-registration.key read-only"
    end
  end
end