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
  @key_file Path.join(@repo, "demo/ns-registration.key")
  @gw_key_file Path.join(@repo, "demo/gateway-identity.key")
  @compose_files [
    "demo/defcon-cloud-compose.yml",
    "demo/defcon-laptop-compose.yml",
    "demo/defcon-demo-compose.yml"
  ]

  test "demo private identity keys are not committed to the repository" do
    refute File.exists?(@key_file), "#{@key_file} must not be committed (generate at deploy time)"
    refute File.exists?(@gw_key_file), "#{@gw_key_file} must not be committed (generate at deploy time)"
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
