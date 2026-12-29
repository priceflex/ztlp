defmodule ZtlpRelay.MixProject do
  use Mix.Project

  def project do
    [
      app: :ztlp_relay,
      # Bumped 0.29.4 → 0.29.5 in PR #15 to cut a clean v0.29.5 tag where
      # the git tag and all four declared versions (relay, gateway, ns,
      # proto) agree. v0.29.4 was tagged BEFORE PR #13/#14 bumped mix.exs
      # files, so containers built from the v0.29.4 tag misreport their
      # runtime vsn. v0.29.5 fixes that drift by tagging AFTER the bumps.
      # Bumped 0.30.0 → 0.30.3 in PR release/v0.30.3 after the v0.30.3 git
      # tag was cut from a5993ee (PR #40 — Z2LS gateway-auth enrollment API).
      # Bumped 0.30.3 → 0.30.4 in PR release/v0.30.4 to align with the
      # re-cut v0.30.4 tag.
      # Bumped 0.30.4 → 0.31.0 in release/v0.31.0 (resilient-connectivity).
      # Bumped 0.31.0 → 0.32.2 in PR release/v0.32.2 to align with the v0.32
      # family (PRs #69/#70/#71). Floor ratcheted to 0.32.2 in release_test.exs.
      # Bumped 0.34.6 → 0.34.7 in release/v0.34.7 (desktop enroll-paste handler
      # fix, PR #89). Floor ratcheted to 0.34.7 in release_test.exs.
      # Bumped 0.34.7 → 0.34.8 in release/v0.34.8 (NS self-register heartbeat
      # in `ztlp listen`, PR #91). Floor ratcheted to 0.34.8 in release_test.exs.
      # Bumped 0.34.8 → 0.34.9 in release/v0.34.9 (connect auto-reconnect
      # supervisor, PR #93). Floor ratcheted to 0.34.9 in release_test.exs.
      # Bumped 0.34.9 → 0.34.10 in release/v0.34.10 (supervisor default-on for
      # raw-IP connects, PR #95). Floor ratcheted to 0.34.10 in release_test.exs.
      # Bumped 0.34.10 → 0.34.11 in fix/relay-client-route-nodeid-fallback:
      # do_install_client_route now falls back to the NS-resolved NodeID when
      # the CLIENT_ROUTE service-name string misses, so remote-site /
      # symmetric-NAT gateways (Casita billing) route via relay forwarding
      # under a generic `--service ssh`. Floor ratcheted to 0.34.11.
      version: "0.44.0",
      elixir: "~> 1.12",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      releases: releases()
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto, :ssl],
      mod: {ZtlpRelay.Application, []}
    ]
  end

  defp deps do
    # REL-2: the test-only `ztlp_ns` sibling dep normally resolves at
    # `../ns` (repo layout). Test containers that mount only `relay/` at
    # `/app` cannot see `../ns`, so fall back to a vendored copy under
    # `deps/ztlp_ns` (gitignored) when the sibling is absent.
    ns_path = if File.dir?(Path.join(__DIR__, "../ns")), do: "../ns", else: "deps/ztlp_ns"

    [
      {:ztlp_ns, path: ns_path, only: :test, runtime: false}
    ]
  end

  defp releases do
    [
      ztlp_relay: [
        include_executables_for: [:unix],
        strip_beams: true,
        cookie: System.get_env("RELEASE_COOKIE")
      ]
    ]
  end
end
