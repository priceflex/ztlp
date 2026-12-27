defmodule ZtlpGateway.Config do
  require Logger

  @moduledoc """
  Runtime configuration for the ZTLP Gateway.

  Reads config values from the application environment at runtime
  (not compile-time module attributes). This allows config to be
  set differently for test vs production without recompilation.

  ## Configuration Keys

  - `:port` — UDP listen port (default: 23097, test: 0 for random)
  - `:backends` — list of backend service maps
  - `:policies` — list of access policy maps
  - `:session_timeout_ms` — idle timeout per session (default: 300,000ms)
  - `:max_sessions` — maximum concurrent sessions (default: 10,000)
  - `:pool_size` — max idle connections per backend (default: 8)
  - `:pool_idle_timeout` — idle pool connection timeout in ms (default: 60,000)
  - `:ns_server_host` — ZTLP-NS server address tuple (default: `{127, 0, 0, 1}`)
  - `:ns_server_port` — ZTLP-NS server UDP port (default: 23096)
  - `:ns_query_timeout_ms` — timeout for NS queries in ms (default: 2000)

  ## Environment Variables

  - `ZTLP_GATEWAY_PORT` — override listen port
  - `ZTLP_GATEWAY_BACKENDS` — comma-separated `name:host:port` entries
    Example: `metrics:127.0.0.1:9103,api:10.0.0.1:8080`
  - `ZTLP_GATEWAY_POLICIES` — comma-separated `identity:service` entries
    Use `*` for wildcard (any authenticated client). Identity may be an
    exact name, `role:<role>` (matches any user with that role), or
    `group:<group_name>` (matches any member of that group) — both
    prefixes are parsed correctly even when the service name itself
    contains a colon (e.g. `tcp:443`).
    Example: `*:metrics,admin.zone:api,role:admin:admin-panel,group:techs@zone.ztlp:tcp:443`
  - `ZTLP_GATEWAY_SESSION_TIMEOUT_MS` — idle timeout per session
  - `ZTLP_GATEWAY_MAX_SESSIONS` — max concurrent sessions
  - `ZTLP_GATEWAY_POOL_SIZE` — max idle connections per backend pool (default 8)
  - `ZTLP_GATEWAY_POOL_IDLE_TIMEOUT` — idle connection timeout in ms (default 60000)
  """

  @doc """
  Get a configuration value by key.

  Falls back to a default if not set in the application environment.
  Supports env var overrides for `:port`, `:backends`, `:policies`,
  `:session_timeout_ms`, and `:max_sessions`.
  """
  @spec get(atom()) :: term()
  def get(key)

  def get(:port) do
    case System.get_env("ZTLP_GATEWAY_PORT") do
      nil -> Application.get_env(:ztlp_gateway, :port, 23097)
      port -> String.to_integer(port)
    end
  end

  def get(:backends) do
    case System.get_env("ZTLP_GATEWAY_BACKENDS") do
      nil ->
        Application.get_env(:ztlp_gateway, :backends, [])

      env ->
        env
        |> String.split(",", trim: true)
        |> Enum.map(fn entry ->
          # Service names may themselves contain colons (e.g. "tcp:443"),
          # so we can't naively split on the first two colons. Instead,
          # split fully and take the *last* segment as the port and the
          # *second-to-last* as the host (with optional proto/ prefix);
          # everything before that is rejoined as the name.
          parts = String.split(entry, ":")

          case parts do
            [_name_part | _] when length(parts) >= 3 ->
              {name_parts, [host_segment, port]} = Enum.split(parts, length(parts) - 2)
              name = Enum.join(name_parts, ":")
              {protocol, host} = parse_host_protocol(host_segment)

              %{
                name: name,
                host: String.to_charlist(host),
                port: String.to_integer(port),
                protocol: protocol
              }

            _ ->
              nil
          end
        end)
        |> Enum.reject(&is_nil/1)
    end
  end

  def get(:policies) do
    # [PR #223 review #5] Environment override ZTLP_GATEWAY_POLICIES takes precedence
    # over both runtime_policies and raw YAML policies. Check environment FIRST.
    case System.get_env("ZTLP_GATEWAY_POLICIES") do
      nil ->
        # [PR #223 review #8/#13] When the config watcher has persisted converted
        # runtime rules (%{service:, allow:} shape — the shape PolicyEngine.init/1
        # accepts), prefer them over the raw YAML-shaped :policies list. Without
        # this, a gateway that loaded YAML policies through the watcher and then
        # restarted PolicyEngine would crash: init/1 pattern-matches
        # %{service:, allow:} and the stored YAML-shaped maps raise
        # FunctionClauseError.
        case Application.fetch_env(:ztlp_gateway, :runtime_policies) do
          {:ok, runtime_rules} when is_list(runtime_rules) ->
            runtime_rules

          _ ->
            Application.get_env(:ztlp_gateway, :policies, [])
        end

      env ->
        # Parse entries and group by service. Format is "identity:service",
        # but BOTH sides can legitimately contain colons: identity patterns
        # like "role:admin" or "group:techs@zone.ztlp", and service names
        # like "tcp:443". A naive first-colon or last-colon split breaks
        # one side or the other (e.g. "role:admin:admin-panel" naively
        # split on the first colon gives identity="role",
        # service="admin:admin-panel" -- wrong on both counts).
        #
        # Fix: explicitly recognize the "role:" and "group:" identity
        # prefixes and consume exactly two colon-delimited segments for
        # those, then treat everything else as the service (which may
        # itself contain colons, e.g. "tcp:443"). Plain identities
        # (exact names, "*") just split on the first colon as before.
        entries =
          env
          |> String.split(",", trim: true)
          |> Enum.map(&parse_policy_entry/1)
          |> Enum.reject(&is_nil/1)

        # Group by service and build policy rules
        entries
        |> Enum.group_by(fn {svc, _} -> svc end, fn {_, id} -> id end)
        |> Enum.map(fn {service, identities} ->
          allow =
            if Enum.member?(identities, "*") do
              :all
            else
              identities
            end

          %{service: service, allow: allow}
        end)
    end
  end

  def get(:session_timeout_ms) do
    case System.get_env("ZTLP_GATEWAY_SESSION_TIMEOUT_MS") do
      nil -> Application.get_env(:ztlp_gateway, :session_timeout_ms, 300_000)
      ms -> String.to_integer(ms)
    end
  end

  # Legacy raw-UDP (0x5A37) handshakes (deprecated in favour of QUIC); new
  # HELLOs are refused unless explicitly allowed. Env ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES
  # (allow|refuse) overrides the :legacy_udp_handshakes app env.
  def get(:legacy_udp_handshakes) do
    case System.get_env("ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES") do
      v when v in ["allow", "ALLOW", "1", "true", "TRUE", "yes"] -> :allow
      v when v in ["refuse", "REFUSE", "0", "false", "FALSE", "no"] -> :refuse
      _ -> Application.get_env(:ztlp_gateway, :legacy_udp_handshakes, :refuse)
    end
  end

  def get(:max_sessions) do
    case System.get_env("ZTLP_GATEWAY_MAX_SESSIONS") do
      nil -> Application.get_env(:ztlp_gateway, :max_sessions, 10_000)
      n -> String.to_integer(n)
    end
  end

  def get(:ns_server_host),
    do: Application.get_env(:ztlp_gateway, :ns_server_host, {127, 0, 0, 1})

  def get(:ns_server_port), do: Application.get_env(:ztlp_gateway, :ns_server_port, 23096)

  def get(:ns_query_timeout_ms),
    do: Application.get_env(:ztlp_gateway, :ns_query_timeout_ms, 2000)

  # Trust anchors for verifying ZTLP-NS record signatures.
  #
  # Returns a map of `label => 32-byte public key binary`. A gateway needs
  # at least one trust anchor configured (typically the zone's signing
  # public key) before it will accept *any* record from NS — this is a
  # deliberate fail-closed default to prevent spoofing.
  #
  # ## Environment Variable
  #
  # `ZTLP_GATEWAY_TRUST_ANCHORS` — comma-separated `label:hexpubkey` entries.
  # Each pubkey must be a 64-char hex string (32 raw bytes). Malformed or
  # wrong-length entries are silently skipped (with a startup log warning),
  # not fatal — this favors "gateway starts but attestation degrades to
  # hex-only identities" over "gateway refuses to start".
  #
  # Example: `ZTLP_GATEWAY_TRUST_ANCHORS=defcon.ztlp:ee53416947900e36020d83f9282f0a9a6540d5ae661ec48476b2906e27dc7d75`
  def get(:trust_anchors) do
    case System.get_env("ZTLP_GATEWAY_TRUST_ANCHORS") do
      nil ->
        Application.get_env(:ztlp_gateway, :trust_anchors, %{})

      "" ->
        Application.get_env(:ztlp_gateway, :trust_anchors, %{})

      env ->
        env
        |> String.split(",", trim: true)
        |> Enum.reduce(%{}, fn entry, acc ->
          case String.split(entry, ":", parts: 2) do
            [label, hex_key] ->
              case Base.decode16(hex_key, case: :mixed) do
                {:ok, key} when byte_size(key) == 32 ->
                  Map.put(acc, label, key)

                _ ->
                  Logger.warning("[Config] ZTLP_GATEWAY_TRUST_ANCHORS: invalid pubkey for #{label}, skipping")
                  acc
              end

            _ ->
              acc
          end
        end)
    end
  end

  # ── TLS Configuration ───────────────────────────────────────────

  def get(:tls_enabled) do
    case System.get_env("ZTLP_GATEWAY_TLS_ENABLED") do
      nil -> Application.get_env(:ztlp_gateway, :tls_enabled, false)
      "true" -> true
      "1" -> true
      _ -> false
    end
  end

  def get(:tls_port) do
    case System.get_env("ZTLP_GATEWAY_TLS_PORT") do
      nil -> Application.get_env(:ztlp_gateway, :tls_port, 8443)
      port -> String.to_integer(port)
    end
  end

  def get(:tls_acceptors) do
    case System.get_env("ZTLP_GATEWAY_TLS_ACCEPTORS") do
      nil -> Application.get_env(:ztlp_gateway, :tls_acceptors, 100)
      n -> String.to_integer(n)
    end
  end

  def get(:tls_mtls_required) do
    case System.get_env("ZTLP_GATEWAY_MTLS_REQUIRED") do
      nil -> Application.get_env(:ztlp_gateway, :tls_mtls_required, false)
      "true" -> true
      "1" -> true
      _ -> false
    end
  end

  def get(:tls_cert_file) do
    Application.get_env(:ztlp_gateway, :tls_cert_file)
  end

  def get(:tls_key_file) do
    Application.get_env(:ztlp_gateway, :tls_key_file)
  end

  def get(:tls_ca_cert_file) do
    Application.get_env(:ztlp_gateway, :tls_ca_cert_file)
  end

  def get(:tls_mtls_optional) do
    Application.get_env(:ztlp_gateway, :tls_mtls_optional, true)
  end

  def get(:crl_fail_closed) do
    # When the CRL server is unavailable or a revocation lookup errors, treat
    # the certificate as REVOKED (fail closed) by default. Operators who need
    # availability-first behavior on a network-facing TLS proxy can opt out by
    # setting this to false (or ZTLP_GATEWAY_CRL_FAIL_CLOSED=false), in which
    # case an unprovable revocation state is treated as "not revoked".
    # [SAST: crl-fail-closed]
    case System.get_env("ZTLP_GATEWAY_CRL_FAIL_CLOSED") do
      nil -> Application.get_env(:ztlp_gateway, :crl_fail_closed, true)
      "false" -> false
      "0" -> false
      "true" -> true
      "1" -> true
      _ -> Application.get_env(:ztlp_gateway, :crl_fail_closed, true)
    end
  end

  def get(:header_signing_enabled) do
    # ZTLP_HEADER_SIGNING_ENABLED env var takes precedence over app env.
    # Accepts true/1/yes/on (case-insensitive) as truthy; everything else
    # (including empty string) is false. Unset → fall back to app env.
    case System.get_env("ZTLP_HEADER_SIGNING_ENABLED") do
      nil ->
        Application.get_env(:ztlp_gateway, :header_signing_enabled, false)

      val ->
        case String.downcase(val) do
          "true" -> true
          "1" -> true
          "yes" -> true
          "on" -> true
          _ -> false
        end
    end
  end

  def get(:header_signing_secret) do
    # First check env var override, then direct config, then env var name from config
    case System.get_env("ZTLP_HEADER_HMAC_SECRET") do
      nil ->
        case Application.get_env(:ztlp_gateway, :header_signing_secret) do
          nil ->
            env_key = Application.get_env(:ztlp_gateway, :header_signing_secret_env)
            if env_key, do: System.get_env(env_key), else: nil
          secret -> secret
        end
      secret -> secret
    end
  end

  def get(:header_signing_timestamp_window) do
    Application.get_env(:ztlp_gateway, :header_signing_timestamp_window, 60)
  end

  # ── Audit Collector ────────────────────────────────────────────

  def get(:audit_enabled) do
    case System.get_env("ZTLP_GATEWAY_AUDIT_ENABLED") do
      nil -> Application.get_env(:ztlp_gateway, :audit_enabled, true)
      "false" -> false
      "0" -> false
      _ -> true
    end
  end

  def get(:audit_port) do
    case System.get_env("ZTLP_GATEWAY_AUDIT_PORT") do
      nil -> Application.get_env(:ztlp_gateway, :audit_port, 9104)
      port -> String.to_integer(port)
    end
  end

  def get(:audit_max_events) do
    case System.get_env("ZTLP_GATEWAY_AUDIT_MAX_EVENTS") do
      nil -> Application.get_env(:ztlp_gateway, :audit_max_events, 10_000)
      n -> String.to_integer(n)
    end
  end

  def get(:audit_retention_days) do
    case System.get_env("ZTLP_GATEWAY_AUDIT_RETENTION_DAYS") do
      nil -> Application.get_env(:ztlp_gateway, :audit_retention_days, 30)
      n -> String.to_integer(n)
    end
  end

  # ── Admin Dashboard ────────────────────────────────────────────

  def get(:dashboard_enabled) do
    case System.get_env("ZTLP_GATEWAY_DASHBOARD_ENABLED") do
      nil -> Application.get_env(:ztlp_gateway, :dashboard_enabled, true)
      "false" -> false
      "0" -> false
      _ -> true
    end
  end

  def get(:dashboard_port) do
    case System.get_env("ZTLP_GATEWAY_DASHBOARD_PORT") do
      nil -> Application.get_env(:ztlp_gateway, :dashboard_port, 9105)
      port -> String.to_integer(port)
    end
  end

  # Bearer token for admin dashboard authentication.
  #
  # All requests to the admin dashboard must include:
  #   Authorization: Bearer ***
  #
  # If no token is configured, the dashboard rejects every request
  # (fail-closed). Set this to the same value as
  # `ZTLP_GATEWAY_DASHBOARD_TOKEN` environment variable.
  #
  # Generate a strong token:
  #   openssl rand -hex 32
  def get(:dashboard_token) do
    case System.get_env("ZTLP_GATEWAY_DASHBOARD_TOKEN") do
      nil -> Application.get_env(:ztlp_gateway, :dashboard_token)
      token when is_binary(token) and byte_size(token) > 0 -> token
      _ -> nil
    end
  end

  # Parse a single "identity:service" policy entry, correctly handling
  # colon-containing identity patterns (role:X, group:X) and
  # colon-containing service names (tcp:443) at the same time.
  @spec parse_policy_entry(String.t()) :: {String.t(), String.t()} | nil
  defp parse_policy_entry("role:" <> _ = entry) do
    case String.split(entry, ":", parts: 3) do
      ["role", role, service] -> {service, "role:" <> role}
      _ -> nil
    end
  end

  defp parse_policy_entry("group:" <> _ = entry) do
    case String.split(entry, ":", parts: 3) do
      ["group", group, service] -> {service, "group:" <> group}
      _ -> nil
    end
  end

  defp parse_policy_entry(entry) do
    case String.split(entry, ":", parts: 2) do
      [identity, service] -> {service, identity}
      _ -> nil
    end
  end

  # ── Backend Connection Pool ────────────────────────────────────

  @doc "Max idle connections per backend in the pool. Default: 8."
  @spec pool_size() :: non_neg_integer()
  def pool_size do
    case System.get_env("ZTLP_GATEWAY_POOL_SIZE") do
      nil -> Application.get_env(:ztlp_gateway, :pool_size, 8)
      s -> String.to_integer(s)
    end
  end

  @doc "Idle connection timeout in ms before pool sweep closes it. Default: 60000."
  @spec pool_idle_timeout() :: non_neg_integer()
  def pool_idle_timeout do
    case System.get_env("ZTLP_GATEWAY_POOL_IDLE_TIMEOUT") do
      nil -> Application.get_env(:ztlp_gateway, :pool_idle_timeout, 60_000)
      s -> String.to_integer(s)
    end
  end

  # ── Relay Registration ─────────────────────────────────────────

  @doc """
  Relay server address for dynamic registration.

  Format: `ZTLP_RELAY_SERVER=host:port`
  Returns `{ip_tuple, port}` or nil if not set.
  """
  @spec relay_server() :: {:inet.ip_address(), non_neg_integer()} | nil
  def relay_server do
    case System.get_env("ZTLP_RELAY_SERVER") do
      nil ->
        Application.get_env(:ztlp_gateway, :relay_server)

      str ->
        case String.split(str, ":") do
          [host, port_str] ->
            case Integer.parse(port_str) do
              {port, ""} ->
                case :inet.parse_address(String.to_charlist(host)) do
                  {:ok, ip} -> {ip, port}
                  {:error, _} ->
                    # Try DNS resolution
                    case :inet.getaddr(String.to_charlist(host), :inet) do
                      {:ok, ip} -> {ip, port}
                      _ -> nil
                    end
                end

              _ ->
                nil
            end

          _ ->
            nil
        end
    end
  end

  @doc """
  Shared secret for relay registration HMAC.

  Set via `ZTLP_RELAY_REGISTRATION_SECRET` env var.
  Returns nil if not set (dev mode — sends registrations without HMAC).
  """
  @spec registration_secret() :: binary() | nil
  def registration_secret do
    case System.get_env("ZTLP_RELAY_REGISTRATION_SECRET") do
      nil -> Application.get_env(:ztlp_gateway, :registration_secret)
      secret -> secret
    end
  end

  @doc """
  Service names this gateway exposes. Used in relay registration packets.

  Format: `ZTLP_GATEWAY_SERVICE_NAMES=beta,api,metrics`
  Default: `["default"]`
  """
  @spec service_names() :: [String.t()]
  def service_names do
    case System.get_env("ZTLP_GATEWAY_SERVICE_NAMES") do
      nil ->
        Application.get_env(:ztlp_gateway, :service_names, ["default"])

      str ->
        str
        |> String.split(",", trim: true)
        |> Enum.map(&String.trim/1)
    end
  end

  @doc """
  Gateway node ID (16 bytes) for relay registration.

  Read from `ZTLP_GATEWAY_NODE_ID` env var (hex-encoded, 32 hex chars = 16 bytes).
  If not set, generates a random ID.
  """
  @spec node_id() :: binary()
  def node_id do
    case System.get_env("ZTLP_GATEWAY_NODE_ID") do
      nil ->
        case Application.get_env(:ztlp_gateway, :node_id) do
          nil ->
            id = :crypto.strong_rand_bytes(16)
            Application.put_env(:ztlp_gateway, :node_id, id)
            id

          id when byte_size(id) == 16 ->
            id

          _ ->
            id = :crypto.strong_rand_bytes(16)
            Application.put_env(:ztlp_gateway, :node_id, id)
            id
        end

      hex_str ->
        case Base.decode16(hex_str, case: :mixed) do
          {:ok, <<id::binary-size(16)>>} -> id
          _ ->
            id = :crypto.strong_rand_bytes(16)
            Application.put_env(:ztlp_gateway, :node_id, id)
            id
        end
    end
  end

  @doc "NS host for service discovery. Only used in Docker/production."
  @spec ns_host() :: String.t() | nil
  def ns_host, do: System.get_env("ZTLP_GATEWAY_NS_HOST")

  @doc "NS port for service discovery. Only used in Docker/production."
  @spec ns_port() :: non_neg_integer() | nil
  def ns_port do
    case System.get_env("ZTLP_GATEWAY_NS_PORT") do
      nil -> nil
      port -> String.to_integer(port)
    end
  end

  @doc """
  Consolidated NS server address as a `"host:port"` string, or `nil` if not
  configured.

  Resolution priority:
  1. `ZTLP_NS_SERVER` env var (canonical form, returned verbatim if non-empty)
  2. `ZTLP_GATEWAY_NS_HOST` + `ZTLP_GATEWAY_NS_PORT` joined with `:` (both
     must be present and non-empty; otherwise falls through to nil)
  3. `nil`

  This unifies the two configuration conventions that grew up independently
  in the codebase. `ServiceRegistrar`, `CertProvisioner`, and `Federation`
  historically called `System.get_env("ZTLP_NS_SERVER")` directly, which
  silently disabled NS interaction when operators set only the split form
  used by `ns_host/0` + `ns_port/0`.
  """
  @spec ns_server() :: String.t() | nil
  def ns_server do
    case System.get_env("ZTLP_NS_SERVER") do
      value when is_binary(value) and value != "" ->
        value

      _ ->
        case {ns_host(), System.get_env("ZTLP_GATEWAY_NS_PORT")} do
          {host, port}
          when is_binary(host) and host != "" and is_binary(port) and port != "" ->
            "#{host}:#{port}"

          _ ->
            nil
        end
    end
  end

  # Splits an optional "<proto>/<host>" prefix off a backend host segment.
  # Mirrors `ZtlpGateway.ServiceRouter.parse_host_protocol/1` (the two parsers
  # were kept separate because they produce different data shapes — this one
  # builds plain maps for Application config consumption, while ServiceRouter
  # builds %Backend{} structs). Unknown prefixes default to :tcp.
  defp parse_host_protocol(host_segment) do
    case String.split(host_segment, "/", parts: 2) do
      ["udp", host] -> {:udp, host}
      ["tcp", host] -> {:tcp, host}
      [host] -> {:tcp, host}
      [_unknown_proto, host] -> {:tcp, host}
    end
  end

end
