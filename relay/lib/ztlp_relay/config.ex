defmodule ZtlpRelay.Config do

  @moduledoc """
  Runtime configuration helpers for the ZTLP Relay.

  Reads values from application environment with sensible defaults.
  Supports both single-node and mesh-mode operation.
  """

  @doc """
  UDP listen port. Default: 23095 (0x5A37).
  """
  @spec listen_port() :: non_neg_integer()
  def listen_port do
    case System.get_env("ZTLP_RELAY_PORT") do
      nil -> Application.get_env(:ztlp_relay, :listen_port, 23095)
      port -> String.to_integer(port)
    end
  end

  @doc """
  UDP listen address. Default: {0, 0, 0, 0} (all interfaces).
  """
  @spec listen_address() :: :inet.ip_address()
  def listen_address do
    Application.get_env(:ztlp_relay, :listen_address, {0, 0, 0, 0})
  end

  @doc """
  Session inactivity timeout in milliseconds. Default: 300_000 (5 minutes).
  """
  @spec session_timeout_ms() :: non_neg_integer()
  def session_timeout_ms do
    case System.get_env("ZTLP_RELAY_SESSION_TIMEOUT_MS") do
      nil -> Application.get_env(:ztlp_relay, :session_timeout_ms, 300_000)
      ms -> String.to_integer(ms)
    end
  end

  @doc """
  Maximum number of concurrent sessions. Default: 10_000.
  """
  @spec max_sessions() :: non_neg_integer()
  def max_sessions do
    case System.get_env("ZTLP_RELAY_MAX_SESSIONS") do
      nil -> Application.get_env(:ztlp_relay, :max_sessions, 10_000)
      n -> String.to_integer(n)
    end
  end

  # --- Mesh configuration ---

  @doc """
  Whether mesh mode is enabled. Default: false.

  When false, the relay operates as a standalone single-node forwarder.
  """
  @spec mesh_enabled?() :: boolean()
  def mesh_enabled? do
    case System.get_env("ZTLP_RELAY_MESH") do
      "true" -> true
      "1" -> true
      nil -> Application.get_env(:ztlp_relay, :mesh_enabled, false)
      _ -> false
    end
  end

  @doc """
  Mesh inter-relay UDP listen port. Default: 23096.

  Separate from the client-facing port to avoid protocol confusion.
  """
  @spec mesh_listen_port() :: non_neg_integer()
  def mesh_listen_port do
    case System.get_env("ZTLP_RELAY_MESH_PORT") do
      nil -> Application.get_env(:ztlp_relay, :mesh_listen_port, 23096)
      port -> String.to_integer(port)
    end
  end

  @doc """
  Bootstrap relay addresses for mesh discovery.

  List of "host:port" strings. Default: [].
  """
  @spec mesh_bootstrap_relays() :: [String.t()]
  def mesh_bootstrap_relays do
    case System.get_env("ZTLP_RELAY_MESH_BOOTSTRAP") do
      nil ->
        Application.get_env(:ztlp_relay, :mesh_bootstrap_relays, [])

      str ->
        str
        |> String.split(",", trim: true)
        |> Enum.map(&String.trim/1)
    end
  end

  @doc """
  This relay's 16-byte node ID.

  Generated randomly if not configured. Stable across restarts
  if configured via environment or application config.
  """
  @spec relay_node_id() :: binary()
  def relay_node_id do
    case System.get_env("ZTLP_RELAY_NODE_ID") do
      nil ->
        case Application.get_env(:ztlp_relay, :relay_node_id) do
          nil -> :crypto.strong_rand_bytes(16)
          id when byte_size(id) == 16 -> id
          _ -> :crypto.strong_rand_bytes(16)
        end

      hex_str ->
        case Base.decode16(hex_str, case: :mixed) do
          {:ok, <<id::binary-size(16)>>} -> id
          _ -> :crypto.strong_rand_bytes(16)
        end
    end
  end

  @doc """
  This relay's role in the mesh. Default: :all.

  Roles: :ingress, :transit, :service, :all
  """
  @spec relay_role() :: :ingress | :transit | :service | :all
  def relay_role do
    case System.get_env("ZTLP_RELAY_ROLE") do
      "ingress" -> :ingress
      "transit" -> :transit
      "service" -> :service
      nil -> Application.get_env(:ztlp_relay, :relay_role, :all)
      _ -> :all
    end
  end

  @doc """
  Number of virtual nodes per relay in the hash ring. Default: 128.
  """
  @spec hash_ring_vnodes() :: pos_integer()
  def hash_ring_vnodes do
    case System.get_env("ZTLP_RELAY_VNODES") do
      nil -> Application.get_env(:ztlp_relay, :hash_ring_vnodes, 128)
      n -> String.to_integer(n)
    end
  end

  @doc """
  Ping sweep interval in milliseconds. Default: 15_000 (15 seconds).
  """
  @spec ping_interval_ms() :: non_neg_integer()
  def ping_interval_ms do
    case System.get_env("ZTLP_RELAY_PING_INTERVAL_MS") do
      nil -> Application.get_env(:ztlp_relay, :ping_interval_ms, 15_000)
      ms -> String.to_integer(ms)
    end
  end

  @doc """
  Relay timeout in milliseconds. Default: 300_000 (5 minutes).

  Relays not seen for longer than this are removed from the registry.
  """
  @spec relay_timeout_ms() :: non_neg_integer()
  def relay_timeout_ms do
    case System.get_env("ZTLP_RELAY_TIMEOUT_MS") do
      nil -> Application.get_env(:ztlp_relay, :relay_timeout_ms, 300_000)
      ms -> String.to_integer(ms)
    end
  end

  # --- Admission configuration ---

  @doc """
  RAT signing secret key (32 bytes). Auto-generated if not configured.

  Set via `ZTLP_RELAY_RAT_SECRET` env var (hex-encoded) or application config.
  """
  @spec rat_secret() :: binary()
  def rat_secret do
    case System.get_env("ZTLP_RELAY_RAT_SECRET") do
      nil ->
        case Application.get_env(:ztlp_relay, :rat_secret) do
          nil ->
            secret = :crypto.strong_rand_bytes(32)
            Application.put_env(:ztlp_relay, :rat_secret, secret)
            secret

          secret ->
            secret
        end

      hex ->
        Base.decode16!(hex, case: :mixed)
    end
  end

  @doc """
  Previous RAT signing secret key for key rotation. Nil if not set.
  """
  @spec rat_secret_previous() :: binary() | nil
  def rat_secret_previous do
    case System.get_env("ZTLP_RELAY_RAT_SECRET_PREVIOUS") do
      nil -> Application.get_env(:ztlp_relay, :rat_secret_previous)
      hex -> Base.decode16!(hex, case: :mixed)
    end
  end

  @doc """
  RAT time-to-live in seconds. Default: 300 (5 minutes).
  """
  @spec rat_ttl_seconds() :: pos_integer()
  def rat_ttl_seconds do
    case System.get_env("ZTLP_RELAY_RAT_TTL_SECONDS") do
      nil -> Application.get_env(:ztlp_relay, :rat_ttl_seconds, 300)
      n -> String.to_integer(n)
    end
  end

  @doc """
  Ingress rate limit per IP address: max HELLO messages per minute. Default: 10.
  """
  @spec ingress_rate_limit_per_ip() :: pos_integer()
  def ingress_rate_limit_per_ip do
    Application.get_env(:ztlp_relay, :ingress_rate_limit_per_ip, 10)
  end

  @doc """
  Ingress rate limit per NodeID: max HELLO messages per minute. Default: 5.
  """
  @spec ingress_rate_limit_per_node() :: pos_integer()
  def ingress_rate_limit_per_node do
    Application.get_env(:ztlp_relay, :ingress_rate_limit_per_node, 5)
  end

  @doc """
  Stateless Admission Challenge load threshold (fraction of max_sessions). Default: 0.7.
  """
  @spec sac_load_threshold() :: float()
  def sac_load_threshold do
    Application.get_env(:ztlp_relay, :sac_load_threshold, 0.7)
  end

  # --- NS Discovery configuration ---

  @doc "NS server address. Returns `{host, port}` or `nil`."
  @spec ns_server() :: {:inet.ip_address() | String.t(), non_neg_integer()} | nil
  def ns_server do
    case System.get_env("ZTLP_RELAY_NS_SERVER") do
      nil ->
        Application.get_env(:ztlp_relay, :ns_server)

      str ->
        case String.split(str, ":") do
          [host, port_str] ->
            case Integer.parse(port_str) do
              {port, ""} -> {host, port}
              _ -> nil
            end

          _ ->
            nil
        end
    end
  end

  @doc "NS discovery zone. Default: \"relay.ztlp\"."
  @spec ns_discovery_zone() :: String.t()
  def ns_discovery_zone do
    case System.get_env("ZTLP_RELAY_NS_DISCOVERY_ZONE") do
      nil -> Application.get_env(:ztlp_relay, :ns_discovery_zone, "relay.ztlp")
      zone -> zone
    end
  end

  @doc "NS refresh interval in ms. Default: 60_000."
  @spec ns_refresh_interval_ms() :: non_neg_integer()
  def ns_refresh_interval_ms do
    case System.get_env("ZTLP_RELAY_NS_REFRESH_INTERVAL_MS") do
      nil -> Application.get_env(:ztlp_relay, :ns_refresh_interval_ms, 60_000)
      ms -> String.to_integer(ms)
    end
  end

  @doc "Relay region. Default: \"default\"."
  @spec relay_region() :: String.t()
  def relay_region do
    case System.get_env("ZTLP_RELAY_REGION") do
      nil -> Application.get_env(:ztlp_relay, :relay_region, "default")
      region -> region
    end
  end

  @doc """
  Gateway addresses for handshake forwarding. Default: [].

  When a relay receives a HELLO and the session_id doesn't match a local
  session, it forwards the handshake to configured gateways. This enables
  clients behind UDP-hostile NATs to reach gateways via the relay.

  Format: `ZTLP_RELAY_GATEWAYS=host1:port1,host2:port2`
  """
  @spec gateway_addresses() :: [{:inet.ip_address(), non_neg_integer()}]
  def gateway_addresses do
    case System.get_env("ZTLP_RELAY_GATEWAYS") do
      nil ->
        Application.get_env(:ztlp_relay, :gateway_addresses, [])

      addrs_str ->
        addrs_str
        |> String.split(",", trim: true)
        |> Enum.flat_map(fn addr_str ->
          case parse_address(String.trim(addr_str)) do
            {:ok, addr} -> [addr]
            :error -> []
          end
        end)
    end
  end

  @doc """
  Blocked gateway addresses to ignore during dynamic registration.

  Useful for excluding stale or decommissioned gateways that still send
  `GATEWAY_REGISTER` packets (e.g. an old testbed behind NAT that hasn't
  been fully decommissioned). These addresses are filtered out from both
  `pick_gateway/0` and `pick_gateway_for_service/1`.

  Format: `ZTLP_RELAY_BLOCKED_GATEWAYS=host1:port1,host2:port2`
  """
  @spec blocked_gateway_addresses() :: MapSet.t({:inet.ip_address(), non_neg_integer()})
  def blocked_gateway_addresses do
    case System.get_env("ZTLP_RELAY_BLOCKED_GATEWAYS") do
      nil ->
        MapSet.new()

      addrs_str ->
        addrs_str
        |> String.split(",", trim: true)
        |> Enum.flat_map(fn addr_str ->
          case parse_address(String.trim(addr_str)) do
            {:ok, addr} -> [addr]
            :error -> []
          end
        end)
        |> MapSet.new()
    end
  end

  @doc """
  Shared secret for gateway dynamic registration HMAC verification.

  Set via `ZTLP_RELAY_REGISTRATION_SECRET` env var.
  Returns nil if not set (dev mode — registrations accepted without HMAC).
  """
  @spec registration_secret() :: binary() | nil
  def registration_secret do
    case System.get_env("ZTLP_RELAY_REGISTRATION_SECRET") do
      nil -> Application.get_env(:ztlp_relay, :registration_secret)
      secret -> secret
    end
  end

  defp parse_address(addr_str) do
    case String.split(addr_str, ":") do
      [host, port_str] ->
        case Integer.parse(port_str) do
          {port, ""} ->
            case :inet.parse_address(String.to_charlist(host)) do
              {:ok, ip} -> {:ok, {ip, port}}
              {:error, _} -> :error
            end

          _ ->
            :error
        end

      _ ->
        :error
    end
  end

  # --- VIP configuration ---

  # --- ADM-143: HELLO admission pre-check configuration ---

  @doc """
  ADM-143: Strict zone pre-check policy for HELLO admission.

  When `true`, the relay enforces zone allowlist/blocklist policy before
  forwarding HELLO handshake packets to gateways. Rejected packets are
  dropped silently (no response to sender) and counted in the
  `hello_precheck_rejected_total` metric.

  When `false` (default), the relay uses the existing zone-crossing check
  (SEC-7/M3) only; no additional allowlist/blocklist enforcement.

  Set via `ZTLP_RELAY_STRICT_ZONE_PRECHECK=true` env var or
  application config `:strict_zone_precheck`.
  """
  @spec strict_zone_precheck?() :: boolean()
  def strict_zone_precheck? do
    case System.get_env("ZTLP_RELAY_STRICT_ZONE_PRECHECK") do
      "true" -> true
      "1" -> true
      nil -> Application.get_env(:ztlp_relay, :strict_zone_precheck, false)
      _ -> false
    end
  end

  @doc """
  ADM-143: Allowed zones for HELLO admission (allowlist).

  When strict pre-check is enabled, only senders from these zones may
  have their HELLO packets forwarded to gateways. Senders from zones
  not in this list are dropped before forwarding.

  Format: `ZTLP_RELAY_ALLOWED_ZONES=zone1,zone2,zone3` or
  application config `:allowed_zones` (list of strings).

  Default: `[]` (empty list means no allowlist enforcement, all zones allowed).
  """
  @spec allowed_zones() :: [String.t()]
  def allowed_zones do
    case System.get_env("ZTLP_RELAY_ALLOWED_ZONES") do
      nil ->
        Application.get_env(:ztlp_relay, :allowed_zones, [])

      str ->
        str
        |> String.split(",", trim: true)
        |> Enum.map(&String.trim/1)
        |> Enum.reject(&(&1 == ""))
    end
  end

  @doc """
  ADM-143: Blocked zones for HELLO admission (blocklist).

  When strict pre-check is enabled, senders from these zones have their
  HELLO packets dropped before forwarding to gateways, even if they
  appear in the allowlist.

  Format: `ZTLP_RELAY_BLOCKED_ZONES=zone1,zone2` or application config
  `:blocked_zones` (list of strings).

  Default: `[]` (empty list means no blocklist enforcement).
  """
  @spec blocked_zones() :: [String.t()]
  def blocked_zones do
    case System.get_env("ZTLP_RELAY_BLOCKED_ZONES") do
      nil ->
        Application.get_env(:ztlp_relay, :blocked_zones, [])

      str ->
        str
        |> String.split(",", trim: true)
        |> Enum.map(&String.trim/1)
        |> Enum.reject(&(&1 == ""))
    end
  end

  @doc """
  ADM-143: Blocked sender IP addresses for HELLO admission (blocklist).

  When strict pre-check is enabled, HELLO packets whose sender IP is in
  this list are dropped before forwarding, regardless of zone.

  Format: `ZTLP_RELAY_BLOCKED_SENDERS=192.0.2.10,198.51.100.20` or
  application config `:blocked_senders` (list of IP strings).

  Default: `[]` (empty list means no sender blocklist enforcement).
  """
  @spec blocked_senders() :: [String.t()]
  def blocked_senders do
    case System.get_env("ZTLP_RELAY_BLOCKED_SENDERS") do
      nil ->
        Application.get_env(:ztlp_relay, :blocked_senders, [])

      str ->
        str
        |> String.split(",", trim: true)
        |> Enum.map(&String.trim/1)
        |> Enum.reject(&(&1 == ""))
    end
  end

  @doc """
  ADM-143: Whether to require known zones for HELLO admission.

  When `true` and strict pre-check is enabled, HELLO packets from
  senders with no authenticated zone claim (unscoped legacy clients)
  are rejected before forwarding. This enforces zone-scoped admission
  for all HELLO traffic.

  Set via `ZTLP_RELAY_REQUIRE_KNOWN_ZONE=true` env var or
  application config `:require_known_zone`.

  Default: `false` (unscoped legacy senders are allowed).
  """
  @spec require_known_zone?() :: boolean()
  def require_known_zone? do
    case System.get_env("ZTLP_RELAY_REQUIRE_KNOWN_ZONE") do
      "true" -> true
      "1" -> true
      nil -> Application.get_env(:ztlp_relay, :require_known_zone, false)
      _ -> false
    end
  end

  @doc """
  Whether VIP TCP termination mode is enabled. Default: false.
  """
  @spec vip_enabled?() :: boolean()
  def vip_enabled? do
    case System.get_env("ZTLP_RELAY_VIP_ENABLED") do
      "true" -> true
      "1" -> true
      nil -> Application.get_env(:ztlp_relay, :vip_enabled, false)
      _ -> false
    end
  end

  @doc """
  Whether relay→backend TLS is enabled for VIP connections. Default: false.
  """
  @spec vip_tls_enabled?() :: boolean()
  def vip_tls_enabled? do
    case System.get_env("ZTLP_RELAY_VIP_TLS_ENABLED") do
      "true" -> true
      "1" -> true
      nil -> Application.get_env(:ztlp_relay, :vip_tls_enabled, false)
      _ -> false
    end
  end

  @doc """
  The session key for VIP tunnel decryption.

  This is the shared symmetric key between the iPhone NE and the relay
  for tunnel encryption. Returns nil if not configured (VIP mode disabled).
  """
  @spec vip_session_key() :: binary() | nil
  def vip_session_key do
    case System.get_env("ZTLP_RELAY_VIP_SESSION_KEY") do
      nil -> Application.get_env(:ztlp_relay, :vip_session_key)
      hex ->
        case Base.decode16(hex, case: :mixed) do
          {:ok, <<key::binary-size(32)>>} -> key
          _ -> nil
        end
    end
  end

  # --- Mesh authentication ---

  @doc """
  Shared mesh signing public key (32 bytes) for verifying inter-relay messages.

  All relays in the mesh share the same key pair. Incoming inter-relay
  messages are verified against this public key before processing.

  Set via `ZTLP_RELAY_MESH_SIGNING_KEY` env var (hex-encoded 32 bytes) or
  application config. Returns `nil` if not set — when nil, inter-relay
  authentication is disabled (dev mode).
  """
  @spec mesh_signing_key() :: binary() | nil
  def mesh_signing_key do
    case System.get_env("ZTLP_RELAY_MESH_SIGNING_KEY") do
      nil ->
        case Application.get_env(:ztlp_relay, :mesh_signing_key) do
          nil -> nil
          key when byte_size(key) == 32 -> key
          _ -> nil
        end

      hex ->
        case Base.decode16(hex, case: :mixed) do
          {:ok, <<key::binary-size(32)>>} -> key
          _ -> nil
        end
    end
  end
end
