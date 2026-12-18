defmodule ZtlpRelay.ZonePrecheck do
  @moduledoc """
  Relay-side sender/zone pre-check for fresh HELLO and CLIENT_ROUTE
  admission (SEC-7 / M3 defense-in-depth).

  ## Threat model

  A gateway registers with a zone. Two registration conventions exist:

    * **V2 zone-keyed** (`GATEWAY_REGISTER_V2`, type `0x0E`): the frame
      carries an explicit `zone_id` and the relay stores the registration
      under the routing key `gw:<zone_id>` (see
      `ZtlpRelay.UdpListener` `verify_gateway_register_v2/8`). This is the
      authoritative, collision-safe tenant key.
    * **V1 slug** (`GATEWAY_REGISTER`, type `0x0A`): the service name is a
      free-form string, often `gw-<slug>`. Pre-dates zones; not a zone
      claim.

  A client authenticates with a zone-scoped HMAC secret and, in the V2
  `CLIENT_ROUTE_V2` frame (type `0x0F`), presents an explicit signed
  `zone_id`. Without a pre-check, a client authenticated for **zone A**
  can still land its route on a gateway registered in **zone B**: when the
  authoritative `gw:<zone>` lookup misses, `pick_fallback_gateway/3` in
  `ZtlpRelay.UdpListener` falls back to a raw service-name / NodeID match
  that spans ALL registrations regardless of zone. A leaked zone-A secret
  (or a misconfigured client) then routes traffic into zone B — a
  cross-tenant routing leak.

  This module is the single place that decides "may this sender be
  admitted toward this gateway's zone?", BEFORE the relay installs a
  `{:client_map, ...}` entry or forwards a HELLO to a gateway.

  ## Decision rules (`check/2`)

  Given the sender's authenticated zone claim (`sender_zone`; `nil` =
  unscoped legacy sender) and the candidate gateway's registered service
  name:

    * `:allow` — the sender presents no zone claim (legacy unscoped
      flow), OR the gateway registration is NOT under the V2 zone-keyed
      `gw:<zone>` convention (V1 slug / plain service name — cannot be
      zone-matched, stays reachable for back-compat), OR the gateway's
      `gw:<zone>` zone equals the sender's zone.
    * `{:deny, :cross_zone, sender_zone, gateway_zone}` — the gateway IS
      registered under `gw:<zone>` in a zone different from the sender's.
      The packet is rejected at the relay and never forwarded.

  ## Why only the V2 `gw:<zone>` convention is enforced

  The V2 `zone_id` is a canonical DNS-label zone (e.g. `acme.ztlp`). The
  V1 `gw-<slug>` string is a legacy, sometimes-truncated service slug
  (e.g. `gw-acme`) that is NOT the same namespace as a V2 zone id —
  cross-matching them would both be semantically wrong and would break
  legitimate V1-slug deployments during the migration window. Enforcing
  only against `gw:<zone>` gives real cross-tenant isolation for the
  zone-scoped (V2) population while leaving every legacy flow — unscoped
  senders, V1-slug gateways, plain service names — byte-for-byte intact.
  The per-zone HMAC secret table (`ZtlpRelay.HmacSecrets`) remains the
  authentication boundary; this pre-check adds *routing* isolation on top.
  """

  require Logger

  @type zone :: String.t()
  @type decision :: :allow | {:deny, :cross_zone, zone(), zone()}

  @v2_prefix "gw:"

  @doc """
  Returns true when `service_name` is a V2 zone-keyed routing key
  (`gw:<zone>`). V1 `gw-<slug>` names are NOT zone-keyed.
  """
  @spec v2_zone_key?(String.t() | nil) :: boolean()
  def v2_zone_key?(service_name) when is_binary(service_name) do
    String.starts_with?(service_name, @v2_prefix)
  end

  def v2_zone_key?(_), do: false

  @doc """
  Extract the zone from a V2 zone-keyed routing key (`gw:<zone>` →
  `<zone>`). Returns `nil` when the name is not a V2 zone key.
  """
  @spec v2_zone_of(String.t() | nil) :: zone() | nil
  def v2_zone_of("gw:" <> zone), do: zone
  def v2_zone_of(_), do: nil

  @doc """
  Core pre-check: may a sender whose authenticated zone is `sender_zone`
  be routed to the gateway registered under `gateway_service`?

  `sender_zone` is the zone the sender authenticated for:
    * a V2 `CLIENT_ROUTE_V2` `zone_id` field (signed on the wire), or
    * `nil` for a legacy unscoped sender (no zone claim).

  Returns `:allow` or `{:deny, :cross_zone, sender_zone, gateway_zone}`.
  """
  @spec check(zone() | nil, String.t() | nil) :: decision()
  def check(nil, _gateway_service), do: :allow

  def check(sender_zone, gateway_service) when is_binary(sender_zone) do
    case v2_zone_of(gateway_service) do
      nil ->
        # Gateway is not registered under the V2 zone-keyed convention
        # (V1 slug, plain service name, or no live registration). It is
        # not zone-matchable, so it stays reachable — back-compat.
        :allow

      gateway_zone when gateway_zone == sender_zone ->
        :allow

      gateway_zone ->
        {:deny, :cross_zone, sender_zone, gateway_zone}
    end
  end

  @doc """
  Log + return the deny tuple. Kept separate so call sites have one
  obvious place to record the rejection (warn log + stats counter).
  """
  @spec log_denial(String.t(), zone(), zone()) :: decision()
  def log_denial(context, sender_zone, gateway_zone) do
    Logger.warning(
      "[ZonePrecheck] #{context} REJECTED: cross-zone routing denied " <>
        "(sender zone=#{sender_zone} gateway zone=#{gateway_zone})"
    )

    {:deny, :cross_zone, sender_zone, gateway_zone}
  end
end