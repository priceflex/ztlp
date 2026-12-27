defmodule ZtlpRelay.HelloPrecheck do
  @moduledoc """
  ADM-143: Relay-side sender/zone pre-check for fresh HELLO admission.

  This module implements the strict zone pre-check policy for HELLO
  handshake packets BEFORE they are forwarded to gateways. When enabled,
  the relay enforces zone allowlist/blocklist and sender-IP blocklist
  policy, rejecting unauthorized HELLO packets silently (no response to
  sender) and counting each rejection in the
  `hello_precheck_rejected_total` metric.

  ## Threat model

  Without a pre-check, a HELLO packet from an unauthorized zone or a
  blocked sender IP can still be forwarded to a gateway, consuming
  handshake resources and potentially establishing a session. The
  existing SEC-7/M3 zone pre-check (`ZtlpRelay.ZonePrecheck`) enforces
  cross-zone routing isolation at CLIENT_ROUTE admission time, but it
  does NOT gate the initial HELLO forwarding decision. This module
  closes that gap.

  ## Decision rules (`check/2`)

  Given the sender's authenticated zone claim (`sender_zone`; `nil` =
  unscoped legacy sender) and the sender's IP address:

    * `:allow` — strict pre-check is disabled (default, backward-compatible),
      OR the sender's zone is NOT in the allowlist (no allowlist configured),
      AND the sender's zone is NOT in the blocklist, AND the sender's IP is
      NOT in the blocked senders list, AND (when `require_known_zone?` is
      true) the sender has a non-nil zone claim.

    * `{:deny, reason}` — one of:
        - `:zone_not_allowed` — strict mode is on, an allowlist is
          configured, and the sender's zone is NOT in it.
        - `:zone_blocked` — the sender's zone IS in the blocklist.
        - `:sender_blocked` — the sender's IP IS in the blocked senders list.
        - `:no_zone_claim` — strict mode + `require_known_zone?` is true,
          and the sender has no authenticated zone claim (unscoped legacy).

  When strict mode is disabled (the default), `check/2` ALWAYS returns
  `:allow` — the pre-existing SEC-7/M3 zone-crossing check and the
  existing gateway-forwarding logic remain unchanged.

  ## Why silent rejection?

  A HELLO rejection must NOT send any response packet (no ICMP, no
  ZTLP error frame). An attacker probing the relay with forged HELLOs
  from spoofed source IPs would otherwise trigger a response storm or
  learn which zones/senders are blocked. The only observable effect is
  the `hello_precheck_rejected_total` counter increment.

  ## Configuration

  See `ZtlpRelay.Config`:
    * `strict_zone_precheck?/0` — enable strict mode (default: false)
    * `allowed_zones/0` — zone allowlist (default: [])
    * `blocked_zones/0` — zone blocklist (default: [])
    * `blocked_senders/0` — sender IP blocklist (default: [])
    * `require_known_zone?/0` — require non-nil zone claim (default: false)
  """

  require Logger

  alias ZtlpRelay.{Config, Stats}

  @type zone :: String.t() | nil
  @type sender :: {:inet.ip_address(), :inet.port_number()}
  @type decision :: :allow | {:deny, atom()}

  @doc """
  Core pre-check: may a HELLO from `sender` with authenticated zone
  `sender_zone` be forwarded to a gateway?

  `sender_zone` is the zone the sender authenticated for:
    * a V2 `CLIENT_ROUTE_V2` `zone_id` field (signed on the wire), or
    * `nil` for a legacy unscoped sender (no zone claim).

  Returns `:allow` or `{:deny, reason_atom}`.

  When strict mode is disabled, this function is a no-op passthrough
  (`:allow`), preserving 100% backward-compatible behavior.
  """
  @spec check(zone(), sender()) :: decision()
  def check(sender_zone, sender) do
    if Config.strict_zone_precheck?() do
      do_check(sender_zone, sender)
    else
      :allow
    end
  end

  @doc """
  Check + log + increment counter on denial.

  Call this from the HELLO forwarding path. On `:allow`, returns `:allow`.
  On `{:deny, reason}`, logs a debug message (not info/warn to prevent
  log pollution from scanning), increments `hello_precheck_rejected_total`,
  and returns the deny tuple.
  """
  @spec check_and_log(zone(), sender()) :: decision()
  def check_and_log(sender_zone, sender) do
    case check(sender_zone, sender) do
      :allow ->
        :allow

      {:deny, reason} ->
        log_denial(reason, sender_zone, sender)
        Stats.increment(:hello_precheck_rejected_total)
        {:deny, reason}
    end
  end

  @doc """
  Log a denial reason. Kept separate so call sites have one obvious
  place to record the rejection.
  """
  @spec log_denial(atom(), zone(), sender()) :: :ok
  def log_denial(reason, sender_zone, sender) do
    Logger.debug(
      "[HelloPrecheck] HELLO REJECTED (reason=#{reason} " <>
        "sender_zone=#{inspect(sender_zone)} sender=#{inspect(sender)})"
    )

    :ok
  end

  # ── Internals ──────────────────────────────────────────────────────

  defp do_check(sender_zone, {sender_ip, _sender_port}) do
    blocked_zones = Config.blocked_zones()
    allowed_zones = Config.allowed_zones()
    blocked_senders = Config.blocked_senders()
    require_known = Config.require_known_zone?()

    cond do
      # Sender IP blocklist check (highest priority — even allowed zones blocked)
      sender_ip_blocked?(sender_ip, blocked_senders) ->
        {:deny, :sender_blocked}

      # Zone blocklist check
      sender_zone != nil and Enum.member?(blocked_zones, sender_zone) ->
        {:deny, :zone_blocked}

      # Allowlist check: when an allowlist is configured and strict mode is on,
      # a sender with a zone claim must be IN the allowlist.
      # When sender_zone is nil and allowlist is non-empty, the sender is
      # unscoped — this is allowed only if require_known_zone? is false.
      allowed_zones != [] ->
        cond do
          sender_zone != nil and Enum.member?(allowed_zones, sender_zone) ->
            :allow

          sender_zone == nil and not require_known ->
            # Unscoped sender, allowlist configured but require_known_zone is off.
            # This is a gray area: the operator configured an allowlist but did not
            # enable require_known_zone. We allow unscoped senders for backward-compat.
            :allow

          true ->
            {:deny, :zone_not_allowed}
        end

      # No allowlist configured: allow all zones EXCEPT blocked ones (already checked above).
      # If require_known_zone is true, reject unscoped senders.
      true ->
        if sender_zone == nil and require_known do
          {:deny, :no_zone_claim}
        else
          :allow
        end
    end
  end

  # Check if a sender IP is in the blocked list. The list may contain
  # IP strings like "192.0.2.10" or IP tuples. We normalize to strings
  # for comparison.
  defp sender_ip_blocked?(sender_ip, blocked_list) when is_list(blocked_list) do
    sender_ip_str = format_ip(sender_ip)
    Enum.any?(blocked_list, fn blocked ->
      format_ip(blocked) == sender_ip_str
    end)
  end

  defp sender_ip_blocked?(_sender_ip, _blocked_list), do: false

  # Normalize an IP (tuple or string) to a canonical string form.
  defp format_ip({a, b, c, d}), do: "#{a}.#{b}.#{c}.#{d}"
  defp format_ip({a, b, c, d, e, f, g, h}), do: :inet.ntoa({a, b, c, d, e, f, g, h}) |> List.to_string()
  defp format_ip(str) when is_binary(str), do: String.trim(str)
  defp format_ip(other), do: inspect(other)
end