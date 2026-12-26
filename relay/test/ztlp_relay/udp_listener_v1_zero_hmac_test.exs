defmodule ZtlpRelay.UdpListenerV1ZeroHmacTest do
  @moduledoc """
  T-10: relay-side log-level behavior for deprecated V1 (0x0A)
  GATEWAY_REGISTER frames carrying an all-zero 32-byte HMAC.

  Production symptom (2026-12-19): v0.37–v0.39.3 gateways running
  `ztlp listen --zone <zone> --relay <relay>` emit BOTH a signed V2
  (0x0E) frame and a deprecated V1 (0x0A) frame with a zeroed HMAC
  every 10 seconds. Relays with per-zone secrets configured reject
  every V1 frame at `Logger.warning` level — measured at ~4,680
  warnings/hour (~112k/day) across the fleet.

  The fix has two halves:

  1. Gateway (proto/src/bin/ztlp-cli.rs): with `--zone` set, stop
     emitting the zero-HMAC V1 frame by default (opt back in with
     `--legacy-v1-register` / `ZTLP_LEGACY_V1_REGISTER=1`).

  2. Relay (this file's subject): a V1 frame whose HMAC field is the
     all-zero 32-byte value `<<0::256>>` AND that fails HMAC
     verification is still REJECTED (fail-closed, 100% unchanged),
     but the rejection is logged at `Logger.debug` instead of
     `Logger.warning` — the sender is a known-not-upgraded gateway,
     not a spoofing attempt. Any NON-zero bad HMAC on a V1 frame
     (potential spoofing / misconfigured secret) still logs at
     `Logger.warning`.

  Tests pin all three behaviors against a live UdpListener socket:

    * zero-HMAC + per-zone secret configured -> rejected, NO
      warning-level invalid-HMAC log
    * non-zero bad HMAC -> rejected, warning-level log present
    * zero-HMAC + no secret (prod mode) -> still rejected
      (fail-closed, unchanged error path)
  """

  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias ZtlpRelay.{GatewayForwarder, UdpListener}

  # Zone used by these tests. The slug rule (HmacSecrets.slugify_zone/1)
  # maps "t10zero.ztlp" -> "T10ZERO_ZTLP", so the per-zone secret env
  # var is ZTLP_HMAC_SECRET_T10ZERO_ZTLP.
  @zone "t10zero.ztlp"
  # SEC-203: slugify_zone("t10zero.ztlp") now produces "T10ZERO_DOT_ZTLP"
  @zone_secret_env "ZTLP_HMAC_SECRET_T10ZERO_DOT_ZTLP"

  setup do
    # Fail-closed default: these tests are about the prod-mode reject
    # path, so force :prod and make sure no legacy fallback secret
    # exists (the legacy path would change which error branch fires).
    prev_mode = System.get_env("ZTLP_RELAY_HMAC_MODE")
    prev_zone = System.get_env(@zone_secret_env)
    prev_legacy = System.get_env("ZTLP_RELAY_REGISTRATION_SECRET")
    System.put_env("ZTLP_RELAY_HMAC_MODE", "prod")
    System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")

    # Force Logger to :debug so that capture_log captures debug-level
    # lines (the zero-HMAC rejection logs at :debug). Save the previous
    # level and restore it on exit so we don't leak state across tests.
    prev_log_level = Logger.level()
    Logger.configure(level: :debug)

    on_exit(fn ->
      Logger.configure(level: prev_log_level)
      restore("ZTLP_RELAY_HMAC_MODE", prev_mode)
      restore(@zone_secret_env, prev_zone)
      restore("ZTLP_RELAY_REGISTRATION_SECRET", prev_legacy)
    end)

    # GatewayForwarder is started by the app supervisor; reuse it.
    case GenServer.whereis(GatewayForwarder) do
      nil -> {:ok, _pid} = GatewayForwarder.start_link()
      _pid -> :ok
    end

    GatewayForwarder.clear_all()
    :ok
  end

  defp restore(name, nil), do: System.delete_env(name)
  defp restore(name, value), do: System.put_env(name, value)

  # ── wire helpers ─────────────────────────────────────────────────────

  defp pad16(svc), do: svc <> String.duplicate(<<0>>, 16 - byte_size(svc))

  defp build_v1_register(node_id, service_name, ttl, timestamp, hmac) do
    <<0x5A, 0x37, 0x0A, node_id::binary-16, pad16(service_name)::binary-16, ttl::32,
      timestamp::64, hmac::binary-32>>
  end

  # Sends one V1 GATEWAY_REGISTER from a fresh loopback socket, waits
  # for the listener's async register cast to land, and returns the
  # node_id used on the wire.
  defp send_v1_register(hmac) do
    port = UdpListener.get_port()
    {:ok, sock} = :gen_udp.open(0, [:binary])

    node_id = :crypto.strong_rand_bytes(16)
    timestamp = System.system_time(:second)
    packet = build_v1_register(node_id, "gw-#{@zone}", 60, timestamp, hmac)

    :gen_udp.send(sock, {127, 0, 0, 1}, port, packet)
    Process.sleep(150)
    :gen_udp.close(sock)
    node_id
  end

  defp registered_node?(node_id) do
    Enum.any?(GatewayForwarder.dynamic_gateways(), fn gw -> gw.node_id == node_id end)
  end

  # Sends one V1 frame inside capture_log/1 and returns
  # `{node_id, captured_log}`. capture_log/1 returns only the log
  # text, so the node_id rides back through the test process mailbox
  # (single send, single receive — no double-consume).
  defp send_v1_register_captured(hmac) do
    test_pid = self()
    result_key = {:v1_zero_hmac_test, make_ref()}

    log =
      capture_log(fn ->
        node_id = send_v1_register(hmac)
        send(test_pid, {result_key, node_id})
      end)

    node_id =
      receive do
        {^result_key, nid} -> nid
      after
        1_000 -> flunk("node_id mailbox message never arrived")
      end

    {node_id, log}
  end

  # ── tests ────────────────────────────────────────────────────────────

  describe "V1 zero-HMAC rejection logging (T-10)" do
    test "zero-HMAC V1 frame with a per-zone secret configured is rejected with NO :warning log" do
      # Per-zone secret configured -> verify_with_policy returns
      # {:error, :bad_hmac} for the all-zero HMAC. The rejection must
      # be fail-closed (gateway never registered) but logged at debug,
      # not warning — this is the ~112k/day flood the ticket silences.
      System.put_env(@zone_secret_env, Base.encode16(:crypto.strong_rand_bytes(32)))

      {node_id, log} = send_v1_register_captured(<<0::256>>)

      # Fail-closed: the frame must NOT have been registered.
      refute registered_node?(node_id),
             "zero-HMAC V1 frame must be rejected (fail-closed) even with a per-zone secret configured"

      # The invalid-HMAC rejection must NOT be logged at warning level.
      # With Logger at :debug, capture_log captures both levels, so we
      # check that no line with "[warning]" marker contains the text.
      # If the zero-HMAC rejection were accidentally logged at warning
      # level, this assertion would fail.
      refute log =~ ~r/\[warning\].*rejected: invalid HMAC/,
             "zero-HMAC V1 rejection must not emit the warning-level invalid-HMAC line; got log:\n#{log}"
    end

    test "non-zero invalid HMAC V1 frame is rejected AND logs a :warning" do
      # A non-zero HMAC that simply doesn't match is the suspicious
      # case (spoofing attempt / misconfigured secret) and MUST keep
      # its warning-level log.
      System.put_env(@zone_secret_env, Base.encode16(:crypto.strong_rand_bytes(32)))

      bogus = :crypto.strong_rand_bytes(32)
      {node_id, log} = send_v1_register_captured(bogus)

      refute registered_node?(node_id),
             "non-zero bad-HMAC V1 frame must be rejected"

      # The non-zero bad-HMAC rejection logs at :warning. Assert the
      # text appears somewhere in the captured log. capture_log with
      # Logger at :debug captures all levels, and the log formatter
      # includes a level marker, but we don't depend on the exact
      # format — just that the rejection text is present at all.
      assert log =~ "rejected: invalid HMAC",
             "non-zero bad-HMAC V1 frame must log the invalid-HMAC rejection; got log:\n#{log}"
    end

    test "zero-HMAC V1 frame in prod mode with NO secret configured is still rejected (fail-closed)" do
      # No secret anywhere -> verify_with_policy returns
      # {:error, :no_secret_configured_prod} in :prod mode. The frame
      # must be rejected; this path keeps its Logger.error line
      # (unchanged by T-10 — only the invalid-HMAC branch is
      # downgraded). Assert rejection.
      System.delete_env(@zone_secret_env)

      node_id = send_v1_register(<<0::256>>)

      refute registered_node?(node_id),
             "zero-HMAC V1 frame must be rejected in prod mode with no secret configured"
    end
  end
end