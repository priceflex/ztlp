defmodule ZtlpGateway.Quic.PqGroups do
  @moduledoc """
  Post-quantum key-exchange group configuration for the QUIC listener (msquic/quicer).

  PQ-7 S5: Hybrid PQ group support with X25519MLKEM768 detection and negotiation.

  The pinned `quicer` 0.4.8 builds msquic against either the bundled quictls
  submodule (`QUICER_TLS_VER=quictls`) or system libcrypto (`QUICER_TLS_VER=sys`,
  requires OpenSSL >= 3.0). Hybrid post-quantum key exchange (X25519MLKEM768,
  the hybrid group used by browsers since 2024) requires a libcrypto that
  implements the `X25519MLKEM768` named group (OpenSSL 3.5+ with the ML-KEM
  provider, or a matching BoringSSL). The bundled quictls submodule in quicer
  0.4.8 predates that group.

  msquic does not currently expose per-listener TLS group configuration through
  quicer 0.4.8, so group preference cannot be set from Elixir; negotiation is
  decided by the linked libcrypto's default group list. This module therefore
  (a) documents the requirement, (b) probes the linked libcrypto at runtime,
  and (c) supports a strict mode (`ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ=1`) that
  refuses to start when the backend is classical-only.
  """

  require Logger

  @typedoc "Result of the PQ group capability probe."
  @type pq_capability :: :hybrid_available | :classical_only | :unknown

  @doc """
  Probe the linked libcrypto for hybrid PQ (X25519MLKEM768) capability.

  Reads the libcrypto version reported by `:crypto.info/0` (OTP 26+ map with
  `:cryptolib_version_linked`, older OTPs keyword list with
  `:ssl_keylib_version`). OpenSSL 3.5+ is the minimum for the X25519MLKEM768
  group.

  NOTE: This metadata describes the OTP-linked crypto library, which is not
  necessarily the TLS backend quicer/msquic actually uses (quicer may bundle
  its own quictls). Treat the result as diagnostic only; it is not used alone
  to decide strict-mode startup.
  """
  @spec probe() :: pq_capability()
  def probe do
    classify(openssl_major_minor())
  end

  @doc """
  Classify a parsed {major, minor} version into a capability atom.

  Exposed for tests so expected outcomes come from independently specified
  fixtures rather than from the runtime probe.
  """
  @spec classify({integer(), integer()} | nil) :: pq_capability()
  def classify(nil), do: :unknown
  def classify({major, _minor}) when major > 3, do: :hybrid_available
  def classify({3, minor}) when minor >= 5, do: :hybrid_available
  def classify({3, _minor}), do: :classical_only
  def classify({major, _minor}) when major >= 2, do: :classical_only
  def classify(_), do: :unknown

  @doc """
  Whether the deployment requires hybrid PQ groups.

  Strict mode is driven exclusively by the explicit operator opt-in env var
  (`ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ`), not by the diagnostic probe.
  """
  @spec strict_mode?() :: boolean()
  def strict_mode? do
    System.get_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ") in ["1", "true", "TRUE", "yes"]
  end

  @doc """
  Build the extra listener options for PQ awareness.

  quicer 0.4.8 / msquic do not accept an explicit key-exchange group list, so
  this returns an empty map today. The hook exists so that when a future quicer
  release exposes group configuration, the gateway can wire it in one place.
  In strict mode every probe result currently refuses startup: the OTP-linked
  libcrypto probe cannot verify the TLS backend quicer/msquic actually uses.
  Outside strict mode, a classical-only result logs a warning.
  """
  @spec listener_options() :: map()
  def listener_options do
    if strict_mode?() do
      require_hybrid_pq_or_raise()
    else
      warn_if_classical_only()
      %{}
    end
  end

  defp require_hybrid_pq_or_raise do
    case probe() do
      :hybrid_available ->
        # NOTE: probe() reports the OTP-linked libcrypto version, which is NOT
        # the TLS backend quicer/msquic actually uses (quicer may bundle its own
        # quictls). We cannot confirm the actual quicer backend's TLS group
        # configuration from Elixir, so strict mode must refuse to start until
        # upstream quicer exposes a reliable backend capability check.
        raise "PQ-7: ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ is set but the quicer/msquic backend cannot " <>
                "be verified for X25519MLKEM768 hybrid PQ support. The OTP-linked libcrypto appears hybrid-capable, " <>
                "but this does not guarantee quicer's bundled TLS backend matches. " <>
                "Strict mode refuses startup until upstream quicer exposes a verified backend check."

      :classical_only ->
        raise "PQ-7: ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ is set but the OTP-linked crypto library " <>
                "is classical-only (#{openssl_version_string()}); " <>
                "X25519MLKEM768 requires OpenSSL 3.5+ in the TLS backend quicer/msquic actually uses. " <>
                "Note: this probe reports the OTP-linked libcrypto, which may differ from quicer's bundled TLS."

      :unknown ->
        raise "PQ-7: ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ is set but the crypto library version " <>
                "could not be determined (#{openssl_version_string()}). " <>
                "Cannot verify X25519MLKEM768 support in the TLS backend."
    end
  end

  defp warn_if_classical_only do
    if probe() == :classical_only do
      Logger.warning(
        "[Quic.PqGroups] OTP-linked crypto library is classical-only (#{openssl_version_string()}). " <>
          "X25519MLKEM768 hybrid PQ requires OpenSSL 3.5+ and a quicer/msquic build that exposes " <>
          "group configuration. This is diagnostic only; quicer may use a different TLS backend."
      )
    end

    %{}
  end

  @doc """
  Diagnostic: the libcrypto version string reported by `:crypto.info/0`, or
  `"unknown"` when it cannot be determined. Does not reflect quicer's TLS
  backend when quicer bundles its own library.
  """
  @spec openssl_version_string() :: String.t()
  def openssl_version_string, do: ssl_keylib_version() || "unknown"

  @doc """
  Log the negotiated TLS group for a QUIC connection, if quicer exposes it.

  quicer 0.4.8 does not surface the negotiated key-exchange group directly; this
  is a best-effort hook. When msquic grows a negotiated-group accessor (or
  quicer forwards TLS connection parameters), pass the value here and the
  gateway will log it.
  """
  @spec log_negotiated_group(term()) :: :ok
  def log_negotiated_group(group) do
    Logger.info("[Quic.PqGroups] negotiated TLS key-exchange group: #{inspect(group)}")
    :ok
  end

  @doc """
  Document the msquic/quicer version requirements for PQ groups.
  """
  @spec requirements() :: String.t()
  def requirements do
    """
    QUIC TLS Post-Quantum Support Requirements (PQ-7 S5):

    Current pin: quicer 0.4.8 (msquic NIF), see gateway/mix.lock.
    - TLS backend: bundled quictls (QUICER_TLS_VER=quictls, default) or system
      libcrypto (QUICER_TLS_VER=sys, requires OpenSSL >= 3.0).
    - Supported groups today: x25519, secp256r1, secp384r1 (msquic defaults).

    For X25519MLKEM768 (hybrid post-quantum key exchange):
    - System OpenSSL >= 3.5 with ML-KEM support, built with QUICER_TLS_VER=sys.
    - msquic with TLS group configuration exposed to the NIF, or a quicer
      release that forwards msquic's TLS group list.
    - Neither is available in the current pin: negotiation falls back to the
      libcrypto default group list (classical). ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ=1
      makes the listener refuse to start in that state.

    Status: PQ-7 S5 documents the requirement and adds a runtime probe +
    strict-mode gate. Full hybrid negotiation is blocked on upstream quicer/msquic.
    """
  end

  defp openssl_major_minor do
    case ssl_keylib_version() do
      nil ->
        nil

      version ->
        case Regex.run(~r/(\d+)\.(\d+)/, version) do
          [_, major, minor] -> {String.to_integer(major), String.to_integer(minor)}
          _ -> nil
        end
    end
  end

  defp ssl_keylib_version do
    info = :crypto.info()

    # OTP 26+ returns a map with cryptolib_version_linked (charlist like 'OpenSSL 3.0.0 ...')
    # Older OTP returned a keyword list with ssl_keylib_version
    cond do
      is_map(info) ->
        case Map.fetch(info, :cryptolib_version_linked) do
          {:ok, version} when is_list(version) -> List.to_string(version)
          {:ok, version} when is_binary(version) -> version
          _ -> nil
        end

      is_list(info) ->
        case List.keyfind(info, :ssl_keylib_version, 0) do
          {_key, value} when is_binary(value) -> value
          _ -> nil
        end

      true ->
        nil
    end
  end
end
