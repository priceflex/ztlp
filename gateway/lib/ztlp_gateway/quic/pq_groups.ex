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
  Probe the linked TLS backend for hybrid PQ (X25519MLKEM768) support.

  Reads the libcrypto version reported by `:crypto.info/0`. OpenSSL 3.5+ is the
  minimum for the X25519MLKEM768 group; anything older (or a version that
  cannot be determined) is treated as classical-only or unknown.
  """
  @spec probe() :: pq_capability()
  def probe do
    case openssl_major_minor() do
      {major, _minor} when major > 3 -> :hybrid_available
      {3, minor} when minor >= 5 -> :hybrid_available
      {3, _minor} -> :classical_only
      {2, _minor} -> :classical_only
      _ -> :unknown
    end
  end

  @doc """
  Whether the deployment requires hybrid PQ groups and refuses to start when
  the linked TLS backend cannot provide them.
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
  In strict mode with a classical-only (or unknown) backend this raises so the
  listener refuses to start; otherwise a classical-only backend logs a warning.
  """
  @spec listener_options() :: map()
  def listener_options do
    case {probe(), strict_mode?()} do
      {:classical_only, true} ->
        raise "PQ-7: ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ is set but the linked TLS backend " <>
                "is classical-only (OpenSSL #{openssl_version_string()}); " <>
                "X25519MLKEM768 requires OpenSSL 3.5+"

      {:unknown, true} ->
        raise "PQ-7: ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ is set but the TLS backend version " <>
                "could not be determined (OpenSSL #{openssl_version_string()})"

      {:classical_only, false} ->
        Logger.warning(
          "[Quic.PqGroups] running with classical key exchange only (OpenSSL " <>
            "#{openssl_version_string()}). X25519MLKEM768 hybrid PQ requires OpenSSL 3.5+ " <>
            "and a quicer/msquic build that exposes group configuration."
        )

        %{}

      _ ->
        %{}
    end
  end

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
        case Regex.run(~r/^(\d+)\.(\d+)/, version) do
          [_, major, minor] -> {String.to_integer(major), String.to_integer(minor)}
          _ -> nil
        end
    end
  end

  defp ssl_keylib_version do
    info = :crypto.info()

    if is_list(info) do
      case List.keyfind(info, :ssl_keylib_version, 0) do
        {_key, value} when is_binary(value) -> value
        _ -> nil
      end
    else
      nil
    end
  end

  defp openssl_version_string do
    ssl_keylib_version() || "unknown"
  end
end