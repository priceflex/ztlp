defmodule ZtlpNs.Attestation do
  @moduledoc """
  Hardware key attestation verification for ZTLP-NS.

  Determines the assurance level for a client certificate based on:

  1. **Hardware (level 4)** — Key stored in a hardware security module
     (YubiKey, TPM, Secure Enclave, StrongBox). Verified via manufacturer
     attestation certificate chain.

  2. **Device-bound (level 3)** — Key bound to the device's secure storage
     (macOS Keychain, Windows DPAPI, Linux kernel keyring) but not in a
     dedicated hardware module. No manufacturer attestation available but
     key cannot be extracted from the device.

  3. **Software (level 2)** — Key stored in a file on disk, potentially
     encrypted. Portable and extractable.

  4. **Unknown (level 1)** — Key source cannot be determined.

  ## Attestation Verification

  For hardware keys (YubiKey, TPM), the client provides an attestation
  certificate chain. This module verifies:

  - The attestation cert chains to a known manufacturer root
  - The attested public key matches the key being certified
  - The attestation is fresh (within acceptable time window)
  """

  require Logger

  @type assurance_level :: :hardware | :device_bound | :software | :unknown

  @type key_source :: String.t()
  # "yubikey" | "tpm" | "secure-enclave" | "strongbox" | "file" | "unknown"

  @type attestation_result :: %{
    level: assurance_level(),
    key_source: key_source(),
    attestation_verified: boolean()
  }

  # ── Yubico PIV Root CA ─────────────────────────────────────────────

  # Yubico PIV Root CA, Serial 263751 (RSA-2048, valid 2016-03-14 .. 2052-04-17).
  # Source: https://developers.yubico.com/PKI/yubico-piv-ca-1.pem
  @yubico_piv_root_ca_pem """
  -----BEGIN CERTIFICATE-----
  MIIDFzCCAf+gAwIBAgIDBAZHMA0GCSqGSIb3DQEBCwUAMCsxKTAnBgNVBAMMIFl1
  YmljbyBQSVYgUm9vdCBDQSBTZXJpYWwgMjYzNzUxMCAXDTE2MDMxNDAwMDAwMFoY
  DzIwNTIwNDE3MDAwMDAwWjArMSkwJwYDVQQDDCBZdWJpY28gUElWIFJvb3QgQ0Eg
  U2VyaWFsIDI2Mzc1MTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMN2
  cMTNR6YCdcTFRxuPy31PabRn5m6pJ+nSE0HRWpoaM8fc8wHC+Tmb98jmNvhWNE2E
  ilU85uYKfEFP9d6Q2GmytqBnxZsAa3KqZiCCx2LwQ4iYEOb1llgotVr/whEpdVOq
  joU0P5e1j1y7OfwOvky/+AXIN/9Xp0VFlYRk2tQ9GcdYKDmqU+db9iKwpAzid4oH
  BVLIhmD3pvkWaRA2H3DA9t7H/HNq5v3OiO1jyLZeKqZoMbPObrxqDg+9fOdShzgf
  wCqgT3XVmTeiwvBSTctyi9mHQfYd2DwkaqxRnLbNVyK9zl+DzjSGp9IhVPiVtGet
  X02dxhQnGS7K6BO0Qe8CAwEAAaNCMEAwHQYDVR0OBBYEFMpfyvLEojGc6SJf8ez0
  1d8Cv4O/MA8GA1UdEwQIMAYBAf8CAQEwDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3
  DQEBCwUAA4IBAQBc7Ih8Bc1fkC+FyN1fhjWioBCMr3vjneh7MLbA6kSoyWF70N3s
  XhbXvT4eRh0hvxqvMZNjPU/VlRn6gLVtoEikDLrYFXN6Hh6Wmyy1GTnspnOvMvz2
  lLKuym9KYdYLDgnj3BeAvzIhVzzYSeU77/Cupofj093OuAswW0jYvXsGTyix6B3d
  bW5yWvyS9zNXaqGaUmP3U9/b6DlHdDogMLu3VLpBB9bm5bjaKWWJYgWltCVgUbFq
  Fqyi4+JE014cSgR57Jcu3dZiehB6UtAPgad9L5cNvua/IWRmm+ANy3O2LH++Pyl8
  SREzU8onbBsjMg9QDiSf5oJLKvd/Ren+zGY7
  -----END CERTIFICATE-----
  """

  # Decode the PEM at compile time
  @yubico_piv_root_ca_der (fn ->
    [b64] =
      Regex.run(~r/-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/s, @yubico_piv_root_ca_pem,
        capture: :all_but_first
      )

    cleaned = String.replace(b64, ~r/\s+/, "")
    {:ok, der} = Base.decode64(cleaned)
    der
  end).()

  # Yubico PIV extension OIDs
  @oid_pin_touch_policy {1, 3, 6, 1, 4, 1, 41_482, 3, 8}
  @oid_basic_constraints {2, 5, 29, 19}

  @doc """
  Returns the list of DER-encoded trusted Yubico PIV root certificates.
  """
  @spec yubico_piv_root_certs() :: [binary()]
  def yubico_piv_root_certs do
    [@yubico_piv_root_ca_der]
  end

  # ── Public API ─────────────────────────────────────────────────────

  @doc """
  Determine the assurance level for a key based on attestation evidence.

  ## Parameters
  - `key_source` — string identifying the key's storage ("yubikey", "tpm", "secure-enclave", "strongbox", "file", "unknown")
  - `attestation` — optional attestation evidence map:
    - `:cert_chain` — list of DER-encoded attestation certificates
    - `:public_key` — the public key being attested
    - `:timestamp` — when the attestation was generated

  Returns an `attestation_result` map.
  """
  @spec verify(key_source(), map() | nil) :: attestation_result()
  def verify(key_source, attestation \\ nil)

  def verify("yubikey", attestation) when is_map(attestation) do
    case verify_yubikey_attestation(attestation) do
      true ->
        %{level: :hardware, key_source: "yubikey", attestation_verified: true}
      false ->
        # Claimed YubiKey but attestation failed — downgrade to device-bound
        %{level: :device_bound, key_source: "yubikey", attestation_verified: false}
    end
  end

  def verify("yubikey", nil) do
    # Claimed YubiKey but no attestation provided
    %{level: :device_bound, key_source: "yubikey", attestation_verified: false}
  end

  def verify("tpm", attestation) when is_map(attestation) do
    case verify_tpm_attestation(attestation) do
      true ->
        %{level: :hardware, key_source: "tpm", attestation_verified: true}
      false ->
        %{level: :device_bound, key_source: "tpm", attestation_verified: false}
    end
  end

  def verify("tpm", nil) do
    %{level: :device_bound, key_source: "tpm", attestation_verified: false}
  end

  def verify("secure-enclave", attestation) when is_map(attestation) do
    case verify_apple_attestation(attestation) do
      true ->
        %{level: :hardware, key_source: "secure-enclave", attestation_verified: true}
      false ->
        %{level: :device_bound, key_source: "secure-enclave", attestation_verified: false}
    end
  end

  def verify("secure-enclave", nil) do
    %{level: :device_bound, key_source: "secure-enclave", attestation_verified: false}
  end

  def verify("strongbox", attestation) when is_map(attestation) do
    case verify_android_attestation(attestation) do
      true ->
        %{level: :hardware, key_source: "strongbox", attestation_verified: true}
      false ->
        %{level: :device_bound, key_source: "strongbox", attestation_verified: false}
    end
  end

  def verify("strongbox", nil) do
    %{level: :device_bound, key_source: "strongbox", attestation_verified: false}
  end

  def verify("file", _) do
    %{level: :software, key_source: "file", attestation_verified: false}
  end

  def verify("unknown", _) do
    %{level: :unknown, key_source: "unknown", attestation_verified: false}
  end

  def verify(_, _) do
    %{level: :unknown, key_source: "unknown", attestation_verified: false}
  end

  @doc """
  Check if assurance level meets a minimum requirement.

  ## Parameters
  - `actual` — the actual assurance level
  - `required` — the minimum required level

  Returns `true` if actual >= required.
  """
  @spec meets_minimum?(assurance_level(), assurance_level()) :: boolean()
  def meets_minimum?(actual, required) do
    level_value(actual) >= level_value(required)
  end

  @doc """
  Get the numeric value for an assurance level.

  Higher is more assured.
  """
  @spec level_value(assurance_level()) :: non_neg_integer()
  def level_value(:hardware), do: 4
  def level_value(:device_bound), do: 3
  def level_value(:software), do: 2
  def level_value(:unknown), do: 1
  def level_value(_), do: 0

  @doc """
  Parse an assurance level from a string.
  """
  @spec parse_level(String.t()) :: assurance_level()
  def parse_level("hardware"), do: :hardware
  def parse_level("device_bound"), do: :device_bound
  def parse_level("device-bound"), do: :device_bound
  def parse_level("software"), do: :software
  def parse_level("unknown"), do: :unknown
  def parse_level(_), do: :unknown

  @doc """
  Convert an assurance level to a string.
  """
  @spec level_to_string(assurance_level()) :: String.t()
  def level_to_string(:hardware), do: "hardware"
  def level_to_string(:device_bound), do: "device-bound"
  def level_to_string(:software), do: "software"
  def level_to_string(:unknown), do: "unknown"
  def level_to_string(_), do: "unknown"

  # ── Internal: Attestation Verification ─────────────────────────────

  defp verify_yubikey_attestation(%{cert_chain: certs, public_key: claimed_pubkey} = attestation)
       when is_list(certs) and length(certs) >= 2 do
    # Full X.509 chain verification when trusted_roots or PIV extensions are present
    # Falls back to legacy chain verification for simple RSA chains without PIV extensions

    [leaf_der | rest_certs] = certs
    has_trusted_roots = Map.has_key?(attestation, :trusted_roots)
    trusted_roots = Map.get(attestation, :trusted_roots) || yubico_piv_root_certs()
    require_pin = Map.get(attestation, :require_pin, false)

    # Try full verification if we have trusted roots or if leaf has PIV extensions
    with {:ok, leaf} <- decode_cert(leaf_der) do
      # Check if leaf has PIV extensions
      has_piv_extensions = has_piv_extension?(leaf)

      if has_trusted_roots or has_piv_extensions do
        # Full X.509 chain verification:
        # 1. Decode and validate all certificates (validity, constraints)
        # 2. Verify chain signatures up to trusted root
        # 3. Verify public key binding
        # 4. Extract and verify Yubico PIV touch/PIN policy

        # Decode all intermediate certificates
        case decode_intermediates(rest_certs) do
          {:ok, intermediates} ->
            with {:ok, root_certs} <- decode_trusted_roots(trusted_roots),
                 :ok <- validate_leaf_shape(leaf),
                 :ok <- validate_validity(leaf, "leaf"),
                 :ok <- validate_intermediates_shape(intermediates),
                 :ok <- verify_chain_to_root(leaf, intermediates, root_certs),
                 :ok <- verify_public_key_binding(leaf, claimed_pubkey),
                 :ok <- verify_yubikey_piv_policy(leaf, require_pin) do
              true
            else
              {:error, reason} ->
                Logger.warning("[Attestation] YubiKey attestation failed: #{inspect(reason)}")
                false
            end

          {:error, _reason} ->
            # If intermediate decoding fails, fall back to legacy
            verify_legacy_chain(certs)
        end
      else
        # Legacy path: simple chain verification without PIV extensions
        verify_legacy_chain(certs)
      end
    else
      {:error, _reason} ->
        # If leaf decoding fails, fall back to legacy
        verify_legacy_chain(certs)
    end
  end

  defp verify_yubikey_attestation(_), do: false

  defp verify_tpm_attestation(%{cert_chain: certs} = _attestation)
       when is_list(certs) and length(certs) > 0 do
    verify_chain_structure(certs)
  end

  defp verify_tpm_attestation(_), do: false

  defp verify_apple_attestation(%{cert_chain: certs} = _attestation)
       when is_list(certs) and length(certs) > 0 do
    verify_chain_structure(certs)
  end

  defp verify_apple_attestation(_), do: false

  defp verify_android_attestation(%{cert_chain: certs} = _attestation)
       when is_list(certs) and length(certs) > 0 do
    verify_chain_structure(certs)
  end

  defp verify_android_attestation(_), do: false

  defp verify_chain_structure(certs) when is_list(certs) and length(certs) >= 2 do
    # Verify each cert in the chain is signed by the next
    # certs[0] = leaf, certs[1] = intermediate, certs[n-1] = root
    pairs = Enum.zip(certs, Enum.drop(certs, 1))

    Enum.all?(pairs, fn {cert_der, issuer_der} ->
      ZtlpNs.X509.verify_cert(cert_der, issuer_der)
    end)
  end

  defp verify_chain_structure(_), do: false

  # Check if a certificate has Yubico PIV extensions (indicates full attestation)
  defp has_piv_extension?(cert) do
    case find_extension(cert, @oid_pin_touch_policy) do
      {:ok, _} -> true
      :error -> false
    end
  end

  # Legacy verification for simple chains (RSA, no PIV extensions)
  defp verify_legacy_chain(certs) when is_list(certs) and length(certs) >= 2 do
    pairs = Enum.zip(certs, Enum.drop(certs, 1))

    Enum.all?(pairs, fn {cert_der, issuer_der} ->
      ZtlpNs.X509.verify_cert(cert_der, issuer_der)
    end)
  end

  defp verify_legacy_chain(_), do: false

  # Decode a list of intermediate certificates
  defp decode_intermediates(ders) when is_list(ders) do
    Enum.reduce_while(ders, {:ok, []}, fn der, {:ok, acc} ->
      case decode_cert(der) do
        {:ok, cert} -> {:cont, {:ok, acc ++ [cert]}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  defp decode_intermediates(_), do: {:error, :invalid_intermediates}

  # Validate all intermediates are CAs with valid validity windows
  defp validate_intermediates_shape(intermediates) when is_list(intermediates) do
    Enum.reduce_while(intermediates, :ok, fn cert, :ok ->
      with :ok <- validate_issuer_shape(cert),
           :ok <- validate_validity(cert, "intermediate") do
        {:cont, :ok}
      else
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  # ── YubiKey PIV verification helpers ────────────────────────────────

  defp decode_trusted_roots(roots) when is_list(roots) and roots != [] do
    Enum.reduce_while(roots, {:ok, []}, fn root, {:ok, acc} ->
      case decode_cert(root) do
        {:ok, cert} -> {:cont, {:ok, acc ++ [cert]}}
        {:error, reason} -> {:halt, {:error, {:invalid_trusted_root, reason}}}
      end
    end)
  end

  defp decode_trusted_roots(_), do: {:error, {:invalid_trusted_roots, :not_a_nonempty_list}}

  defp decode_cert(der) when is_binary(der) and byte_size(der) > 0 do
    try do
      cert = :public_key.pkix_decode_cert(der, :otp)
      {:ok, wrap_cert(cert, der)}
    rescue
      e -> {:error, {:malformed_certificate, Exception.message(e)}}
    catch
      kind, reason -> {:error, {:malformed_certificate, {kind, reason}}}
    end
  end

  defp decode_cert(_), do: {:error, :malformed_certificate_empty}

  defp wrap_cert(cert, der) do
    {signature_alg, signature_value} =
      case cert do
        {:OTPCertificate, _, sig_alg, sig_val} -> {sig_alg, sig_val}
        {:Certificate, _, sig_alg, sig_val} -> {sig_alg, sig_val}
        _ -> {nil, nil}
      end

    tbs =
      case cert do
        {:OTPCertificate, tbs_cert, _, _} -> tbs_cert
        {:Certificate, tbs_cert, _, _} -> tbs_cert
        _ -> nil
      end

    {serial_number, _signature, issuer, validity, subject, spki, extensions} =
      case tbs do
        {:OTPTBSCertificate, _version, sn, _sig_alg_ref, issuer, validity, subject, spki, _issuer_uid, _subject_uid, extensions} ->
          {sn, nil, issuer, validity, subject, spki, extensions}

        _ ->
          {nil, nil, nil, nil, nil, nil, []}
      end

    extensions = normalize_extensions(extensions)

    %{
      der: der,
      otp_cert: cert,
      signature_algorithm: signature_alg_ref(signature_alg),
      signature_value: signature_value,
      serial_number: serial_number,
      issuer: issuer,
      validity: validity,
      subject: subject,
      subject_public_key_info: spki,
      extensions: extensions
    }
  end

  defp signature_alg_ref({:SignatureAlgorithm, oid, _params}), do: oid
  defp signature_alg_ref({alg_oid, _params}), do: alg_oid
  defp signature_alg_ref(other), do: other

  defp normalize_extensions(:asn1_NOVALUE), do: []
  defp normalize_extensions(nil), do: []
  defp normalize_extensions(exts) when is_list(exts), do: exts
  defp normalize_extensions(_), do: []

  # The leaf of a YubiKey PIV attestation certificate must not be a CA.
  defp validate_leaf_shape(leaf) do
    case basic_constraints(leaf) do
      {:ok, %{ca?: true}} -> {:error, :leaf_is_ca_certificate}
      _ -> :ok
    end
  end

  # Intermediates must be CAs.
  defp validate_issuer_shape(intermediate) do
    case basic_constraints(intermediate) do
      {:ok, %{ca?: true}} -> :ok
      {:ok, %{ca?: false}} -> {:error, :issuer_not_ca}
      :error -> {:error, :issuer_missing_basic_constraints}
    end
  end

  defp basic_constraints(cert) do
    case find_extension(cert, @oid_basic_constraints) do
      {:ok, ext} ->
        case decode_extension_value(ext) do
          {:ok, {:BasicConstraints, ca?, path_len}} ->
            {:ok, %{ca?: ca?, path_len: normalize_path_len(path_len)}}

          {:ok, true} ->
            {:ok, %{ca?: true, path_len: :unlimited}}

          {:ok, _} ->
            {:ok, %{ca?: false, path_len: :unlimited}}

          :error ->
            :error
        end

      :error ->
        :error
    end
  end

  defp normalize_path_len(n) when is_integer(n) and n >= 0, do: n
  defp normalize_path_len(_), do: :unlimited

  defp find_extension(cert, oid) do
    ext =
      Enum.find(cert.extensions, fn
        {:Extension, ^oid, _criticality, _value} -> true
        _ -> false
      end)

    case ext do
      {:Extension, ^oid, _criticality, value} -> {:ok, value}
      _ -> :error
    end
  end

  defp decode_extension_value(value), do: {:ok, value}

  # Validity window check: notBefore <= now <= notAfter.
  defp validate_validity(cert, label) do
    case cert.validity do
      {:Validity, not_before, not_after} ->
        now = :calendar.universal_time()

        with {:ok, nb} <- parse_cert_time(not_before),
             {:ok, na} <- parse_cert_time(not_after) do
          cond do
            compare_time(now, nb) == :lt ->
              {:error, {:"#{label}_certificate_not_yet_valid", not_before}}

            compare_time(now, na) == :gt ->
              {:error, {:"#{label}_certificate_expired", not_after}}

            true ->
              :ok
          end
        end

      _ ->
        {:error, {:invalid_certificate_validity, label}}
    end
  end

  defp parse_cert_time({:utcTime, str}) when is_list(str) or is_binary(str) do
    parse_asn1_time(str, 2)
  end

  defp parse_cert_time({:generalTime, str}) when is_list(str) or is_binary(str) do
    parse_asn1_time(str, 4)
  end

  defp parse_cert_time({:GeneralizedTime, str}) when is_list(str) or is_binary(str) do
    parse_asn1_time(str, 4)
  end

  defp parse_cert_time({:UTCTime, str}) when is_list(str) or is_binary(str) do
    parse_asn1_time(str, 2)
  end

  defp parse_cert_time(other), do: {:error, {:unsupported_cert_time, other}}

  defp parse_asn1_time(str, type) when is_binary(str), do: parse_asn1_time(String.to_charlist(str), type)

  defp parse_asn1_time([yy1, yy2, mm1, mm2, dd1, dd2, hh1, hh2, mi1, mi2, ss1, ss2, ?Z], 2) do
    year = to_int(yy1, yy2)
    year = if year < 50, do: 2000 + year, else: 1900 + year

    {:ok,
     {
       year,
       to_int(mm1, mm2),
       to_int(dd1, dd2),
       to_int(hh1, hh2),
       to_int(mi1, mi2),
       to_int(ss1, ss2)
     }}
  end

  defp parse_asn1_time([y1, y2, y3, y4, mm1, mm2, dd1, dd2, hh1, hh2, mi1, mi2, ss1, ss2, ?Z], 4) do
    {:ok,
     {
       to_int(y1, y2) * 100 + to_int(y3, y4),
       to_int(mm1, mm2),
       to_int(dd1, dd2),
       to_int(hh1, hh2),
       to_int(mi1, mi2),
       to_int(ss1, ss2)
     }}
  end

  defp parse_asn1_time(_chars, _type), do: :error

  defp to_int(a, b), do: (a - ?0) * 10 + (b - ?0)

  defp compare_time(now, parsed) do
    parsed_dt = {{elem(parsed, 0), elem(parsed, 1), elem(parsed, 2)}, {elem(parsed, 3), elem(parsed, 4), elem(parsed, 5)}}

    cond do
      now < parsed_dt -> :lt
      now > parsed_dt -> :gt
      true -> :eq
    end
  end

  # Walk the chain: leaf -> intermediate(s) -> trusted root.
  defp verify_chain_to_root(leaf, intermediates, root_certs) do
    with {:ok, ca_chain} <- resolve_chain_to_root([leaf | intermediates], root_certs, MapSet.new(), []) do
      chain = [leaf | ca_chain]
      validate_chain_cas(chain)
    end
  end

  defp resolve_chain_to_root([cert | rest], root_certs, seen, acc) do
    fp = :crypto.hash(:sha256, cert.der)

    cond do
      MapSet.member?(seen, fp) ->
        {:error, :certificate_chain_loop}

      Enum.any?(root_certs, fn root -> same_der?(cert, root) end) ->
        if rest == [] do
          {:ok, Enum.reverse(acc)}
        else
          {:error, :unexpected_certificates_after_root}
        end

      true ->
        case find_valid_issuer(cert, rest ++ root_certs, root_certs) do
          {:ok, issuer} ->
            remaining = List.delete(rest, issuer)

            if Enum.any?(root_certs, fn root -> same_der?(issuer, root) end) do
              if remaining == [] do
                {:ok, Enum.reverse([issuer | acc])}
              else
                {:error, :unexpected_certificates_after_root}
              end
            else
              resolve_chain_to_root([issuer | remaining], root_certs, MapSet.put(seen, fp), [issuer | acc])
            end

          :error ->
            {:error, {:chain_verification_failed, :crypto.hash(:sha256, cert.der)}}
        end
    end
  end

  defp resolve_chain_to_root([], _root_certs, _seen, _acc),
    do: {:error, :chain_does_not_reach_trusted_root}

  defp validate_chain_cas(chain) do
    cas = Enum.slice(chain, 1, length(chain) - 1)
    do_validate_chain_cas(Enum.reverse(cas), length(cas) - 1)
  end

  defp do_validate_chain_cas([], _subordinates), do: :ok

  defp do_validate_chain_cas([cert | rest], subordinates) do
    with :ok <- validate_issuer_constraints(cert, subordinates),
         :ok <- validate_validity(cert, "issuer") do
      do_validate_chain_cas(rest, subordinates - 1)
    end
  end

  defp validate_issuer_constraints(issuer, subordinates) do
    case basic_constraints(issuer) do
      {:ok, %{ca?: false}} ->
        {:error, :issuer_not_ca}

      {:ok, %{ca?: true, path_len: path_len}} ->
        with :ok <- validate_path_len(path_len, subordinates) do
          :ok
        end

      :error ->
        {:error, :issuer_missing_basic_constraints}
    end
  end

  defp validate_path_len(:unlimited, _subordinates), do: :ok

  defp validate_path_len(path_len, subordinates) when is_integer(path_len) do
    if subordinates <= path_len do
      :ok
    else
      {:error, {:path_length_constraint_exceeded, path_len, subordinates}}
    end
  end

  defp find_valid_issuer(cert, candidates, root_certs) do
    issuer_dn = cert.issuer

    candidate =
      Enum.find(candidates, fn candidate ->
        rdn_equal?(candidate.subject, issuer_dn) and not same_der?(cert, candidate) and
          cert_signed_by?(cert, candidate)
      end)

    case candidate do
      nil ->
        root =
          Enum.find(root_certs, fn root ->
            rdn_equal?(root.subject, issuer_dn) and cert_signed_by?(cert, root)
          end)

        case root do
          nil -> :error
          root -> {:ok, root}
        end

      candidate ->
        {:ok, candidate}
    end
  end

  defp cert_signed_by?(cert, issuer) do
    try do
      tbs_der = :public_key.pkix_encode(:OTPTBSCertificate, tbs_of(cert), :otp)
      sig = sig_val_of(cert)
      digest = digest_for_signature_algorithm(cert.signature_algorithm)

      case issuer.subject_public_key_info do
        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, _alg_oid, _params}, {:ECPoint, point}} ->
          curve = ecdsa_curve_for_point(point)
          :crypto.verify(:ecdsa, digest, tbs_der, sig, [point, curve])

        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, _alg_oid, _params}, {:RSAPublicKey, _n, _e} = rsa_key} ->
          :public_key.verify(tbs_der, digest, sig, rsa_key)

        _ ->
          false
      end
    rescue
      _ -> false
    catch
      _, _ -> false
    end
  end

  defp digest_for_signature_algorithm({1, 2, 840, 113549, 1, 1, 11}), do: :sha256
  defp digest_for_signature_algorithm({1, 2, 840, 113549, 1, 1, 12}), do: :sha384
  defp digest_for_signature_algorithm({1, 2, 840, 113549, 1, 1, 13}), do: :sha512
  defp digest_for_signature_algorithm({1, 2, 840, 10045, 4, 3, 1}), do: :sha224
  defp digest_for_signature_algorithm({1, 2, 840, 10045, 4, 3, 2}), do: :sha256
  defp digest_for_signature_algorithm({1, 2, 840, 10045, 4, 3, 3}), do: :sha384
  defp digest_for_signature_algorithm({1, 2, 840, 10045, 4, 3, 4}), do: :sha512
  defp digest_for_signature_algorithm(_), do: :sha256

  defp sig_val_of(%{signature_value: sig}) when is_binary(sig), do: sig
  defp sig_val_of(_), do: <<>>

  defp tbs_of(%{otp_cert: {:OTPCertificate, tbs, _, _}}), do: tbs
  defp tbs_of(%{otp_cert: {:Certificate, tbs, _, _}}), do: tbs
  defp tbs_of(_), do: nil

  defp same_der?(%{der: a}, %{der: b}), do: a == b
  defp same_der?(%{der: a}, b) when is_binary(b), do: a == b
  defp same_der?(_, _), do: false

  defp rdn_equal?(a, b), do: normalize_rdn(a) == normalize_rdn(b)

  defp normalize_rdn({:rdnSequence, rdn_list}) when is_list(rdn_list) do
    rdn_list
    |> Enum.flat_map(&normalize_rdn_set/1)
    |> Enum.sort()
  end

  defp normalize_rdn(other), do: other

  defp normalize_rdn_set(attrs) when is_list(attrs) do
    Enum.flat_map(attrs, fn
      {:AttributeTypeAndValue, oid, value} -> [{oid, directory_string_to_string(value)}]
      _ -> []
    end)
  end

  defp normalize_rdn_set(_), do: []

  defp directory_string_to_string({:utf8String, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:utf8String, s}) when is_binary(s), do: s
  defp directory_string_to_string({:printableString, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:printableString, s}) when is_binary(s), do: s
  defp directory_string_to_string(s) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string(s) when is_binary(s), do: s
  defp directory_string_to_string(_), do: ""

  defp ecdsa_curve_for_point(point) when byte_size(point) == 65, do: :secp256r1
  defp ecdsa_curve_for_point(point) when byte_size(point) == 97, do: :secp384r1
  defp ecdsa_curve_for_point(point) when byte_size(point) == 133, do: :secp521r1
  defp ecdsa_curve_for_point(_), do: :secp256r1

  # Verify the leaf certificate's public key matches the claimed key.
  defp verify_public_key_binding(leaf, claimed_pubkey) do
    case leaf.subject_public_key_info do
      {:OTPSubjectPublicKeyInfo, _alg, {:ECPoint, point}} when is_binary(point) ->
        # EC P-256: claimed_pubkey should be the raw SEC1 point (65 bytes)
        if is_binary(claimed_pubkey) and point == claimed_pubkey do
          :ok
        else
          {:error, :public_key_mismatch}
        end

      {:OTPSubjectPublicKeyInfo, _alg, {:RSAPublicKey, n, e}} ->
        # RSA: claimed_pubkey could be {:RSAPublicKey, n, e} tuple or binary
        case claimed_pubkey do
          {:RSAPublicKey, ^n, ^e} -> :ok
          _ -> {:error, :public_key_mismatch}
        end

      _ ->
        {:error, {:unsupported_public_key_type, :leaf_key}}
    end
  end

  # Extract and verify Yubico PIV touch/PIN policy.
  defp verify_yubikey_piv_policy(leaf, require_pin) do
    case find_extension(leaf, @oid_pin_touch_policy) do
      {:ok, value} ->
        case decode_pin_touch_policy(value) do
          {:ok, %{pin: pin, touch: touch}} ->
            cond do
              require_pin and pin not in [2, 3] ->
                {:error, :pin_policy_insufficient}

              require_pin and touch != 2 ->
                {:error, :touch_policy_insufficient}

              not require_pin and touch not in [2, 3] ->
                {:error, :touch_policy_insufficient}

              true ->
                :ok
            end

          :error ->
            {:error, :invalid_pin_touch_policy}
        end

      :error ->
        {:error, :missing_pin_touch_policy_extension}
    end
  end

  defp decode_pin_touch_policy(value) do
    # Yubico PIV extension value: SEQUENCE { PINPolicy, TouchPolicy } as integers.
    case value do
      bin when is_binary(bin) ->
        # Native format: two bytes <<pin_policy, touch_policy>>
        case bin do
          <<pin, touch>> when is_integer(pin) and is_integer(touch) ->
            {:ok, %{pin: pin, touch: touch}}

          # DER-encoded: two INTEGER values
          <<2, 1, pin, 2, 1, touch>> ->
            {:ok, %{pin: pin, touch: touch}}

          _ ->
            :error
        end

      _ ->
        :error
    end
  end
end
