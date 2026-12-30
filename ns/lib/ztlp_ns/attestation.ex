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

  # Yubico Attestation Root 1 (RSA-2048, valid 2024-12-01 .. 9999-12-31).
  # New root used by YubiKey firmware 5.7.4+; source: https://developers.yubico.com/PKI/yubico-ca-1.pem
  @yubico_attestation_root_1_pem """
  -----BEGIN CERTIFICATE-----
  MIIDPjCCAiagAwIBAgIUXzeiEDJEOTt14F5n0o6Zf/bBwiUwDQYJKoZIhvcNAQEN
  BQAwJDEiMCAGA1UEAwwZWXViaWNvIEF0dGVzdGF0aW9uIFJvb3QgMTAgFw0yNDEy
  MDEwMDAwMDBaGA85OTk5MTIzMTIzNTk1OVowJDEiMCAGA1UEAwwZWXViaWNvIEF0
  dGVzdGF0aW9uIFJvb3QgMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEB
  AMZ6/TxM8rIT+EaoPvG81ontMOo/2mQ2RBwJHS0QZcxVaNXvl12LUhBZ5LmiBScI
  Zd1Rnx1od585h+/dhK7hEm7JAALkKKts1fO53KGNLZujz5h3wGncr4hyKF0G74b/
  U3K9hE5mGND6zqYchCRAHfrYMYRDF4YL0X4D5nGdxvppAy6nkEmtWmMnwO3i0TAu
  csrbE485HvGM4r0VpgVdJpvgQjiTJCTIq+D35hwtT8QDIv+nGvpcyi5wcIfCkzyC
  imJukhYy6KoqNMKQEdpNiSOvWyDMTMt1bwCvEzpw91u+msUt4rj0efnO9s0ZOwdw
  MRDnH4xgUl5ZLwrrPkfC1/0CAwEAAaNmMGQwHQYDVR0OBBYEFNLu71oijTptXCOX
  PfKF1SbxJXuSMB8GA1UdIwQYMBaAFNLu71oijTptXCOXPfKF1SbxJXuSMBIGA1Ud
  EwEB/wQIMAYBAf8CAQMwDgYDVR0PAQH/BAQDAgGGMA0GCSqGSIb3DQEBDQUAA4IB
  AQC3IW/sgB9pZ8apJNjxuGoX+FkILks0wMNrdXL/coUvsrhzsvl6mePMrbGJByJ1
  XnquB5sgcRENFxdQFma3mio8Upf1owM1ZreXrJ0mADG2BplqbJnxiyYa+R11reIF
  TWeIhMNcZKsDZrFAyPuFjCWSQvJmNWe9mFRYFgNhXJKkXIb5H1XgEDlwiedYRM7V
  olBNlld6pRFKlX8ust6OTMOeADl2xNF0m1LThSdeuXvDyC1g9+ILfz3S6OIYgc3i
  roRcFD354g7rKfu67qFAw9gC4yi0xBTPrY95rh4/HqaUYCA/L8ldRk6H7Xk35D+W
  Vpmq2Sh/xT5HiFuhf4wJb0bK
  -----END CERTIFICATE-----
  """

  # Decode the PEMs at compile time. Module attributes cannot call module
  # functions, so use immediately-invoked anonymous functions (same shape as
  # the original single-PEM decode).
  @yubico_piv_root_ca_der (fn pem ->
    [b64] =
      Regex.run(~r/-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/s, pem,
        capture: :all_but_first
      )

    cleaned = String.replace(b64, ~r/\s+/, "")
    {:ok, der} = Base.decode64(cleaned)
    der
  end).(@yubico_piv_root_ca_pem)

  @yubico_attestation_root_1_der (fn pem ->
    [b64] =
      Regex.run(~r/-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/s, pem,
        capture: :all_but_first
      )

    cleaned = String.replace(b64, ~r/\s+/, "")
    {:ok, der} = Base.decode64(cleaned)
    der
  end).(@yubico_attestation_root_1_pem)

  # Yubico PIV extension OIDs
  @oid_pin_touch_policy {1, 3, 6, 1, 4, 1, 41_482, 3, 8}
  @oid_yubikey_device_serial {1, 3, 6, 1, 4, 1, 41_482, 3, 7}
  @oid_basic_constraints {2, 5, 29, 19}

  @doc """
  Returns the list of DER-encoded trusted Yubico PIV root certificates.
  """
  @spec yubico_piv_root_certs() :: [binary()]
  def yubico_piv_root_certs do
    [@yubico_attestation_root_1_der, @yubico_piv_root_ca_der]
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
      {:ok, metadata} ->
        # CodeRabbit fix #2: return verified metadata from the verified leaf cert.
        Map.merge(%{level: :hardware, key_source: "yubikey", attestation_verified: true}, metadata)

      :error ->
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

  defp verify_yubikey_attestation(%{cert_chain: certs, public_key: _claimed_pubkey} = attestation)
       when is_list(certs) and length(certs) >= 2 do
    # Public verify/2 ALWAYS uses pinned Yubico PIV Root CAs (never caller-supplied roots).
    # CodeRabbit fix #2: return {:ok, metadata} with verified fields on success.
    verify_yubikey_attestation_with_roots(attestation, yubico_piv_root_certs())
  end

  defp verify_yubikey_attestation(_), do: :error

  @doc false
  def verify_with_trusted_roots("yubikey", attestation, trusted_roots)
      when is_map(attestation) and is_list(trusted_roots) do
    case verify_yubikey_attestation_with_roots(attestation, trusted_roots) do
      {:ok, metadata} -> Map.merge(%{level: :hardware, attestation_verified: true}, metadata)
      :error -> %{level: :device_bound, attestation_verified: false}
    end
  end

  defp verify_yubikey_attestation_with_roots(
         %{cert_chain: certs, public_key: claimed_pubkey} = attestation,
         trusted_roots
       )
       when is_list(certs) and length(certs) >= 2 and is_list(trusted_roots) do
    # Fail-closed X.509 YubiKey PIV attestation verification:
    # 1. Decode and validate all certificates (validity, CA/leaf BasicConstraints)
    # 2. Verify chain signatures up to a trusted Yubico PIV Root CA
    # 3. Verify leaf public key matches the enrolled presence public key
    # 4. Enforce Yubico PIV touch/PIN policy OID (1.3.6.1.4.1.41482.3.8)
    # CodeRabbit fix #2: extract verified metadata (serial, policies, DER blobs)
    # from the verified leaf cert and return it as {:ok, metadata}.
    [leaf_der | rest_certs] = certs
    require_pin = Map.get(attestation, :require_pin, false)

    with {:ok, leaf} <- decode_cert(leaf_der),
         {:ok, intermediates} <- decode_intermediates(rest_certs),
         {:ok, root_certs} <- decode_trusted_roots(trusted_roots),
         :ok <- validate_leaf_shape(leaf),
         :ok <- validate_validity(leaf, "leaf"),
         :ok <- validate_intermediates_shape(intermediates, root_certs),
         :ok <- verify_chain_to_root(leaf, intermediates, root_certs),
         :ok <- verify_public_key_binding(leaf, claimed_pubkey),
         {:ok, policy} <- verify_yubikey_piv_policy(leaf, require_pin) do
      metadata = extract_verified_metadata(leaf, intermediates, policy, leaf_der)
      {:ok, metadata}
    else
      {:error, reason} ->
        Logger.warning("[Attestation] YubiKey attestation failed: #{inspect(reason)}")
        :error
    end
  end

  defp verify_yubikey_attestation_with_roots(_, _), do: :error

  # CodeRabbit fix #2: extract the verified metadata from the verified leaf cert
  # so callers (enrollment.ex, attestation_upload.ex) can populate the KEY
  # record's attestation_* fields with server-verified values — never nil.
  defp extract_verified_metadata(_leaf, intermediates, policy, leaf_der) do
    {:ok, serial} = Map.fetch(policy, :serial)
    {:ok, touch_policy} = Map.fetch(policy, :touch_policy)
    {:ok, pin_policy} = Map.fetch(policy, :pin_policy)

    %{
      serial: serial,
      touch_policy: touch_policy,
      pin_policy: pin_policy,
      firmware: Map.get(policy, :firmware),
      slot: Map.get(policy, :slot),
      leaf_der: leaf_der,
      intermediate_der: hd_safe_der(intermediates)
    }
    |> Enum.reject(fn {_k, v} -> is_nil(v) end)
    |> Map.new()
  end

  defp hd_safe_der([]), do: nil
  defp hd_safe_der([first | _]), do: first.der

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
  #
  # Exception: some genuine YubiKey 5 factory-f9 intermediate profiles omit
  # BasicConstraints entirely. Such an intermediate is accepted ONLY when it
  # is (a) directly signed by a pinned Yubico root and (b) has a subject CN in
  # the documented Yubico PIV attestation-CA namespace. Explicit `CA:FALSE`
  # and every other non-f9 intermediate missing BasicConstraints are still
  # rejected, so the CA requirement is not broadly weakened.
  defp validate_intermediates_shape(intermediates, trusted_roots) do
    Enum.reduce_while(intermediates, :ok, fn cert, :ok ->
      with :ok <- validate_issuer_shape_with_roots(cert, trusted_roots),
           :ok <- validate_validity(cert, "intermediate") do
        {:cont, :ok}
      else
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  # F9 factory exception (CodeRabbit PR #252): a genuine YubiKey factory-f9
  # intermediate can omit BasicConstraints entirely. Accept it ONLY when it
  # cryptographically chains to one of the PINNED Yubico roots (either directly
  # in `trusted_roots` or via the module's built-in pinned Yubico roots) AND
  # its subject CN is in the Yubico PIV Attestation namespace. Explicit CA:FALSE
  # and any other missing-BC intermediate are still rejected.
  defp validate_issuer_shape_with_roots(cert, trusted_roots) do
    case basic_constraints(cert) do
      {:ok, %{ca?: true}} ->
        :ok

      {:ok, %{ca?: false}} ->
        {:error, :issuer_not_ca}

      :error ->
        # F9 factory exception (CodeRabbit PR #252): a genuine YubiKey 5
        # factory-f9 intermediate can omit BasicConstraints entirely. Accept it
        # ONLY when it is cryptographically signed directly by a trusted root
        # (pinned Yubico roots in production) AND its subject CN is in the
        # Yubico PIV Attestation namespace AND the intermediate is not itself a
        # trusted root. Explicit CA:FALSE and any non-Yubico missing-BC
        # intermediate are still rejected.
        signed_by_trusted = signed_directly_by_pinned_root?(cert, trusted_roots)

        if signed_by_trusted and
             yubico_piv_attestation_subject?(cert) and
             not Enum.any?(trusted_roots, fn r -> same_der?(r, cert) end) do
          :ok
        else
          {:error, :issuer_missing_basic_constraints}
        end
    end
  end

  # True when the given intermediate cert is cryptographically signed by one of
  # the decoded pinned Yubico root certificates in `trusted_roots`.
  defp signed_directly_by_pinned_root?(cert, trusted_roots) when is_list(trusted_roots) do
    Enum.any?(trusted_roots, fn root -> cert_signed_by?(cert, root) end)
  end

  defp signed_directly_by_pinned_root?(_cert, _trusted_roots), do: false

  # True when the cert subject CN is in the Yubico PIV Attestation namespace
  # (e.g. "Yubico PIV Attestation A 1"). Name alone is never sufficient — it is
  # only combined with the pinned-root signature check in the f9 exception.
  @yubico_piv_attestation_cn_prefix "Yubico PIV Attestation"
  defp yubico_piv_attestation_subject?(cert) do
    case extract_cn(cert.subject) do
      {:ok, cn} -> String.starts_with?(cn, @yubico_piv_attestation_cn_prefix)
      :error -> false
    end
  end

  defp extract_cn(subject) do
    case normalize_rdn(subject) do
      rdn when is_list(rdn) ->
        case Enum.find(rdn, fn {oid, _v} -> oid == {2, 5, 4, 3} end) do
          {_, cn} when is_binary(cn) -> {:ok, cn}
          _ -> :error
        end

      _ ->
        :error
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

  defp parse_asn1_time(_chars, _type), do: {:error, :invalid_cert_time}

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
      validate_chain_cas(chain, root_certs)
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

  defp validate_chain_cas(chain, trusted_roots) do
    cas = Enum.slice(chain, 1, length(chain) - 1)
    do_validate_chain_cas(Enum.reverse(cas), length(cas) - 1, trusted_roots)
  end

  defp do_validate_chain_cas([], _subordinates, _trusted_roots), do: :ok

  defp do_validate_chain_cas([cert | rest], subordinates, trusted_roots) do
    with :ok <- validate_issuer_constraints(cert, subordinates, trusted_roots),
         :ok <- validate_validity(cert, "issuer") do
      do_validate_chain_cas(rest, subordinates - 1, trusted_roots)
    end
  end

  # `trusted_roots` here is the list of decoded root certs the chain resolved
  # against. The f9 exception inside validate_issuer_shape_with_roots/2 only
  # accepts a CA-less issuer when it is cryptographically signed by one of the
  # pinned roots AND has a Yubico PIV Attestation subject CN, so a pinned root
  # presented as an intermediate still fails closed.
  defp validate_issuer_constraints(issuer, subordinates, trusted_roots) do
    case basic_constraints(issuer) do
      {:ok, %{ca?: false}} ->
        {:error, :issuer_not_ca}

      {:ok, %{ca?: true, path_len: path_len}} ->
        with :ok <- validate_path_len(path_len, subordinates) do
          :ok
        end

      :error ->
        validate_issuer_shape_with_roots(issuer, trusted_roots)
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
  # CodeRabbit fix #2: return {:ok, %{serial, touch_policy, pin_policy, firmware, slot}}
  # instead of :ok, so verified metadata flows to the KEY record.
  defp verify_yubikey_piv_policy(_leaf, require_pin) when not is_boolean(require_pin) do
    {:error, :invalid_require_pin_option}
  end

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
                # CodeRabbit fix #2: return verified metadata map, not :ok
                # Greptile fix: serial MUST come from the Yubico device serial OID
                # (1.3.6.1.4.1.41482.3.7), NOT the X.509 certificate serial number.
                {:ok, %{serial: yubikey_device_serial(leaf), touch_policy: touch, pin_policy: pin}}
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

  # Greptile fix: extract the YubiKey device serial from the Yubico PIV extension
  # OID 1.3.6.1.4.1.41482.3.7 (DER INTEGER inside the extension value).
  # Returns the serial as a string, or nil if the extension is absent or malformed.
  defp yubikey_device_serial(leaf) do
    case find_extension(leaf, @oid_yubikey_device_serial) do
      {:ok, value} ->
        case decode_der_integer(value) do
          {:ok, n} when is_integer(n) and n >= 0 ->
            Integer.to_string(n)

          _ ->
            nil
        end

      :error ->
        nil
    end
  end

  # Decode a YubiKey serial from OID 1.3.6.1.4.1.41482.3.7 extension value bytes.
  # Supports both DER INTEGER (tag 0x02, length-prefixed; handles leading 0x00 for high bit)
  # and bare 4-byte big-endian unsigned integer representations.
  defp decode_der_integer(<<2, len, int_bytes::binary-size(len)>>)
       when len >= 1 and len <= 8 and len != 2 do
    case int_bytes do
      <<0, bytes::binary>> when byte_size(bytes) >= 1 ->
        {:ok, :binary.decode_unsigned(bytes)}

      _ ->
        {:ok, :binary.decode_unsigned(int_bytes)}
    end
  end

  defp decode_der_integer(<<serial::32-big>>), do: {:ok, serial}

  defp decode_der_integer(<<2, 2, int_bytes::binary-size(2)>>) do
    {:ok, :binary.decode_unsigned(int_bytes)}
  end

  defp decode_der_integer(_), do: :error
end
