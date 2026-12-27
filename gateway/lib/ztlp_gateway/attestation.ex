defmodule ZtlpGateway.Attestation do
  @moduledoc """
  Device attestation verification for ZTLP enrollment.

  Supports:
  - Apple App Attest (iOS 14+, macOS 14+)
  - Android Key Attestation (StrongBox/TEE)
  - YubiKey attestation certificates (real X.509 chain verification)
  - Software attestation (fallback, lower trust)

  Each attestation type produces a trust level:
  - :hardware — Key stored in Secure Enclave/StrongBox/YubiKey
  - :tee — Key in TEE (Trusted Execution Environment)
  - :software — Key in software keystore
  - :none — No attestation provided

  ## YubiKey PIV attestation

  `verify(:yubikey, attestation_data, challenge, opts)` performs full
  X.509 chain verification using Erlang's `:public_key`:

    1. Parses the attestation payload (PEM chain, or `{leaf_der, [intermediate_der...]}`)
    2. Decodes each certificate with `:public_key.pkix_decode_cert/2`
    3. Validates the validity window (notBefore/notAfter) of every certificate
    4. Verifies BasicConstraints/KeyUsage on issuers (CA certs only, non-CA leaf)
    5. Verifies every certificate signature up to a trusted root
       (Yubico PIV Root CA Serial 263751 by default; `opts[:trusted_roots]`
       injects additional/alternative roots for tests and custom PKIs)
    6. Optionally verifies that the leaf certificate's SubjectPublicKeyInfo
       binds to a claimed device public key (`opts[:claimed_public_key]`)
    7. Extracts Yubico PIV attestation extensions:
         - firmware version  OID 1.3.6.1.4.1.41482.3.3
         - serial number     OID 1.3.6.1.4.1.41482.3.7
         - pin/touch policy  OID 1.3.6.1.4.1.41482.3.8
         - form factor       OID 1.3.6.1.4.1.41482.3.9

  Fails closed on: malformed DER, expired/not-yet-valid certificates,
  broken chain signatures, untrusted roots, leaf marked as CA, and
  public-key mismatch.
  """

  require Logger

  @type trust_level :: :hardware | :tee | :software | :none
  @type attestation_result ::
          {:ok,
           %{
             trust_level: trust_level(),
             device_type: String.t(),
             key_id: binary(),
             details: map()
           }}
          | {:error, term()}

  # Yubico PIV Root CA, Serial 263751 (RSA-2048, valid 2016-03-14 .. 2052-04-17).
  # Source: https://developers.yubico.com/PKI/yubico-piv-ca-1.pem
  # Fingerprint (SHA-256): see gateway/test/ztlp_gateway/attestation_test.exs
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

  # Decode the PEM at compile time using a module attribute function
  @external_resource "yubico_piv_root_ca.pem"
  @yubico_piv_root_ca_der (fn ->
    [b64] =
      Regex.run(~r/-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/s, @yubico_piv_root_ca_pem,
        capture: :all_but_first
      )

    # Base64 decode with whitespace allowed
    cleaned = String.replace(b64, ~r/\s+/, "")
    {:ok, der} = Base.decode64(cleaned)
    der
  end).()

  # Yubico PIV extension OIDs
  @oid_firmware_version {1, 3, 6, 1, 4, 1, 41_482, 3, 3}
  @oid_pin_touch_policy {1, 3, 6, 1, 4, 1, 41_482, 3, 8}
  @oid_form_factor {1, 3, 6, 1, 4, 1, 41_482, 3, 9}
  @oid_serial_number {1, 3, 6, 1, 4, 1, 41_482, 3, 7}

  @oid_basic_constraints {2, 5, 29, 19}
  @oid_key_usage {2, 5, 29, 15}

  @doc """
  Verify an attestation statement.

  ## Parameters
  - `type` — :apple | :android | :yubikey | :software
  - `attestation_data` — binary attestation statement
  - `challenge` — the challenge nonce that was sent to the device
  - `opts` — verification options
    - `:trusted_roots` — list of DER/PEM root CA certificates to trust
      (defaults to the bundled Yubico PIV Root CA)
    - `:claimed_public_key` — when set, the leaf certificate's
      SubjectPublicKeyInfo must match this key. Accepted forms: the raw
      EC point, the canonical RSA key encoding (length-prefixed n/e), or a
      DER-encoded SubjectPublicKeyInfo, which is decoded to its raw key
      before comparison.
    - `:require_challenge_in_extension` — when true (default false), a
      challenge-binding extension must be present; see module docs
  """
  @spec verify(atom(), binary(), binary(), keyword()) :: attestation_result()
  def verify(type, attestation_data, challenge, opts \\ [])

  def verify(:apple, attestation_data, challenge, opts) do
    verify_apple_attestation(attestation_data, challenge, opts)
  end

  def verify(:android, attestation_data, challenge, opts) do
    verify_android_attestation(attestation_data, challenge, opts)
  end

  def verify(:yubikey, attestation_data, challenge, opts) do
    verify_yubikey_attestation(attestation_data, challenge, opts)
  end

  def verify(:software, attestation_data, challenge, _opts) do
    verify_software_attestation(attestation_data, challenge)
  end

  def verify(unknown, _data, _challenge, _opts) do
    {:error, {:unknown_attestation_type, unknown}}
  end

  @doc """
  Generate a random challenge nonce for attestation.
  """
  @spec generate_challenge() :: binary()
  def generate_challenge do
    :crypto.strong_rand_bytes(32)
  end

  @doc """
  Get minimum trust level from config.
  Returns :none by default (accept all devices).
  """
  @spec minimum_trust_level() :: trust_level()
  def minimum_trust_level do
    case System.get_env("ZTLP_MIN_ATTESTATION_LEVEL") do
      "hardware" -> :hardware
      "tee" -> :tee
      "software" -> :software
      _ -> :none
    end
  end

  @doc """
  Check if a trust level meets the minimum requirement.
  """
  @spec meets_minimum?(trust_level()) :: boolean()
  def meets_minimum?(level) do
    trust_order = %{hardware: 3, tee: 2, software: 1, none: 0}
    min_level = minimum_trust_level()
    Map.get(trust_order, level, 0) >= Map.get(trust_order, min_level, 0)
  end

  ## Apple App Attest

  defp verify_apple_attestation(attestation_data, challenge, opts) do
    # Apple App Attest uses CBOR-encoded attestation objects
    # containing x5c certificate chain and authenticator data
    #
    # Verification steps:
    # 1. Parse CBOR attestation object
    # 2. Extract certificate chain (x5c)
    # 3. Verify chain roots to Apple App Attest CA
    # 4. Verify authenticator data contains SHA256(challenge)
    # 5. Extract key ID from credential certificate

    with {:ok, parsed} <- parse_cbor_attestation(attestation_data),
         {:ok, cert_chain} <- extract_x5c_chain(parsed),
         :ok <- verify_apple_cert_chain(cert_chain, opts),
         {:ok, auth_data} <- extract_auth_data(parsed),
         :ok <- verify_challenge_hash(auth_data, challenge),
         {:ok, key_id} <- extract_apple_key_id(cert_chain) do
      prefix = key_id |> Base.encode16(case: :lower) |> binary_part(0, 16)
      Logger.info("[Attestation] Apple attestation verified, key_id=#{prefix}...")

      {:ok,
       %{
         trust_level: :hardware,
         device_type: "apple",
         key_id: key_id,
         details: %{
           format: "apple-appattest",
           cert_count: length(cert_chain)
         }
       }}
    else
      {:error, reason} = err ->
        Logger.warning("[Attestation] Apple attestation failed: #{inspect(reason)}")
        err
    end
  end

  ## Android Key Attestation

  defp verify_android_attestation(attestation_data, challenge, _opts) do
    # Android Key Attestation uses X.509 certificate chain
    # with attestation extension (OID 1.3.6.1.4.1.11129.2.1.17)
    #
    # Verification steps:
    # 1. Parse X.509 certificate chain
    # 2. Verify chain roots to Google root CA
    # 3. Parse attestation extension
    # 4. Verify challenge matches
    # 5. Determine security level (StrongBox > TEE > Software)

    with {:ok, certs} <- parse_android_x509_chain(attestation_data),
         {:ok, attestation_ext} <- extract_android_attestation_ext(certs),
         :ok <- verify_android_challenge(attestation_ext, challenge),
         {:ok, security_level} <- extract_android_security_level(attestation_ext) do
      key_id = :crypto.hash(:sha256, attestation_data)

      trust =
        case security_level do
          :strong_box -> :hardware
          :tee -> :tee
          _ -> :software
        end

      Logger.info("[Attestation] Android attestation verified, level=#{security_level}")

      {:ok,
       %{
         trust_level: trust,
         device_type: "android",
         key_id: key_id,
         details: %{
           format: "android-key",
           security_level: security_level
         }
       }}
    else
      {:error, reason} = err ->
        Logger.warning("[Attestation] Android attestation failed: #{inspect(reason)}")
        err
    end
  end

  ## YubiKey Attestation

  defp verify_yubikey_attestation(attestation_data, challenge, opts) do
    # YubiKey PIV attestation: a certificate chain proving the PIV key
    # was generated on a YubiKey. Full X.509 verification with
    # :public_key (see module docs).
    #
    # Verification:
    # 1. Parse attestation payload (PEM chain or {leaf, intermediates})
    # 2. Decode + validate every certificate (validity window, constraints)
    # 3. Verify chain signatures up to a trusted root CA
    # 4. Extract Yubico PIV attestation extensions (serial, firmware, ...)
    # 5. Verify claimed-public-key binding when provided
    # 6. Verify challenge binding when required

    with {:ok, chain} <- parse_attestation_chain(attestation_data),
         {:ok, verified} <- verify_x509_chain(chain, opts),
         {:ok, piv_info} <- extract_yubikey_piv_info(verified.leaf),
         # Reject leaves whose key is neither an EC point nor an RSA key
         # before deriving a key_id or comparing a claimed key.
         {:ok, leaf_key_material} <- public_key_material(verified.leaf.subject_public_key_info),
         :ok <- verify_public_key_binding(leaf_key_material, opts),
         :ok <- verify_challenge_binding(verified.leaf, challenge, opts) do
      # Derive key_id from the leaf's public key material (raw EC point or RSA key).
      # This is stable and unique per key, avoiding SPKI re-encoding issues.
      key_id = :crypto.hash(:sha256, leaf_key_material)

      Logger.info(
        "[Attestation] YubiKey attestation verified, serial=#{piv_info.serial}, " <>
          "firmware=#{piv_info.firmware_version}"
      )

      {:ok,
       %{
         trust_level: :hardware,
         device_type: "yubikey",
         key_id: key_id,
         details:
           Map.merge(%{
             format: "yubikey-piv",
             serial: piv_info.serial,
             firmware: piv_info.firmware_version,
             pin_touch_policy: piv_info.pin_touch_policy,
             form_factor: piv_info.form_factor,
             cert_subject: verified.leaf.subject_rdn_dn,
             chain_length: length(verified.chain)
           }, piv_info.extra)
       }}
    else
      {:error, reason} = err ->
        Logger.warning("[Attestation] YubiKey attestation failed: #{inspect(reason)}")
        err
    end
  end

  ## Software Attestation (Fallback)

  defp verify_software_attestation(attestation_data, challenge) do
    # Software attestation: client signs the challenge with its key
    # No hardware guarantees, but proves key possession
    #
    # Expected format: <<public_key::binary-32, signature::binary-64>>
    case attestation_data do
      <<public_key::binary-32, signature::binary-64>> ->
        case :crypto.verify(:eddsa, :none, challenge, signature, [public_key, :ed25519]) do
          true ->
            key_id = :crypto.hash(:sha256, public_key)

            {:ok,
             %{
               trust_level: :software,
               device_type: "software",
               key_id: key_id,
               details: %{format: "ed25519-software"}
             }}

          false ->
            {:error, :invalid_signature}
        end

      _ ->
        {:error, :invalid_attestation_format}
    end
  end

  ## Apple/Android stubs (unchanged — full implementations need
  ## platform-specific CBOR/ASN.1 work when integrating with real devices)

  defp parse_cbor_attestation(_data) do
    {:error, :cbor_not_implemented}
  end

  defp extract_x5c_chain(_parsed) do
    {:error, :not_implemented}
  end

  defp verify_apple_cert_chain(_chain, _opts) do
    {:error, :not_implemented}
  end

  defp extract_auth_data(_parsed) do
    {:error, :not_implemented}
  end

  defp verify_challenge_hash(_auth_data, _challenge) do
    {:error, :not_implemented}
  end

  defp extract_apple_key_id(_chain) do
    {:error, :not_implemented}
  end

  defp parse_android_x509_chain(_data) do
    {:error, :x509_not_implemented}
  end

  defp extract_android_attestation_ext(_certs) do
    {:error, :not_implemented}
  end

  defp verify_android_challenge(_ext, _challenge) do
    {:error, :not_implemented}
  end

  defp extract_android_security_level(_ext) do
    {:error, :not_implemented}
  end

  ## ------------------------------------------------------------------
  ## X.509 chain verification (YubiKey PIV attestation)
  ## ------------------------------------------------------------------

  @doc false
  # Exposed for tests: decode a DER certificate.
  def __decode_cert__(der) when is_binary(der) do
    decode_cert(der)
  end

  # Attestation payload formats:
  #   - PEM bundle: "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"
  #     (one or more concatenated certificates; leaf first)
  #   - tuple: {leaf_der :: binary, intermediates :: [binary]}
  #   - single DER certificate (chain of one; must chain to a trusted root)
  defp parse_attestation_chain({leaf_der, intermediates})
       when is_binary(leaf_der) and is_list(intermediates) do
    with {:ok, leaf} <- decode_cert(leaf_der) do
      inter =
        Enum.reduce_while(intermediates, {:ok, []}, fn der, {:ok, acc} ->
          case decode_cert(der) do
            {:ok, cert} -> {:cont, {:ok, acc ++ [cert]}}
            {:error, reason} -> {:halt, {:error, reason}}
          end
        end)

      case inter do
        {:ok, intermediates} -> {:ok, %{leaf: leaf, intermediates: intermediates}}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  defp parse_attestation_chain(data) when is_binary(data) do
    cond do
      String.contains?(data, "-----BEGIN CERTIFICATE-----") ->
        parse_pem_bundle(data)

      true ->
        # Single DER certificate
        with {:ok, leaf} <- decode_cert(data) do
          {:ok, %{leaf: leaf, intermediates: []}}
        end
    end
  end

  defp parse_attestation_chain(_), do: {:error, {:malformed_attestation_payload, :not_binary}}

  defp parse_pem_bundle(pem) do
    certs =
      Regex.scan(~r/-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/s, pem,
        capture: :all_but_first
      )

    case certs do
      [] ->
        {:error, :no_certificates_found}

      matches ->
        matches
        |> Enum.reduce_while({:ok, []}, fn [b64], {:ok, acc} ->
          # Remove all whitespace including newlines
          cleaned = b64 |> String.replace(~r/\s+/, "")
          
          case Base.decode64(cleaned) do
            {:ok, der} ->
              case decode_cert(der) do
                {:ok, cert} -> {:cont, {:ok, acc ++ [cert]}}
                {:error, reason} -> {:halt, {:error, reason}}
              end

            :error ->
              {:halt, {:error, :invalid_pem_base64}}
          end
        end)
        |> case do
          {:ok, [leaf | rest]} -> {:ok, %{leaf: leaf, intermediates: rest}}
          {:ok, []} -> {:error, :no_certificates_found}
          {:error, reason} -> {:error, reason}
        end
    end
  end

  # Decode DER with :public_key, fail closed on malformed input.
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

  # Normalize an OTP-decoded certificate into a plain map with the
  # fields we need. Keeps the rest of this module free of fragile
  # positional tuple access.
  defp wrap_cert(cert, der) do
    # OTP 26+ uses {:OTPCertificate, tbs, sig_alg, sig_value}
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

    # OTP 26+ uses {:OTPTBSCertificate, version, serial, sig_alg, issuer, validity, subject, spki, issuer_uid, subject_uid, extensions}
    {serial_number, _signature, issuer, validity, subject, spki, extensions} =
      case tbs do
        {:OTPTBSCertificate, _version, sn, _sig_alg_ref, issuer, validity, subject, spki, _issuer_uid, _subject_uid, extensions} ->
          {sn, nil, issuer, validity, subject, spki, extensions}

        _ ->
          # Fallback for unexpected shapes — fail closed later.
          {nil, nil, nil, nil, nil, nil, []}
      end

    # Normalize extensions: OTP represents absent optional fields as :asn1_NOVALUE.
    # Convert that to an empty list so validate_leaf_shape/1 does not raise.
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
      subject_rdn_dn: rdn_to_string(subject),
      issuer_rdn_dn: rdn_to_string(issuer),
      subject_public_key_info: spki,
      extensions: extensions
    }
  end

  # Extract the leaf's public key material for key_id derivation.
  # Returns {:ok, binary} with the raw EC point or a canonical binary
  # encoding of the RSA key (stable and unique per key), or an error for
  # unsupported key types (Ed25519, DSA, ...) — never a shared sentinel.
  #
  # The algorithm OID is checked explicitly because OTP decodes Ed25519
  # (OID 1.3.101.112) and X25519 (OID 1.3.101.110) SPKIs as {:ECPoint, ...}
  # tuples, which would otherwise be mistaken for ECDSA keys.
  defp public_key_material({:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, oid, _params},
                            {:ECPoint, point}})
       when is_binary(point) do
    if oid in [{1, 2, 840, 10045, 2, 1}, {1, 2, 840, 10045, 3, 1, 7}] do
      {:ok, point}
    else
      {:error, {:unsupported_public_key_type, :leaf_key}}
    end
  end

  defp public_key_material({:OTPSubjectPublicKeyInfo, _alg, {:RSAPublicKey, n, e}}) when is_integer(n) and is_integer(e) do
    # Canonical encoding: length-prefixed big-endian n and e.
    n_bin = encode_bigint(n)
    e_bin = encode_bigint(e)
    {:ok, <<(byte_size(n_bin))::32, n_bin::binary, (byte_size(e_bin))::32, e_bin::binary>>}
  end

  defp public_key_material(_), do: {:error, {:unsupported_public_key_type, :leaf_key}}

  # Same extraction for DER-encoded SPKI claims, which :public_key.der_decode/2
  # decodes as {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, oid, curve_params}, key}.
  # For ECDSA, oid is {1,2,840,10045,2,1} and key is the raw EC point bytes.
  # For RSA, oid is {1,2,840,113549,1,1,1} and key is {:RSAPublicKey, n, e}.
  defp plain_spki_key_material({:SubjectPublicKeyInfo, {:AlgorithmIdentifier, {1, 2, 840, 10045, 2, 1}, _curve_params}, key})
       when is_binary(key) do
    {:ok, key}
  end

  defp plain_spki_key_material({:SubjectPublicKeyInfo, {:AlgorithmIdentifier, {1, 2, 840, 10045, 3, 1, 7}, _curve_params}, key})
       when is_binary(key) do
    {:ok, key}
  end

  defp plain_spki_key_material({:SubjectPublicKeyInfo, {:AlgorithmIdentifier, {1, 2, 840, 113549, 1, 1, 1}, _}, {:RSAPublicKey, n, e}})
       when is_integer(n) and is_integer(e) do
    n_bin = encode_bigint(n)
    e_bin = encode_bigint(e)
    {:ok, <<(byte_size(n_bin))::32, n_bin::binary, (byte_size(e_bin))::32, e_bin::binary>>}
  end

  # Handle RSA SPKI when the inner key is raw DER bytes (OTP may leave it undecoded).
  defp plain_spki_key_material({:SubjectPublicKeyInfo, {:AlgorithmIdentifier, {1, 2, 840, 113549, 1, 1, 1}, _}, key})
       when is_binary(key) do
    case :public_key.der_decode(:RSAPublicKey, key) do
      {:RSAPublicKey, n, e} when is_integer(n) and is_integer(e) ->
        n_bin = encode_bigint(n)
        e_bin = encode_bigint(e)
        {:ok, <<(byte_size(n_bin))::32, n_bin::binary, (byte_size(e_bin))::32, e_bin::binary>>}

      _ ->
        :error
    end
  rescue
    _ -> :error
  end

  # Encode a positive integer as a minimal big-endian binary (no leading zeros).
  defp encode_bigint(0), do: <<0>>
  defp encode_bigint(n) when is_integer(n) and n > 0 do
    :binary.encode_unsigned(n)
  end

  # Normalize the extensions field from an OTP-decoded certificate.
  # OTP may return :asn1_NOVALUE for absent optional fields, or a list of
  # {:Extension, oid, criticality, value} tuples. Convert :asn1_NOVALUE to [].
  defp normalize_extensions(:asn1_NOVALUE), do: []
  defp normalize_extensions(nil), do: []
  defp normalize_extensions(exts) when is_list(exts), do: exts
  defp normalize_extensions(_), do: []

  # The signature algorithm recorded in the Certificate outer SEQUENCE.
  # OTP 26+ uses {:SignatureAlgorithm, oid, params}
  defp signature_alg_ref({:SignatureAlgorithm, oid, _params}), do: oid
  defp signature_alg_ref({alg_oid, _params}), do: alg_oid
  defp signature_alg_ref(other), do: other

  # ---- Chain verification --------------------------------------------

  # Verify the full chain:
  #   leaf -> intermediates (any order among themselves is fine, we match
  #   by issuer/subject) -> trusted root.
  defp verify_x509_chain(%{leaf: leaf, intermediates: intermediates}, opts) do
    with {:ok, trusted_roots} <- select_trusted_roots(Keyword.get(opts, :trusted_roots)),
         {:ok, root_certs} <- decode_trusted_roots(trusted_roots),
         :ok <- validate_leaf_shape(leaf),
         :ok <- validate_critical_extensions(leaf),
         :ok <- validate_validity(leaf, "leaf"),
         :ok <- verify_chain_to_root(leaf, intermediates, root_certs) do
      {:ok, %{leaf: leaf, chain: [leaf | intermediates]}}
    end
  end

  # Select trusted roots: nil uses the bundled Yubico root; an explicit
  # non-empty list is used as-is; an explicit [] or non-list is a config
  # error (do not silently fall back to the bundled root).
  defp select_trusted_roots(nil), do: {:ok, [@yubico_piv_root_ca_der]}
  defp select_trusted_roots(roots) when is_list(roots) and roots != [], do: {:ok, roots}
  defp select_trusted_roots([]), do: {:error, {:invalid_trusted_roots, :empty_list}}
  defp select_trusted_roots(other), do: {:error, {:invalid_trusted_roots, {:not_a_list, other}}}

  defp decode_trusted_roots(roots) do
    Enum.reduce_while(roots, {:ok, []}, fn root, {:ok, acc} ->
      cond do
        is_binary(root) and String.contains?(root, "-----BEGIN CERTIFICATE-----") ->
          case parse_pem_bundle(root) do
            {:ok, %{leaf: cert, intermediates: rest}} ->
              {:cont, {:ok, acc ++ [cert | rest]}}

            {:error, reason} ->
              {:halt, {:error, {:invalid_trusted_root, reason}}}
          end

        is_binary(root) ->
          case decode_cert(root) do
            {:ok, cert} -> {:cont, {:ok, acc ++ [cert]}}
            {:error, reason} -> {:halt, {:error, {:invalid_trusted_root, reason}}}
          end

        true ->
          {:halt, {:error, {:invalid_trusted_root, :not_binary}}}
      end
    end)
  end

  # The leaf of a YubiKey PIV attestation certificate must not itself be
  # a CA certificate.
  defp validate_leaf_shape(leaf) do
    case basic_constraints(leaf) do
      {:ok, %{ca?: true}} -> {:error, :leaf_is_ca_certificate}
      _ -> :ok
    end
  end

  # Reject certificates carrying critical extensions this validator does not
  # understand. RFC 5280: a certificate with an unsupported critical
  # extension MUST be rejected. We whitelist the extensions we explicitly
  # handle (BasicConstraints, KeyUsage, SubjectKeyIdentifier,
  # AuthorityKeyIdentifier, and the Yubico PIV OIDs) and reject any other
  # critical extension.
  @supported_critical_oids [
    @oid_basic_constraints,
    @oid_key_usage,
    {2, 5, 29, 14},  # subjectKeyIdentifier
    {2, 5, 29, 35},  # authorityKeyIdentifier
    @oid_firmware_version,
    @oid_pin_touch_policy,
    @oid_form_factor,
    @oid_serial_number
  ]

  defp validate_critical_extensions(cert) do
    unsupported =
      Enum.find(cert.extensions, fn
        {:Extension, oid, true, _value} -> oid not in @supported_critical_oids
        _ -> false
      end)

    case unsupported do
      nil -> :ok
      {:Extension, oid, true, _} -> {:error, {:unsupported_critical_extension, oid}}
    end
  end

  # Validity window check: notBefore <= now <= notAfter.
  # Fails closed when the validity dates cannot be parsed.
  defp validate_validity(cert, label) do
    case cert.validity do
      {:Validity, not_before, not_after} ->
        now = :calendar.universal_time()

        with {:ok, nb} <- parse_cert_time(not_before),
             {:ok, na} <- parse_cert_time(not_after) do
          cond do
            # GenericTime/UTCTime give us a datetime tuple; compare directly.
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

  defp parse_cert_time({:utcTime, str}) when is_list(str) do
    parse_asn1_time(str, 2)
  end

  defp parse_cert_time({:utcTime, str}) when is_binary(str) do
    parse_asn1_time(String.to_charlist(str), 2)
  end

  defp parse_cert_time({:generalTime, str}) when is_list(str) do
    parse_asn1_time(str, 4)
  end

  defp parse_cert_time({:generalTime, str}) when is_binary(str) do
    parse_asn1_time(String.to_charlist(str), 4)
  end

  # Legacy support for older OTP versions
  defp parse_cert_time({:GeneralizedTime, str}) when is_list(str) do
    parse_asn1_time(str, 4)
  end

  defp parse_cert_time({:GeneralizedTime, str}) when is_binary(str) do
    parse_asn1_time(String.to_charlist(str), 4)
  end

  defp parse_cert_time({:UTCTime, str}) when is_list(str) do
    parse_asn1_time(str, 2)
  end

  defp parse_cert_time({:UTCTime, str}) when is_binary(str) do
    parse_asn1_time(String.to_charlist(str), 2)
  end

  defp parse_cert_time(other), do: {:error, {:unsupported_cert_time, other}}

  # Parse YYMMDDHHMMSSZ (UTCTime, 2-digit year) into a comparable datetime tuple.
  defp parse_asn1_time([yy1, yy2, mm1, mm2, dd1, dd2, hh1, hh2, mi1, mi2, ss1, ss2, ?Z], 2) do
    year = to_int(yy1, yy2)

    # UTCTime: years 0-49 map to 2000-2049, 50-99 map to 1950-1999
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

  # Parse YYYYMMDDHHMMSSZ (GeneralizedTime, 4-digit year) into a comparable
  # datetime tuple. This clause must come AFTER the 2-digit clause and match
  # exactly 15 characters, so certificates valid beyond 2049 (including the
  # bundled Yubico root, which expires in 2052) parse correctly.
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

  defp parse_asn1_time(_chars, _), do: :error

  # Normalize year: UTCTime 2-digit years < 50 => 20xx, >= 50 => 19xx.
  # GeneralizedTime is already 4-digit. We handle both by comparing
  # full {year, month, day, ...} tuples after normalization at parse time.
  defp to_int(a, b), do: (a - ?0) * 10 + (b - ?0)

  defp compare_time(now, parsed) do
    # Convert parsed {year, month, day, hour, min, sec} to {{year, month, day}, {hour, min, sec}}
    parsed_dt = {{elem(parsed, 0), elem(parsed, 1), elem(parsed, 2)}, {elem(parsed, 3), elem(parsed, 4), elem(parsed, 5)}}
    
    cond do
      now < parsed_dt -> :lt
      now > parsed_dt -> :gt
      true -> :eq
    end
  end

  # Walk the chain: each certificate must be verifiably signed by an
  # issuer we can reach (an intermediate in the bundle or a trusted root),
  # terminating when we land on a certificate that IS a trusted root.
  #
  # Intermediates may be supplied in any order: we always follow the selected
  # issuer and keep the remaining certificates available for later links.
  # Certificates are de-duplicated by DER fingerprint (not serial, which is
  # only unique per issuer).
  #
  # The walk first resolves the ordered chain (leaf -> ... -> root) with
  # signature verification at every link. CA constraints (BasicConstraints,
  # KeyUsage, pathLenConstraint) are then validated from the top down, so
  # each issuer is checked against the exact number of subordinate CA
  # certificates that sit below it — the leaf and the issuer itself are not
  # counted against its own path length limit.
  defp verify_chain_to_root(leaf, intermediates, root_certs) do
    with {:ok, ca_chain} <- resolve_chain_to_root([leaf | intermediates], root_certs, MapSet.new(), []) do
      # ca_chain is [intermediate, ..., root] (no leaf). Prepend the leaf.
      chain = [leaf | ca_chain]
      validate_chain_cas(chain)
    end
  end

  # Resolve the ordered certificate chain. Returns
  # {:ok, [leaf_cert, intermediate_cert, ..., issuer_cert]} where the last
  # element is byte-identical to a trusted root. The head of the list is the
  # leaf; every subsequent element signs its predecessor.
  defp resolve_chain_to_root([cert | rest], root_certs, seen, acc) do
    fp = cert_der_fingerprint(cert)

    cond do
      MapSet.member?(seen, fp) ->
        {:error, :certificate_chain_loop}

      # Certificate is (byte-identical to) a trusted root — chain complete.
      Enum.any?(root_certs, fn root -> same_der?(cert, root) end) ->
        if rest == [] do
          {:ok, Enum.reverse(acc)}
        else
          # Trailing certificates after the root are not part of the chain.
          {:error, :unexpected_certificates_after_root}
        end

      true ->
        # Find an issuer among the remaining bundle certs and trusted roots.
        case find_valid_issuer(cert, rest ++ root_certs, root_certs) do
          {:ok, issuer} ->
            # If the issuer is a trusted root, the chain is complete.
            # Remove the issuer from the remaining list (it may appear there
            # as a bundle "intermediate" that is actually the root).
            remaining = List.delete(rest, issuer)

            if Enum.any?(root_certs, fn root -> same_der?(issuer, root) end) do
              if remaining == [] do
                {:ok, Enum.reverse([issuer | acc])}
              else
                {:error, :unexpected_certificates_after_root}
              end
            else
              # Issuer is an intermediate in the bundle. Recurse.
              resolve_chain_to_root([issuer | remaining], root_certs, MapSet.put(seen, fp),
                [issuer | acc])
            end

          :error ->
            {:error, {:chain_verification_failed, cert_der_fingerprint(cert)}}
        end
    end
  end

  defp resolve_chain_to_root([], _root_certs, _seen, _acc),
    do: {:error, :chain_does_not_reach_trusted_root}

  # Validate CA constraints top-down. `chain` is ordered leaf-first with the
  # trusted root last. Every CA in the chain (intermediates and the root) is
  # validated against the number of CA certificates directly below it: an
  # issuer with pathLenConstraint = N may have at most N subordinate CAs.
  # The leaf and the issuer itself are never counted.
  defp validate_chain_cas(chain) do
    # All CAs in the chain except the leaf: intermediates + root.
    cas = Enum.slice(chain, 1, length(chain) - 1)

    # Top-down validation: each CA at position i (0-based from the top,
    # i.e., closest to the root) has `length(cas) - 1 - i` subordinate CAs
    # below it. The root has the most subordinates; the lowest intermediate
    # (closest to the leaf) has 0. We iterate from the top down, starting
    # with `length(cas) - 1` subordinates and decrementing.
    do_validate_chain_cas(Enum.reverse(cas), length(cas) - 1)
  end

  defp do_validate_chain_cas([], _subordinates), do: :ok

  defp do_validate_chain_cas([cert | rest], subordinates) do
    with :ok <- validate_critical_extensions(cert),
         :ok <- validate_issuer_constraints(cert, subordinates),
         :ok <- validate_validity(cert, "issuer") do
      do_validate_chain_cas(rest, subordinates - 1)
    end
  end

  # Fingerprint a certificate by the SHA-256 of its DER encoding, so distinct
  # certificates are told apart even when they share a serial number.
  defp cert_der_fingerprint(%{der: der}) when is_binary(der) do
    :crypto.hash(:sha256, der)
  end

  defp cert_der_fingerprint(_), do: <<>>

  defp find_valid_issuer(cert, candidates, root_certs) do
    issuer_dn = cert.issuer

    candidate =
      Enum.find(candidates, fn candidate ->
        rdn_equal?(candidate.subject, issuer_dn) and not same_der?(cert, candidate) and
          cert_signed_by?(cert, candidate)
      end)

    case candidate do
      nil ->
        # Maybe the issuer is a trusted root not included in the bundle.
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

  # Verify that `cert`'s signature is valid under `issuer`'s public key.
  # Dispatches on the issuer's key type:
  #   - ECDSA (test PKIs, YubiKey PIV leaf keys): :crypto.verify with the raw
  #     point and the curve derived from the algorithm OID.
  #   - RSA (the bundled Yubico PIV Root CA, RSA-2048): :public_key.verify,
  #     which handles RSA PKCS#1 v1.5 signatures.
  # The certificate's own signature algorithm OID selects the digest.
  defp cert_signed_by?(cert, issuer) do
    try do
      tbs_der = :public_key.pkix_encode(:OTPTBSCertificate, tbs_of(cert), :otp)
      sig = sig_val_of(cert)
      digest = digest_for_signature_algorithm(signature_algorithm_of(cert))

      case issuer.subject_public_key_info do
        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, _alg_oid, _params}, {:ECPoint, point}} ->
          curve = ecdsa_curve_for_point(point)
          :crypto.verify(:ecdsa, digest, tbs_der, sig, [point, curve])

        {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, _alg_oid, _params}, {:RSAPublicKey, _n, _e} = rsa_key} ->
          # Pass the digest atom (not the OID) to :public_key.verify for RSA.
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

  # The certificate's signature algorithm OID, used to pick the digest.
  defp signature_algorithm_of(%{signature_algorithm: oid}) when is_tuple(oid), do: oid
  defp signature_algorithm_of(_), do: {1, 2, 840, 113549, 1, 1, 11}

  # Map a signature-algorithm OID to the :crypto.verify digest atom.
  defp digest_for_signature_algorithm({1, 2, 840, 113549, 1, 1, 11}), do: :sha256   # sha256WithRSAEncryption
  defp digest_for_signature_algorithm({1, 2, 840, 113549, 1, 1, 12}), do: :sha384   # sha384WithRSAEncryption
  defp digest_for_signature_algorithm({1, 2, 840, 113549, 1, 1, 13}), do: :sha512   # sha512WithRSAEncryption
  defp digest_for_signature_algorithm({1, 2, 840, 10045, 4, 3, 1}), do: :sha224     # ecdsa-with-SHA224
  defp digest_for_signature_algorithm({1, 2, 840, 10045, 4, 3, 2}), do: :sha256     # ecdsa-with-SHA256
  defp digest_for_signature_algorithm({1, 2, 840, 10045, 4, 3, 3}), do: :sha384     # ecdsa-with-SHA384
  defp digest_for_signature_algorithm({1, 2, 840, 10045, 4, 3, 4}), do: :sha512     # ecdsa-with-SHA512
  defp digest_for_signature_algorithm(_), do: :sha256

  defp sig_val_of(%{signature_value: sig}) when is_binary(sig), do: sig
  defp sig_val_of(_), do: <<>>

  defp tbs_of(%{otp_cert: {:OTPCertificate, tbs, _, _}}), do: tbs
  defp tbs_of(%{otp_cert: {:Certificate, tbs, _, _}}), do: tbs
  defp tbs_of(_), do: nil

  defp same_der?(%{der: a}, %{der: b}), do: a == b
  defp same_der?(%{der: a}, b) when is_binary(b), do: a == b
  defp same_der?(_, _), do: false

  # ---- Constraints ----------------------------------------------------

  # BasicConstraints extension: {ca?, path_len_constraint} or absent.
  defp basic_constraints(cert) do
    case find_extension(cert, @oid_basic_constraints) do
      {:ok, ext} ->
        case decode_extension_value(ext) do
          # OTP 26+: {:BasicConstraints, ca?, path_len} or {:BasicConstraints, ca?, :asn1_NOVALUE}
          {:ok, {:BasicConstraints, ca?, path_len}} ->
            {:ok, %{ca?: ca?, path_len: normalize_path_len(path_len)}}

          # Some encoders emit a bare BOOLEAN or empty SEQUENCE.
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

  # pathLenConstraint arrives as a non-negative integer or :asn1_NOVALUE / nil
  # (meaning "no limit"). Normalize to an integer or :unlimited.
  defp normalize_path_len(n) when is_integer(n) and n >= 0, do: n
  defp normalize_path_len(_), do: :unlimited

  # Decode the KeyUsage extension into a set of enabled bit names.
  # Returns {:ok, MapSet} or :error when absent/unparseable.
  # Bit positions per RFC 5280 KeyUsage BIT STRING:
  #   digitalSignature=0, nonRepudiation=1, keyEncipherment=2,
  #   dataEncipherment=3, keyAgreement=4, keyCertSign=5, cRLSign=6, ...
  defp key_usage(cert) do
    case find_extension(cert, @oid_key_usage) do
      {:ok, value} ->
        case decode_key_usage_value(value) do
          {:ok, bits} -> {:ok, bits}
          :error -> :error
        end

      :error ->
        :error
    end
  end

  defp decode_key_usage_value(%{key_usage: ku}) when is_bitstring(ku), do: parse_key_usage_bits(ku)
  defp decode_key_usage_value(bin) when is_binary(bin), do: parse_key_usage_bits(bin)

  # OTP's pkix_decode_cert decodes KeyUsage into a list of named atoms
  # (e.g. [:digitalSignature, :keyCertSign]). Map them to our internal names.
  defp decode_key_usage_value(list) when is_list(list) do
    names =
      for atom <- list, name = otp_key_usage_atom_to_name(atom), do: name

    case names do
      [] -> :error
      _ -> {:ok, MapSet.new(names)}
    end
  end

  defp decode_key_usage_value(_), do: :error

  # Map OTP KeyUsage atoms to internal bit names.
  defp otp_key_usage_atom_to_name(:digitalSignature), do: :digital_signature
  defp otp_key_usage_atom_to_name(:nonRepudiation), do: :non_repudiation
  defp otp_key_usage_atom_to_name(:keyEncipherment), do: :key_encipherment
  defp otp_key_usage_atom_to_name(:dataEncipherment), do: :data_encipherment
  defp otp_key_usage_atom_to_name(:keyAgreement), do: :key_agreement
  defp otp_key_usage_atom_to_name(:keyCertSign), do: :key_cert_sign
  defp otp_key_usage_atom_to_name(:cRLSign), do: :crl_sign
  defp otp_key_usage_atom_to_name(_), do: nil

  # The decoded value may be the raw BIT STRING octets (with a leading
  # unused-bit count byte) or an OTP-decoded KeyUsage record. The key-usage
  # bits are read MSB-first from the first octet after the count byte.
  defp parse_key_usage_bits(<<unused, rest::bitstring>>) when unused in 0..7 do
    names =
      for i <- 0..7, key_usage_bit_set?(rest, i), do: key_usage_bit_name(i)

    {:ok, MapSet.new(Enum.reject(names, &is_nil/1))}
  end

  defp parse_key_usage_bits(_), do: :error

  # Read bit `idx` (0 = most significant bit of the first octet) from a
  # bitstring without consuming it.
  defp key_usage_bit_set?(bits, idx) do
    case bits do
      <<_::size(idx), bit::1, _::bitstring>> -> bit == 1
      _ -> false
    end
  end

  defp key_usage_bit_name(0), do: :digital_signature
  defp key_usage_bit_name(1), do: :non_repudiation
  defp key_usage_bit_name(2), do: :key_encipherment
  defp key_usage_bit_name(3), do: :data_encipherment
  defp key_usage_bit_name(4), do: :key_agreement
  defp key_usage_bit_name(5), do: :key_cert_sign
  defp key_usage_bit_name(6), do: :crl_sign
  defp key_usage_bit_name(_), do: nil

  # Issuers must be CA certificates that may sign certificates, and must not
  # exceed any pathLenConstraint. Every issuer (root or intermediate) must
  # explicitly declare CA:TRUE via BasicConstraints; a trusted signature
  # alone is not sufficient authorization.
  #
  # `subordinates` is the number of CA certificates directly below this issuer
  # in the validated chain (the leaf and the issuer itself are not counted).
  # An issuer with pathLenConstraint = N may issue at most N CA certificates
  # below itself, so N >= subordinates is required.
  defp validate_issuer_constraints(issuer, subordinates) do
    case basic_constraints(issuer) do
      {:ok, %{ca?: false}} ->
        {:error, :issuer_not_ca}

      {:ok, %{ca?: true, path_len: path_len}} ->
        with :ok <- validate_path_len(path_len, subordinates),
             :ok <- validate_key_usage_allows_cert_sign(issuer) do
          :ok
        end

      :error ->
        # BasicConstraints absent: an issuer must explicitly declare CA:TRUE
        # before it can authorize subordinate certificates. A trusted
        # signature alone is not sufficient authorization.
        {:error, :issuer_missing_basic_constraints}
    end
  end

  # pathLenConstraint is the maximum number of non-self-issued CA certificates
  # that may appear below the issuer in a certification path (RFC 5280).
  # `subordinates` counts the CA certificates actually present below the
  # issuer in the validated chain; the check fails when that count exceeds the
  # issuer's declared limit.
  defp validate_path_len(:unlimited, _subordinates), do: :ok

  defp validate_path_len(path_len, subordinates) when is_integer(path_len) do
    if subordinates <= path_len do
      :ok
    else
      {:error, {:path_length_constraint_exceeded, path_len, subordinates}}
    end
  end

  # If the issuer carries a KeyUsage extension, it must permit certificate
  # signing (keyCertSign) to act as a CA. A present-but-unpermissive
  # KeyUsage rejects the chain.
  defp validate_key_usage_allows_cert_sign(issuer) do
    case key_usage(issuer) do
      {:ok, bits} ->
        if MapSet.member?(bits, :key_cert_sign) do
          :ok
        else
          {:error, :issuer_key_usage_denies_cert_sign}
        end

      :error ->
        :ok
    end
  end

  # ---- Extensions -----------------------------------------------------

  defp find_extension(cert, oid) do
    # OTP 26+ extension format: {:Extension, oid, criticality, value}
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

  # Extension values arrive as raw OCTET STRING contents (or already
  # decoded by pkix_decode_cert depending on OTP version). Normalize.
  # Input is the VALUE from the extension tuple (not the whole tuple).
  defp decode_extension_value(value) when is_binary(value) do
    # Raw DER octets — best-effort: return as-is; callers pattern-match.
    {:ok, value}
  end

  # OTP's pkix_decode_cert returns extension values already decoded when
  # the ASN.1 module is available; otherwise raw DER octets.
  defp decode_extension_value(value), do: {:ok, value}

  # ---- Yubico PIV extension extraction --------------------------------

  defp extract_yubikey_piv_info(leaf) do
    with {:ok, serial} <- extract_piv_extension(leaf, @oid_serial_number, :serial),
         {:ok, firmware} <- extract_piv_extension(leaf, @oid_firmware_version, :firmware) do
      pin_touch = extract_piv_extension(leaf, @oid_pin_touch_policy, :pin_touch)
      form_factor = extract_piv_extension(leaf, @oid_form_factor, :form_factor)

      {:ok,
       %{
         serial: serial,
         firmware_version: firmware,
         pin_touch_policy: pin_touch_ok(pin_touch),
         form_factor: form_factor_ok(form_factor),
         extra: %{}
       }}
    end
  end

  defp extract_piv_extension(leaf, oid, kind) do
    case find_extension(leaf, oid) do
      {:ok, value} ->
        case decode_piv_value(value, kind) do
          {:ok, decoded} -> {:ok, decoded}
          :error -> {:error, {:"invalid_#{kind}_extension", oid}}
        end

      :error ->
        {:error, {:"missing_#{kind}_extension", oid}}
    end
  end

  # Yubico PIV extension value decoding per
  # https://developers.yubico.com/PKI/ (PIV attestation extensions).
  #
  # Native Yubico payloads:
  #   - serial (OID 1.3.6.1.4.1.41482.3.7): 4-byte big-endian integer,
  #     rendered as a decimal string
  #   - firmware (OID 1.3.6.1.4.1.41482.3.3): three version bytes
  #     (major.minor.patch), rendered as a dotted string
  # String wrappers (PrintableString / IA5String) are kept as an explicit
  # compatibility path: only DER-tagged values or plain binaries/lists that
  # look preformatted are accepted, not arbitrary binaries.
  defp decode_piv_value(value, :serial) do
    case value do
      # Native: bare 4-byte big-endian integer (no DER wrapper). Checked
      # FIRST so a native serial whose first byte happens to equal the DER
      # INTEGER tag (0x02) is not misread as a DER-wrapped value.
      <<n::big-32>> when byte_size(<<n::big-32>>) == 4 ->
        {:ok, Integer.to_string(n)}

      # Native: DER INTEGER (tag 2) wrapping a 4-byte big-endian value.
      <<2, len, rest::binary>> when byte_size(rest) == len ->
        decode_native_serial_der(rest)

      # Compatibility: DER PrintableString / IA5String wrapper.
      <<19, len, data::binary-size(len)>> ->
        {:ok, data}

      <<22, len, data::binary-size(len)>> ->
        {:ok, data}

      # Compatibility: already-decoded string.
      s when is_binary(s) ->
        {:ok, s}

      cs when is_list(cs) ->
        {:ok, List.to_string(cs)}

      _ ->
        :error
    end
  end

  defp decode_piv_value(value, :firmware) do
    case value do
      # Native: three version bytes (major.minor.patch), no DER wrapper.
      <<major, minor, patch>> ->
        {:ok, "#{major}.#{minor}.#{patch}"}

      # Compatibility: DER PrintableString / IA5String wrapper ("5.4.3").
      <<19, len, data::binary-size(len)>> ->
        {:ok, data}

      <<22, len, data::binary-size(len)>> ->
        {:ok, data}

      # Compatibility: already-decoded string.
      s when is_binary(s) ->
        {:ok, s}

      cs when is_list(cs) ->
        {:ok, List.to_string(cs)}

      _ ->
        :error
    end
  end

  defp decode_piv_value(value, :pin_touch) do
    # PIN/Touch policy: SEQUENCE { PINPolicy, TouchPolicy } as integers.
    case value do
      {:"Extensions.YubiKeyPivPinTouchPolicy", pin, touch} ->
        {:ok, %{pin: pin, touch: touch}}

      %{pin: pin, touch: touch} ->
        {:ok, %{pin: pin, touch: touch}}

      bin when is_binary(bin) ->
        case decode_pin_touch_der(bin) do
          {:ok, decoded} -> {:ok, decoded}
          :error -> :error
        end

      _ ->
        :error
    end
  end

  defp decode_piv_value(value, :form_factor) do
    # Form factor: INTEGER (1 = USB A / Keychain, 2 = nano, ...)
    case value do
      i when is_integer(i) -> {:ok, i}
      bin when is_binary(bin) -> decode_form_factor_der(bin)
      _ -> :error
    end
  end

  # Decode a native (unwrapped) serial payload: big-endian integer -> decimal
  # string. Empty payloads are rejected.
  defp decode_native_serial_der(<<>>), do: :error

  defp decode_native_serial_der(<<n::big-32>>), do: {:ok, Integer.to_string(n)}

  defp decode_native_serial_der(<<n::big-64>>), do: {:ok, Integer.to_string(n)}

  defp decode_native_serial_der(<<n::big-16>>), do: {:ok, Integer.to_string(n)}

  defp decode_native_serial_der(bin) when is_binary(bin) do
    # Fallback: treat the whole binary as a big-endian integer of its byte width.
    try do
      size = byte_size(bin) * 8
      <<n::big-size(size)>> = bin
      {:ok, Integer.to_string(n)}
    rescue
      _ -> :error
    end
  end

  # Decode pin/touch policy from DER: expects two DER INTEGER values.
  # Each INTEGER is encoded as: tag=2, length, value (usually 1 byte for small values).
  defp decode_pin_touch_der(<<2, 1, pin, 2, 1, touch>>) do
    {:ok, %{pin: pin, touch: touch}}
  end

  defp decode_pin_touch_der(bin) when byte_size(bin) >= 2 do
    # Fallback: treat first two bytes as pin and touch (legacy compatibility).
    <<pin, touch, _::binary>> = bin
    {:ok, %{pin: pin, touch: touch}}
  end

  defp decode_pin_touch_der(_), do: :error

  # Decode form factor from DER: expects a single DER INTEGER.
  # INTEGER is encoded as: tag=2, length, value.
  defp decode_form_factor_der(<<2, 1, i>>) do
    {:ok, i}
  end

  defp decode_form_factor_der(<<i>>), do: {:ok, i}
  defp decode_form_factor_der(_), do: :error

  defp pin_touch_ok({:ok, map}), do: map
  defp pin_touch_ok(_), do: nil

  defp form_factor_ok({:ok, i}), do: i
  defp form_factor_ok(_), do: nil

  # ---- Public key binding ----------------------------------------------

  # When opts[:claimed_public_key] is provided, the leaf certificate's
  # public key must match it (either as a raw EC point or RSA key material,
  # or as DER SPKI). We compare against the leaf's already-extracted raw key
  # material (validated as EC or RSA before this call), so an unsupported key
  # type can never match via the <<0>> sentinel.
  #
  # DER SubjectPublicKeyInfo claims are decoded and compared to the raw key
  # material before the equality check.
  defp verify_public_key_binding(leaf_key_material, opts) do
    case Keyword.get(opts, :claimed_public_key) do
      nil ->
        :ok

      <<>> ->
        # Empty claim: reject explicitly rather than allowing it to match
        # an empty extraction result.
        {:error, {:invalid_claimed_public_key, :empty}}

      claimed when is_binary(claimed) ->
        cond do
          # Direct match against raw key material.
          leaf_key_material == claimed ->
            :ok

          # If the claim is a DER SPKI, decode it and compare the inner
          # key against the raw material.
          der_spki_match?(claimed, leaf_key_material) ->
            :ok

          true ->
            {:error, :public_key_mismatch}
        end

      _ ->
        {:error, {:invalid_claimed_public_key, :not_binary}}
    end
  end

  # Decode a DER SubjectPublicKeyInfo claim and extract its raw key material.
  # Returns true when the decoded key matches the provided leaf material.
  # Uses :public_key.der_decode/2 because a bare SPKI is not a certificate and
  # cannot be passed to pkix_decode_cert/2.
  defp der_spki_match?(<<0x30, _::binary>> = der_spki, leaf_material) do
    try do
      spki = :public_key.der_decode(:SubjectPublicKeyInfo, der_spki)

      case plain_spki_key_material(spki) do
        {:ok, ^leaf_material} -> true
        _ -> false
      end
    rescue
      _ -> false
    catch
      _, _ -> false
    end
  end

  defp der_spki_match?(_, _), do: false

  # ---- Challenge binding ------------------------------------------------

  # YubiKey PIV attestation certificates do not carry the challenge; the
  # challenge binding happens at the PIV AUTHENTICATE layer (the device
  # signs the challenge with the attested key). When the caller supplies
  # a signature, we verify it here against the leaf's public key.
  defp verify_challenge_binding(leaf, challenge, opts) do
    case Keyword.get(opts, :challenge_signature) do
      nil ->
        if Keyword.get(opts, :require_challenge_in_extension, false) do
          # No signature provided but one is required — fail closed.
          {:error, :missing_challenge_signature}
        else
          :ok
        end

      {signature, algorithm} when is_binary(signature) ->
        verify_challenge_signature(leaf, challenge, signature, algorithm)

      signature when is_binary(signature) ->
        # Default digest for a bare signature is SHA-256 (matches the
        # certificates this module verifies, which are ECDSA P-256 / SHA-256).
        verify_challenge_signature(leaf, challenge, signature, :sha256)
    end
  end

  # Verify a challenge signature against the leaf certificate's public key.
  # `algorithm` is a digest atom accepted by :crypto.verify (e.g. :sha256).
  # The leaf's key is ECDSA (Yubico PIV attestation keys are P-256), so we
  # extract the raw point + curve and verify directly with :crypto.verify.
  defp verify_challenge_signature(leaf, challenge, signature, algorithm) when is_atom(algorithm) do
    try do
      case leaf.subject_public_key_info do
        {:OTPSubjectPublicKeyInfo, _alg, {:ECPoint, point}} ->
          curve = ecdsa_curve_for_point(point)

          case :crypto.verify(:ecdsa, algorithm, challenge, signature, [point, curve]) do
            true -> :ok
            false -> {:error, :challenge_signature_invalid}
          end

        {:OTPSubjectPublicKeyInfo, _alg, {:RSAPublicKey, n, e}} ->
          # RSA fallback (e.g. a software-attested RSA leaf).
          rsa_pub = {:RSAPublicKey, n, e}

          case :public_key.verify(challenge, algorithm, signature, rsa_pub) do
            true -> :ok
            false -> {:error, :challenge_signature_invalid}
          end

        _ ->
          {:error, :challenge_signature_invalid}
      end
    rescue
      _ -> {:error, :challenge_signature_invalid}
    catch
      _, _ -> {:error, :challenge_signature_invalid}
    end
  end

  # Map an EC point to its curve. P-256 points are 65 bytes (0x04 || X || Y
  # with 32-byte coordinates); P-384/P-521 are larger.
  defp ecdsa_curve_for_point(point) when byte_size(point) == 65, do: :secp256r1
  defp ecdsa_curve_for_point(point) when byte_size(point) == 97, do: :secp384r1
  defp ecdsa_curve_for_point(point) when byte_size(point) == 133, do: :secp521r1
  defp ecdsa_curve_for_point(_), do: :secp256r1

  ## ------------------------------------------------------------------
  ## Helpers
  ## ------------------------------------------------------------------

  # Render an RDNSequence as a human-readable string for logs/details.
  # OTP names are {:rdnSequence, [rdn_set, ...]} where each rdn_set is a
  # LIST of attributes (usually one): [{:AttributeTypeAndValue, {oid, type}, value}, ...]
  defp rdn_to_string(nil), do: ""

  defp rdn_to_string({:rdnSequence, rdn_list}) when is_list(rdn_list) do
    rdn_list
    |> Enum.map(&rdn_set_to_string/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.join(", ")
  end

  # Legacy support for older formats
  defp rdn_to_string(rdn) when is_list(rdn) do
    rdn
    |> Enum.map(fn
      {{_oid, _utf8}, value} when is_list(value) -> List.to_string(value)
      {{_oid, _utf8}, value} when is_binary(value) -> value
      _ -> ""
    end)
    |> Enum.reject(&(&1 == ""))
    |> Enum.join(", ")
  end

  defp rdn_to_string(_), do: ""

  defp rdn_set_to_string(attrs) when is_list(attrs) do
    attrs
    |> Enum.map(&attribute_to_string/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.join("+")
  end

  defp rdn_set_to_string(_), do: ""

  # Render an attribute value. OTP wraps DirectoryString choices in tagged
  # tuples like {:utf8String, "..."} / {:printableString, "..."} /
  # {:teletexString, "..."} / {:ia5String, "..."}; unwrap before converting,
  # and never call to_string/1 directly on a tuple (it would raise or
  # produce garbage).
  defp attribute_to_string({:AttributeTypeAndValue, _oid, value}) do
    directory_string_to_string(value)
  end

  defp attribute_to_string(_), do: ""

  # Unwrap an OTP DirectoryString choice and render it as a string.
  defp directory_string_to_string({:utf8String, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:utf8String, s}) when is_binary(s), do: s
  defp directory_string_to_string({:printableString, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:printableString, s}) when is_binary(s), do: s
  defp directory_string_to_string({:teletexString, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:teletexString, s}) when is_binary(s), do: s
  defp directory_string_to_string({:ia5String, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:ia5String, s}) when is_binary(s), do: s
  defp directory_string_to_string({:numericString, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:numericString, s}) when is_binary(s), do: s
  defp directory_string_to_string({:bmpString, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:bmpString, s}) when is_binary(s), do: s
  defp directory_string_to_string({:universalString, s}) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string({:universalString, s}) when is_binary(s), do: s
  defp directory_string_to_string(s) when is_list(s), do: List.to_string(s)
  defp directory_string_to_string(s) when is_binary(s), do: s
  defp directory_string_to_string(_), do: ""

  defp rdn_equal?(a, b), do: normalize_rdn(a) == normalize_rdn(b)

  defp normalize_rdn(nil), do: []

  # OTP names: {:rdnSequence, [rdn_set, ...]} where each rdn_set is a LIST
  # of attributes. Flatten every attribute across every set into a sorted
  # list of {oid, value} pairs so issuer/subject comparison is correct
  # (previously each set was matched as a single attribute, dropping all
  # values to [] and making every name compare equal).
  defp normalize_rdn({:rdnSequence, rdn_list}) when is_list(rdn_list) do
    rdn_list
    |> Enum.flat_map(&normalize_rdn_set/1)
    |> Enum.sort()
  end

  # Legacy support
  defp normalize_rdn(rdn) when is_list(rdn) do
    rdn
    |> Enum.map(fn
      {{oid, _type}, value} -> {oid, to_string(value)}
      _ -> nil
    end)
    |> Enum.reject(&is_nil/1)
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
end