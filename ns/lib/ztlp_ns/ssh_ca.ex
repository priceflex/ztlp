defmodule ZtlpNs.SshCa do
  @moduledoc """
  LNX-3: ZTLP NS SSH Certificate Authority for short-lived SSH user certificates.

  Implements OpenSSH ed25519 certificate minting and verification per D-8:
  - Generate Ed25519 CA keypair for zone
  - Mint short-lived user certificates (60-900 seconds TTL)
  - Verify certificate signatures
  - Encode/decode 0x2A/0x2B wire format (byte-identical to Rust proto/src/agent/ssh_cert.rs)

  ## OpenSSH Certificate Format

  Certificates use `ssh-ed25519-cert-v01@openssh.com` key type and follow the
  exact OpenSSH `PROTOCOL.certkeys` v01 binary layout (all integers big-endian,
  all variable-length fields are `ssh_string` = u32 length + bytes):

  - `ssh_string("ssh-ed25519-cert-v01@openssh.com")` — cert key type
  - `ssh_string(nonce_32)` — 32-byte nonce (crypto-random, unique certs)
  - `ssh_string(user_pub_32)` — 32-byte user public key (ed25519)
  - `<<serial::64-big>>` — unique certificate identifier
  - `<<1::32-big>>` — cert type (SSH_CERT_TYPE_USER)
  - `ssh_string(key_id)` — key identifier (typically username)
  - `ssh_string(principals_blob)` — principals_blob is each principal wrapped
    in its own `ssh_string`, concatenated (list-of-strings encoding)
  - `<<valid_after::64-big>>` and `<<valid_before::64-big>>` — unix timestamps
  - `ssh_string(<<>>)` — critical_options (empty)
  - `ssh_string(extensions_blob)` — each extension is `ssh_string(ext_name) <>
    ssh_string(<<>>)`; names sorted lexicographically: "permit-port-forwarding",
    "permit-pty", "permit-user-rc"
  - `ssh_string(<<>>)` — reserved (must be empty)
  - `ssh_string(ca_key_blob)` — ca_key_blob is `ssh_string("ssh-ed25519") <>
    ssh_string(ca_pub_32)`
  - `ssh_string(sig_blob)` — sig_blob is `ssh_string("ssh-ed25519") <>
    ssh_string(sig_64)`; sig_64 is the Ed25519 signature over every byte
    above (the "signed body")
  """

  @ed25519_cert_type "ssh-ed25519-cert-v01@openssh.com"
  @ed25519_key_type "ssh-ed25519"
  @user_cert_type 1

  @default_extensions ["permit-port-forwarding", "permit-pty", "permit-user-rc"]

  @min_ttl_secs 60
  @max_ttl_secs 900
  @default_ttl_secs 600

  @ssh_cert_request_opcode 0x2A
  @ssh_cert_response_opcode 0x2B

  @doc """
  Generate a new Ed25519 CA keypair for a zone.

  Returns `{ca_pubkey_32bytes, ca_privkey_32bytes}` where both are 32-byte binaries:
  - public key is 32 bytes (Ed25519 public point)
  - private key is 32 bytes (seed)
  """
  @spec generate_ca_keypair() :: {<<_::256>>, <<_::256>>}
  def generate_ca_keypair do
    ZtlpNs.Crypto.generate_keypair()
  end

  @doc """
  Format a CA public key for use in TrustedUserCAKeys file.

  Returns `"ssh-ed25519 <base64> ztlp-ssh-ca@<zone>"` where `<base64>` is the
  standard OpenSSH authorized-key encoding: the base64 of the wire blob
  `ssh_string("ssh-ed25519") <> ssh_string(ca_pubkey_32)` (u32 length prefixes
  included), exactly as `ssh-keygen -t ed25519` prints public keys.
  """
  @spec format_ca_pubkey(binary(), String.t()) :: String.t()
  def format_ca_pubkey(ca_pubkey_32, zone) when byte_size(ca_pubkey_32) == 32 do
    blob = ssh_string(@ed25519_key_type) <> ssh_string(ca_pubkey_32)
    b64 = Base.encode64(blob)
    "#{@ed25519_key_type} #{b64} ztlp-ssh-ca@#{zone}"
  end

  @doc """
  Mint a short-lived user certificate signed by the zone's CA.

  ## Parameters

    * `:ca_pubkey_32` - 32-byte CA public key
    * `:ca_privkey_32` - 32-byte CA private key (Ed25519 seed)
    * `:user_pubkey_32` - 32-byte user ed25519 public key
    * `:key_id` - key identifier string (typically username)
    * `:principals` - list of principal names (at least one required, no empty strings)
    * `:opts` - optional keyword list:
      * `:serial` - unique certificate serial (defaults to random)
      * `:ttl_secs` - certificate validity duration (60-900, defaults to 600)
      * `:now` - current unix timestamp (defaults to System.system_time(:second))

  ## Returns

    * `{:ok, cert_line, serial, valid_after, valid_before}` on success
    * `{:error, reason}` on validation failure or crypto error
  """
  @spec mint_user_cert(binary(), binary(), binary(), String.t(), [String.t()], keyword()) ::
          {:ok, String.t(), integer(), integer(), integer()} | {:error, atom() | String.t()}
  def mint_user_cert(ca_pubkey_32, ca_privkey_32, user_pubkey_32, key_id, principals, opts \\ [])
      when byte_size(ca_pubkey_32) == 32 and
             byte_size(ca_privkey_32) == 32 and
             byte_size(user_pubkey_32) == 32 and
             is_binary(key_id) and
             is_list(principals) do
    now = Keyword.get(opts, :now, System.system_time(:second))
    ttl_secs = Keyword.get(opts, :ttl_secs, @default_ttl_secs)
    serial = Keyword.get(opts, :serial, :crypto.strong_rand_bytes(8) |> :binary.decode_unsigned())

    # Validate TTL bounds
    cond do
      ttl_secs < @min_ttl_secs ->
        {:error, {:ttl_below_minimum, ttl_secs, @min_ttl_secs}}

      ttl_secs > @max_ttl_secs ->
        {:error, {:ttl_above_maximum, ttl_secs, @max_ttl_secs}}

      principals == [] ->
        {:error, :empty_principals}

      Enum.any?(principals, fn p -> p == "" end) ->
        {:error, :empty_principal_in_list}

      true ->
        valid_after = now
        valid_before = now + ttl_secs

        try do
          # Build the signed body: exact OpenSSH PROTOCOL.certkeys v01
          # layout, everything except the trailing signature string.
          body =
            build_cert_body(
              ca_pubkey_32,
              user_pubkey_32,
              serial,
              key_id,
              principals,
              valid_after,
              valid_before
            )

          # Sign the body with Ed25519 using ZtlpNs.Crypto
          signature = ZtlpNs.Crypto.sign(body, ca_privkey_32)

          # Append the signature as ssh_string(sig_blob) where
          # sig_blob = ssh_string("ssh-ed25519") <> ssh_string(sig_64)
          sig_blob = ssh_string(@ed25519_key_type) <> ssh_string(signature)
          cert_blob = body <> ssh_string(sig_blob)

          # Encode as OpenSSH cert line
          cert_b64 = Base.encode64(cert_blob)
          cert_line = "#{@ed25519_cert_type} #{cert_b64} #{key_id}"

          {:ok, cert_line, serial, valid_after, valid_before}
        rescue
          e -> {:error, {:crypto_error, inspect(e)}}
        end
    end
  end

  @doc """
  Verify an OpenSSH ed25519 user certificate signature.

  ## Parameters

    * `:cert_line` - certificate line in format "ssh-ed25519-cert-v01@openssh.com <base64> [comment]"
    * `:expected_ca_pubkey_32` - 32-byte expected CA public key

  ## Returns

    * `{:ok, parsed_cert}` on successful verification
    * `{:error, reason}` on validation or signature verification failure
  """
  @spec verify_user_cert(String.t(), binary()) ::
          {:ok, map()} | {:error, atom() | String.t()}
  def verify_user_cert(cert_line, expected_ca_pubkey_32)
      when is_binary(cert_line) and byte_size(expected_ca_pubkey_32) == 32 do
    with {:ok, _cert_type, cert_b64, _comment} <- parse_cert_line(cert_line),
         {:ok, cert_blob} <- decode_base64(cert_b64),
         {:ok, parsed} <- parse_cert_blob(cert_blob),
         :ok <- verify_ca_pubkey(parsed.ca_pubkey, expected_ca_pubkey_32),
         :ok <- verify_signature(cert_blob, parsed) do
      {:ok, parsed}
    end
  end

  @doc """
  Encode SSH certificate request (0x2A opcode) to wire format.

  Byte-identical to Rust `encode_ssh_cert_request/1` in proto/src/agent/ssh_cert.rs.

  ## Wire Format

  `[0x2A] || u16 zone_len || zone || u16 user_len || user || u64 ttl_secs || u16 n_principals || [u16 len || principal]* || 32B pubkey`
  """
  @spec encode_request(map()) :: {:ok, binary()} | {:error, String.t()}
  def encode_request(req) when is_map(req) do
    with :ok <- validate_request(req) do
      zone_bytes = req.zone
      user_bytes = req.username
      principals = req.principals
      pubkey = req.client_ed25519_pubkey

      principals_encoded =
        Enum.map(principals, fn p -> <<byte_size(p)::16-big, p::binary>> end)
        |> IO.iodata_to_binary()

      wire =
        <<@ssh_cert_request_opcode>> <>
          <<byte_size(zone_bytes)::16-big>> <>
          zone_bytes <>
          <<byte_size(user_bytes)::16-big>> <>
          user_bytes <>
          <<req.ttl_secs::64-big>> <>
          <<length(principals)::16-big>> <>
          principals_encoded <>
          pubkey

      {:ok, wire}
    end
  end

  @doc """
  Decode SSH certificate request (0x2A opcode) from wire format.
  """
  @spec decode_request(binary()) :: {:ok, map()} | {:error, String.t()}
  def decode_request(<<@ssh_cert_request_opcode, rest::binary>>) do
    with {:ok, zone, rest} <- decode_u16_string(rest),
         {:ok, username, rest} <- decode_u16_string(rest),
         {:ok, ttl_secs, rest} <- decode_u64(rest),
         {:ok, n_principals, rest} <- decode_u16(rest),
         {:ok, principals, rest} <- decode_principals(rest, n_principals),
         <<pubkey::binary-32>> <- rest do
      {:ok,
       %{
         zone: zone,
         username: username,
         ttl_secs: ttl_secs,
         principals: principals,
         client_ed25519_pubkey: pubkey
       }}
    else
      _ -> {:error, "malformed request packet"}
    end
  end

  def decode_request(_), do: {:error, "wrong opcode or empty packet"}

  @doc """
  Encode SSH certificate response (0x2B opcode) to wire format.

  Byte-identical to Rust `encode_ssh_cert_response/1` in proto/src/agent/ssh_cert.rs.

  ## Wire Format

  `[0x2B] || u64 serial || u64 valid_after || u64 valid_before || u32 cert_len || cert_utf8`
  """
  @spec encode_response(map()) :: {:ok, binary()} | {:error, String.t()}
  def encode_response(resp) when is_map(resp) do
    cert_bytes = resp.cert_line
    cert_len = byte_size(cert_bytes)

    if cert_len > 0xFFFFFFFF do
      {:error, "cert_line too long"}
    else
      wire =
        <<@ssh_cert_response_opcode>> <>
          <<resp.serial::64-big>> <>
          <<resp.valid_after::64-big>> <>
          <<resp.valid_before::64-big>> <>
          <<cert_len::32-big>> <>
          cert_bytes

      {:ok, wire}
    end
  end

  @doc """
  Decode SSH certificate response (0x2B opcode) from wire format.
  """
  @spec decode_response(binary()) :: {:ok, map()} | {:error, String.t()}
  def decode_response(<<@ssh_cert_response_opcode, rest::binary>>) do
    with <<serial::64-big, valid_after::64-big, valid_before::64-big, cert_len::32-big,
           cert_rest::binary>> <- rest,
         true <- byte_size(cert_rest) >= cert_len,
         <<cert_line::binary-size(cert_len), _::binary>> <- cert_rest do
      {:ok,
       %{
         cert_line: cert_line,
         serial: serial,
         valid_after: valid_after,
         valid_before: valid_before
       }}
    else
      _ -> {:error, "malformed response packet"}
    end
  end

  def decode_response(_), do: {:error, "wrong opcode or empty packet"}

  # ─────────────────────────────────────────────────────────────────────────
  # Private helpers
  # ─────────────────────────────────────────────────────────────────────────

  defp validate_request(%{
         zone: zone,
         username: username,
         ttl_secs: ttl,
         principals: principals,
         client_ed25519_pubkey: pubkey
       }) do
    cond do
      zone == "" ->
        {:error, "zone cannot be empty"}

      username == "" ->
        {:error, "username cannot be empty"}

      principals == [] ->
        {:error, "principals cannot be empty"}

      Enum.any?(principals, fn p -> p == "" end) ->
        {:error, "principal cannot be empty"}

      ttl < @min_ttl_secs or ttl > @max_ttl_secs ->
        {:error, "ttl_secs outside bounds [#{@min_ttl_secs}, #{@max_ttl_secs}]"}

      byte_size(pubkey) != 32 ->
        {:error, "pubkey must be 32 bytes"}

      true ->
        :ok
    end
  end

  # ssh_string(b) per OpenSSH wire format: u32 big-endian length + bytes.
  defp ssh_string(b) when is_binary(b), do: <<byte_size(b)::32-big, b::binary>>

  defp build_cert_body(
         ca_pubkey_32,
         user_pubkey_32,
         serial,
         key_id,
         principals,
         valid_after,
         valid_before
       ) do
    nonce = :crypto.strong_rand_bytes(32)

    # principals_blob: each principal wrapped in its own ssh_string,
    # concatenated (the OpenSSH "list of strings" encoding).
    principals_blob =
      Enum.map_join(principals, fn p -> ssh_string(p) end)

    # extensions_blob: each extension is ssh_string(ext_name) <>
    # ssh_string(<<>>), names sorted lexicographically.
    extensions_blob =
      @default_extensions
      |> Enum.sort()
      |> Enum.map_join(fn ext -> ssh_string(ext) <> ssh_string(<<>>) end)

    # ca_key_blob: ssh_string("ssh-ed25519") <> ssh_string(ca_pub_32)
    ca_key_blob = ssh_string(@ed25519_key_type) <> ssh_string(ca_pubkey_32)

    <<
      ssh_string(@ed25519_cert_type)::binary,
      ssh_string(nonce)::binary,
      ssh_string(user_pubkey_32)::binary,
      <<serial::64-big>>,
      <<@user_cert_type::32-big>>,
      ssh_string(key_id)::binary,
      ssh_string(principals_blob)::binary,
      <<valid_after::64-big>>,
      <<valid_before::64-big>>,
      # critical_options (empty)
      ssh_string(<<>>)::binary,
      # extensions
      ssh_string(extensions_blob)::binary,
      # reserved (must be empty)
      ssh_string(<<>>)::binary,
      # CA key blob
      ssh_string(ca_key_blob)::binary
    >>
  end

  defp verify_signature(_cert_blob, parsed) do
    # parse_cert_blob/1 already validated the signature algorithm and
    # length and hands back the exact signed body; verify Ed25519 over it.
    try do
      case ZtlpNs.Crypto.verify(parsed.signed_body, parsed.signature, parsed.ca_pubkey) do
        true -> :ok
        false -> {:error, :signature_verification_failed}
      end
    rescue
      _ -> {:error, :crypto_verification_error}
    end
  end

  defp verify_ca_pubkey(actual, expected) do
    if actual == expected do
      :ok
    else
      {:error, :ca_pubkey_mismatch}
    end
  end

  defp parse_cert_line(cert_line) do
    case String.split(cert_line, " ", parts: 3) do
      [@ed25519_cert_type, cert_b64, comment] when cert_b64 != "" ->
        {:ok, @ed25519_cert_type, cert_b64, comment}

      [@ed25519_cert_type, cert_b64] when cert_b64 != "" ->
        {:ok, @ed25519_cert_type, cert_b64, ""}

      _ ->
        {:error, :invalid_cert_line_format}
    end
  end

  defp decode_base64(b64) do
    case Base.decode64(b64) do
      {:ok, decoded} -> {:ok, decoded}
      :error -> {:error, :invalid_base64}
    end
  end

  # Parse an OpenSSH PROTOCOL.certkeys v01 cert blob. Returns the parsed
  # fields INCLUDING `signed_body` (the exact bytes the signature covers).
  #
  # Never raises on malformed input: every failure mode returns an
  # `{:error, reason}` tuple (see the {:error, ...} contracts below).
  defp parse_cert_blob(cert_blob) when is_binary(cert_blob) do
    with {:ok, key_type, rest} <- decode_string(cert_blob),
         :ok <- ensure_key_type(key_type, @ed25519_cert_type),
         {:ok, nonce, rest} <- decode_string(rest),
         :ok <- ensure_non_empty(nonce, "nonce"),
         {:ok, user_pub, rest} <- decode_string(rest),
         :ok <- ensure_exact_size(user_pub, 32, "user_pubkey"),
         {:ok, serial, rest} <- decode_u64(rest),
         {:ok, cert_type, rest} <- decode_u32(rest),
         {:ok, key_id, rest} <- decode_string(rest),
         {:ok, principals_blob, rest} <- decode_string(rest),
         {:ok, principals} <- decode_principals_list(principals_blob),
         {:ok, valid_after, rest} <- decode_u64(rest),
         {:ok, valid_before, rest} <- decode_u64(rest),
         {:ok, critical_opts, rest} <- decode_string(rest),
         {:ok, extensions, rest} <- decode_string(rest),
         {:ok, reserved, rest} <- decode_string(rest),
         :ok <- ensure_empty(reserved, "reserved"),
         {:ok, ca_key_blob, rest} <- decode_string(rest),
         {:ok, ca_pubkey} <- parse_ca_key_blob(ca_key_blob),
         {:ok, signed_body, sig_blob} <- split_signature(cert_blob, rest) do
      case parse_sig_blob(sig_blob) do
        {:ok, sig_alg, sig_64} ->
          with :ok <- validate_signature(sig_alg, sig_64) do
            {:ok,
             %{
               nonce: nonce,
               pubkey: user_pub,
               serial: serial,
               cert_type: cert_type,
               key_id: key_id,
               principals: principals,
               valid_after: valid_after,
               valid_before: valid_before,
               critical_opts: critical_opts,
               extensions: extensions,
               ca_pubkey: ca_pubkey,
               signature: sig_64,
               signed_body: signed_body
             }}
          end

        # An empty or malformed sig_blob is an invalid signature, not a
        # truncation — the cert simply is not signed with ed25519/64 bytes.
        {:error, _} ->
          {:error, :invalid_signature}
      end
    end
  end

  defp parse_cert_blob(_), do: {:error, :invalid_cert_blob}

  # The signed body is everything before the trailing signature string;
  # `rest` (after the CA key blob) must be exactly that one string — no
  # trailing bytes allowed. Returns {:ok, signed_body, sig_blob} where
  # signed_body = cert_blob minus the trailing signature string.
  defp split_signature(_cert_blob, <<>>), do: {:error, :missing_signature}

  defp split_signature(cert_blob, sig_rest) do
    case decode_string(sig_rest) do
      {:ok, sig_blob, <<>>} ->
        # The signature string is the final field: strip it (length prefix
        # + contents) to recover the exact signed body.
        {:ok, binary_part(cert_blob, 0, byte_size(cert_blob) - byte_size(sig_rest)), sig_blob}

      {:ok, _sig_blob, _trailing} ->
        {:error, :trailing_data}

      error ->
        error
    end
  end

  defp parse_ca_key_blob(ca_key_blob) do
    with {:ok, key_type, rest} <- decode_string(ca_key_blob),
         :ok <- ensure_key_type(key_type, @ed25519_key_type),
         {:ok, ca_pub, rest} <- decode_string(rest),
         :ok <- ensure_exact_size(ca_pub, 32, "ca_pubkey"),
         :ok <- ensure_empty(rest, "ca_key_blob") do
      {:ok, ca_pub}
    end
  end

  defp parse_sig_blob(sig_blob) do
    with {:ok, sig_alg, rest} <- decode_string(sig_blob),
         {:ok, sig_64, rest} <- decode_string(rest),
         :ok <- ensure_empty(rest, "sig_blob") do
      {:ok, sig_alg, sig_64}
    end
  end

  # Both parse_ca_key_blob/1 and parse_sig_blob/1 above go through
  # ensure_empty(rest, ...) so any trailing bytes inside the nested CA key /
  # signature blob are rejected with {:error, {:non_empty_field, _}}.

  # Signature validation happens INSIDE the parse, before any verification
  # is attempted, and returns {:error, ...} tuples — never raises.
  defp validate_signature("ssh-ed25519", sig) when byte_size(sig) == 64, do: :ok
  defp validate_signature(_sig_alg, _sig), do: {:error, :invalid_signature}

  defp ensure_key_type(key_type, expected) when is_binary(key_type) do
    if key_type == expected do
      :ok
    else
      {:error, {:wrong_key_type, key_type}}
    end
  end

  defp ensure_exact_size(bin, size, _field_name) when byte_size(bin) == size, do: :ok

  defp ensure_exact_size(_bin, _size, field_name),
    do: {:error, {:invalid_field_size, field_name}}

  # Per OpenSSH PROTOCOL.certkeys the nonce is an arbitrary non-empty byte
  # string — any length is valid on the wire; we mint 32-byte nonces.
  defp ensure_non_empty(bin, _field_name) when byte_size(bin) > 0, do: :ok

  defp ensure_non_empty(_bin, field_name), do: {:error, {:empty_field, field_name}}

  defp ensure_empty("", _field_name), do: :ok
  defp ensure_empty(_, field_name), do: {:error, {:non_empty_field, field_name}}

  # Decode one ssh_string; {:error, :truncated_string} when the declared
  # length runs past the end of the buffer (no raise).
  defp decode_string(<<len::32-big, rest::binary>>) when byte_size(rest) >= len do
    <<str::binary-size(len), remaining::binary>> = rest
    {:ok, str, remaining}
  end

  defp decode_string(<<_len::32-big, _rest::binary>>), do: {:error, :truncated_string}
  defp decode_string(_), do: {:error, :truncated_string}

  defp decode_u32(<<n::32-big, rest::binary>>), do: {:ok, n, rest}
  defp decode_u32(_), do: {:error, :truncated_u32}

  defp decode_u64(<<n::64-big, rest::binary>>), do: {:ok, n, rest}
  defp decode_u64(_), do: {:error, :truncated_u64}

  defp decode_u16(<<n::16-big, rest::binary>>), do: {:ok, n, rest}
  defp decode_u16(_), do: {:error, :truncated_u16}

  defp decode_u16_string(<<len::16-big, rest::binary>>) when byte_size(rest) >= len do
    <<str::binary-size(len), remaining::binary>> = rest
    {:ok, str, remaining}
  end

  defp decode_u16_string(<<_len::16-big, _rest::binary>>), do: {:error, :truncated_string}
  defp decode_u16_string(_), do: {:error, :truncated_string}

  defp decode_principals(rest, 0), do: {:ok, [], rest}

  defp decode_principals(rest, n) do
    with {:ok, len, rest} <- decode_u16(rest),
         <<principal::binary-size(len), rest::binary>> <- rest do
      case decode_principals(rest, n - 1) do
        {:ok, principals, rest2} -> {:ok, [principal | principals], rest2}
        error -> error
      end
    else
      _ -> {:error, :truncated_principal}
    end
  end

  # principals/extensions list-of-strings decoder: walk u32-length-prefixed
  # strings until the blob is exhausted; bail cleanly on truncation.
  defp decode_principals_list(<<>>), do: {:ok, []}

  defp decode_principals_list(<<len::32-big, rest::binary>>) when byte_size(rest) >= len do
    <<item::binary-size(len), remaining::binary>> = rest

    case decode_principals_list(remaining) do
      {:ok, items} -> {:ok, [item | items]}
      error -> error
    end
  end

  defp decode_principals_list(_), do: {:error, :truncated_list}
end
