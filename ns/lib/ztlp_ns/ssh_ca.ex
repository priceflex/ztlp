defmodule ZtlpNs.SshCa do
  @moduledoc """
  LNX-3: ZTLP NS SSH Certificate Authority for short-lived SSH user certificates.

  Implements OpenSSH ed25519 certificate minting and verification per D-8:
  - Generate Ed25519 CA keypair for zone
  - Mint short-lived user certificates (60-900 seconds TTL)
  - Verify certificate signatures
  - Encode/decode 0x2A/0x2B wire format (byte-identical to Rust proto/src/agent/ssh_cert.rs)

  ## OpenSSH Certificate Format

  Certificates use `ssh-ed25519-cert-v01@openssh.com` key type with this binary structure:
  - string "ssh-ed25519-cert-v01@openssh.com"
  - 32-byte nonce (crypto-random, ensures unique certificates)
  - 32-byte user public key (ed25519)
  - u64 serial (unique certificate identifier)
  - u32 cert_type (1 = user certificate)
  - string key_id (typically username)
  - string principals (encoded list of authorized usernames)
  - u64 valid_after (unix timestamp)
  - u64 valid_before (unix timestamp)
  - string critical_options (empty)
  - string extensions (permit-pty, permit-user-rc, permit-port-forwarding)
  - string reserved (must be empty)
  - string "ssh-ed25519" (CA key type)
  - 32-byte CA public key
  - 64-byte Ed25519 signature over all preceding bytes
  """

  @ed25519_cert_type "ssh-ed25519-cert-v01@openssh.com"
  @ed25519_key_type "ssh-ed25519"
  @user_cert_type 1

  @default_extensions ["permit-pty", "permit-user-rc", "permit-port-forwarding"]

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

  Returns `"ssh-ed25519 <base64> ztlp-ssh-ca@<zone>"`.
  """
  @spec format_ca_pubkey(binary(), String.t()) :: String.t()
  def format_ca_pubkey(ca_pubkey_32, zone) when byte_size(ca_pubkey_32) == 32 do
    b64 = Base.encode64(ca_pubkey_32)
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
          # Build certificate body (everything except signature)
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

          # Append signature to body
          cert_blob = body <> encode_string(signature)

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
        Enum.map(principals, fn p -> encode_u16(byte_size(p)) <> p end)
        |> IO.iodata_to_binary()

      wire =
        <<@ssh_cert_request_opcode>> <>
          encode_u16(byte_size(zone_bytes)) <>
          zone_bytes <>
          encode_u16(byte_size(user_bytes)) <>
          user_bytes <>
          <<req.ttl_secs::64-big>> <>
          encode_u16(length(principals)) <>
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
    try do
      {zone, rest} = decode_u16_string(rest)
      {username, rest} = decode_u16_string(rest)
      <<ttl_secs::64-big, rest::binary>> = rest

      {n_principals, rest} = decode_u16(rest)
      {principals, rest} = decode_principals(rest, n_principals)

      <<pubkey::binary-32>> = rest

      {:ok,
       %{
         zone: zone,
         username: username,
         ttl_secs: ttl_secs,
         principals: principals,
         client_ed25519_pubkey: pubkey
       }}
    rescue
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
    try do
      <<serial::64-big, valid_after::64-big, valid_before::64-big, cert_len::32-big,
        rest::binary>> = rest

      if byte_size(rest) < cert_len do
        {:error, "truncated cert_line"}
      else
        <<cert_line::binary-size(cert_len), _::binary>> = rest

        {:ok,
         %{
           cert_line: cert_line,
           serial: serial,
           valid_after: valid_after,
           valid_before: valid_before
         }}
      end
    rescue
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

    # Principals are encoded as a length-prefixed list inside a string
    principals_blob = encode_principals_list(principals)

    # Standard extensions (permit-pty, permit-user-rc, permit-port-forwarding)
    extensions_blob = encode_principals_list(@default_extensions)

    <<
      encode_string(@ed25519_cert_type)::binary,
      nonce::binary-32,
      user_pubkey_32::binary-32,
      <<serial::64-big>>,
      <<@user_cert_type::32-big>>,
      encode_string(key_id)::binary,
      encode_string(principals_blob)::binary,
      <<valid_after::64-big>>,
      <<valid_before::64-big>>,
      # critical_options (empty)
      encode_string("")::binary,
      # extensions
      encode_string(extensions_blob)::binary,
      # reserved (must be empty)
      encode_string("")::binary,
      encode_string(@ed25519_key_type)::binary,
      ca_pubkey_32::binary-32
    >>
  end

  defp verify_signature(cert_blob, parsed) do
    # Parse the cert blob to extract the signature and the body it signs
    # The signature is the last length-prefixed string in the blob
    {signature, body_to_verify} = extract_signature_and_body(cert_blob)

    try do
      case ZtlpNs.Crypto.verify(body_to_verify, signature, parsed.ca_pubkey) do
        true -> :ok
        false -> {:error, :signature_verification_failed}
      end
    rescue
      _ -> {:error, :crypto_verification_error}
    end
  end

  defp extract_signature_and_body(cert_blob) do
    # The signature is encoded as: u32 len || sig bytes (64 bytes for ed25519)
    # We need to find the last string in the blob
    blob_size = byte_size(cert_blob)

    # Read the last u32 length prefix (at position blob_size - 4 - 64)
    sig_offset = blob_size - 4 - 64
    <<_::binary-size(sig_offset), sig_len::32-big, signature::binary-64>> = cert_blob

    if sig_len == 64 do
      # Body is everything before the signature string (including its length prefix)
      body = binary_part(cert_blob, 0, sig_offset)
      {signature, body}
    else
      raise "unexpected signature length: #{sig_len}"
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

  defp parse_cert_blob(<<rest::binary>>) do
    try do
      {key_type, rest} = decode_string(rest)
      :ok = ensure_key_type(key_type)

      <<nonce::binary-32, rest::binary>> = rest
      <<pubkey::binary-32, rest::binary>> = rest

      <<serial::64-big, rest::binary>> = rest
      <<cert_type::32-big, rest::binary>> = rest

      {key_id, rest} = decode_string(rest)
      {principals_blob, rest} = decode_string(rest)
      principals = decode_principals_list(principals_blob)

      <<valid_after::64-big, valid_before::64-big, rest::binary>> = rest

      {critical_opts, rest} = decode_string(rest)
      {extensions, rest} = decode_string(rest)
      {reserved, rest} = decode_string(rest)
      :ok = ensure_empty(reserved, "reserved")

      {sig_key_type, rest} = decode_string(rest)
      :ok = ensure_key_type(sig_key_type, @ed25519_key_type)

      <<ca_pubkey::binary-32, rest::binary>> = rest

      # Signature is a length-prefixed string per OpenSSH wire format
      {signature, rest} = decode_string(rest)
      :ok = ensure_empty(rest, "trailing data")

      {:ok,
       %{
         nonce: nonce,
         pubkey: pubkey,
         serial: serial,
         cert_type: cert_type,
         key_id: key_id,
         principals: principals,
         valid_after: valid_after,
         valid_before: valid_before,
         critical_opts: critical_opts,
         extensions: extensions,
         ca_pubkey: ca_pubkey,
         signature: signature
       }}
    rescue
      e -> {:error, {:parse_error, inspect(e)}}
    end
  end

  defp ensure_key_type(key_type, expected \\ @ed25519_cert_type) do
    if key_type == expected do
      :ok
    else
      {:error, {:wrong_key_type, key_type, expected}}
    end
  end

  defp ensure_empty("", _field_name), do: :ok
  defp ensure_empty(_, field_name), do: {:error, {:non_empty_field, field_name}}

  defp encode_string(str) when is_binary(str) do
    <<byte_size(str)::32-big, str::binary>>
  end

  defp decode_string(<<len::32-big, rest::binary>>) do
    if byte_size(rest) < len do
      raise "truncated string"
    end

    <<str::binary-size(len), remaining::binary>> = rest
    {str, remaining}
  end

  defp encode_u16(n) when n <= 0xFFFF, do: <<n::16-big>>
  defp encode_u16(_), do: raise("u16 overflow")

  defp decode_u16(<<n::16-big, rest::binary>>), do: {n, rest}

  defp decode_u16_string(<<len::16-big, rest::binary>>) do
    if byte_size(rest) < len do
      raise "truncated string"
    end

    <<str::binary-size(len), remaining::binary>> = rest
    {str, remaining}
  end

  defp encode_principals_list(principals) when is_list(principals) do
    Enum.map(principals, fn p -> encode_string(p) end) |> IO.iodata_to_binary()
  end

  defp decode_principals(rest, 0), do: {[], rest}

  defp decode_principals(rest, n) do
    {len, rest} = decode_u16(rest)
    <<principal::binary-size(len), remaining::binary>> = rest
    {principals, rest} = decode_principals(remaining, n - 1)
    {[principal | principals], rest}
  end

  defp decode_principals_list(blob) do
    decode_principals_loop(blob, [])
  end

  defp decode_principals_loop(<<>>, acc), do: Enum.reverse(acc)

  defp decode_principals_loop(rest, acc) do
    {len, rest} = decode_u32(rest)
    <<principal::binary-size(len), remaining::binary>> = rest
    decode_principals_loop(remaining, [principal | acc])
  end

  defp decode_u32(<<n::32-big, rest::binary>>), do: {n, rest}
end
