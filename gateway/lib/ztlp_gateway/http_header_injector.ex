defmodule ZtlpGateway.HttpHeaderInjector do
  @moduledoc """
  HTTP identity header injection for the ZTLP Gateway.

  When the gateway terminates TLS and proxies to backend services,
  it injects identity headers based on the mTLS client certificate.
  This enables passwordless authentication for backend services.

  ## Auth Modes

  - `:passthrough` — No headers injected, traffic passes through
  - `:identity` — Identity headers injected but not enforced;
    backend can use them for context
  - `:enforce` — Identity headers required; requests without valid
    mTLS cert are rejected with 401

  ## Identity Headers

  All 13 identity headers:

  | Header | Description |
  |--------|-------------|
  | `X-ZTLP-Node-ID` | 128-bit NodeID (hex) from cert SAN URI |
  | `X-ZTLP-Node-Name` | Node FQDN from cert CN |
  | `X-ZTLP-Zone` | Zone name from cert O |
  | `X-ZTLP-Authenticated` | "true" or "false" |
  | `X-ZTLP-Assurance` | Assurance level: "hardware", "device-bound", "software", "unknown" |
  | `X-ZTLP-Key-Source` | Key source: "yubikey", "tpm", "secure-enclave", etc. |
  | `X-ZTLP-Key-Attestation` | "verified" or "unverified" |
  | `X-ZTLP-Cert-Fingerprint` | SHA-256 fingerprint (hex) |
  | `X-ZTLP-Cert-Serial` | X.509 serial number |
  | `X-ZTLP-Timestamp` | ISO8601 timestamp of header injection |
  | `X-ZTLP-Nonce` | Cryptographically random nonce (32 hex chars) |
  | `X-ZTLP-Request-ID` | UUID v4 request identifier for audit trails |
  | `X-ZTLP-Signature` | HMAC-SHA256 signature of all other X-ZTLP headers |

  ## Anti-Forgery

  All client-provided `X-ZTLP-*` headers are stripped before injection
  to prevent clients from forging identity headers.
  """

  require Logger

  @ztlp_header_prefix "x-ztlp-"
  @max_header_bytes 65_536
  @max_headers 256
  @max_chunk_line_bytes 4096
  @request_line_regex ~r/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+ [!-~]+ HTTP\/1\.[01]\z/
  @header_name_regex ~r/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/
  @non_http_service_names MapSet.new([
                            "ssh",
                            "dns",
                            "mysql",
                            "postgres",
                            "postgresql",
                            "redis",
                            "rdp",
                            "smb",
                            "vnc",
                            "syslog",
                            "ntp",
                            "mssql",
                            "mongodb",
                            "ldap",
                            "ldaps",
                            "smtp",
                            "imap",
                            "amqp",
                            "kafka"
                          ])
  @non_http_service_prefixes ["tcp:", "udp:", "ssh:", "raw:"]
  @non_http_ports MapSet.new([22, 53, 123, 143, 389, 445, 514, 636, 1433, 3306, 3389, 5432, 5900, 6379, 27017])

  @doc """
  Inject identity headers into an HTTP request.

  ## Parameters
  - `data` — raw HTTP request bytes
  - `identity` — identity map from TlsIdentity
  - `service` — service name for route config lookup

  Returns the modified HTTP request bytes (with `Connection: close` enforced
  and client `X-ZTLP-*` headers stripped), a 401/403 HTTP response in
  `:enforce` mode when auth fails, or `{:error, reason}` (fail-closed) when
  the input is not a valid complete HTTP/1.x request.
  """
  @spec inject(binary(), map() | String.t() | nil, String.t() | nil) ::
          binary() | {:error, atom()}
  def inject(data, identity, service) do
    route_config = get_route_config(service)
    auth_mode = Map.get(route_config, :auth_mode, :passthrough)

    case auth_mode do
      :passthrough ->
        data

      :identity ->
        case inject_headers(data, identity) do
          {:ok, rewritten} -> rewritten
          {:error, reason} -> {:error, reason}
        end

      :enforce ->
        case authorize_request(:enforce, route_config, identity) do
          :ok ->
            case inject_headers(data, identity) do
              {:ok, rewritten} -> rewritten
              {:error, reason} -> {:error, reason}
            end

          {:reject, response} ->
            response
        end
    end
  end

  @doc """
  Create a streaming per-request HTTP header injector for a connection/stream.

  Handles cross-frame header buffering (capped at 64 KB), per-request
  `X-ZTLP-*` stripping & signing across keep-alive/pipelined requests
  (including `Content-Length` and `Transfer-Encoding: chunked` bodies),
  enforces `Connection: close`, and fails closed on malformed HTTP.

  ## Parameters
  - `identity` — identity map from TlsIdentity
  - `service` — service name for route config lookup (fallback)
  - `backend` — optional route map from SNI resolution; when present, its
    security settings take precedence over service lookup (SEC-53 fix)
  """
  @spec stream_new(map() | String.t() | nil, String.t() | nil, map() | nil) :: map()
  def stream_new(identity, service, backend \\ nil) do
    %{
      mode: :detect,
      buf: <<>>,
      identity: identity,
      service: service,
      backend: backend
    }
  end

  @doc """
  Feed a chunk of client→backend bytes into a streaming injector.

  Returns:
  - `{:ok, out_bytes, next_injector}` — bytes to forward to backend (`out_bytes`
    may be `<<>>` while headers or chunk metadata are buffering)
  - `{:reject, http_response, failed_injector}` — `:enforce` auth rejection
    (401/403) that should be sent back to the client and the connection closed
  - `{:error, reason, failed_injector}` — fail-closed parse/framing error;
    caller MUST close the connection without forwarding raw bytes
  """
  @spec stream_feed(map(), binary()) ::
          {:ok, binary(), map()}
          | {:reject, binary(), map()}
          | {:error, atom(), map()}
  def stream_feed(%{mode: :failed} = inj, _chunk) do
    {:error, :already_failed, inj}
  end

  def stream_feed(%{mode: :passthrough} = inj, chunk) do
    {:ok, chunk, inj}
  end

  def stream_feed(inj, chunk) do
    case do_stream_feed(inj, chunk, []) do
      {:ok, [], next_inj} ->
        {:ok, <<>>, next_inj}

      {:ok, [single], next_inj} ->
        {:ok, single, next_inj}

      {:ok, rev_acc, next_inj} ->
        {:ok, rev_acc |> Enum.reverse() |> IO.iodata_to_binary(), next_inj}

      {:reject, response, failed_inj} ->
        {:reject, response, failed_inj}

      {:error, reason, failed_inj} ->
        {:error, reason, failed_inj}
    end
  end

  defp do_stream_feed(%{mode: :failed} = inj, _chunk, _acc) do
    {:error, :already_failed, inj}
  end

  defp do_stream_feed(%{mode: :passthrough} = inj, <<>>, acc) do
    {:ok, acc, inj}
  end

  defp do_stream_feed(%{mode: :passthrough} = inj, chunk, acc) do
    {:ok, [chunk | acc], inj}
  end

  defp do_stream_feed(inj, <<>>, acc) do
    {:ok, acc, inj}
  end

  defp do_stream_feed(%{mode: :detect} = inj, chunk, acc) do
    route_config = get_route_config(inj.service, Map.get(inj, :backend))
    auth_mode = Map.get(route_config, :auth_mode, :passthrough)

    if auth_mode == :passthrough do
      {:ok, [chunk | acc], %{inj | mode: :passthrough}}
    else
      do_stream_feed(%{inj | mode: :headers}, chunk, acc)
    end
  end

  defp do_stream_feed(%{mode: :headers, buf: buf} = inj, chunk, acc) do
    combined = buf <> chunk

    case :binary.match(combined, "\r\n\r\n") do
      :nomatch ->
        if byte_size(combined) > @max_header_bytes do
          {:error, :header_too_large, %{inj | mode: :failed, buf: <<>>}}
        else
          case :binary.match(combined, "\r\n") do
            {pos, 2} ->
              <<first_line::binary-size(pos), _::binary>> = combined

              case validate_request_line(first_line) do
                :ok -> {:ok, acc, %{inj | buf: combined}}
                {:error, reason} -> {:error, reason, %{inj | mode: :failed, buf: <<>>}}
              end

            :nomatch ->
              {:ok, acc, %{inj | buf: combined}}
          end
        end

      {pos, 4} ->
        split = pos + 4

        if split > @max_header_bytes do
          {:error, :header_too_large, %{inj | mode: :failed, buf: <<>>}}
        else
          <<head::binary-size(split), rest::binary>> = combined
          process_request_head(inj, head, rest, acc)
        end
    end
  end

  defp do_stream_feed(%{mode: {:body, remaining}} = inj, chunk, acc) do
    size = byte_size(chunk)

    cond do
      size < remaining ->
        {:ok, [chunk | acc], %{inj | mode: {:body, remaining - size}}}

      size == remaining ->
        {:ok, [chunk | acc], %{inj | mode: :headers}}

      true ->
        <<body::binary-size(remaining), rest::binary>> = chunk
        do_stream_feed(%{inj | mode: :headers}, rest, [body | acc])
    end
  end

  defp do_stream_feed(%{mode: :chunk_size, buf: buf} = inj, chunk, acc) do
    combined = buf <> chunk

    case :binary.match(combined, "\r\n") do
      :nomatch ->
        size = byte_size(combined)

        if size > @max_chunk_line_bytes + 1 or
             (size == @max_chunk_line_bytes + 1 and not String.ends_with?(combined, "\r")) do
          {:error, :invalid_chunked_body, %{inj | mode: :failed, buf: <<>>}}
        else
          {:ok, acc, %{inj | buf: combined}}
        end

      {pos, 2} when pos > @max_chunk_line_bytes ->
        {:error, :invalid_chunked_body, %{inj | mode: :failed, buf: <<>>}}

      {pos, 2} ->
        <<line::binary-size(pos), "\r\n", rest::binary>> = combined

        case parse_chunk_size(line) do
          {:ok, 0} ->
            do_stream_feed(
              %{inj | mode: {:chunk_trailers, 0}, buf: <<>>},
              rest,
              ["\r\n", line | acc]
            )

          {:ok, n} ->
            do_stream_feed(
              %{inj | mode: {:chunk_data, n}, buf: <<>>},
              rest,
              ["\r\n", line | acc]
            )

          :error ->
            {:error, :invalid_chunked_body, %{inj | mode: :failed, buf: <<>>}}
        end
    end
  end

  defp do_stream_feed(%{mode: {:chunk_data, remaining}} = inj, chunk, acc) do
    size = byte_size(chunk)

    if size < remaining do
      {:ok, [chunk | acc], %{inj | mode: {:chunk_data, remaining - size}}}
    else
      <<data::binary-size(remaining), rest::binary>> = chunk
      do_stream_feed(%{inj | mode: :chunk_crlf, buf: <<>>}, rest, [data | acc])
    end
  end

  defp do_stream_feed(%{mode: :chunk_crlf, buf: buf} = inj, chunk, acc) do
    combined = buf <> chunk

    cond do
      byte_size(combined) < 2 ->
        {:ok, acc, %{inj | buf: combined}}

      match?(<<"\r\n", _::binary>>, combined) ->
        <<"\r\n", rest::binary>> = combined
        do_stream_feed(%{inj | mode: :chunk_size, buf: <<>>}, rest, ["\r\n" | acc])

      true ->
        {:error, :invalid_chunked_body, %{inj | mode: :failed, buf: <<>>}}
    end
  end

  defp do_stream_feed(%{mode: {:chunk_trailers, seen}} = inj, chunk, acc) do
    drain_chunk_trailers(inj, seen, inj.buf <> chunk, acc)
  end

  @doc """
  Build identity headers from an identity map.

  Returns a list of `{header_name, header_value}` tuples.
  Includes nonce and request ID for replay protection and audit trails.
  If no signing secret is configured, the signature header is omitted.
  """
  @spec build_headers(map() | String.t() | nil) :: [{String.t(), String.t()}]
  def build_headers(nil), do: build_headers(ZtlpGateway.TlsIdentity.anonymous_identity())

  def build_headers(identity_str) when is_binary(identity_str) do
    identity_str
    |> noise_identity_to_map()
    |> build_headers()
  end

  def build_headers(identity) when is_map(identity) do
    now = DateTime.utc_now() |> DateTime.to_iso8601()
    nonce = generate_nonce()
    request_id = generate_request_id()
    
    headers = [
      {"X-ZTLP-Node-ID", Map.get(identity, :node_id) || ""},
      {"X-ZTLP-Node-Name", Map.get(identity, :node_name) || ""},
      {"X-ZTLP-Zone", Map.get(identity, :zone) || ""},
      {"X-ZTLP-Authenticated", to_string(Map.get(identity, :authenticated, false))},
      {"X-ZTLP-Assurance", assurance_to_string(Map.get(identity, :assurance, :unknown))},
      {"X-ZTLP-Key-Source", Map.get(identity, :key_source) || "unknown"},
      {"X-ZTLP-Key-Attestation", if(Map.get(identity, :attestation_verified, false), do: "verified", else: "unverified")},
      {"X-ZTLP-Cert-Fingerprint", Map.get(identity, :cert_fingerprint) || ""},
      {"X-ZTLP-Cert-Serial", Map.get(identity, :cert_serial) || ""},
      {"X-ZTLP-Timestamp", now},
      {"X-ZTLP-Nonce", nonce},
      {"X-ZTLP-Request-ID", request_id}
    ]

    # Add signature if a signing secret is configured
    secret = ZtlpGateway.HeaderSigner.default_secret()

    if secret do
      sig = ZtlpGateway.HeaderSigner.sign(headers, secret)
      headers ++ [{"X-ZTLP-Signature", sig}]
    else
      Logger.warning(
        "[HttpHeaderInjector] No signing secret configured — X-ZTLP-Signature header omitted. " <>
          "Set ZTLP_HEADER_HMAC_SECRET or :header_signing_secret to enable signing."
      )
      headers
    end
  end

  @doc """
  Derive the zone from a resolved ZTLP device name.

  The zone is the name minus its first (device) label; a trailing dot is
  ignored. Unresolved identities (`unknown:<hex>`) and single-label names
  have no zone and yield `""`.

      iex> zone_of("dev1.defcon.ztlp")
      "defcon.ztlp"
  """
  @spec zone_of(String.t()) :: String.t()
  def zone_of("unknown:" <> _), do: ""
  def zone_of(name) when is_binary(name) do
    case name |> String.trim_trailing(".") |> String.split(".", parts: 2) do
      [_device, zone] when zone != "" -> zone
      _ -> ""
    end
  end

  @doc """
  Strip all X-ZTLP-* headers from HTTP request data.

  This prevents clients from forging identity headers.
  """
  @spec strip_ztlp_headers(binary()) :: binary()
  def strip_ztlp_headers(data) do
    case split_http_request(data) do
      {:ok, request_line, headers, body, _framing} ->
        filtered =
          Enum.reject(headers, fn {name, _} ->
            String.starts_with?(String.downcase(name), @ztlp_header_prefix)
          end)

        rebuild_http_request(request_line, filtered, body)

      _ ->
        data
    end
  end

  @doc """
  Generate a cryptographically random nonce.

  Returns 16 bytes hex-encoded (32 hex characters).
  """
  @spec generate_nonce() :: String.t()
  def generate_nonce do
    :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)
  end

  @doc """
  Generate a UUID v4 request identifier.
  """
  @spec generate_request_id() :: String.t()
  def generate_request_id do
    <<a::48, _v::4, b::12, _r::2, c::62>> = :crypto.strong_rand_bytes(16)

    <<a::48, 4::4, b::12, 2::2, c::62>>
    |> uuid_to_string()
  end

  # ── Internal ───────────────────────────────────────────────────────

  defp uuid_to_string(<<a::binary-4, b::binary-2, c::binary-2, d::binary-2, e::binary-6>>) do
    [Base.encode16(a, case: :lower),
     Base.encode16(b, case: :lower),
     Base.encode16(c, case: :lower),
     Base.encode16(d, case: :lower),
     Base.encode16(e, case: :lower)]
    |> Enum.join("-")
  end

  defp process_request_head(inj, head, rest, acc) do
    route_config = get_route_config(inj.service, Map.get(inj, :backend))
    auth_mode = Map.get(route_config, :auth_mode, :passthrough)

    case authorize_request(auth_mode, route_config, inj.identity) do
      {:reject, response} ->
        {:reject, response, %{inj | mode: :failed, buf: <<>>}}

      :ok ->
        case inject_headers_with_framing(head, inj.identity) do
          {:ok, injected, framing} ->
            next_mode =
              case framing do
                :chunked -> :chunk_size
                {:content_length, 0} -> :headers
                {:content_length, n} -> {:body, n}
              end

            do_stream_feed(%{inj | mode: next_mode, buf: <<>>}, rest, [injected | acc])

          {:error, reason} ->
            {:error, reason, %{inj | mode: :failed, buf: <<>>}}
        end
    end
  end

  defp authorize_request(:enforce, route_config, identity) do
    case normalize_identity(identity) do
      %{} = id_map ->
        if Map.get(id_map, :authenticated, false) do
          min_assurance = Map.get(route_config, :min_assurance, :unknown)

          if ZtlpGateway.TlsIdentity.meets_assurance?(id_map, min_assurance) do
            :ok
          else
            {:reject, build_403_response("Insufficient assurance level")}
          end
        else
          {:reject, build_401_response()}
        end

      nil ->
        {:reject, build_401_response()}
    end
  end

  defp authorize_request(_mode, _route_config, _identity), do: :ok

  defp normalize_identity(nil), do: nil
  defp normalize_identity(""), do: nil
  defp normalize_identity(identity) when is_map(identity), do: identity
  defp normalize_identity(identity_str) when is_binary(identity_str), do: noise_identity_to_map(identity_str)
  defp normalize_identity(_), do: nil

  defp noise_identity_to_map("unknown:" <> hex = identity_str) do
    %{
      node_id: hex,
      node_name: identity_str,
      zone: "",
      authenticated: false,
      assurance: :unknown,
      key_source: "ztlp-noise",
      attestation_verified: false,
      cert_fingerprint: "",
      cert_serial: ""
    }
  end

  defp noise_identity_to_map(identity_str) do
    %{
      node_id: identity_str,
      node_name: identity_str,
      zone: zone_of(identity_str),
      authenticated: true,
      assurance: :software,
      key_source: "ztlp-noise",
      attestation_verified: false,
      cert_fingerprint: "",
      cert_serial: ""
    }
  end

  defp parse_chunk_size(line) do
    case String.split(line, ";", parts: 2) do
      [raw_size] ->
        parse_chunk_size_hex(raw_size)

      [raw_size, ext_part] ->
        with {:ok, n} <- parse_chunk_size_hex(raw_size),
             :ok <- validate_chunk_extensions(";" <> ext_part) do
          {:ok, n}
        else
          _ -> :error
        end
    end
  end

  defp parse_chunk_size_hex(raw_size) do
    size_part = trim_ows(raw_size)

    if size_part != "" and Regex.match?(~r/^[0-9A-Fa-f]+\z/, size_part) do
      case Integer.parse(size_part, 16) do
        {n, ""} -> {:ok, n}
        _ -> :error
      end
    else
      :error
    end
  end

  # RFC 9112 §7.1.1:
  #   chunk-ext      = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
  #   chunk-ext-name = token
  #   chunk-ext-val  = token / quoted-string
  defp validate_chunk_extensions(<<>>), do: :ok

  defp validate_chunk_extensions(bin) do
    bin = skip_ows(bin)

    case bin do
      <<>> ->
        :ok

      <<";", rest::binary>> ->
        rest = skip_ows(rest)

        case take_token(rest) do
          {<<>>, _} ->
            :error

          {_name, after_name} ->
            after_name = skip_ows(after_name)

            case after_name do
              <<"=", after_eq::binary>> ->
                after_eq = skip_ows(after_eq)

                case consume_chunk_ext_val(after_eq) do
                  {:ok, tail} -> validate_chunk_extensions(tail)
                  :error -> :error
                end

              <<>> ->
                :ok

              <<";", _::binary>> ->
                validate_chunk_extensions(after_name)

              _ ->
                :error
            end
        end

      _ ->
        :error
    end
  end

  defp skip_ows(<<b, rest::binary>>) when b in [0x20, 0x09], do: skip_ows(rest)
  defp skip_ows(bin), do: bin

  defp take_token(bin), do: take_token(bin, <<>>)

  defp take_token(<<b, rest::binary>>, acc)
       when (b >= ?0 and b <= ?9) or (b >= ?A and b <= ?Z) or (b >= ?a and b <= ?z) or
              b in [?!, ?#, ?$, ?%, ?&, ?', ?*, ?+, ?-, ?., ?^, ?_, ?`, ?|, ?~] do
    take_token(rest, <<acc::binary, b>>)
  end

  defp take_token(rest, acc), do: {acc, rest}

  defp consume_chunk_ext_val(<<"\"", rest::binary>>), do: consume_quoted_string(rest)

  defp consume_chunk_ext_val(bin) do
    case take_token(bin) do
      {<<>>, _} -> :error
      {_val, tail} -> {:ok, tail}
    end
  end

  defp consume_quoted_string(<<"\"", rest::binary>>), do: {:ok, rest}

  defp consume_quoted_string(<<"\\", b, rest::binary>>)
       when b == 0x09 or (b >= 0x20 and b <= 0x7E) or b >= 0x80 do
    consume_quoted_string(rest)
  end

  defp consume_quoted_string(<<b, rest::binary>>)
       when b != ?\\ and b != ?" and (b == 0x09 or (b >= 0x20 and b <= 0x7E) or b >= 0x80) do
    consume_quoted_string(rest)
  end

  defp consume_quoted_string(_), do: :error

  defp drain_chunk_trailers(inj, seen, buf, acc) do
    case :binary.match(buf, "\r\n") do
      :nomatch ->
        if seen + byte_size(buf) > @max_header_bytes do
          {:error, :invalid_chunked_body, %{inj | mode: :failed, buf: <<>>}}
        else
          {:ok, acc, %{inj | mode: {:chunk_trailers, seen}, buf: buf}}
        end

      {pos, 2} ->
        new_seen = seen + pos + 2

        if new_seen > @max_header_bytes do
          {:error, :invalid_chunked_body, %{inj | mode: :failed, buf: <<>>}}
        else
          if pos == 0 do
            <<"\r\n", rest::binary>> = buf
            do_stream_feed(%{inj | mode: :headers, buf: <<>>}, rest, ["\r\n" | acc])
          else
            <<line::binary-size(pos), "\r\n", rest::binary>> = buf

            case parse_header_line(line) do
              {:ok, {name, _value}} ->
                next_acc =
                  if String.starts_with?(String.downcase(name), @ztlp_header_prefix) do
                    acc
                  else
                    ["\r\n", line | acc]
                  end

                drain_chunk_trailers(inj, new_seen, rest, next_acc)

              {:error, _reason} ->
                {:error, :invalid_chunked_body, %{inj | mode: :failed, buf: <<>>}}
            end
          end
        end
    end
  end

  defp inject_headers(data, identity) do
    case inject_headers_with_framing(data, identity) do
      {:ok, rewritten, _framing} -> {:ok, rewritten}
      {:error, reason} -> {:error, reason}
    end
  end

  defp inject_headers_with_framing(data, identity) do
    case split_http_request(data) do
      {:ok, request_line, headers, body, framing} ->
        # Strip existing X-ZTLP-* headers (anti-forgery) as well as
        # hop-by-hop Connection / Keep-Alive / Upgrade headers so the
        # backend closes after the request and cannot keep-alive bypass.
        filtered =
          Enum.reject(headers, fn {name, _} ->
            lower = String.downcase(name)

            String.starts_with?(lower, @ztlp_header_prefix) or
              lower in ["connection", "keep-alive", "upgrade"]
          end)

        # Add identity headers
        identity_headers = build_headers(identity)

        # Force Connection: close and include X-Forwarded-* for Rails/Bootstrap
        forward_headers = [
          {"Connection", "close"},
          {"X-Forwarded-Proto", "https"},
          {"X-Forwarded-Ssl", "on"}
        ]

        all_headers = filtered ++ identity_headers ++ forward_headers

        {:ok, rebuild_http_request(request_line, all_headers, body), framing}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp split_http_request(data) when is_binary(data) do
    case :binary.split(data, "\r\n\r\n") do
      [head, body] ->
        if byte_size(head) + 4 > @max_header_bytes do
          {:error, :header_too_large}
        else
          case String.split(head, "\r\n") do
            [request_line | header_lines] ->
              with :ok <- validate_request_line(request_line),
                   {:ok, headers} <- parse_headers_strict(header_lines),
                   {:ok, framing} <- parse_framing(headers) do
                {:ok, request_line, headers, body, framing}
              end

            _ ->
              {:error, :invalid_http}
          end
        end

      _ ->
        {:error, :invalid_http}
    end
  end

  defp validate_request_line(line) do
    if Regex.match?(@request_line_regex, line) do
      :ok
    else
      {:error, :invalid_http}
    end
  end

  defp parse_headers_strict(header_lines) when length(header_lines) > @max_headers do
    {:error, :too_many_headers}
  end

  defp parse_headers_strict(header_lines) do
    Enum.reduce_while(header_lines, {:ok, []}, fn line, {:ok, acc} ->
      case parse_header_line(line) do
        {:ok, header} -> {:cont, {:ok, [header | acc]}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      err -> err
    end
  end

  defp parse_header_line(line) do
    case String.split(line, ":", parts: 2) do
      [name, value] ->
        if Regex.match?(@header_name_regex, name) and valid_header_value?(value) do
          {:ok, {name, trim_ows(value)}}
        else
          {:error, :invalid_http}
        end

      _ ->
        {:error, :invalid_http}
    end
  end

  # RFC 9110 §5.5: field values may contain HTAB (0x09), SP (0x20), VCHAR (0x21..0x7E),
  # and obs-text (0x80..0xFF). Reject NUL, bare CR, bare LF, and all other CTL bytes
  # before trimming or rebuilding.
  defp valid_header_value?(<<>>), do: true

  defp valid_header_value?(<<byte, rest::binary>>)
       when byte == 0x09 or (byte >= 0x20 and byte <= 0x7E) or byte >= 0x80 do
    valid_header_value?(rest)
  end

  defp valid_header_value?(_), do: false

  defp trim_ows(value) do
    Regex.replace(~r/^[ \t]+|[ \t]+$/, value, "")
  end

  defp parse_framing(headers) do
    init = %{has_te: false, te_tokens: [], content_length: nil}

    Enum.reduce_while(headers, {:ok, init}, fn {name, value}, {:ok, acc} ->
      case String.downcase(name) do
        "transfer-encoding" ->
          tokens =
            value
            |> String.split(",")
            |> Enum.map(&String.trim/1)
            |> Enum.reject(&(&1 == ""))
            |> Enum.map(&String.downcase/1)

          if tokens == [] do
            {:halt, {:error, :ambiguous_framing}}
          else
            {:cont, {:ok, %{acc | has_te: true, te_tokens: acc.te_tokens ++ tokens}}}
          end

        "content-length" ->
          parse_content_length_value(value, acc)

        _ ->
          {:cont, {:ok, acc}}
      end
    end)
    |> case do
      {:error, reason} ->
        {:error, reason}

      {:ok, %{has_te: true, content_length: cl}} when cl != nil ->
        {:error, :ambiguous_framing}

      {:ok, %{has_te: true, te_tokens: tokens}} ->
        chunked_count = Enum.count(tokens, &(&1 == "chunked"))

        if chunked_count == 1 and List.last(tokens) == "chunked" do
          {:ok, :chunked}
        else
          {:error, :ambiguous_framing}
        end

      {:ok, %{has_te: false, content_length: cl}} ->
        {:ok, {:content_length, cl || 0}}
    end
  end

  defp parse_content_length_value(value, acc) do
    parts =
      value
      |> String.split(",")
      |> Enum.map(&String.trim/1)

    Enum.reduce_while(parts, {:ok, acc}, fn part, {:ok, cur} ->
      if Regex.match?(~r/^[0-9]+$/, part) do
        parsed = String.to_integer(part)

        case cur.content_length do
          nil -> {:cont, {:ok, %{cur | content_length: parsed}}}
          ^parsed -> {:cont, {:ok, cur}}
          _other -> {:halt, {:error, :ambiguous_framing}}
        end
      else
        {:halt, {:error, :ambiguous_framing}}
      end
    end)
    |> case do
      {:ok, updated} -> {:cont, {:ok, updated}}
      {:error, reason} -> {:halt, {:error, reason}}
    end
  end

  defp rebuild_http_request(request_line, headers, body) do
    header_lines = Enum.map(headers, fn {name, value} -> "#{name}: #{value}" end)
    [request_line | header_lines]
    |> Enum.join("\r\n")
    |> Kernel.<>("\r\n\r\n")
    |> Kernel.<>(body)
  end

  defp build_401_response do
    body = "Client cert required.\r\n"

    "HTTP/1.1 401 Unauthorized\r\n" <>
      "Content-Type: text/plain\r\n" <>
      "Content-Length: #{byte_size(body)}\r\n" <>
      "Connection: close\r\n" <>
      "\r\n" <>
      body
  end

  defp build_403_response(reason) do
    body = reason <> "\r\n"
    "HTTP/1.1 403 Forbidden\r\n" <>
    "Content-Type: text/plain\r\n" <>
    "Content-Length: #{byte_size(body)}\r\n" <>
    "Connection: close\r\n" <>
    "\r\n" <>
    body
  end

  defp get_route_config(service, backend \\ nil)
  defp get_route_config(nil, nil), do: %{auth_mode: :identity}

  # Greptile P1 fix: when the session supplies a matched ROUTE (a map with
  # :auth_mode from SniRouter.resolve_with_route/1), it MUST take precedence
  # over the service-name lookup. Previously this clause only handled
  # service=nil, so when service was an alias that collided with another
  # route's hostname, lookup_sni_route(service) would find the WRONG route
  # (e.g., a :passthrough route instead of the selected :enforce route) and
  # forward client-supplied X-ZTLP-* headers unchanged to the protected
  # backend. The fix checks whether the supplied backend is a route map
  # (has :auth_mode) and uses it directly, bypassing the lossy service lookup.
  defp get_route_config(service, backend) when is_map(backend) do
    case Map.fetch(backend, :auth_mode) do
      {:ok, _} -> route_config_from_backend(backend)
      :error -> route_config_from_service_lookup(service, backend)
    end
  end

  defp get_route_config(service, backend) do
    route_config_from_service_lookup(service, backend)
  end

  defp route_config_from_service_lookup(service, backend) do
    case lookup_sni_route(service) do
      {:ok, route} ->
        route

      :not_found ->
        case backend || find_configured_backend(service) do
          %{} = matched_backend -> route_config_from_backend(matched_backend)
          nil -> %{auth_mode: :identity}
        end
    end
  end

  defp lookup_sni_route(service) do
    if :ets.info(:ztlp_sni_routes) == :undefined do
      :not_found
    else
      try do
        case ZtlpGateway.SniRouter.get_route(service) do
          {:ok, route} -> {:ok, route}
          _ -> :not_found
        end
      rescue
        _e in ArgumentError -> :not_found
      end
    end
  end

  defp find_configured_backend(service) when is_binary(service) do
    ZtlpGateway.Config.get(:backends)
    |> Enum.find(fn
      %{name: ^service} -> true
      _ -> false
    end)
  end

  defp find_configured_backend(_), do: nil

  defp route_config_from_backend(backend) when is_map(backend) do
    cond do
      Map.get(backend, :auth_mode) in [:passthrough, :identity, :enforce] ->
        %{
          auth_mode: Map.get(backend, :auth_mode),
          min_assurance: Map.get(backend, :min_assurance, :unknown)
        }

      Map.get(backend, :http_inject) == false ->
        %{auth_mode: :passthrough}

      Map.get(backend, :http_inject) == true ->
        %{auth_mode: :identity}

      Map.get(backend, :protocol) in [:http, :https] ->
        %{auth_mode: :identity}

      non_http_backend?(backend) ->
        %{auth_mode: :passthrough}

      true ->
        %{auth_mode: :identity}
    end
  end

  defp non_http_backend?(backend) do
    protocol = Map.get(backend, :protocol)
    name = Map.get(backend, :name)
    port = Map.get(backend, :port)

    (protocol != nil and protocol not in [:tcp, :http, :https]) or
      non_http_service_name?(name) or
      (is_integer(port) and MapSet.member?(@non_http_ports, port))
  end

  defp non_http_service_name?(name) when is_binary(name) do
    lower = String.downcase(name)

    MapSet.member?(@non_http_service_names, lower) or
      Enum.any?(@non_http_service_prefixes, &String.starts_with?(lower, &1))
  end

  defp non_http_service_name?(_), do: false

  defp assurance_to_string(:hardware), do: "hardware"
  defp assurance_to_string(:device_bound), do: "device-bound"
  defp assurance_to_string(:software), do: "software"
  defp assurance_to_string(:unknown), do: "unknown"
  defp assurance_to_string(_), do: "unknown"

  @deprecated "Protocol detection is now driven by route/backend configuration, not first-byte sniffing."
  @doc """
  Basic protocol sniffing to detect if a raw TCP payload looks like a safe
  HTTP request, rather than an SSH/RDP connection stream. 
  """
  def http_request?(<<method, _::binary>>) when method in [?G, ?P, ?H, ?D, ?O, ?T, ?C], do: true
  def http_request?(_), do: false
end
