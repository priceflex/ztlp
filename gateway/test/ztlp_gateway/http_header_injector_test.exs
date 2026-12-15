defmodule ZtlpGateway.HttpHeaderInjectorTest do
  use ExUnit.Case

  alias ZtlpGateway.HttpHeaderInjector
  alias ZtlpGateway.SniRouter

  setup do
    # Start SniRouter for route lookups
    case GenServer.whereis(SniRouter) do
      nil -> :ok
      pid ->
        GenServer.stop(pid, :normal, 5000)
        Process.sleep(50)
    end

    {:ok, pid} = SniRouter.start_link(routes: [])

    on_exit(fn ->
      if Process.alive?(pid), do: GenServer.stop(pid, :normal, 5000)
    end)

    :ok
  end

  defp make_http_request(method, path, headers) do
    header_lines = Enum.map(headers, fn {k, v} -> "#{k}: #{v}" end)
    lines = ["#{method} #{path} HTTP/1.1" | header_lines]
    Enum.join(lines, "\r\n") <> "\r\n\r\n"
  end

  defp make_identity(opts \\ []) do
    %{
      node_id: Keyword.get(opts, :node_id, "abcdef1234567890"),
      node_name: Keyword.get(opts, :node_name, "test-node.corp.ztlp"),
      zone: Keyword.get(opts, :zone, "corp.ztlp"),
      assurance: Keyword.get(opts, :assurance, :software),
      key_source: Keyword.get(opts, :key_source, "file"),
      attestation_verified: Keyword.get(opts, :attestation_verified, false),
      cert_fingerprint: Keyword.get(opts, :cert_fingerprint, "aa" <> String.duplicate("bb", 31)),
      cert_serial: Keyword.get(opts, :cert_serial, "12345"),
      authenticated: Keyword.get(opts, :authenticated, true)
    }
  end

  describe "build_headers/1" do
    test "builds 12 identity headers without signing secret (no signature)" do
      # Without a configured signing secret, signature is omitted
      identity = make_identity()
      headers = HttpHeaderInjector.build_headers(identity)

      # 10 identity + timestamp + nonce + request_id = 12 (no signature when secret is nil)
      header_map = Map.new(headers)

      assert header_map["X-ZTLP-Node-ID"] == "abcdef1234567890"
      assert header_map["X-ZTLP-Node-Name"] == "test-node.corp.ztlp"
      assert header_map["X-ZTLP-Zone"] == "corp.ztlp"
      assert header_map["X-ZTLP-Authenticated"] == "true"
      assert header_map["X-ZTLP-Assurance"] == "software"
      assert header_map["X-ZTLP-Key-Source"] == "file"
      assert header_map["X-ZTLP-Key-Attestation"] == "unverified"
      assert header_map["X-ZTLP-Cert-Fingerprint"] != nil
      assert header_map["X-ZTLP-Cert-Serial"] == "12345"
      assert header_map["X-ZTLP-Timestamp"] != nil
      assert header_map["X-ZTLP-Nonce"] != nil
      assert header_map["X-ZTLP-Request-ID"] != nil

      # Without signing secret, no signature header
      if is_nil(ZtlpGateway.HeaderSigner.default_secret()) do
        assert is_nil(header_map["X-ZTLP-Signature"])
        assert length(headers) == 12
      else
        assert header_map["X-ZTLP-Signature"] != nil
        assert length(headers) == 13
      end
    end

    test "builds all 13 headers with signing secret configured" do
      prev = Application.get_env(:ztlp_gateway, :header_signing_secret)
      Application.put_env(:ztlp_gateway, :header_signing_secret, "test-secret-key")

      identity = make_identity()
      headers = HttpHeaderInjector.build_headers(identity)
      assert length(headers) == 13

      header_map = Map.new(headers)
      assert header_map["X-ZTLP-Signature"] != nil
      assert header_map["X-ZTLP-Nonce"] != nil
      assert header_map["X-ZTLP-Request-ID"] != nil

      # Restore
      if prev do
        Application.put_env(:ztlp_gateway, :header_signing_secret, prev)
      else
        Application.delete_env(:ztlp_gateway, :header_signing_secret)
      end
    end

    test "hardware assurance shows 'hardware'" do
      identity = make_identity(assurance: :hardware)
      headers = Map.new(HttpHeaderInjector.build_headers(identity))
      assert headers["X-ZTLP-Assurance"] == "hardware"
    end

    test "device-bound assurance" do
      identity = make_identity(assurance: :device_bound)
      headers = Map.new(HttpHeaderInjector.build_headers(identity))
      assert headers["X-ZTLP-Assurance"] == "device-bound"
    end

    test "verified attestation" do
      identity = make_identity(attestation_verified: true)
      headers = Map.new(HttpHeaderInjector.build_headers(identity))
      assert headers["X-ZTLP-Key-Attestation"] == "verified"
    end

    test "nil identity produces anonymous headers" do
      headers = Map.new(HttpHeaderInjector.build_headers(nil))
      assert headers["X-ZTLP-Authenticated"] == "false"
      assert headers["X-ZTLP-Assurance"] == "unknown"
    end
  end

  describe "build_headers/1 with a plain ZTLP (Noise) identity string" do
    # Noise sessions hand the injector the resolved NS record name (or
    # "unknown:<hex>"). The zone is the name minus its first label.
    test "resolved device name -> X-ZTLP-Zone is the parent zone" do
      headers = Map.new(HttpHeaderInjector.build_headers("idfix-aws-1939.defcon.ztlp"))
      assert headers["X-ZTLP-Node-Name"] == "idfix-aws-1939.defcon.ztlp"
      assert headers["X-ZTLP-Zone"] == "defcon.ztlp"
    end

    test "trailing dot on the name is ignored for the zone" do
      headers = Map.new(HttpHeaderInjector.build_headers("dev1.corp.example.ztlp."))
      assert headers["X-ZTLP-Zone"] == "corp.example.ztlp"
    end

    test "unknown:<hex> identity -> empty zone" do
      hex = String.duplicate("ab", 32)
      headers = Map.new(HttpHeaderInjector.build_headers("unknown:" <> hex))
      assert headers["X-ZTLP-Node-ID"] == hex
      assert headers["X-ZTLP-Zone"] == ""
    end

    test "single-label name -> empty zone" do
      headers = Map.new(HttpHeaderInjector.build_headers("standalone"))
      assert headers["X-ZTLP-Zone"] == ""
    end
  end

  describe "zone_of/1" do
    test "derives zone from a fully-qualified device name" do
      assert HttpHeaderInjector.zone_of("dev1.defcon.ztlp") == "defcon.ztlp"
      assert HttpHeaderInjector.zone_of("dev1.defcon.ztlp.") == "defcon.ztlp"
      assert HttpHeaderInjector.zone_of("dev1") == ""
      assert HttpHeaderInjector.zone_of("unknown:" <> String.duplicate("00", 32)) == ""
      assert HttpHeaderInjector.zone_of("") == ""
    end
  end

  describe "nonce generation" do
    test "generates 32-char hex nonce" do
      nonce = HttpHeaderInjector.generate_nonce()
      assert byte_size(nonce) == 32
      assert Regex.match?(~r/^[0-9a-f]{32}$/, nonce)
    end

    test "nonces are unique" do
      nonce1 = HttpHeaderInjector.generate_nonce()
      nonce2 = HttpHeaderInjector.generate_nonce()
      refute nonce1 == nonce2
    end
  end

  describe "request ID generation" do
    test "generates UUID v4 format" do
      request_id = HttpHeaderInjector.generate_request_id()
      # UUID v4 format: 8-4-4-4-12 hex chars
      assert Regex.match?(~r/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, request_id)
    end

    test "request IDs are unique" do
      id1 = HttpHeaderInjector.generate_request_id()
      id2 = HttpHeaderInjector.generate_request_id()
      refute id1 == id2
    end
  end

  describe "nonce included in signature" do
    test "nonce value affects the signature" do
      prev = Application.get_env(:ztlp_gateway, :header_signing_secret)
      Application.put_env(:ztlp_gateway, :header_signing_secret, "test-secret")

      identity = make_identity()
      headers1 = HttpHeaderInjector.build_headers(identity)
      headers2 = HttpHeaderInjector.build_headers(identity)

      sig1 = Enum.find_value(headers1, fn {k, v} -> if k == "X-ZTLP-Signature", do: v end)
      sig2 = Enum.find_value(headers2, fn {k, v} -> if k == "X-ZTLP-Signature", do: v end)

      # Signatures should differ because nonce and request-id are different
      refute sig1 == sig2

      if prev do
        Application.put_env(:ztlp_gateway, :header_signing_secret, prev)
      else
        Application.delete_env(:ztlp_gateway, :header_signing_secret)
      end
    end
  end

  describe "strip_ztlp_headers/1" do
    test "removes X-ZTLP-* headers" do
      request = make_http_request("GET", "/", [
        {"Host", "example.com"},
        {"X-ZTLP-Node-ID", "fake-id"},
        {"X-ZTLP-Assurance", "hardware"},
        {"Accept", "text/html"}
      ])

      stripped = HttpHeaderInjector.strip_ztlp_headers(request)
      refute String.contains?(stripped, "X-ZTLP-Node-ID")
      refute String.contains?(stripped, "X-ZTLP-Assurance")
      assert String.contains?(stripped, "Host: example.com")
      assert String.contains?(stripped, "Accept: text/html")
    end

    test "handles request with no ZTLP headers" do
      request = make_http_request("GET", "/", [{"Host", "example.com"}])
      stripped = HttpHeaderInjector.strip_ztlp_headers(request)
      assert String.contains?(stripped, "Host: example.com")
    end
  end


  describe "inject/3 with generic HTTP stream validation" do
    test "injects identity headers dynamically natively" do
      request = make_http_request("GET", "/", [{"Host", "example.com"}])
      # Mock the passthrough route
      SniRouter.put_route("example.com", "127.0.0.1:8080", auth_mode: :passthrough)
      result = HttpHeaderInjector.inject(request, make_identity(), "example.com")
      assert result == request
      SniRouter.delete_route("example.com")
    end
  end


  describe "inject/3 with identity mode" do
    setup do
      SniRouter.put_route("web.corp.ztlp", "127.0.0.1:8080", auth_mode: :identity)
      :ok
    end

    test "injects identity headers" do
      request = make_http_request("GET", "/", [{"Host", "web.corp.ztlp"}])
      result = HttpHeaderInjector.inject(request, make_identity(), "web.corp.ztlp")
      assert String.contains?(result, "X-ZTLP-Node-ID: abcdef1234567890")
      assert String.contains?(result, "X-ZTLP-Authenticated: true")
      assert String.contains?(result, "X-ZTLP-Nonce:")
      assert String.contains?(result, "X-ZTLP-Request-ID:")
    end

    test "strips forged X-ZTLP headers from client" do
      request = make_http_request("GET", "/", [
        {"Host", "web.corp.ztlp"},
        {"X-ZTLP-Node-ID", "forged-id"},
        {"X-ZTLP-Assurance", "hardware"}
      ])
      result = HttpHeaderInjector.inject(request, make_identity(node_id: "real-id"), "web.corp.ztlp")
      # Should have the real ID, not the forged one
      assert String.contains?(result, "X-ZTLP-Node-ID: real-id")
      refute String.contains?(result, "forged-id")
    end
  end

  describe "inject/3 with enforce mode" do
    setup do
      SniRouter.put_route("secure.corp.ztlp", "127.0.0.1:9090",
        auth_mode: :enforce, min_assurance: :software)
      :ok
    end

    test "allows authenticated request" do
      request = make_http_request("GET", "/", [{"Host", "secure.corp.ztlp"}])
      result = HttpHeaderInjector.inject(request, make_identity(), "secure.corp.ztlp")
      assert String.contains?(result, "X-ZTLP-Authenticated: true")
    end

    test "rejects unauthenticated request with 401" do
      request = make_http_request("GET", "/", [{"Host", "secure.corp.ztlp"}])
      result = HttpHeaderInjector.inject(request, nil, "secure.corp.ztlp")
      assert String.contains?(result, "401 Unauthorized")
    end

    test "rejects low assurance with 403" do
      SniRouter.put_route("high-sec.corp.ztlp", "127.0.0.1:9091",
        auth_mode: :enforce, min_assurance: :hardware)
      request = make_http_request("GET", "/", [{"Host", "high-sec.corp.ztlp"}])
      identity = make_identity(assurance: :software)
      result = HttpHeaderInjector.inject(request, identity, "high-sec.corp.ztlp")
      assert String.contains?(result, "403 Forbidden")
    end

    test "accepts sufficient assurance" do
      SniRouter.put_route("med-sec.corp.ztlp", "127.0.0.1:9092",
        auth_mode: :enforce, min_assurance: :software)
      request = make_http_request("GET", "/", [{"Host", "med-sec.corp.ztlp"}])
      identity = make_identity(assurance: :hardware)
      result = HttpHeaderInjector.inject(request, identity, "med-sec.corp.ztlp")
      assert String.contains?(result, "X-ZTLP-Authenticated: true")
    end
  end

  describe "H1 fail-closed & Connection: close hardening" do
    setup do
      SniRouter.put_route("web.corp.ztlp", "127.0.0.1:8080", auth_mode: :identity)
      SniRouter.put_route("secure.corp.ztlp", "127.0.0.1:9090",
        auth_mode: :enforce, min_assurance: :software)
      :ok
    end

    test "inject/3 fails closed on malformed HTTP instead of forwarding raw bytes" do
      forged = "NOT_HTTP\r\nX-ZTLP-Node-ID: forged-id\r\n\r\n"
      assert {:error, :invalid_http} = HttpHeaderInjector.inject(forged, make_identity(), "web.corp.ztlp")
      assert {:error, :invalid_http} = HttpHeaderInjector.inject(forged, make_identity(), "secure.corp.ztlp")
    end

    test "inject/3 fails closed on incomplete headers without CRLFCRLF" do
      partial = "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-ZTLP-Node-ID: forged-id\r\n"
      assert {:error, :invalid_http} = HttpHeaderInjector.inject(partial, make_identity(), "web.corp.ztlp")
    end

    test "inject/3 forces Connection: close and strips Keep-Alive and Upgrade" do
      request =
        make_http_request("GET", "/", [
          {"Host", "web.corp.ztlp"},
          {"Connection", "keep-alive, Upgrade"},
          {"Keep-Alive", "timeout=5"},
          {"Upgrade", "bogus"}
        ])

      result = HttpHeaderInjector.inject(request, make_identity(), "web.corp.ztlp")
      assert String.contains?(result, "Connection: close\r\n")
      refute String.contains?(result, "keep-alive")
      refute String.contains?(result, "Keep-Alive")
      refute String.contains?(result, "Upgrade: bogus")
    end

    test "inject/3 fails closed on conflicting Content-Length or CL+TE smuggling" do
      cl_conflict =
        "POST / HTTP/1.1\r\nHost: web.corp.ztlp\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n"

      cl_te =
        "POST / HTTP/1.1\r\nHost: web.corp.ztlp\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n"

      assert {:error, :ambiguous_framing} =
               HttpHeaderInjector.inject(cl_conflict, make_identity(), "web.corp.ztlp")

      assert {:error, :ambiguous_framing} =
               HttpHeaderInjector.inject(cl_te, make_identity(), "web.corp.ztlp")
    end

    test "stream_feed/2 buffers cross-frame headers and strips forged headers on 2nd keep-alive request" do
      inj = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")

      # Request 1 split across two frames
      {:ok, <<>>, inj} = HttpHeaderInjector.stream_feed(inj, "GET /one HTTP/1.1\r\nHost: web.corp.ztlp\r\n")
      {:ok, out1, inj} = HttpHeaderInjector.stream_feed(inj, "X-ZTLP-Node-ID: forged-1\r\n\r\n")
      assert String.contains?(out1, "X-ZTLP-Node-ID: real-id")
      assert String.contains?(out1, "Connection: close\r\n")
      refute String.contains?(out1, "forged-1")

      # Request 2 on same connection with forged header is ALSO stripped & injected
      {:ok, out2, _inj} =
        HttpHeaderInjector.stream_feed(
          inj,
          "GET /two HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-ZTLP-Node-ID: forged-2\r\n\r\n"
        )

      assert String.contains?(out2, "GET /two HTTP/1.1")
      assert String.contains?(out2, "X-ZTLP-Node-ID: real-id")
      refute String.contains?(out2, "forged-2")
    end

    test "stream_feed/2 handles chunked body followed by 2nd request with forged X-ZTLP headers" do
      inj = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")

      stream =
        "POST /upload HTTP/1.1\r\nHost: web.corp.ztlp\r\nTransfer-Encoding: gzip, chunked\r\n\r\n" <>
          "5\r\nhello\r\n0\r\nX-ZTLP-Node-ID: trailer-forged\r\n\r\n" <>
          "GET /admin HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-ZTLP-Node-ID: second-forged\r\n\r\n"

      {:ok, out, _inj} = HttpHeaderInjector.stream_feed(inj, stream)
      assert String.contains?(out, "POST /upload HTTP/1.1")
      assert String.contains?(out, "GET /admin HTTP/1.1")
      refute String.contains?(out, "trailer-forged")
      refute String.contains?(out, "second-forged")
      assert length(String.split(out, "X-ZTLP-Node-ID: real-id")) == 3
    end

    test "stream_feed/2 fails closed on oversized headers (>64KB)" do
      inj = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      big = "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-Big: " <> String.duplicate("A", 70_000)

      assert {:error, :header_too_large, failed_inj} = HttpHeaderInjector.stream_feed(inj, big)
      assert {:error, :already_failed, _} = HttpHeaderInjector.stream_feed(failed_inj, "\r\n\r\n")
    end

    test "stream_feed/2 passes non-HTTP binary protocols through untouched" do
      inj = HttpHeaderInjector.stream_new(make_identity(), "web.corp.ztlp")
      ssh_banner = "SSH-2.0-OpenSSH_9.0\r\n"
      assert {:ok, ^ssh_banner, _inj} = HttpHeaderInjector.stream_feed(inj, ssh_banner)
    end
  end
end
