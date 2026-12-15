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
      if Process.alive?(pid) do
        try do
          GenServer.stop(pid, :normal, 5000)
        catch
          :exit, _ -> :ok
        end
      end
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

    test "stream_feed/2 passes non-HTTP binary protocols through untouched on passthrough routes" do
      SniRouter.put_route("ssh.corp.ztlp", "127.0.0.1:22", auth_mode: :passthrough)
      inj = HttpHeaderInjector.stream_new(make_identity(), "ssh.corp.ztlp")
      ssh_banner = "SSH-2.0-OpenSSH_9.0\r\n"
      assert {:ok, ^ssh_banner, %{mode: :passthrough}} = HttpHeaderInjector.stream_feed(inj, ssh_banner)
    end
  end

  describe "CR #151 regression tests (#1-#5)" do
    setup do
      SniRouter.put_route("web.corp.ztlp", "127.0.0.1:8080", auth_mode: :identity)
      SniRouter.put_route("secure.corp.ztlp", "127.0.0.1:9090",
        auth_mode: :enforce, min_assurance: :device_bound)
      SniRouter.put_route("hw.corp.ztlp", "127.0.0.1:9091",
        auth_mode: :enforce, min_assurance: :hardware)
      SniRouter.put_route("raw.corp.ztlp", "127.0.0.1:2222", auth_mode: :passthrough)
      :ok
    end

    # Finding #1: Do not use method first byte to disable identity injection
    test "#1 WebDAV methods (MOVE, PROPFIND, MKCOL, LOCK, UNLOCK, REPORT) are injected and stripped on :identity and :enforce routes" do
      for method <- ["MOVE", "PROPFIND", "MKCOL", "LOCK", "UNLOCK", "REPORT"] do
        inj = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id", assurance: :device_bound), "web.corp.ztlp")

        req1 =
          "#{method} /dav/item HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-ZTLP-Node-ID: forged\r\n\r\n"

        {:ok, out1, inj} = HttpHeaderInjector.stream_feed(inj, req1)
        assert String.contains?(out1, "#{method} /dav/item HTTP/1.1\r\n")
        assert String.contains?(out1, "X-ZTLP-Node-ID: real-id")
        refute String.contains?(out1, "forged")
        refute inj.mode == :passthrough

        # Subsequent request on the same stream must also be injected (not stuck in :passthrough)
        req2 = "GET /after-dav HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-ZTLP-Node-ID: forged-2\r\n\r\n"
        {:ok, out2, _inj} = HttpHeaderInjector.stream_feed(inj, req2)
        assert String.contains?(out2, "X-ZTLP-Node-ID: real-id")
        refute String.contains?(out2, "forged-2")
      end

      # Also enforced on :enforce routes (unauthenticated MOVE is rejected with 401)
      inj_enforce = HttpHeaderInjector.stream_new(nil, "secure.corp.ztlp")
      move_req = "MOVE /secret HTTP/1.1\r\nHost: secure.corp.ztlp\r\n\r\n"
      assert {:reject, resp, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj_enforce, move_req)
      assert String.contains?(resp, "401 Unauthorized")
    end

    test "#1 non-HTTP traffic fails closed on :identity and :enforce routes" do
      ssh_banner = "SSH-2.0-OpenSSH_9.0\r\n"

      inj_id = HttpHeaderInjector.stream_new(make_identity(), "web.corp.ztlp")
      assert {:error, :invalid_http, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj_id, ssh_banner)

      inj_enf = HttpHeaderInjector.stream_new(make_identity(assurance: :device_bound), "secure.corp.ztlp")
      assert {:error, :invalid_http, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj_enf, ssh_banner)

      # Explicit :passthrough route still passes non-HTTP through untouched
      inj_pt = HttpHeaderInjector.stream_new(make_identity(), "raw.corp.ztlp")
      assert {:ok, ^ssh_banner, %{mode: :passthrough}} = HttpHeaderInjector.stream_feed(inj_pt, ssh_banner)
    end

    # Finding #2: Chunk-size line limit independent of CRLF split
    test "#2 4096-byte chunk-size line succeeds whether CRLF is together or split across feeds" do
      # Exact 4096-byte chunk-size line: "1;" (2 bytes) + 4094 'a's = 4096 bytes
      max_line = "1;" <> String.duplicate("a", 4094)
      assert byte_size(max_line) == 4096

      head = "POST /chunked HTTP/1.1\r\nHost: web.corp.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n"

      # Case A: CRLF arrives together
      inj_a = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      {:ok, _out_h, inj_a} = HttpHeaderInjector.stream_feed(inj_a, head)
      {:ok, out_a, _inj_a} = HttpHeaderInjector.stream_feed(inj_a, max_line <> "\r\nX\r\n0\r\n\r\n")
      assert String.contains?(out_a, max_line <> "\r\nX\r\n0\r\n\r\n")

      # Case B: First feed ends right after CR (4097 bytes including trailing \r), LF arrives next
      inj_b = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      {:ok, _out_h, inj_b} = HttpHeaderInjector.stream_feed(inj_b, head)
      {:ok, <<>>, inj_b} = HttpHeaderInjector.stream_feed(inj_b, max_line <> "\r")
      {:ok, out_b, _inj_b} = HttpHeaderInjector.stream_feed(inj_b, "\nX\r\n0\r\n\r\n")
      assert String.contains?(out_b, max_line <> "\r\nX\r\n0\r\n\r\n")

      # Case C: 4097 bytes NOT ending in CR fails immediately
      inj_c = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      {:ok, _out_h, inj_c} = HttpHeaderInjector.stream_feed(inj_c, head)
      assert {:error, :invalid_chunked_body, %{mode: :failed}} =
               HttpHeaderInjector.stream_feed(inj_c, max_line <> "b")

      # Case D: 4096 bytes + CR followed by non-LF fails when CRLF arrives beyond 4096
      inj_d = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      {:ok, _out_h, inj_d} = HttpHeaderInjector.stream_feed(inj_d, head)
      {:ok, <<>>, inj_d} = HttpHeaderInjector.stream_feed(inj_d, max_line <> "\r")
      assert {:error, :invalid_chunked_body, %{mode: :failed}} =
               HttpHeaderInjector.stream_feed(inj_d, "x\r\n")
    end

    # Finding #3: Noise string identity in :enforce mode does not raise BadMapError
    test "#3 Noise string identity is authorized cleanly on :enforce routes without BadMapError" do
      SniRouter.put_route("soft.corp.ztlp", "127.0.0.1:9092",
        auth_mode: :enforce, min_assurance: :software)

      soft_req = make_http_request("GET", "/protected", [{"Host", "soft.corp.ztlp"}])

      # Resolved Noise identity has :software assurance -> succeeds on :software route
      res = HttpHeaderInjector.inject(soft_req, "dev1.corp.ztlp", "soft.corp.ztlp")
      assert is_binary(res)
      assert String.contains?(res, "X-ZTLP-Authenticated: true")
      assert String.contains?(res, "X-ZTLP-Assurance: software")
      assert String.contains?(res, "X-ZTLP-Node-Name: dev1.corp.ztlp")

      inj = HttpHeaderInjector.stream_new("dev1.corp.ztlp", "soft.corp.ztlp")
      assert {:ok, out, _inj} = HttpHeaderInjector.stream_feed(inj, soft_req)
      assert String.contains?(out, "X-ZTLP-Authenticated: true")
      assert String.contains?(out, "X-ZTLP-Assurance: software")

      # Resolved Noise identity is rejected with 403 on :device_bound and :hardware routes
      req = make_http_request("GET", "/protected", [{"Host", "secure.corp.ztlp"}])
      db_res = HttpHeaderInjector.inject(req, "dev1.corp.ztlp", "secure.corp.ztlp")
      assert String.contains?(db_res, "403 Forbidden")

      inj_db = HttpHeaderInjector.stream_new("dev1.corp.ztlp", "secure.corp.ztlp")
      assert {:reject, resp_db_403, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj_db, req)
      assert String.contains?(resp_db_403, "403 Forbidden")

      hw_req = make_http_request("GET", "/hw-only", [{"Host", "hw.corp.ztlp"}])
      hw_res = HttpHeaderInjector.inject(hw_req, "dev1.corp.ztlp", "hw.corp.ztlp")
      assert String.contains?(hw_res, "403 Forbidden")

      inj_hw = HttpHeaderInjector.stream_new("dev1.corp.ztlp", "hw.corp.ztlp")
      assert {:reject, resp_403, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj_hw, hw_req)
      assert String.contains?(resp_403, "403 Forbidden")

      # Empty string identity is rejected with 401
      empty_res = HttpHeaderInjector.inject(req, "", "secure.corp.ztlp")
      assert String.contains?(empty_res, "401 Unauthorized")

      inj_empty = HttpHeaderInjector.stream_new("", "secure.corp.ztlp")
      assert {:reject, resp_401, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj_empty, req)
      assert String.contains?(resp_401, "401 Unauthorized")
    end

    # Finding #4: Reject malformed chunk trailer lines before forwarding
    test "#4 chunk trailers preserve valid headers, strip X-ZTLP-*, and reject malformed lines" do
      head = "POST /upload HTTP/1.1\r\nHost: web.corp.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n"

      # Valid ordinary trailer kept + forged X-ZTLP-* trailer stripped
      inj_ok = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      body_ok = "4\r\ndata\r\n0\r\nX-Checksum: sha256=abc\r\nX-ZTLP-Node-ID: forged\r\n\r\n"
      {:ok, out_ok, _inj} = HttpHeaderInjector.stream_feed(inj_ok, head <> body_ok)
      assert String.contains?(out_ok, "X-Checksum: sha256=abc\r\n")
      refute String.contains?(out_ok, "forged")

      # Trailer without colon -> :invalid_chunked_body
      inj_nocolon = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      body_nocolon = "4\r\ndata\r\n0\r\nmalformed-trailer-without-colon\r\n\r\n"
      assert {:error, :invalid_chunked_body, %{mode: :failed}} =
               HttpHeaderInjector.stream_feed(inj_nocolon, head <> body_nocolon)

      # Trailer with invalid field name -> :invalid_chunked_body
      inj_badname = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      body_badname = "4\r\ndata\r\n0\r\nBad Name: value\r\n\r\n"
      assert {:error, :invalid_chunked_body, %{mode: :failed}} =
               HttpHeaderInjector.stream_feed(inj_badname, head <> body_badname)

      # Trailer with bare LF in value -> :invalid_chunked_body
      inj_lf = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "web.corp.ztlp")
      body_lf = "4\r\ndata\r\n0\r\nX-Checksum: abc\ndef\r\n\r\n"
      assert {:error, :invalid_chunked_body, %{mode: :failed}} =
               HttpHeaderInjector.stream_feed(inj_lf, head <> body_lf)
    end

    # Finding #5: Validate header values for disallowed control bytes before trimming/rebuilding
    test "#5 header values with bare LF, CR, NUL, or CTL bytes are rejected; valid text and HTAB preserved" do
      bad_requests = [
        "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-Split: foo\nX-ZTLP-Node-ID: forged\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-Trail-LF: foo\n\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-Lead-LF: \nfoo\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-Bare-CR: foo\rbar\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-Nul: foo\0bar\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-Del: foo\x7fbar\r\n\r\n"
      ]

      for req <- bad_requests do
        assert {:error, :invalid_http} =
                 HttpHeaderInjector.inject(req, make_identity(), "web.corp.ztlp")

        inj = HttpHeaderInjector.stream_new(make_identity(), "web.corp.ztlp")
        assert {:error, :invalid_http, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj, req)
      end

      # Valid header value with spaces and HTAB is preserved
      good_req = "GET / HTTP/1.1\r\nHost: web.corp.ztlp\r\nX-Custom: \talpha\tbeta \r\n\r\n"
      res = HttpHeaderInjector.inject(good_req, make_identity(node_id: "real-id"), "web.corp.ztlp")
      assert is_binary(res)
      assert String.contains?(res, "X-Custom: alpha\tbeta\r\n")
      assert String.contains?(res, "X-ZTLP-Node-ID: real-id")
    end
  end

  describe "CR #151 round-2 regression tests (Elixir #1-#3 + unknown:<hex>)" do
    setup do
      prev_backends = Application.get_env(:ztlp_gateway, :backends)

      SniRouter.put_route("enforce-soft.corp.ztlp", "127.0.0.1:9090",
        auth_mode: :enforce, min_assurance: :software)
      SniRouter.put_route("enforce-db.corp.ztlp", "127.0.0.1:9091",
        auth_mode: :enforce, min_assurance: :device_bound)
      SniRouter.put_route("enforce-any.corp.ztlp", "127.0.0.1:9092",
        auth_mode: :enforce, min_assurance: :unknown)

      on_exit(fn ->
        Application.put_env(:ztlp_gateway, :backends, prev_backends || [])
      end)

      :ok
    end

    test "r2 #2 unknown:<hex> Noise identity is unauthenticated and rejected with 401 on :enforce routes" do
      unknown_id = "unknown:" <> String.duplicate("ab", 32)
      headers = Map.new(HttpHeaderInjector.build_headers(unknown_id))
      assert headers["X-ZTLP-Authenticated"] == "false"
      assert headers["X-ZTLP-Assurance"] == "unknown"
      assert headers["X-ZTLP-Key-Attestation"] == "unverified"

      for svc <- ["enforce-any.corp.ztlp", "enforce-soft.corp.ztlp", "enforce-db.corp.ztlp"] do
        req = make_http_request("GET", "/secret", [{"Host", svc}])
        assert String.contains?(HttpHeaderInjector.inject(req, unknown_id, svc), "401 Unauthorized")

        inj = HttpHeaderInjector.stream_new(unknown_id, svc)
        assert {:reject, resp, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj, req)
        assert String.contains?(resp, "401 Unauthorized")
      end
    end

    test "r2 #2 resolved Noise string gets :software assurance (403 on :device_bound, passes on :software)" do
      id = "laptop.corp.ztlp"
      headers = Map.new(HttpHeaderInjector.build_headers(id))
      assert headers["X-ZTLP-Authenticated"] == "true"
      assert headers["X-ZTLP-Assurance"] == "software"
      assert headers["X-ZTLP-Key-Attestation"] == "unverified"

      req_db = make_http_request("GET", "/db", [{"Host", "enforce-db.corp.ztlp"}])
      assert String.contains?(HttpHeaderInjector.inject(req_db, id, "enforce-db.corp.ztlp"), "403 Forbidden")

      inj_db = HttpHeaderInjector.stream_new(id, "enforce-db.corp.ztlp")
      assert {:reject, resp_403, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj_db, req_db)
      assert String.contains?(resp_403, "403 Forbidden")

      req_soft = make_http_request("GET", "/soft", [{"Host", "enforce-soft.corp.ztlp"}])
      res_soft = HttpHeaderInjector.inject(req_soft, id, "enforce-soft.corp.ztlp")
      assert String.contains?(res_soft, "X-ZTLP-Authenticated: true")
      assert String.contains?(res_soft, "X-ZTLP-Assurance: software")

      inj_soft = HttpHeaderInjector.stream_new(id, "enforce-soft.corp.ztlp")
      assert {:ok, out_soft, _} = HttpHeaderInjector.stream_feed(inj_soft, req_soft)
      assert String.contains?(out_soft, "X-ZTLP-Assurance: software")
    end

    test "r2 #1 configured non-HTTP backends pass through untouched without an SNI route" do
      Application.put_env(:ztlp_gateway, :backends, [
        %{name: "ssh", host: {127, 0, 0, 1}, port: 2222, protocol: :tcp},
        %{name: "dns", host: {8, 8, 8, 8}, port: 53, protocol: :udp},
        %{name: "custom-raw", host: {127, 0, 0, 1}, port: 9000, protocol: :raw},
        %{name: "custom-no-http", host: {127, 0, 0, 1}, port: 9001, http_inject: false},
        %{name: "custom-pt", host: {127, 0, 0, 1}, port: 9002, auth_mode: :passthrough},
        %{name: "tcp:443", host: {127, 0, 0, 1}, port: 443, protocol: :tcp},
        %{name: "web", host: {127, 0, 0, 1}, port: 8080, protocol: :tcp}
      ])

      ssh_banner = "SSH-2.0-OpenSSH_9.0\r\n"
      dns_query = <<0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00>>

      for {svc, payload} <- [
            {"ssh", ssh_banner},
            {"dns", dns_query},
            {"custom-raw", ssh_banner},
            {"custom-no-http", ssh_banner},
            {"custom-pt", ssh_banner},
            {"tcp:443", <<0x16, 0x03, 0x01, 0x00, 0x05>>}
          ] do
        assert HttpHeaderInjector.inject(payload, "dev1.corp.ztlp", svc) == payload
        inj = HttpHeaderInjector.stream_new("dev1.corp.ztlp", svc)
        assert {:ok, ^payload, %{mode: :passthrough}} = HttpHeaderInjector.stream_feed(inj, payload)
      end

      # Configured HTTP backend without SNI route stays fail-closed (:identity) and injects WebDAV MOVE
      inj_web_bad = HttpHeaderInjector.stream_new("dev1.corp.ztlp", "web")
      assert {:error, :invalid_http, %{mode: :failed}} = HttpHeaderInjector.stream_feed(inj_web_bad, ssh_banner)

      move_req = "MOVE /dav HTTP/1.1\r\nHost: web\r\nX-ZTLP-Node-ID: forged\r\n\r\n"
      inj_web_move = HttpHeaderInjector.stream_new("dev1.corp.ztlp", "web")
      assert {:ok, out_move, _} = HttpHeaderInjector.stream_feed(inj_web_move, move_req)
      assert String.contains?(out_move, "X-ZTLP-Node-Name: dev1.corp.ztlp")
      refute String.contains?(out_move, "forged")
    end

    test "r2 #3 stream_feed/2 handles 6,000 1-byte chunks in a single payload fast with exact output" do
      SniRouter.put_route("chunked.corp.ztlp", "127.0.0.1:8080", auth_mode: :identity)
      head = "POST /many HTTP/1.1\r\nHost: chunked.corp.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n"
      chunks = String.duplicate("1\r\na\r\n", 6_000) <> "0\r\n\r\n"
      payload = head <> chunks

      inj = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "chunked.corp.ztlp")
      {elapsed_us, {:ok, out, next_inj}} = :timer.tc(fn -> HttpHeaderInjector.stream_feed(inj, payload) end)

      assert next_inj.mode == :headers
      assert String.contains?(out, "X-ZTLP-Node-ID: real-id")
      assert String.ends_with?(out, "\r\n\r\n" <> chunks)
      # Must complete well under 2 seconds (O(N) iodata accumulation, not O(N^2) binary copy)
      assert elapsed_us < 2_000_000, "chunked feed took #{elapsed_us}us (expected < 2s)"
    end

    test "r3 #1 chunk-size extensions validate token/quoted syntax and reject malformed or NUL extensions" do
      SniRouter.put_route("chunked.corp.ztlp", "127.0.0.1:8080", auth_mode: :identity)
      head = "POST /ext HTTP/1.1\r\nHost: chunked.corp.ztlp\r\nTransfer-Encoding: chunked\r\n\r\n"

      # Valid token + quoted extensions succeed
      valid_body = "1;foo=bar;baz=\"a\\\"b\"\r\nx\r\n0;last\r\n\r\n"
      inj_ok = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "chunked.corp.ztlp")
      assert {:ok, out_ok, %{mode: :headers}} = HttpHeaderInjector.stream_feed(inj_ok, head <> valid_body)
      assert String.ends_with?(out_ok, valid_body)

      # Unterminated quoted extension fails closed
      inj_unterm = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "chunked.corp.ztlp")
      assert {:error, :invalid_chunked_body, %{mode: :failed}} =
               HttpHeaderInjector.stream_feed(inj_unterm, head <> "1;ext=\"unterminated\r\nx\r\n0\r\n\r\n")

      # NUL byte in chunk extension fails closed
      inj_nul = HttpHeaderInjector.stream_new(make_identity(node_id: "real-id"), "chunked.corp.ztlp")
      assert {:error, :invalid_chunked_body, %{mode: :failed}} =
               HttpHeaderInjector.stream_feed(inj_nul, head <> "1;ext=a\0b\r\nx\r\n0\r\n\r\n")
    end

    test "r3 #2 explicit :http/:https protocol takes precedence over non-HTTP port/name heuristics" do
      # Backend on port 6379 (redis port) or named "redis" with explicit protocol: :http MUST inject/strip
      http_on_redis_port = %{name: "web", host: {127, 0, 0, 1}, port: 6379, protocol: :http}
      https_named_redis = %{name: "redis", host: {127, 0, 0, 1}, port: 443, protocol: :https}
      req = "GET /admin HTTP/1.1\r\nHost: web\r\nX-ZTLP-Node-ID: forged\r\n\r\n"

      for backend <- [http_on_redis_port, https_named_redis] do
        inj = HttpHeaderInjector.stream_new("dev1.corp.ztlp", backend.name, backend)
        assert {:ok, out, _} = HttpHeaderInjector.stream_feed(inj, req)
        assert String.contains?(out, "X-ZTLP-Node-Name: dev1.corp.ztlp")
        refute String.contains?(out, "forged")
      end
    end

    test "r4 401 rejection response Content-Length matches actual body byte size" do
      SniRouter.put_route("strict401.corp.ztlp", "127.0.0.1:8080", auth_mode: :enforce)
      req = "GET /secret HTTP/1.1\r\nHost: strict401.corp.ztlp\r\n\r\n"

      inj = HttpHeaderInjector.stream_new("unknown:deadbeef", "strict401.corp.ztlp")
      assert {:reject, resp, _} = HttpHeaderInjector.stream_feed(inj, req)
      [head, body] = String.split(resp, "\r\n\r\n", parts: 2)
      assert head =~ "HTTP/1.1 401 Unauthorized"
      assert head =~ "Content-Length: #{byte_size(body)}"
    end
  end
end
