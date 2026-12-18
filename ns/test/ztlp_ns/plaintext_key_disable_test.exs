defmodule ZtlpNs.PlaintextKeyDisableTest do
  @moduledoc """
  SEC-5: Disable NS opcode 0x14 0x03 plaintext RSA private-key reply.

  These tests prove that opcode 0x14 0x03 unconditionally refuses to issue
  any certificate or private key material, regardless of:
    - Whether component auth is enabled or disabled
    - Whether the request carries a valid Ed25519 signature
    - Whether the signing key is on the allowlist
    - Whether the packet is malformed

  The opcode must ALWAYS return <<0x14, 0x03, 0x03>> (unauthorized/unsupported).

  Additionally, verifies that 0x14 0x01 (CA root DER) and 0x14 0x02 (CA chain
  PEM) continue to work normally.
  """
  use ExUnit.Case, async: false

  setup do
    # Fresh CA dir + clean app restart.
    #
    # IMPORTANT: the CA directory is resolved by CertAuthority.default_ca_dir/0,
    # which prefers the ZTLP_CA_DIR env var and otherwise falls through to
    # Config.ca_data_dir/0. Config.ca_data_dir/0 reads, in order:
    #   ZTLP_CA_DIR env -> ZTLP_CA_DATA_DIR env -> Application env :ca_data_dir
    #   -> default ~/.ztlp/ca
    # There is NO reader for an Application env key named :ca_dir anywhere in
    # ns/lib — setting :ztlp_ns, :ca_dir is a silent no-op, and the CA would
    # fall through to the shared ~/.ztlp/ca, clobbering real CA state. So isolate
    # via BOTH the ZTLP_CA_DIR env var (wins over everything) and the :ca_data_dir
    # app env key (the real fallback), and assert we never touch the default dir.
    test_dir = Path.join(System.tmp_dir!(), "ztlp_ca_sec5_#{:rand.uniform(1_000_000)}")
    File.mkdir_p!(test_dir)

    prev_ca_env = System.get_env("ZTLP_CA_DIR")
    prev_ca_data_dir_env = Application.get_env(:ztlp_ns, :ca_data_dir)
    prev_enabled = Application.get_env(:ztlp_ns, :component_auth_enabled)
    prev_keys = Application.get_env(:ztlp_ns, :component_auth_allowed_keys)

    # Isolate the CA dir BEFORE stopping/restarting so the CertAuthority child
    # resolves to test_dir on its very first init/1 — it must never see (or
    # write to) the default/shared CA directory.
    System.put_env("ZTLP_CA_DIR", test_dir)
    Application.put_env(:ztlp_ns, :ca_data_dir, test_dir)

    Application.stop(:ztlp_ns)
    Application.put_env(:ztlp_ns, :component_auth_enabled, true)
    Application.put_env(:ztlp_ns, :component_auth_allowed_keys, [])
    Application.ensure_all_started(:ztlp_ns)
    Process.sleep(50)

    # Initialize the CA (idempotent)
    case ZtlpNs.CertAuthority.init_ca(passphrase: "sec5-test-passphrase") do
      {:ok, _} -> :ok
      {:error, :already_initialized} -> :ok
      other -> flunk("CA init failed: #{inspect(other)}")
    end

    # Guard against a regression that would let the CA fall back to the shared
    # default dir (~/.ztlp/ca): fail loudly instead of silently touching real
    # CA state.
    refute ZtlpNs.Config.ca_data_dir() == Path.join(System.user_home!(), ".ztlp/ca"),
           "CA dir must be isolated to #{test_dir}, not the shared default ~/.ztlp/ca"

    port = ZtlpNs.Server.port()

    on_exit(fn ->
      # Restore the CA dir isolation (env + app env) to its prior values.
      if prev_ca_env do
        System.put_env("ZTLP_CA_DIR", prev_ca_env)
      else
        System.delete_env("ZTLP_CA_DIR")
      end

      Application.put_env(:ztlp_ns, :ca_data_dir, prev_ca_data_dir_env)
      Application.put_env(:ztlp_ns, :component_auth_enabled, prev_enabled)
      Application.put_env(:ztlp_ns, :component_auth_allowed_keys, prev_keys)
      Application.stop(:ztlp_ns)
      Application.ensure_all_started(:ztlp_ns)
      File.rm_rf!(test_dir)
    end)

    {:ok, port: port, test_dir: test_dir}
  end

  # Helper: sign a hostname and build a signed 0x14 0x03 request
  defp signed_request(hostname, priv, pub) do
    sig = :crypto.sign(:eddsa, :none, hostname, [priv, :ed25519])

    <<0x14, 0x03,
      byte_size(hostname)::unsigned-big-16, hostname::binary,
      byte_size(sig)::unsigned-big-16, sig::binary,
      byte_size(pub)::unsigned-big-16, pub::binary>>
  end

  # Helper: send a packet and receive reply
  defp send_and_recv(port, packet) do
    {:ok, sock} = :gen_udp.open(0, [:binary, active: false])
    :ok = :gen_udp.send(sock, ~c"127.0.0.1", port, packet)

    result =
      case :gen_udp.recv(sock, 0, 2000) do
        {:ok, {_ip, _port, reply}} -> reply
        what -> {:no_reply, what}
      end

    :gen_udp.close(sock)
    result
  end

  # ── Test: 0x14 0x03 always refuses even with valid auth ─────────────

  test "0x14 0x03 with valid signed + allowlisted key still refuses", %{port: port} do
    {allowed_pub, allowed_priv} = :crypto.generate_key(:eddsa, :ed25519)

    # Enable component auth and allowlist this key
    Application.put_env(:ztlp_ns, :component_auth_enabled, true)
    Application.put_env(:ztlp_ns, :component_auth_allowed_keys, [allowed_pub])

    # Build a properly signed request with an allowlisted key
    request = signed_request("svc.test.sec5.ztlp", allowed_priv, allowed_pub)

    reply = send_and_recv(port, request)
    assert is_binary(reply), "expected a UDP reply, got #{inspect(reply)}"

    # Must ALWAYS return 0x03 (unauthorized/unsupported)
    assert <<0x14, 0x03, 0x03>> == reply,
           "0x14 0x03 must unconditionally refuse, got #{inspect(reply)}"
  end

  test "0x14 0x03 with component auth disabled still refuses", %{port: port} do
    {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)

    # Disable component auth
    Application.put_env(:ztlp_ns, :component_auth_enabled, false)
    Application.put_env(:ztlp_ns, :component_auth_allowed_keys, [pub])

    request = signed_request("svc.disabled.sec5.ztlp", priv, pub)
    reply = send_and_recv(port, request)

    assert <<0x14, 0x03, 0x03>> == reply,
           "0x14 0x03 must refuse even when auth is disabled, got #{inspect(reply)}"
  end

  test "0x14 0x03 with malformed packet still refuses", %{port: port} do
    # Malformed: missing signature/pubkey fields
    Application.put_env(:ztlp_ns, :component_auth_enabled, true)
    Application.put_env(:ztlp_ns, :component_auth_allowed_keys, [])

    malformed = <<0x14, 0x03, 0x00, 0x10, "svc.malformed.ztlp">>
    reply = send_and_recv(port, malformed)

    assert <<0x14, 0x03, 0x03>> == reply,
           "0x14 0x03 must refuse malformed packets, got #{inspect(reply)}"
  end

  test "0x14 0x03 with unsigned/legacy packet refuses", %{port: port} do
    Application.put_env(:ztlp_ns, :component_auth_enabled, true)
    Application.put_env(:ztlp_ns, :component_auth_allowed_keys, [])

    legacy = <<0x14, 0x03, 0x00, 0x0E, "svc.legacy.ztlp">>
    reply = send_and_recv(port, legacy)

    assert <<0x14, 0x03, 0x03>> == reply,
           "0x14 0x03 must refuse legacy format, got #{inspect(reply)}"
  end

  test "0x14 0x03 never returns private key material", %{port: port} do
    {pub, priv} = :crypto.generate_key(:eddsa, :ed25519)

    Application.put_env(:ztlp_ns, :component_auth_enabled, true)
    Application.put_env(:ztlp_ns, :component_auth_allowed_keys, [pub])

    request = signed_request("svc.nokey.sec5.ztlp", priv, pub)
    reply = send_and_recv(port, request)

    # Response must be exactly 3 bytes: <<0x14, 0x03, 0x03>>
    assert byte_size(reply) == 3,
           "0x14 0x03 refusal must be 3 bytes, got #{byte_size(reply)}"

    # No PEM or key material should be present
    reply_str = Base.encode64(reply)
    refute reply_str =~ "BEGIN", "response must not contain PEM headers"
    refute reply_str =~ "PRIVATE", "response must not contain private key markers"
  end

  # ── Test: 0x14 0x01 and 0x14 0x02 continue to work ──────────────────

  test "0x14 0x01 (CA root DER) works normally", %{port: port} do
    reply = send_and_recv(port, <<0x14, 0x01>>)

    # Should return 0x14 0x01 0x00 (success) + cert length + DER body
    assert <<0x14, 0x01, 0x00, cert_len::unsigned-big-32, _cert_der::binary>> = reply,
           "0x14 0x01 should return CA root cert, got #{inspect(reply)}"

    assert cert_len > 100, "CA root DER should be substantial"
  end

  test "0x14 0x02 (CA chain PEM) works normally", %{port: port} do
    reply = send_and_recv(port, <<0x14, 0x02>>)

    # Should return 0x14 0x02 0x00 (success) + chain length + PEM body
    assert <<0x14, 0x02, 0x00, chain_len::unsigned-big-32, _chain_pem::binary>> = reply,
           "0x14 0x02 should return CA chain, got #{inspect(reply)}"

    assert chain_len > 100, "CA chain PEM should be substantial"
  end
end