defmodule ZtlpGateway.LegacyUdpHandshakeSwitchTest do
  @moduledoc """
  The legacy raw-UDP handshake switch: HELLOs are refused (with a clear
  log line) unless `:legacy_udp_handshakes` / ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES
  allows them.
  """
  use ExUnit.Case, async: false
  import ExUnit.CaptureLog

  alias ZtlpGateway.{Config, Crypto, Handshake, Packet, SessionRegistry}

  setup do
    prev_app = Application.get_env(:ztlp_gateway, :legacy_udp_handshakes)
    prev_env = System.get_env("ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES")
    System.delete_env("ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES")

    on_exit(fn ->
      Application.put_env(:ztlp_gateway, :legacy_udp_handshakes, prev_app)

      if prev_env,
        do: System.put_env("ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES", prev_env),
        else: System.delete_env("ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES")
    end)

    :ok
  end

  test "defaults to refuse when nothing is configured" do
    Application.delete_env(:ztlp_gateway, :legacy_udp_handshakes)
    assert Config.get(:legacy_udp_handshakes) == :refuse
  end

  test "env var overrides the application env" do
    Application.put_env(:ztlp_gateway, :legacy_udp_handshakes, :refuse)
    System.put_env("ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES", "allow")
    assert Config.get(:legacy_udp_handshakes) == :allow
    System.put_env("ZTLP_GATEWAY_LEGACY_UDP_HANDSHAKES", "refuse")
    Application.put_env(:ztlp_gateway, :legacy_udp_handshakes, :allow)
    assert Config.get(:legacy_udp_handshakes) == :refuse
  end

  test "a legacy HELLO is refused with a clear log line and creates no session" do
    Application.put_env(:ztlp_gateway, :legacy_udp_handshakes, :refuse)
    port = GenServer.call(ZtlpGateway.Listener, :get_port)
    {:ok, sock} = :gen_udp.open(0, [:binary, {:active, false}])

    {pub, priv} = Crypto.generate_keypair()
    hs = Handshake.init_initiator(pub, priv)
    {_hs, msg1} = Handshake.create_msg1(hs)
    hello = Packet.build_hello(msg1)
    before = SessionRegistry.count()

    log =
      capture_log(fn ->
        :ok = :gen_udp.send(sock, {127, 0, 0, 1}, port, hello)
        Process.sleep(200)
      end)

    assert log =~ "REFUSED legacy raw-UDP HELLO"
    assert SessionRegistry.count() == before
    # No HELLO_ACK comes back.
    assert {:error, :timeout} = :gen_udp.recv(sock, 0, 300)
    :gen_udp.close(sock)
  end
end
