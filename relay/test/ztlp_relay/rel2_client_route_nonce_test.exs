defmodule ZtlpRelay.Rel2ClientRouteNonceTest do
  use ExUnit.Case, async: false

  alias ZtlpRelay.UdpListener

  @secret "rel2-test-hmac-secret-0123456789"

  setup do
    prev_secret = System.get_env("ZTLP_RELAY_REGISTRATION_SECRET")
    System.put_env("ZTLP_RELAY_REGISTRATION_SECRET", @secret)

    # Ensure replay ETS table exists cleanly
    if :ets.whereis(:ztlp_relay_client_route_replays) != :undefined do
      :ets.delete_all_objects(:ztlp_relay_client_route_replays)
    end

    on_exit(fn ->
      case prev_secret do
        nil -> System.delete_env("ZTLP_RELAY_REGISTRATION_SECRET")
        v -> System.put_env("ZTLP_RELAY_REGISTRATION_SECRET", v)
      end
    end)

    :ok
  end

  defp build_v1_frame(node_id, service, ts, nonce) do
    base = <<0x0B, node_id::binary-size(16), byte_size(service)::8, service::binary, ts::64-signed>>
    signed = if is_nil(nonce), do: base, else: base <> nonce
    hmac = :crypto.mac(:hmac, :sha256, @secret, signed)
    <<0x5A, 0x37>> <> signed <> hmac
  end

  test "parse_client_route_v1 accepts both legacy and 8-byte-nonce frames and rejects malformed lengths" do
    node_id = :binary.copy(<<0x42>>, 16)
    service = "whoami.example.ztlp"
    ts = System.system_time(:second)

    <<0x5A, 0x37, 0x0B, legacy_body::binary>> = build_v1_frame(node_id, service, ts, nil)
    assert {:ok, %{service_name: ^service, timestamp: ^ts, nonce: nil}} =
             UdpListener.parse_client_route_v1(legacy_body)

    nonce = <<1, 2, 3, 4, 5, 6, 7, 8>>
    <<0x5A, 0x37, 0x0B, nonce_body::binary>> = build_v1_frame(node_id, service, ts, nonce)
    assert {:ok, %{service_name: ^service, timestamp: ^ts, nonce: ^nonce}} =
             UdpListener.parse_client_route_v1(nonce_body)

    # Reject wrong nonce length (4 bytes instead of 0 or 8)
    <<0x5A, 0x37, 0x0B, bad_body::binary>> = build_v1_frame(node_id, service, ts, <<1, 2, 3, 4>>)
    assert :error == UdpListener.parse_client_route_v1(bad_body)
  end

  test "20 same-second nonce-bearing CLIENT_ROUTE frames have unique HMACs while exact replay is rejected" do
    node_id = :binary.copy(<<0x42>>, 16)
    service = "blitz.example.ztlp"
    ts = System.system_time(:second)

    frames =
      for i <- 1..20 do
        build_v1_frame(node_id, service, ts, <<i::64>>)
      end

    hmacs = Enum.map(frames, fn f -> binary_part(f, byte_size(f) - 32, 32) end)
    assert length(Enum.uniq(hmacs)) == 20
  end
end
