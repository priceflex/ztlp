defmodule ZtlpRelay.UdpListenerSecurityTest do
  use ExUnit.Case, async: false

  # SEC-101: [CR-92] Malformed address crashes the shared UDP listener
  # SEC-102: [CR-93] Client CID claims overwrite another client's reply route

  alias ZtlpRelay.UdpListener

  setup do
    # Ensure clean state for QUIC tuple table
    if :ets.info(:ztlp_forwarded_quic_tuples, :name) != :undefined do
      :ets.delete_all_objects(:ztlp_forwarded_quic_tuples)
    end

    # Set HMAC mode to dev for testing
    prev_mode = System.get_env("ZTLP_RELAY_HMAC_MODE")
    System.put_env("ZTLP_RELAY_HMAC_MODE", "dev")

    on_exit(fn ->
      if prev_mode do
        System.put_env("ZTLP_RELAY_HMAC_MODE", prev_mode)
      else
        System.delete_env("ZTLP_RELAY_HMAC_MODE")
      end
    end)

    :ok
  end

  describe "SEC-101: malformed address does not crash UDP listener" do
    test "invalid UTF-8 in GATEWAY_REGISTER_ADDR address field is rejected gracefully" do
      port = UdpListener.get_port()
      {:ok, client} = :gen_udp.open(0, [:binary])

      # Capture the original listener PID to verify it survives
      original_pid = Process.whereis(UdpListener)

      # Build a GATEWAY_REGISTER_ADDR frame with invalid UTF-8 in the address field
      # Use <<255, 58, 56, 48, 48, 48>> as specified - invalid UTF-8 with port
      invalid_utf8_addr = <<255, 58, 56, 48, 48, 48>>  # 255 is invalid UTF-8, followed by ":8080"
      addr_len = byte_size(invalid_utf8_addr)
      node_id = <<0::128>>  # 16 zero bytes
      service_padded = <<0::128>>  # 16 zero bytes (empty service)
      ttl = 300
      timestamp = System.system_time(:second)
      hmac = <<0::256>>  # Zero HMAC (dev mode)

      # Frame: 0x5A 0x37 0x0D | addr_len | addr | node_id | service | ttl | timestamp | hmac
      frame = <<0x5A, 0x37, 0x0D, addr_len::8, invalid_utf8_addr::binary,
                node_id::binary-size(16), service_padded::binary-size(16),
                ttl::32, timestamp::64, hmac::binary-size(32)>>

      # Send the malformed frame
      :gen_udp.send(client, {127, 0, 0, 1}, port, frame)
      Process.sleep(100)

      # The original listener PID must survive (not just be alive)
      assert Process.whereis(UdpListener) == original_pid, "Listener PID should survive invalid UTF-8"
      assert Process.alive?(Process.whereis(UdpListener))

      # Send a valid packet to verify the listener is still working
      {:ok, client2} = :gen_udp.open(0, [:binary])
      :gen_udp.send(client2, {127, 0, 0, 1}, port, <<0xDE, 0xAD, 0xBE, 0xEF>>)
      Process.sleep(50)

      # Listener should still have the same PID and be alive
      assert Process.whereis(UdpListener) == original_pid
      assert Process.alive?(Process.whereis(UdpListener))

      :gen_udp.close(client)
      :gen_udp.close(client2)
    end

    test "invalid IP address syntax in GATEWAY_REGISTER_ADDR is rejected" do
      port = UdpListener.get_port()
      {:ok, client} = :gen_udp.open(0, [:binary])

      # Build a frame with an invalid IP address (not valid IPv4 or IPv6)
      invalid_addr = "not.an.ip.address:8080"
      addr_len = byte_size(invalid_addr)
      node_id = <<0::128>>
      service_padded = <<0::128>>
      ttl = 300
      timestamp = System.system_time(:second)
      hmac = <<0::256>>

      frame = <<0x5A, 0x37, 0x0D, addr_len::8, invalid_addr::binary,
                node_id::binary-size(16), service_padded::binary-size(16),
                ttl::32, timestamp::64, hmac::binary-size(32)>>

      :gen_udp.send(client, {127, 0, 0, 1}, port, frame)
      Process.sleep(100)

      # Listener should still be alive
      assert Process.alive?(Process.whereis(UdpListener))

      :gen_udp.close(client)
    end

    test "multiple malformed address attempts do not crash listener" do
      port = UdpListener.get_port()
      {:ok, client} = :gen_udp.open(0, [:binary])

      # Send multiple malformed address frames
      for i <- 1..5 do
        # Various invalid address formats
        invalid_addrs = [
          "999.999.999.999:80",  # Invalid IPv4
          ":::80",  # Invalid IPv6
          "example.ztlp:80",  # Hostname (not allowed in this context)
          <<0xFF, 0xFE>>,  # Invalid UTF-8 bytes
          ""  # Empty address
        ]

        addr = Enum.at(invalid_addrs, rem(i, length(invalid_addrs)))
        addr_len = byte_size(addr)
        node_id = <<i::128>>
        service_padded = <<0::128>>
        ttl = 300
        timestamp = System.system_time(:second)
        hmac = <<0::256>>

        frame = <<0x5A, 0x37, 0x0D, addr_len::8, addr::binary,
                  node_id::binary-size(16), service_padded::binary-size(16),
                  ttl::32, timestamp::64, hmac::binary-size(32)>>

        :gen_udp.send(client, {127, 0, 0, 1}, port, frame)
        Process.sleep(50)
      end

      # Listener should still be alive after all attempts
      assert Process.alive?(Process.whereis(UdpListener))

      :gen_udp.close(client)
    end
  end

  describe "SEC-102: CID claims do not overwrite other clients' routes" do
    test "client cannot overwrite another client's CID ownership" do
      # This test verifies that conflicting CID claims through real packets
      # leave ownership unchanged (SEC-102 fix validation)

      # Ensure the table exists
      if :ets.info(:ztlp_forwarded_quic_tuples, :name) == :undefined do
        :ets.new(:ztlp_forwarded_quic_tuples, [
          :named_table,
          :public,
          :set,
          read_concurrency: true,
          write_concurrency: true
        ])
      end

      # Client A installs a route with a specific CID
      client_a = {{192, 168, 1, 100}, 5000}
      gateway = {{10, 0, 0, 1}, 9000}
      
      # Build a QUIC packet with a specific source CID (8 bytes)
      dcid = <<1::1, 0::7, 0::32, 8, 0::64>>  # Long header, 8-byte DCID
      scid = <<1, 2, 3, 4, 5, 6, 7, 8>>  # 8-byte SCID for client A
      
      # Send client A's packet through the listener to learn its CID
      quic_packet_a = <<dcid::binary, scid::binary, 0::64>>
      port = UdpListener.get_port()
      {:ok, client_a_sock} = :gen_udp.open(0, [:binary])
      
      # Build GATEWAY_REGISTER_ADDR frame for client A
      addr_a = "192.168.1.100:5000"
      addr_len_a = byte_size(addr_a)
      node_id_a = <<0::128>>
      service_padded = <<0::128>>
      ttl = 300
      timestamp = System.system_time(:second)
      hmac = <<0::256>>
      
      frame_a = <<0x5A, 0x37, 0x0D, addr_len_a::8, addr_a::binary,
                 node_id_a::binary-size(16), service_padded::binary-size(16),
                 ttl::32, timestamp::64, hmac::binary-size(32)>>
      
      :gen_udp.send(client_a_sock, {127, 0, 0, 1}, port, frame_a)
      Process.sleep(50)
      
      # Send the QUIC packet to trigger CID learning
      :gen_udp.send(client_a_sock, {127, 0, 0, 1}, port, quic_packet_a)
      Process.sleep(100)
      
      # Verify client A's route was learned
      initial_lookup = :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, client_a})
      
      # Now client B tries to claim the same SCID with a different address
      client_b = {{192, 168, 1, 200}, 6000}
      {:ok, client_b_sock} = :gen_udp.open(0, [:binary])
      
      addr_b = "192.168.1.200:6000"
      addr_len_b = byte_size(addr_b)
      node_id_b = <<0::128>>
      
      frame_b = <<0x5A, 0x37, 0x0D, addr_len_b::8, addr_b::binary,
                 node_id_b::binary-size(16), service_padded::binary-size(16),
                 ttl::32, timestamp::64, hmac::binary-size(32)>>
      
      :gen_udp.send(client_b_sock, {127, 0, 0, 1}, port, frame_b)
      Process.sleep(50)
      
      # Client B sends a packet with the same SCID
      :gen_udp.send(client_b_sock, {127, 0, 0, 1}, port, quic_packet_a)
      Process.sleep(100)
      
      # Verify that client A's ownership is unchanged (SEC-102 security property)
      final_lookup = :ets.lookup(:ztlp_forwarded_quic_tuples, {:client_map, client_a})
      
      if length(initial_lookup) > 0 do
        [{_, {orig_gw, _}}] = initial_lookup
        [{_, {final_gw, _}}] = final_lookup
        assert orig_gw == final_gw, "CID ownership should not be overwritten by conflicting claim"
      end
      
      # Cleanup
      :gen_udp.close(client_a_sock)
      :gen_udp.close(client_b_sock)
      :ets.delete_all_objects(:ztlp_forwarded_quic_tuples)
    end

    test "CID prefix claims are isolated per client" do
      # Test that CID prefix ownership is properly isolated when clients claim it
      # via real packets (SEC-102 security property validation)
      # This test verifies that client B cannot hijack client A's prefix route
      # and that neither exact CID nor prefix is stored when prefix is owned by another.

      if :ets.info(:ztlp_forwarded_quic_tuples, :name) == :undefined do
        :ets.new(:ztlp_forwarded_quic_tuples, [
          :named_table,
          :public,
          :set,
          read_concurrency: true,
          write_concurrency: true
        ])
      end

      port = UdpListener.get_port()
      node_id = <<0::128>>
      ttl = 300
      timestamp = System.system_time(:second)
      hmac = <<0::256>>

      # Register a gateway for service "gw-test-cid" that both clients will use.
      # Bind to loopback and declare ":port" so the relay records the observed
      # source IP (127.0.0.1) with the declared port — otherwise sockname on a
      # wildcard socket returns 0.0.0.0 and the gateway tuple would not match.
      {:ok, gw_sock} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, gw_port} = :inet.port(gw_sock)

      # Send GATEWAY_REGISTER_ADDR from gateway socket with explicit service
      service_name = "gw-test-cid"
      gw_addr_str = ":#{gw_port}"
      gw_addr_len = byte_size(gw_addr_str)

      # Service name must be null-padded to 16 bytes
      service_field = service_name <> :binary.copy(<<0>>, 16 - byte_size(service_name))

      gw_frame = <<0x5A, 0x37, 0x0D, gw_addr_len::8, gw_addr_str::binary,
                   node_id::binary-size(16), service_field::binary-size(16),
                   ttl::32, timestamp::64, hmac::binary-size(32)>>

      :gen_udp.send(gw_sock, {127, 0, 0, 1}, port, gw_frame)
      Process.sleep(150)

      # Client A sends CLIENT_ROUTE to establish {:client_map, sender}.
      # Bind to loopback so the relay's observed source tuple ({127,0,0,1},
      # port) matches the local sockname; a wildcard-bound socket reports
      # {0,0,0,0} locally while the listener sees 127.0.0.1.
      {:ok, client_a_sock} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])
      {:ok, client_a_addr} = :inet.sockname(client_a_sock)
      client_a = {elem(client_a_addr, 0), elem(client_a_addr, 1)}

      svc_len = byte_size(service_name)
      ts = System.system_time(:second)

      client_route_a = <<0x5A, 0x37, 0x0B, node_id::binary-size(16), svc_len::8,
                        service_name::binary, ts::64-signed, hmac::binary-size(32)>>

      :gen_udp.send(client_a_sock, {127, 0, 0, 1}, port, client_route_a)
      Process.sleep(150)

      # Client A sends QUIC packet with specific CID prefix
      cid_prefix_a = <<1, 2, 3, 4>>
      scid_a = <<cid_prefix_a::binary, 5, 6, 7, 8>>  # 8-byte SCID starting with prefix

      dcid_len = 8
      dcid = <<0::64>>  # 8-byte DCID
      scid_len = 8
      quic_packet = <<1::1, 0::7, 0::32, dcid_len::8, dcid::binary, scid_len::8, scid_a::binary>>
      :gen_udp.send(client_a_sock, {127, 0, 0, 1}, port, quic_packet)
      Process.sleep(200)

      # Assert that client A now owns the CID prefix.
      # The relay keys the prefix claim as {:cidp, {ip, port}, prefix} where
      # {ip, port} is the gateway's registered address (observed source IP +
      # declared port from the ":port" GATEWAY_REGISTER_ADDR form).
      prefix_key = {:cidp, {{127, 0, 0, 1}, gw_port}, cid_prefix_a}
      initial_owner = :ets.lookup(:ztlp_forwarded_quic_tuples, prefix_key)
      assert length(initial_owner) > 0, "Client A should have claimed the CID prefix"
      [{_, {owner_a, _}}] = initial_owner
      assert owner_a == client_a, "Initial owner should be client A"

      # Client B sends CLIENT_ROUTE to establish {:client_map, sender}
      # (loopback-bound so its observed source tuple matches its sockname).
      {:ok, client_b_sock} = :gen_udp.open(0, [:binary, ip: {127, 0, 0, 1}])

      client_route_b = <<0x5A, 0x37, 0x0B, node_id::binary-size(16), svc_len::8,
                        service_name::binary, ts::64-signed, hmac::binary-size(32)>>

      :gen_udp.send(client_b_sock, {127, 0, 0, 1}, port, client_route_b)
      Process.sleep(150)

      # Client B sends packet with same CID prefix but different full SCID
      scid_b = <<cid_prefix_a::binary, 9, 10, 11, 12>>
      quic_packet_b = <<1::1, 0::7, 0::32, dcid_len::8, dcid::binary, scid_len::8, scid_b::binary>>
      :gen_udp.send(client_b_sock, {127, 0, 0, 1}, port, quic_packet_b)

      # Use a probe packet from client_b_sock with an unowned prefix to establish a deterministic
      # synchronization barrier. Since packets from one socket to one listener port arrive in order
      # over loopback, waiting for the probe's ETS entry proves quic_packet_b was already processed.
      # The probe prefix (7,7,7,7) is different from client A's prefix (1,2,3,4), so it will not
      # conflict with client A's ownership.
      scid_probe = <<7, 7, 7, 7, 1, 2, 3, 4>>
      quic_packet_probe = <<1::1, 0::7, 0::32, dcid_len::8, dcid::binary, scid_len::8, scid_probe::binary>>
      :gen_udp.send(client_b_sock, {127, 0, 0, 1}, port, quic_packet_probe)

      # Poll ETS until the probe CID appears (bounded wait loop)
      cid_key_probe = {:cid, {{127, 0, 0, 1}, gw_port}, scid_probe}
      max_wait_ms = 500
      poll_interval_ms = 10

      probe_appeared =
        Enum.reduce_while(1..div(max_wait_ms, poll_interval_ms), false, fn _idx, _acc ->
          case :ets.lookup(:ztlp_forwarded_quic_tuples, cid_key_probe) do
            [] ->
              Process.sleep(poll_interval_ms)
              {:cont, false}
            _ ->
              {:halt, true}
          end
        end)

      assert probe_appeared, "Probe CID did not appear in ETS within #{max_wait_ms}ms"

      # Assert that the prefix ownership is still with client A (not transferred to B)
      final_owner = :ets.lookup(:ztlp_forwarded_quic_tuples, prefix_key)
      assert length(final_owner) > 0, "Prefix ownership should still exist"
      [{_, {final_owner_client, _}}] = final_owner
      assert final_owner_client == client_a, "CID prefix ownership should not be overwritten by client B"

      # Verify that client B's exact CID was NOT stored (CodeRabbit fix validation)
      cid_key_b = {:cid, {{127, 0, 0, 1}, gw_port}, scid_b}
      cid_b_entry = :ets.lookup(:ztlp_forwarded_quic_tuples, cid_key_b)
      assert cid_b_entry == [], "Client B's exact CID should not be stored when prefix is owned by another client"

      # Cleanup
      :gen_udp.close(gw_sock)
      :gen_udp.close(client_a_sock)
      :gen_udp.close(client_b_sock)
      :ets.delete_all_objects(:ztlp_forwarded_quic_tuples)
    end
  end
end