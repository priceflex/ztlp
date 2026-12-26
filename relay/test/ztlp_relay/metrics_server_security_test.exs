defmodule ZtlpRelay.MetricsServerSecurityTest do
  use ExUnit.Case, async: false

  # SEC-99: [CR-90] Rejected connections exhaust relay monitoring
  # SEC-100: [CR-91] Slow headers exhaust monitoring handler slots

  @moduletag :capture_log

  defp start_isolated(port) do
    Application.put_env(:ztlp_relay, :metrics_port, port)
    Application.put_env(:ztlp_relay, :metrics_enabled, true)

    case ZtlpRelay.MetricsServer.start_link(name: nil) do
      {:ok, pid} -> {:ok, pid}
    end
  end

  defp cleanup(pid) do
    if Process.alive?(pid) do
      GenServer.stop(pid)
    end

    Application.delete_env(:ztlp_relay, :metrics_port)
    Application.delete_env(:ztlp_relay, :metrics_enabled)
    Application.delete_env(:ztlp_relay, :metrics_max_connections)
    Application.delete_env(:ztlp_relay, :metrics_max_requests_per_ip)
    Application.delete_env(:ztlp_relay, :metrics_rate_window_seconds)
    # Erase the ACTUAL persistent_term keys the MetricsServer uses
    # (:conn_counter and :burst_counters — see metrics_server.ex). The
    # old :conns key never existed, so stale connection counters leaked
    # across tests and made the SEC-99 poll loop flaky on slow runners.
    :persistent_term.erase({ZtlpRelay.MetricsServer, :conn_counter})
    :persistent_term.erase({ZtlpRelay.MetricsServer, :burst_counters})
    :ok
  end

  setup do
    :persistent_term.erase({ZtlpRelay.MetricsServer, :conn_counter})
    :persistent_term.erase({ZtlpRelay.MetricsServer, :burst_counters})
    {:ok, []}
  end

  describe "SEC-99: burst rejection releases global connection slot" do
    test "rejected connections by burst limiter do not leak global connection count" do
      port = 23_100 + :erlang.phash2(node(), 100)

      # Set a low rate limit to trigger burst rejection
      Application.put_env(:ztlp_relay, :metrics_max_connections, 100)
      Application.put_env(:ztlp_relay, :metrics_max_requests_per_ip, 2)
      Application.put_env(:ztlp_relay, :metrics_rate_window_seconds, 60)

      {:ok, pid} = start_isolated(port)
      :timer.sleep(100)

      # Exhaust the per-IP rate limit (max 2 requests in 60s window)
      # Each connection should be accepted or rejected by burst limiter
      results =
        Enum.map(1..5, fn _ ->
          case :gen_tcp.connect('127.0.0.1', port, [:binary, active: false], 1000) do
            {:ok, sock} ->
              :gen_tcp.send(sock, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")

              result =
                case :gen_tcp.recv(sock, 0, 500) do
                  {:ok, data} ->
                    if data =~ "429" do
                      :rate_limited
                    else
                      :accepted
                    end

                  {:error, :closed} ->
                    :rejected
                  {:error, :timeout} ->
                    :rejected
                end

              :gen_tcp.close(sock)
              result

            {:error, _} ->
              :rejected
          end
        end)

        # Wait for connection handlers to complete and decrement the counter.
        # Use a bounded poll loop instead of a fixed sleep to avoid timing flakes
        # when handlers are slow to run their cleanup (CI timing variance).
        # Poll up to 100 times with 50ms intervals = 5 seconds max, so slow
        # GitHub Actions runners still get enough time for handler cleanup
        # while the test stays bounded.
        conn_count =
          Enum.reduce_while(1..100, nil, fn attempt, _acc ->
            conn_ref = :persistent_term.get({ZtlpRelay.MetricsServer, :conn_counter}, nil)
            count = if conn_ref, do: :counters.get(conn_ref, 1), else: 0

            if count == 0 do
              {:halt, count}
            else
              :timer.sleep(50)
              if attempt == 100, do: {:halt, count}, else: {:cont, nil}
            end
          end)

        # At least some should have been rate-limited
        rate_limited_count = Enum.count(results, &(&1 == :rate_limited))
        assert rate_limited_count > 0, "Expected some connections to be rate limited"

        # After all connections close, global count should return to 0
        # This is the SEC-99 fix: burst-rejected connections must release their slot
        assert conn_count == 0,
               "Expected global connection count to be 0 after all connections closed, got #{conn_count}"

        cleanup(pid)
      end

      test "legitimate clients can connect after rate window expires" do
        port = 23_200 + :erlang.phash2(node(), 100)

        Application.put_env(:ztlp_relay, :metrics_max_connections, 100)
        Application.put_env(:ztlp_relay, :metrics_max_requests_per_ip, 1)
        Application.put_env(:ztlp_relay, :metrics_rate_window_seconds, 2)

        {:ok, pid} = start_isolated(port)
        :timer.sleep(100)

        # Exhaust the rate limit
        for _ <- 1..3 do
          case :gen_tcp.connect('127.0.0.1', port, [:binary, active: false], 500) do
            {:ok, sock} ->
              :gen_tcp.send(sock, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
              _ = :gen_tcp.recv(sock, 0, 300)
              :gen_tcp.close(sock)
            _ -> :ok
          end
        end

        # Wait beyond the whole-second window boundary to ensure expiry
        # Window is 2 seconds, so wait 3 seconds to guarantee we're in a new window
        :timer.sleep(3000)

        # Now a new connection should succeed with 200 OK (recovery after window expiry)
        case :gen_tcp.connect('127.0.0.1', port, [:binary, active: false], 1000) do
          {:ok, sock} ->
            :gen_tcp.send(sock, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            result = :gen_tcp.recv(sock, 0, 1000)
            :gen_tcp.close(sock)

            # After the rate window expires, we must get 200 OK
            assert match?({:ok, _}, result), "Connection should succeed after rate window expires"
            {:ok, data} = result

            # Require 200 to prove recovery (not just that connection succeeded)
            assert data =~ "200", "Expected 200 after rate window expiry, got: #{inspect(data)}"

          {:error, reason} ->
            flunk("Connection failed after rate window: #{inspect(reason)}")
        end

        cleanup(pid)
      end
  end

  describe "SEC-100: slow headers have overall deadline and limits" do
    test "slow drip headers are rejected after deadline" do
      port = 23_300 + :erlang.phash2(node(), 100)

      Application.put_env(:ztlp_relay, :metrics_max_connections, 10)

      {:ok, pid} = start_isolated(port)
      :timer.sleep(100)

      # Connect and send valid headers slowly (less than 2 seconds apart)
      # to test that the 10-second deadline is enforced
      {:ok, sock} = :gen_tcp.connect('127.0.0.1', port, [:binary, active: false], 1000)

      # Send valid request line
      :gen_tcp.send(sock, "GET /health HTTP/1.1\r\n")
      :timer.sleep(500)

      # Send valid header lines, each less than 2 seconds apart
      # Total time will exceed the 10-second deadline
      for i <- 1..8 do
        :gen_tcp.send(sock, "X-Test-#{i}: value\r\n")
        :timer.sleep(1500)  # 1.5 seconds between each header
      end

      # Send EOH
      :gen_tcp.send(sock, "\r\n")

      # The server should close the connection after the 10-second deadline
      # Wait for the deadline to be exceeded (10 seconds total)
      :timer.sleep(11_000)

      # Try to receive - should be closed by server due to deadline
      result = :gen_tcp.recv(sock, 0, 2000)
      :gen_tcp.close(sock)

      # Connection should be closed by the server (not timeout)
      assert match?({:error, :closed}, result),
             "Expected connection to be closed by deadline, got: #{inspect(result)}"

      cleanup(pid)
    end

    test "server remains responsive after slow-header attack" do
      port = 23_400 + :erlang.phash2(node(), 100)

      Application.put_env(:ztlp_relay, :metrics_max_connections, 10)

      {:ok, pid} = start_isolated(port)
      :timer.sleep(100)

      # Simulate slow-header attack on a few connections
      for _ <- 1..3 do
        Task.async(fn ->
          case :gen_tcp.connect('127.0.0.1', port, [:binary, active: false], 1000) do
            {:ok, sock} ->
              :gen_tcp.send(sock, "GET /metrics HTTP/1.1\r\n")
              # Send headers very slowly
              for _ <- 1..20 do
                :gen_tcp.send(sock, "X-Slow: header\r\n")
                :timer.sleep(100)
              end
              :gen_tcp.send(sock, "\r\n")
              :timer.sleep(2000)
              :gen_tcp.close(sock)

            {:error, _} ->
              :ok
          end
        end)
      end

      # Wait a bit
      :timer.sleep(500)

      # Server should still be able to accept new connections
      case :gen_tcp.connect('127.0.0.1', port, [:binary, active: false], 2000) do
        {:ok, sock} ->
          :gen_tcp.send(sock, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
          result = :gen_tcp.recv(sock, 0, 2000)
          :gen_tcp.close(sock)

          assert match?({:ok, _}, result), "Server should remain responsive"
          {:ok, data} = result

          # Accept 200 (success) or 429 (rate limited) - the key is the server is responsive
          assert data =~ "200" or data =~ "429", "Expected 200 or 429, got: #{inspect(data)}"

        {:error, reason} ->
          flunk("Server not responsive: #{inspect(reason)}")
      end

      cleanup(pid)
    end
  end
end