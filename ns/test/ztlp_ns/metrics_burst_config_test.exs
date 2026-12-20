defmodule ZtlpNs.MetricsBurstConfigTest do
  # async: false — mutates OS environment variables and the shared MetricsServer
  # persistent_term burst counters, same isolation rules as MetricsServerTest.
  use ExUnit.Case, async: false

  @moduletag :capture_log

  @max_req_env "ZTLP_NS_METRICS_MAX_REQUESTS_PER_IP"
  @window_env "ZTLP_NS_METRICS_RATE_WINDOW_SECONDS"

  setup do
    # Snapshot + clear the burst env so each test controls it completely.
    prev_max = System.get_env(@max_req_env)
    prev_window = System.get_env(@window_env)
    System.delete_env(@max_req_env)
    System.delete_env(@window_env)

    # Fresh burst counters per test (the limiter is a persistent_term counters ref).
    :persistent_term.erase({ZtlpNs.MetricsServer, :burst_counters})

    on_exit(fn ->
      restore(@max_req_env, prev_max)
      restore(@window_env, prev_window)
      :persistent_term.erase({ZtlpNs.MetricsServer, :burst_counters})
    end)

    :ok
  end

  defp restore(key, nil), do: System.delete_env(key)
  defp restore(key, value), do: System.put_env(key, value)

  defp start_burst_server(port) do
    {:ok, pid} = ZtlpNs.MetricsServer.start_link(name: nil, enabled: true, port: port)
    on_exit(fn -> if Process.alive?(pid), do: GenServer.stop(pid) end)
    {:ok, pid}
  end

  defp unique_port(base) do
    base + :erlang.phash2(make_ref(), 500)
  end

  # Send one minimal HTTP GET and return the status line's code as an integer,
  # or an atom when the accept loop refused or dropped the connection.
  defp request_status(port, _path \\ "/health") do
    case :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 2000) do
      {:ok, sock} ->
        status = do_request_status(sock)
        :gen_tcp.close(sock)
        status

      {:error, _} ->
        :connect_error
    end
  end

  defp do_request_status(sock) do
    :ok = :gen_tcp.send(sock, "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")

    case :gen_tcp.recv(sock, 0, 2000) do
      {:ok, data} ->
        case Regex.run(~r"HTTP/1\.[01] (\d{3})", data) do
          [_, code] -> String.to_integer(code)
          _ -> :malformed
        end

      {:error, :closed} ->
        :closed

      {:error, :timeout} ->
        :timeout
    end
  end

  describe "burst cap env overrides" do
    # Each server gets a fresh port AND the shared persistent_term burst counters
    # are erased between cases, so no earlier test's window bleeds in.
    test "ZTLP_NS_METRICS_MAX_REQUESTS_PER_IP raises the accept-loop burst cap above the default 20" do
      System.put_env(@max_req_env, "50")
      port = unique_port(24_100)
      {:ok, pid} = start_burst_server(port)
      :timer.sleep(100)

      # The default cap is 20 per 10s; 30 sequential requests from 127.0.0.1 must
      # all be served (200) when the env override raises the cap to 50.
      statuses = for _ <- 1..30, do: request_status(port)
      assert Enum.all?(statuses, &(&1 == 200)),
             "expected all 30 requests under an env cap of 50, got: #{inspect(Enum.frequencies(statuses))}"

      GenServer.stop(pid)
    end

    test "ZTLP_NS_METRICS_RATE_WINDOW_SECONDS widens the window so a capped source keeps being served" do
      System.put_env(@max_req_env, "5")
      System.put_env(@window_env, "60")
      port = unique_port(24_200)
      {:ok, pid} = start_burst_server(port)
      :timer.sleep(100)

      # 5 allowed, 6th is 429 within the window.
      first_five = for _ <- 1..5, do: request_status(port)
      assert Enum.all?(first_five, &(&1 == 200))
      assert request_status(port) == 429

      GenServer.stop(pid)
    end

    test "invalid env values fall back to the defaults (20 / 10) without crashing the listener" do
      for bad <- [ "", "abc", "0", "-5", "3.5", "1e3", " 12 ", "+7" ] do
        System.put_env(@max_req_env, bad)
        System.put_env(@window_env, bad)
        # The burst counters live in :persistent_term keyed by hashed IP, shared
        # across servers in the same BEAM node. Erase between iterations so a
        # previous bad-value's window does not bleed into the next one.
        :persistent_term.erase({ZtlpNs.MetricsServer, :burst_counters})
        port = unique_port(24_300)
        {:ok, pid} = start_burst_server(port)
        :timer.sleep(50)

        # Default cap is 20: the 21st request in the window must be rejected 429,
        # proving the invalid env values fell back to the default instead of
        # crashing the accept loop or disabling the cap.
        statuses = for _ <- 1..21, do: request_status(port)
        assert Enum.take(statuses, 20) |> Enum.all?(&(&1 == 200)),
               "bad value #{inspect(bad)}: first 20 requests should be served, got #{inspect(statuses)}"

        assert Enum.at(statuses, 20) == 429,
               "bad value #{inspect(bad)}: 21st request should be 429 (default cap 20), got #{inspect(statuses)}"

        GenServer.stop(pid)
        :persistent_term.erase({ZtlpNs.MetricsServer, :burst_counters})
        System.delete_env(@max_req_env)
        System.delete_env(@window_env)
      end
    end

    test "env overrides win over Application config, which wins over the compiled defaults" do
      # Application config says 100; env says 30 — env must win.
      Application.put_env(:ztlp_ns, :metrics_max_requests_per_ip, 100)
      on_exit(fn -> Application.delete_env(:ztlp_ns, :metrics_max_requests_per_ip) end)
      System.put_env(@max_req_env, "30")

      port = unique_port(24_400)
      {:ok, pid} = start_burst_server(port)
      :timer.sleep(100)

      statuses = for _ <- 1..31, do: request_status(port)
      assert Enum.take(statuses, 30) |> Enum.all?(&(&1 == 200))
      assert Enum.at(statuses, 30) == 429, "env cap 30 should win over Application config 100"

      GenServer.stop(pid)
    end
  end
end