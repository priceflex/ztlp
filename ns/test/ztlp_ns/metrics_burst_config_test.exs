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

    # Fresh burst counters AND connection count per test: both live in
    # :persistent_term and survive GenServer restarts, so a leak (e.g. a
    # 429 path that never releases its slot) would bleed across tests.
    :persistent_term.erase({ZtlpNs.MetricsServer, :burst_counters})
    :persistent_term.erase({ZtlpNs.MetricsServer, :conns})

    on_exit(fn ->
      restore(@max_req_env, prev_max)
      restore(@window_env, prev_window)
      :persistent_term.erase({ZtlpNs.MetricsServer, :burst_counters})
      :persistent_term.erase({ZtlpNs.MetricsServer, :conns})
    end)

    :ok
  end

  # Reads the global connection-slot atomic counter (stored in :persistent_term,
  # default 0 when uninitialized). Every served connection releases its slot
  # again, so the count must be 0 once a test's in-flight requests complete —
  # including on the 429 path.
  defp conn_count do
    case :persistent_term.get({ZtlpNs.MetricsServer, :conns}, nil) do
      nil -> 0
      ref -> :atomics.get(ref, 1)
    end
  end

  defp restore(key, nil), do: System.delete_env(key)
  defp restore(key, value), do: System.put_env(key, value)

  # Polls `fun` until it returns true (bounded: ~20 x 50ms). Handler tasks
  # release their connection slots asynchronously, so slot assertions must
  # poll rather than read the counter immediately.
  defp assert_eventually(fun, message) do
    Enum.reduce_while(1..20, false, fn _, _ ->
      if fun.() do
        {:halt, true}
      else
        :timer.sleep(50)
        {:cont, false}
      end
    end) || flunk(message)
  end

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

    test "ZTLP_NS_METRICS_RATE_WINDOW_SECONDS narrows the window so a capped source recovers (1s beats the 10s default)" do
      System.put_env(@max_req_env, "5")
      System.put_env(@window_env, "1")
      port = unique_port(24_200)
      {:ok, pid} = start_burst_server(port)
      :timer.sleep(100)

      # Exhaust the cap: 5 allowed, 6th is 429 within the window.
      first_five = for _ <- 1..5, do: request_status(port)
      assert Enum.all?(first_five, &(&1 == 200))
      assert request_status(port) == 429

      # A 1s window must have expired — the next request is served 200. This is
      # what distinguishes the env override from the 10s default: under the
      # default window the bucket started seconds ago, so this request would
      # still be 429. Sleep 2.5s, not 1.1s: windows are measured in whole
      # seconds (System.system_time(:second)), so a sleep that spans only one
      # epoch boundary can still land inside the bucket's second — 2.5s is
      # comfortably past any 1s-window expiry while staying far below the 10s
      # default, so the assertion still proves the override won.
      :timer.sleep(2_500)
      assert request_status(port) == 200,
             "window override of 1s did not take effect — request still rate-limited"

      # Regression guard for the :conns slot leak on the per-IP 429 path: 429
      # responses never released their connection slot, so repeated rejections
      # starved the whole listener (including the admin API) until BEAM restart.
      # Handler tasks release slots asynchronously; poll until they are all
      # back (bounded), then assert the counter returned to 0.
      assert_eventually(fn -> conn_count() == 0 end,
                        ":conns leaked slots after 429 responses (count: #{conn_count()})")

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

        # The 429 must not leak its connection slot either (see the window test).
        assert_eventually(fn -> conn_count() == 0 end,
                          ":conns leaked slots after the fallback-cap 429 for #{inspect(bad)} (count: #{conn_count()})")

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

      # Every 200 and the 429 must give their connection slots back (the 429
      # path leaked one until untrack_conn was added there).
      assert_eventually(fn -> conn_count() == 0 end,
                        ":conns leaked slots after the burst-cap 429 (count: #{conn_count()})")

      GenServer.stop(pid)
    end
  end
end