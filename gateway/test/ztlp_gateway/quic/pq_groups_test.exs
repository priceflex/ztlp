defmodule ZtlpGateway.Quic.PqGroupsTest do
  use ExUnit.Case, async: true

  alias ZtlpGateway.Quic.PqGroups

  describe "classify/1" do
    # Independent capability fixtures: expected outcomes are specified here,
    # NOT derived from the production probe (which reads the live environment).
    test "classifies known version strings into the documented capability atoms" do
      fixtures = [
        # OpenSSL 3.5+ -> hybrid capable
        {"OpenSSL 3.5.0 1 Jul 2025", :hybrid_available},
        {"OpenSSL 3.6.1", :hybrid_available},
        {"OpenSSL 4.0.0", :hybrid_available},
        # OpenSSL 3.0-3.4 -> classical only
        {"OpenSSL 3.0.0 7 sep 2021", :classical_only},
        {"OpenSSL 3.4.1", :classical_only},
        # OpenSSL 1.x -> unknown (pre-OpenSSL 2.0, too old to parse reliably)
        {"OpenSSL 1.1.1w", :unknown},
        # OpenSSL 2.x -> classical only
        {"OpenSSL 2.0.0", :classical_only},
        # Unparseable / missing -> unknown
        {nil, :unknown},
        {"", :unknown},
        {"not-a-version", :unknown}
      ]

      for {version, expected} <- fixtures do
        parsed = parse_version_fixture(version)

        assert PqGroups.classify(parsed) == expected,
               "version fixture #{inspect(version)} should classify as #{inspect(expected)}"
      end
    end

    test "classifies nil as :unknown" do
      assert PqGroups.classify(nil) == :unknown
    end
  end

  describe "probe/0" do
    test "returns an atom capability" do
      # The probe reads the linked libcrypto version via :crypto.info/0.
      # In the test container this may be any version or indeterminate.
      # The key assertion is that the probe returns one of the documented atoms.
      assert PqGroups.probe() in [:hybrid_available, :classical_only, :unknown]
    end
  end

  describe "strict_mode?/0" do
    test "defaults to false when env var is unset" do
      System.delete_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ")
      refute PqGroups.strict_mode?()
    end

    test "returns true when env var is '1'" do
      System.put_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ", "1")
      assert PqGroups.strict_mode?()
      System.delete_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ")
    end

    test "returns true when env var is 'true'" do
      System.put_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ", "true")
      assert PqGroups.strict_mode?()
      System.delete_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ")
    end
  end

  describe "listener_options/0" do
    test "returns empty map when PQ not required" do
      System.delete_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ")
      opts = PqGroups.listener_options()
      assert opts == %{}
    end

    @tag :capture_log
    test "raises in strict mode when backend cannot provide hybrid PQ" do
      System.put_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ", "1")

      # Strict mode always raises: the probe reads the OTP-linked libcrypto, which is
      # NOT the TLS backend quicer/msquic actually uses (quicer may bundle its own
      # quictls). We cannot confirm the actual quicer backend from Elixir, so strict
      # mode refuses startup regardless of what the probe reports, until upstream
      # quicer exposes a verified backend capability check.
      assert_raise RuntimeError, ~r/PQ-7: ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ/, fn ->
        PqGroups.listener_options()
      end

      System.delete_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ")
    end
  end

  describe "openssl_version_string/0" do
    test "returns a string or 'unknown'" do
      result = PqGroups.openssl_version_string()
      assert is_binary(result)
    end
  end

  describe "requirements/0" do
    test "documents msquic and OpenSSL requirements" do
      reqs = PqGroups.requirements()

      assert reqs =~ "quicer 0.4.8"
      assert reqs =~ "OpenSSL"
      assert reqs =~ "X25519MLKEM768"
      assert reqs =~ "ML-KEM"
      assert reqs =~ "quictls"
      assert reqs =~ "QUICER_TLS_VER"
    end
  end

  describe "log_negotiated_group/1" do
    @tag :capture_log
    test "logs the group without raising" do
      assert PqGroups.log_negotiated_group(:x25519) == :ok
      assert PqGroups.log_negotiated_group(:secp256r1) == :ok
      assert PqGroups.log_negotiated_group(nil) == :ok
    end
  end

  # Helper: parse a version string into {major, minor} or nil, mirroring the
  # production parser but used here only to feed classify/1 fixtures.
  defp parse_version_fixture(nil), do: nil
  defp parse_version_fixture(""), do: nil

  defp parse_version_fixture(version) do
    case Regex.run(~r/(\d+)\.(\d+)/, version) do
      [_, major, minor] -> {String.to_integer(major), String.to_integer(minor)}
      _ -> nil
    end
  end
end
