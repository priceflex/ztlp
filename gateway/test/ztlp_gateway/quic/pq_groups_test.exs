defmodule ZtlpGateway.Quic.PqGroupsTest do
  use ExUnit.Case, async: true

  alias ZtlpGateway.Quic.PqGroups

  describe "probe/0" do
    test "returns an atom capability" do
      # The probe reads the linked libcrypto version via :crypto.info/0.
      # In the test container this is OpenSSL 3.x (classical-only) or
      # indeterminate (:unknown). Both are valid; the key assertion is
      # that the probe returns one of the documented atoms.
      assert PqGroups.probe() in [:hybrid_available, :classical_only, :unknown]
    end
  end

  describe "strict_mode?/0" do
    test "defaults to false when env var is unset" do
      # Ensure env var is not set for this test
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
    test "raises in strict mode when backend is classical-only" do
      # This test documents the behavior: when strict mode is on and the
      # backend cannot provide X25519MLKEM768, listener_options/0 raises.
      # In CI the backend is typically classical-only (OpenSSL < 3.5 or
      # quicer's bundled quictls), so this should raise.
      System.put_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ", "1")

      case PqGroups.probe() do
        :hybrid_available ->
          # If the test environment somehow has OpenSSL 3.5+, no raise
          assert PqGroups.listener_options() == %{}

        _ ->
          assert_raise RuntimeError, ~r/PQ-7: ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ/, fn ->
            PqGroups.listener_options()
          end
      end

      System.delete_env("ZTLP_GATEWAY_QUIC_REQUIRE_HYBRID_PQ")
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
end