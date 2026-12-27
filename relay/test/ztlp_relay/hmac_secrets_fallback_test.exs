defmodule ZtlpRelay.HmacSecretsFallbackTest do
  @moduledoc """
  B-6 regression tests: SEC-203 `_DOT_` canonical env-var fallback to
  legacy underscore form + deprecation warning.

  These tests verify that:
  1. `_DOT_` canonical env vars take precedence over legacy underscore form
  2. Legacy vars work as fallback when `_DOT_` var is absent (with warning)
  3. Ambiguous collision protection is preserved (SEC-203)
  4. Deprecation warnings are logged when legacy vars are used
  """

  use ExUnit.Case, async: false
  import ExUnit.CaptureLog

  alias ZtlpRelay.HmacSecrets

  # ── Helpers ───────────────────────────────────────────────────

  defp with_env(vars, fun) when is_list(vars) and is_function(fun, 0) do
    saved =
      Enum.map(vars, fn {name, value} ->
        prev = System.get_env(name)

        case value do
          nil -> System.delete_env(name)
          v when is_binary(v) -> System.put_env(name, v)
        end

        {name, prev}
      end)

    try do
      fun.()
    after
      Enum.each(saved, fn
        {name, nil} -> System.delete_env(name)
        {name, v} -> System.put_env(name, v)
      end)
    end
  end

  # ── _DOT_ precedence ──────────────────────────────────────────

  describe "canonical _DOT_ env var precedence" do
    test "_DOT_ var takes precedence over legacy var when both set" do
      # Zone "acme.ztlp" → canonical slug "ACME_DOT_ZTLP"
      # Legacy would be "ACME_ZTLP" (if it existed)
      dot_secret = String.duplicate("d", 32)
      legacy_secret = String.duplicate("l", 32)
      data = "test payload"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", Base.encode16(dot_secret)},
          {"ZTLP_HMAC_SECRET_ACME_ZTLP", Base.encode16(legacy_secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # When both are set, _DOT_ (canonical) must win
          assert {:ok, :primary} = HmacSecrets.verify("acme.ztlp", data, :crypto.mac(:hmac, :sha256, dot_secret, data))
        end
      )
    end

    test "_DOT_ var is used when legacy var also exists but is different" do
      dot_secret = :crypto.strong_rand_bytes(32)
      legacy_secret = :crypto.strong_rand_bytes(32)
      data = "signed"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_FOO_DOT_BAR", Base.encode16(dot_secret)},
          {"ZTLP_HMAC_SECRET_FOO_BAR", Base.encode16(legacy_secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # _DOT_ takes precedence
          assert {:ok, :primary} = HmacSecrets.verify("foo.bar", data, :crypto.mac(:hmac, :sha256, dot_secret, data))
        end
      )
    end
  end

  # ── Legacy fallback ───────────────────────────────────────────

  describe "legacy underscore fallback" do
    test "legacy var works when _DOT_ var is absent" do
      legacy_secret = String.duplicate("x", 32)
      data = "test"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", nil},  # _DOT_ absent
          {"ZTLP_HMAC_SECRET_ACME_ZTLP", Base.encode16(legacy_secret)},  # legacy present
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # Legacy should work as fallback
          assert {:ok, :primary} = HmacSecrets.verify("acme.ztlp", data, :crypto.mac(:hmac, :sha256, legacy_secret, data))
        end
      )
    end

    test "legacy fallback logs deprecation warning" do
      legacy_secret = String.duplicate("y", 32)
      data = "payload"

      log =
        capture_log(fn ->
          with_env(
            [
              {"ZTLP_HMAC_SECRET_TECH_DOT_ROCKSTARS_DOT_ZTLP", nil},
              {"ZTLP_HMAC_SECRET_TECH_ROCKSTARS_ZTLP", Base.encode16(legacy_secret)},
              {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
            ],
            fn ->
              assert {:ok, :primary} = HmacSecrets.verify("tech.rockstars.ztlp", data, :crypto.mac(:hmac, :sha256, legacy_secret, data))
            end
          )
        end)

      # Should log a deprecation warning mentioning both forms
      assert log =~ "deprecat" or log =~ "legacy" or log =~ "_DOT_"
    end

    test "legacy fallback with comma-separated keys" do
      primary = String.duplicate("p", 32)
      grace = String.duplicate("g", 32)
      data = "rotating"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ZONE_DOT_A", nil},
          {"ZTLP_HMAC_SECRET_ZONE_A", "#{Base.encode16(primary)},#{Base.encode16(grace)}"},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # Primary should match
          assert {:ok, :primary} = HmacSecrets.verify("zone.a", data, :crypto.mac(:hmac, :sha256, primary, data))
          # Grace should also match
          assert {:ok, :grace} = HmacSecrets.verify("zone.a", data, :crypto.mac(:hmac, :sha256, grace, data))
        end
      )
    end
  end

  # ── SEC-203 collision protection ──────────────────────────────

  describe "SEC-203 collision protection preserved" do
    test "zones with different punctuation get different env var slots" do
      # "acme.ztlp" → ACME_DOT_ZTLP
      # "acme-ztlp" → ACME_DASH_ZTLP
      # These must NOT collide
      secret_dot = String.duplicate("a", 32)
      secret_dash = String.duplicate("b", 32)
      data = "test"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", Base.encode16(secret_dot)},
          {"ZTLP_HMAC_SECRET_ACME_DASH_ZTLP", Base.encode16(secret_dash)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # Each zone verifies with its own secret
          assert {:ok, :primary} = HmacSecrets.verify("acme.ztlp", data, :crypto.mac(:hmac, :sha256, secret_dot, data))
          assert {:ok, :primary} = HmacSecrets.verify("acme-ztlp", data, :crypto.mac(:hmac, :sha256, secret_dash, data))
        end
      )
    end

    test "legacy fallback does NOT silently collide different zones" do
      # If "acme.ztlp" and "acme-ztlp" both fall back to legacy,
      # they must still be distinguishable (or both fail)
      # This test ensures the fallback doesn't break SEC-203 guarantees
      secret1 = String.duplicate("c", 32)
      secret2 = String.duplicate("d", 32)
      data = "collision test"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", Base.encode16(secret1)},
          {"ZTLP_HMAC_SECRET_ACME_DASH_ZTLP", nil},  # no secret for dash zone
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # acme.ztlp works
          assert {:ok, :primary} = HmacSecrets.verify("acme.ztlp", data, :crypto.mac(:hmac, :sha256, secret1, data))
          # acme-ztlp fails (no secret, no legacy fallback configured)
          assert {:error, :no_secret} = HmacSecrets.verify("acme-ztlp", data, :crypto.mac(:hmac, :sha256, secret2, data))
        end
      )
    end

    test "consecutive dashes preserve count in slug" do
      # "acme---corp" → ACME_DASH_X3_CORP (3 dashes encoded distinctly)
      secret = String.duplicate("e", 32)
      data = "dash count"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ACME_DASH_X3_CORP", Base.encode16(secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          assert {:ok, :primary} = HmacSecrets.verify("acme---corp", data, :crypto.mac(:hmac, :sha256, secret, data))
        end
      )
    end
  end

  # ── Integration: verify_with_policy with fallback ─────────────

  describe "verify_with_policy with legacy fallback" do
    test "prod mode accepts legacy var when _DOT_ absent" do
      legacy_secret = String.duplicate("z", 32)
      data = "prod test"

      with_env(
        [
          {"ZTLP_RELAY_HMAC_MODE", "prod"},
          {"ZTLP_HMAC_SECRET_PROD_DOT_ZONE", nil},
          {"ZTLP_HMAC_SECRET_PROD_ZONE", Base.encode16(legacy_secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          assert {:ok, :primary} = HmacSecrets.verify_with_policy("prod.zone", data, :crypto.mac(:hmac, :sha256, legacy_secret, data))
        end
      )
    end

    test "dev mode accepts unsigned when neither _DOT_ nor legacy set" do
      data = "anything"
      zero_hmac = <<0::256>>

      with_env(
        [
          {"ZTLP_RELAY_HMAC_MODE", "dev"},
          {"ZTLP_HMAC_SECRET_DEV_DOT_ZONE", nil},
          {"ZTLP_HMAC_SECRET_DEV_ZONE", nil},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          assert {:ok, :unverified_dev} = HmacSecrets.verify_with_policy("dev.zone", data, zero_hmac)
        end
      )
    end
  end

  # ── Edge cases ────────────────────────────────────────────────

  describe "edge cases" do
    test "zone with no punctuation uses same var for canonical and legacy" do
      # "acme" → slug "ACME" (no punctuation, so canonical == legacy)
      secret = String.duplicate("m", 32)
      data = "no punctuation"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ACME", Base.encode16(secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # Should work normally (no fallback needed)
          assert {:ok, :primary} = HmacSecrets.verify("acme", data, :crypto.mac(:hmac, :sha256, secret, data))
        end
      )
    end

    test "empty legacy var does not trigger fallback" do
      # If legacy var is set but empty, should not be used
      data = "empty"
      dot_secret = String.duplicate("n", 32)

      with_env(
        [
          {"ZTLP_HMAC_SECRET_EMPTY_DOT_TEST", Base.encode16(dot_secret)},
          {"ZTLP_HMAC_SECRET_EMPTY_TEST", ""},  # empty legacy
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # _DOT_ should win (legacy is empty/invalid)
          assert {:ok, :primary} = HmacSecrets.verify("empty.test", data, :crypto.mac(:hmac, :sha256, dot_secret, data))
        end
      )
    end

    test "malformed legacy var is rejected" do
      data = "malformed"
      good_secret = String.duplicate("o", 32)

      with_env(
        [
          {"ZTLP_HMAC_SECRET_GOOD_DOT_TEST", nil},
          {"ZTLP_HMAC_SECRET_GOOD_TEST", "not-valid-base64-or-hex!!!", },
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # Malformed legacy should be rejected, not crash
          # The raw string "not-valid-base64-or-hex!!!" is < 16 bytes or malformed
          # depending on decode_secret logic, but should not crash
          result = HmacSecrets.verify("good.test", data, :crypto.mac(:hmac, :sha256, good_secret, data))
          # Should either be :no_secret or :bad_hmac, not a crash
          assert result in [{:error, :no_secret}, {:error, :bad_hmac}]
        end
      )
    end
  end
end