defmodule ZtlpRelay.HmacSecretsFallbackTest do
  @moduledoc """
  B-6 regression tests: SEC-203 `_DOT_` canonical env-var precedence,
  legacy underscore fallback with ambiguity refusal, and warn-once
  deprecation logging.

  These tests verify:
  1. `_DOT_`/`_DASH_` canonical env vars take precedence over legacy form
  2. Legacy vars work as fallback ONLY when the legacy name is provably
     unambiguous (no internal underscore — Greptile B-6 review #1)
  3. Ambiguous legacy names (e.g. `ACME_ZTLP` shared by "acme.ztlp",
     "acme-ztlp", "acme_ztlp") are REFUSED, even in :prod
  4. Each legacy variable's deprecation/refusal warning fires at most
     once per memo generation (Greptile B-6 review #5)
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

  # Each test gets a fresh warn-once memo generation so a warning from a
  # previous test cannot silence this test's expectation (and vice versa).
  setup do
    HmacSecrets.reset_legacy_warning_memo!()
    :ok
  end

  # ── _DOT_ precedence ──────────────────────────────────────────

  describe "canonical _DOT_ env var precedence" do
    test "_DOT_ var takes precedence over legacy var when both set" do
      # Zone "acme.ztlp" → canonical slug "ACME_DOT_ZTLP"
      # Legacy would be "ACME_ZTLP" (ambiguous, but canonical wins anyway)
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
          assert {:ok, :primary} =
                   HmacSecrets.verify("acme.ztlp", data,
                     :crypto.mac(:hmac, :sha256, dot_secret, data)
                   )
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
          assert {:ok, :primary} =
                   HmacSecrets.verify("foo.bar", data,
                     :crypto.mac(:hmac, :sha256, dot_secret, data)
                   )
        end
      )
    end
  end

  # ── Legacy fallback: unambiguous names only ───────────────────

  describe "legacy underscore fallback (unambiguous names)" do
    test "legacy var works when _DOT_ var is absent AND legacy name is unambiguous" do
      # Greptile B-6 review #1: the legacy name must be provably unique.
      # "acme" has no punctuation: legacy slug == canonical slug == "ACME",
      # so this exercises the no-fallback-needed path (canonical lookup).
      legacy_secret = String.duplicate("x", 32)
      data = "test"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ACME", Base.encode16(legacy_secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          assert {:ok, :primary} =
                   HmacSecrets.verify("acme", data,
                     :crypto.mac(:hmac, :sha256, legacy_secret, data)
                   )
        end
      )
    end

    test "unpunctuated zone uses its (single-segment) var without fallback" do
      # "singlezone" → slug "SINGLEZONE" — one alphanumeric run, no
      # punctuation, so canonical == legacy and no fallback is involved.
      secret = String.duplicate("s", 32)
      data = "payload"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_SINGLEZONE", Base.encode16(secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          assert {:ok, :primary} =
                   HmacSecrets.verify("singlezone", data,
                     :crypto.mac(:hmac, :sha256, secret, data)
                   )
        end
      )
    end
  end

  # ── Legacy fallback: ambiguous names refused (Greptile #1) ────

  describe "legacy fallback refuses ambiguous names" do
    test "shared legacy var does NOT authenticate either punctuated zone" do
      # Greptile B-6 review #1, exact scenario: only
      # ZTLP_HMAC_SECRET_ACME_ZTLP configured. Both "acme.ztlp" and
      # "acme-ztlp" (and "acme_ztlp") collapse to that legacy name, so
      # the fallback must be refused for ALL of them — in :prod mode.
      legacy_secret = String.duplicate("k", 32)
      data = "shared credential attempt"
      hmac = :crypto.mac(:hmac, :sha256, legacy_secret, data)

      with_env(
        [
          {"ZTLP_RELAY_HMAC_MODE", "prod"},
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", nil},
          {"ZTLP_HMAC_SECRET_ACME_DASH_ZTLP", nil},
          {"ZTLP_HMAC_SECRET_ACME_UNDER_ZTLP", nil},
          {"ZTLP_HMAC_SECRET_ACME_ZTLP", Base.encode16(legacy_secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          for zone <- ["acme.ztlp", "acme-ztlp", "acme_ztlp"] do
            assert {:error, :no_secret_configured_prod} =
                     HmacSecrets.verify_with_policy(zone, data, hmac),
                   "zone #{zone} must NOT inherit the ambiguous legacy var"
          end
        end
      )
    end

    test "refusal is logged once per legacy variable name" do
      legacy_secret = String.duplicate("m", 32)
      data = "warn once"
      hmac = :crypto.mac(:hmac, :sha256, legacy_secret, data)

      with_env(
        [
          {"ZTLP_HMAC_MODE", "prod"},
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", nil},
          {"ZTLP_HMAC_SECRET_ACME_DASH_ZTLP", nil},
          {"ZTLP_HMAC_SECRET_ACME_ZTLP", Base.encode16(legacy_secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          log =
            capture_log(fn ->
              # Multiple lookups across zones + repeated reads (the V1
              # registration path reads the secrets twice per frame).
              for _ <- 1..3 do
                HmacSecrets.verify("acme.ztlp", data, hmac)
                HmacSecrets.verify("acme-ztlp", data, hmac)
              end
            end)

          refusals = log |> String.split("REFUSED") |> length() |> Kernel.-(1)
          assert refusals == 1,
                 "expected exactly one REFUSED warning for ZTLP_HMAC_SECRET_ACME_ZTLP, got #{refusals}"
        end
      )
    end

    test "distinct legacy variables each warn independently" do
      secret_a = String.duplicate("a", 32)
      secret_b = String.duplicate("b", 32)
      data = "two vars"

      with_env(
        [
          {"ZTLP_HMAC_MODE", "prod"},
          {"ZTLP_HMAC_SECRET_FOO_DOT_BAR", nil},
          {"ZTLP_HMAC_SECRET_FOO_BAR", Base.encode16(secret_a)},
          {"ZTLP_HMAC_SECRET_BAZ_DOT_QUX", nil},
          {"ZTLP_HMAC_SECRET_BAZ_QUX", Base.encode16(secret_b)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          log =
            capture_log(fn ->
              HmacSecrets.verify("foo.bar", data,
                :crypto.mac(:hmac, :sha256, secret_a, data)
              )

              HmacSecrets.verify("baz.qux", data,
                :crypto.mac(:hmac, :sha256, secret_b, data)
              )
            end)

          assert log =~ "ZTLP_HMAC_SECRET_FOO_BAR"
          assert log =~ "ZTLP_HMAC_SECRET_BAZ_QUX"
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
          assert {:ok, :primary} =
                   HmacSecrets.verify("acme.ztlp", data,
                     :crypto.mac(:hmac, :sha256, secret_dot, data)
                   )

          assert {:ok, :primary} =
                   HmacSecrets.verify("acme-ztlp", data,
                     :crypto.mac(:hmac, :sha256, secret_dash, data)
                   )
        end
      )
    end

    test "legacy fallback does NOT silently collide different zones" do
      # If "acme.ztlp" has a canonical secret and "acme-ztlp" only has
      # the (ambiguous, now-refused) legacy name, the dash zone must
      # fail closed instead of borrowing the dot zone's credential.
      secret1 = String.duplicate("c", 32)
      secret2 = String.duplicate("d", 32)
      data = "collision test"

      with_env(
        [
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", Base.encode16(secret1)},
          {"ZTLP_HMAC_SECRET_ACME_DASH_ZTLP", nil},
          {"ZTLP_HMAC_SECRET_ACME_ZTLP", Base.encode16(secret2)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # acme.ztlp works with its canonical secret
          assert {:ok, :primary} =
                   HmacSecrets.verify("acme.ztlp", data,
                     :crypto.mac(:hmac, :sha256, secret1, data)
                   )

          # acme-ztlp fails: its legacy name is ambiguous and refused
          assert {:error, :no_secret} =
                   HmacSecrets.verify("acme-ztlp", data,
                     :crypto.mac(:hmac, :sha256, secret2, data)
                   )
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
          assert {:ok, :primary} =
                   HmacSecrets.verify("acme---corp", data,
                     :crypto.mac(:hmac, :sha256, secret, data)
                   )
        end
      )
    end
  end

  # ── Integration: verify_with_policy with fallback ─────────────

  describe "verify_with_policy with legacy fallback" do
    test "prod mode refuses ambiguous legacy var (fail-closed)" do
      # Greptile B-6 review #1: in :prod the ambiguous fallback must not
      # be accepted — the frame is rejected with :no_secret_configured_prod.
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
          assert {:error, :no_secret_configured_prod} =
                   HmacSecrets.verify_with_policy("prod.zone", data,
                     :crypto.mac(:hmac, :sha256, legacy_secret, data)
                   )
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
          assert {:ok, :unverified_dev} =
                   HmacSecrets.verify_with_policy("dev.zone", data, zero_hmac)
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
          assert {:ok, :primary} =
                   HmacSecrets.verify("acme", data,
                     :crypto.mac(:hmac, :sha256, secret, data)
                   )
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
          {"ZTLP_HMAC_SECRET_EMPTY_TEST", ""},
          # empty legacy
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # _DOT_ should win (legacy is empty/invalid)
          assert {:ok, :primary} =
                   HmacSecrets.verify("empty.test", data,
                     :crypto.mac(:hmac, :sha256, dot_secret, data)
                   )
        end
      )
    end

    test "malformed legacy var is rejected" do
      data = "malformed"
      good_secret = String.duplicate("o", 32)

      with_env(
        [
          {"ZTLP_HMAC_SECRET_GOOD_DOT_TEST", nil},
          {"ZTLP_HMAC_SECRET_GOOD_TEST", "not-valid-base64-or-hex!!!"},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          # Malformed legacy should be rejected, not crash. The legacy
          # name GOOD_TEST is ambiguous (internal underscore) so the
          # fallback is refused before decoding even matters.
          result =
            HmacSecrets.verify("good.test", data,
              :crypto.mac(:hmac, :sha256, good_secret, data)
            )

          # Should either be :no_secret or :bad_hmac, not a crash
          assert result in [{:error, :no_secret}, {:error, :bad_hmac}]
        end
      )
    end
  end

  # ── Warn-once behavior (Greptile #5) ──────────────────────────

  describe "warn-once deprecation logging" do
    test "repeated lookups of the same legacy var log the warning once" do
      # Greptile B-6 review #5: gateway refreshes read the secret every
      # registration tick; the deprecation warning must not flood logs.
      secret = String.duplicate("w", 32)
      data = "tick tick tick"
      hmac = :crypto.mac(:hmac, :sha256, secret, data)

      with_env(
        [
          {"ZTLP_RELAY_HMAC_MODE", "prod"},
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", nil},
          {"ZTLP_HMAC_SECRET_ACME_ZTLP", Base.encode16(secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          log =
            capture_log(fn ->
              for _ <- 1..10 do
                HmacSecrets.verify("acme.ztlp", data, hmac)
              end
            end)

          warnings = log |> String.split("ZTLP_HMAC_SECRET_ACME_ZTLP") |> length() |> Kernel.-(1)
          # The var name appears in the single warning message only.
          assert warnings == 1,
                 "expected 1 warning mentioning the legacy var, got #{warnings}"
        end
      )
    end

    test "reset_legacy_warning_memo! re-arms the warning" do
      secret = String.duplicate("r", 32)
      data = "rearm"
      hmac = :crypto.mac(:hmac, :sha256, secret, data)

      with_env(
        [
          {"ZTLP_RELAY_HMAC_MODE", "prod"},
          {"ZTLP_HMAC_SECRET_ACME_DOT_ZTLP", nil},
          {"ZTLP_HMAC_SECRET_ACME_ZTLP", Base.encode16(secret)},
          {"ZTLP_RELAY_REGISTRATION_SECRET", nil}
        ],
        fn ->
          log1 =
            capture_log(fn ->
              HmacSecrets.verify("acme.ztlp", data, hmac)
            end)

          assert log1 =~ "REFUSED"

          HmacSecrets.reset_legacy_warning_memo!()

          log2 =
            capture_log(fn ->
              HmacSecrets.verify("acme.ztlp", data, hmac)
            end)

          assert log2 =~ "REFUSED"
        end
      )
    end
  end
end