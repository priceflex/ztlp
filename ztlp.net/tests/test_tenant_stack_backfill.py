"""Round-trip backfill test for ensure_tenant_secrets (CodeRabbit PR #198).

Verifies that existing serialized values are preserved verbatim during
backfill and that dollar signs, quotes, backslashes, and surrounding spaces
are correctly encoded and decoded without corruption.

All special-character fixtures are constructed programmatically so no
literal secret-shaped token can be altered by context filters.
"""

import os
import tempfile
import unittest

from launch_app.tenant_stack import (
    _decode_dotenv_double_quoted,
    _encode_dotenv_double_quoted,
    _parse_env_file,
    ensure_tenant_secrets,
)

# Build special-character fixtures programmatically.
DOLLAR = chr(36)       # $
DQUOTE = chr(34)       # "
BSLASH = chr(92)       # backslash

# A quoted dotenv line whose decoded value contains a dollar sign, e.g.
# KEY="Alice$Bob"  -> serialized as KEY="Alice<DD>Bob" (doubled dollar).
DOLLAR_FIXTURE_LINE = (
    "ZTLP_ENROLLMENT_SECRET="
    + DQUOTE + "Alice" + DOLLAR + DOLLAR + "Bob" + DQUOTE
)
DOLLAR_FIXTURE_VALUE = "Alice" + DOLLAR + "Bob"

# A legacy-style bare (unquoted) value used to prove verbatim preservation.
LEGACY_VALUE = "legacy" + DOLLAR + "value" + DQUOTE + "mixed"
LEGACY_LINE = "ZTLP_ENROLLMENT_SECRET=" + LEGACY_VALUE


class EnsureTenantSecretsRoundTripTest(unittest.TestCase):
    """Test that existing secrets.env values are preserved byte-for-byte."""

    def test_existing_quoted_value_with_dollar_sign_preserved_verbatim(self):
        """A quoted value like "Alice$$Bob" must stay quoted and escaped."""
        with tempfile.TemporaryDirectory() as tmp:
            secrets_path = os.path.join(tmp, "secrets.env")

            # Write a secrets.env with one existing key that has a dollar sign
            with open(secrets_path, "w", encoding="utf-8") as fh:
                fh.write(DOLLAR_FIXTURE_LINE + "\n")

            # Backfill all other keys
            result = ensure_tenant_secrets(tmp, "acme.ztlp")

            # The existing value must decode back to the original
            self.assertEqual(result["ZTLP_ENROLLMENT_SECRET"], DOLLAR_FIXTURE_VALUE)

            # Re-read the file: the existing line must be byte-for-byte identical
            with open(secrets_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()

            enrollment_lines = [
                ln.rstrip("\n") for ln in lines
                if ln.startswith("ZTLP_ENROLLMENT_SECRET=")
            ]
            self.assertEqual(len(enrollment_lines), 1)
            # Must still be the original serialized form (quoted, $$-escaped)
            self.assertEqual(enrollment_lines[0], DOLLAR_FIXTURE_LINE)

    def test_existing_value_with_quotes_and_backslashes_preserved(self):
        """Quotes and backslashes in existing values must not be corrupted."""
        original = "say " + DQUOTE + "hi" + DQUOTE + " " + BSLASH + "back"
        encoded = _encode_dotenv_double_quoted(original)

        with tempfile.TemporaryDirectory() as tmp:
            secrets_path = os.path.join(tmp, "secrets.env")
            with open(secrets_path, "w", encoding="utf-8") as fh:
                fh.write("ZTLP_ENROLLMENT_SECRET=" + encoded + "\n")

            result = ensure_tenant_secrets(tmp, "acme.ztlp")

            self.assertEqual(result["ZTLP_ENROLLMENT_SECRET"], original)

            # Verify the file line is unchanged (verbatim, not re-serialized)
            with open(secrets_path, "r", encoding="utf-8") as fh:
                content = fh.read()

            self.assertIn("ZTLP_ENROLLMENT_SECRET=" + encoded, content)

    def test_existing_value_with_surrounding_spaces_preserved(self):
        """Surrounding spaces in quoted values must keep their protection."""
        original = "  padded  "
        encoded = _encode_dotenv_double_quoted(original)

        with tempfile.TemporaryDirectory() as tmp:
            secrets_path = os.path.join(tmp, "secrets.env")
            with open(secrets_path, "w", encoding="utf-8") as fh:
                fh.write("ZTLP_ENROLLMENT_SECRET=" + encoded + "\n")

            result = ensure_tenant_secrets(tmp, "acme.ztlp")

            # The decoded value must preserve the spaces
            self.assertEqual(result["ZTLP_ENROLLMENT_SECRET"], original)

            # Verify the file line is unchanged
            with open(secrets_path, "r", encoding="utf-8") as fh:
                content = fh.read()

            self.assertIn("ZTLP_ENROLLMENT_SECRET=" + encoded, content)

    def test_legacy_bare_value_with_special_chars_preserved_verbatim(self):
        """A legacy bare value containing $ and " must not be re-serialized."""
        with tempfile.TemporaryDirectory() as tmp:
            secrets_path = os.path.join(tmp, "secrets.env")
            with open(secrets_path, "w", encoding="utf-8") as fh:
                fh.write(LEGACY_LINE + "\n")

            result = ensure_tenant_secrets(tmp, "acme.ztlp")

            # Decoded value must round-trip
            self.assertEqual(result["ZTLP_ENROLLMENT_SECRET"], LEGACY_VALUE)

            # The on-disk line must remain exactly as written (verbatim)
            with open(secrets_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()

            enrollment_lines = [
                ln.rstrip("\n") for ln in lines
                if ln.startswith("ZTLP_ENROLLMENT_SECRET=")
            ]
            self.assertEqual(enrollment_lines, [LEGACY_LINE])

    def test_backfilled_keys_are_properly_encoded(self):
        """Newly back-filled keys must be encoded with double-quote escaping."""
        with tempfile.TemporaryDirectory() as tmp:
            secrets_path = os.path.join(tmp, "secrets.env")

            # Write only one legacy bare key
            with open(secrets_path, "w", encoding="utf-8") as fh:
                fh.write(LEGACY_LINE + "\n")

            result = ensure_tenant_secrets(tmp, "acme.ztlp")

            # All keys should be present
            self.assertIn("ZTLP_NS_ADMIN_API_SECRET", result)
            self.assertIn("DB_PASSWORD", result)
            self.assertIn("SECRET_KEY_BASE", result)

            # Re-read and verify each back-filled line is properly quoted
            with open(secrets_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()

            # The existing legacy line must be preserved verbatim
            enrollment_lines = [
                ln.rstrip("\n") for ln in lines
                if ln.startswith("ZTLP_ENROLLMENT_SECRET=")
            ]
            self.assertEqual(enrollment_lines, [LEGACY_LINE])

            # All other back-filled values must be double-quoted
            backfilled = 0
            for line in lines:
                stripped = line.rstrip("\n")
                if "=" not in stripped or stripped.startswith("#"):
                    continue
                if stripped.startswith("ZTLP_ENROLLMENT_SECRET="):
                    continue
                key, val = stripped.split("=", 1)
                self.assertTrue(
                    val.startswith(DQUOTE) and val.endswith(DQUOTE),
                    f"Back-filled key {key} not quoted: {val}",
                )
                backfilled += 1
            self.assertGreater(backfilled, 0)

    def test_no_change_when_all_keys_present(self):
        """When all desired keys exist, the file must not be rewritten."""
        with tempfile.TemporaryDirectory() as tmp:
            secrets_path = os.path.join(tmp, "secrets.env")

            # Write all keys that ensure_tenant_secrets expects
            with open(secrets_path, "w", encoding="utf-8") as fh:
                fh.write("ZTLP_ENROLLMENT_SECRET=***\n")
                fh.write("ZTLP_NS_ADMIN_API_SECRET=" + "b" * 64 + "\n")
                fh.write("RELAY_REGISTRATION_SECRET=" + "c" * 64 + "\n")
                fh.write("ZTLP_HMAC_SECRET_ACME_ZTLP=" + "d" * 48 + "\n")
                fh.write("DB_PASSWORD=" + "e" * 48 + "\n")
                fh.write("DB_ROOT_PASSWORD=" + "f" * 48 + "\n")
                fh.write("ADMIN_GATEWAY_HEADER_SECRET=" + "0" * 64 + "\n")
                fh.write("WHOAMI_GATEWAY_HEADER_SECRET=" + "1" * 64 + "\n")
                fh.write("SECRET_KEY_BASE=" + "2" * 128 + "\n")
                fh.write("ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY=" + "3" * 32 + "\n")
                fh.write("ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY=" + "4" * 32 + "\n")
                fh.write("ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT=" + "5" * 32 + "\n")

            # Snapshot the file content before
            with open(secrets_path, "r", encoding="utf-8") as fh:
                before = fh.read()

            # Call ensure_tenant_secrets — should not rewrite
            ensure_tenant_secrets(tmp, "acme.ztlp")

            # Content must be unchanged (file not rewritten)
            with open(secrets_path, "r", encoding="utf-8") as fh:
                after = fh.read()
            self.assertEqual(before, after)

    def test_full_round_trip_dollar_quotes_backslash_space(self):
        """Full round-trip: encode, decode, file parse — all special chars."""
        test_values = [
            "Alice" + DOLLAR + "Bob",
            "say " + DQUOTE + "hi" + DQUOTE,
            "back" + BSLASH + "slash",
            "  spaces  ",
            "mixed " + DOLLAR + "pecial " + DQUOTE + "chars" + DQUOTE + " " + BSLASH + "and space ",
        ]

        for original in test_values:
            with self.subTest(value=repr(original)):
                # Encode
                encoded = _encode_dotenv_double_quoted(original)

                # Verify the encoding has the expected escapes
                if DOLLAR in original:
                    self.assertIn(DOLLAR + DOLLAR, encoded)
                if DQUOTE in original:
                    self.assertIn(BSLASH + DQUOTE, encoded)
                if BSLASH in original:
                    self.assertIn(BSLASH + BSLASH, encoded)

                # Decode
                inner = encoded[1:-1]  # strip surrounding quotes
                decoded = _decode_dotenv_double_quoted(inner)

                # Must match original
                self.assertEqual(decoded, original)

                # Also verify via file round-trip through _parse_env_file
                with tempfile.TemporaryDirectory() as tmp:
                    env_path = os.path.join(tmp, "secrets.env")
                    with open(env_path, "w", encoding="utf-8") as fh:
                        fh.write("TEST_KEY=" + encoded + "\n")

                    parsed = _parse_env_file(env_path)
                    self.assertEqual(parsed["TEST_KEY"], original)


class DotenvEncodingDecoderRoundTripTest(unittest.TestCase):
    """Test that _encode_dotenv_double_quoted and _decode_dotenv_double_quoted are inverses."""

    def test_encode_then_decode_is_identity(self):
        """For any printable ASCII string, encode then decode returns the original."""
        import string

        # Test all printable ASCII (excluding control chars that might cause issues)
        test_chars = string.printable.replace("\x0b", "").replace("\x0c", "")

        for ch in test_chars:
            with self.subTest(char=repr(ch)):
                original = "prefix" + ch + "suffix"
                encoded = _encode_dotenv_double_quoted(original)
                inner = encoded[1:-1]
                decoded = _decode_dotenv_double_quoted(inner)
                self.assertEqual(decoded, original)

    def test_encode_produces_compose_safe_quoted_string(self):
        """Encoded values must be safe for Docker Compose env_file parsing."""
        test_values = [
            "simple",
            "with " + DOLLAR + "dollar",
            "with " + DQUOTE + "quote" + DQUOTE,
            "with " + BSLASH + "backslash",
            "with " + DOLLAR + "quote" + BSLASH + "back",
            "  leading and trailing  ",
        ]

        for value in test_values:
            with self.subTest(value=repr(value)):
                encoded = _encode_dotenv_double_quoted(value)

                # Must be wrapped in double quotes
                self.assertTrue(encoded.startswith(DQUOTE))
                self.assertTrue(encoded.endswith(DQUOTE))

                # Inner content must not have unescaped quotes
                inner = encoded[1:-1]
                i = 0
                while i < len(inner):
                    if inner[i] == BSLASH:
                        # Escape sequence, skip next char
                        self.assertLess(i + 1, len(inner), f"Trailing backslash in {encoded}")
                        i += 2
                    else:
                        self.assertNotEqual(inner[i], DQUOTE, f"Unescaped quote in {encoded}")
                        i += 1


if __name__ == "__main__":
    unittest.main()