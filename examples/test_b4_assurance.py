#!/usr/bin/env python3
"""
B-4: Test that whoami and gateway-auth-poc parse the canonical assurance wire strings
from the enrollment packet correctly.
"""

import sys
import unittest
from unittest.mock import patch, MagicMock
from pathlib import Path
import importlib.util
import hashlib
import hmac
from datetime import datetime, timezone

# Build paths relative to this test file's location (not absolute worktree paths)
_examples_dir = Path(__file__).resolve().parent
_whoami_app_path = _examples_dir / 'whoami' / 'app.py'
_gateway_app_path = _examples_dir / 'gateway-auth-poc' / 'app.py'

# Add examples to path
sys.path.insert(0, str(_examples_dir / 'whoami'))
sys.path.insert(0, str(_examples_dir / 'gateway-auth-poc'))

# Import the modules
# Load whoami app
spec_whoami = importlib.util.spec_from_file_location("whoami_app", str(_whoami_app_path))
whoami_app = importlib.util.module_from_spec(spec_whoami)
sys.modules['whoami_app'] = whoami_app
spec_whoami.loader.exec_module(whoami_app)

# Load gateway-auth-poc app
spec_gateway = importlib.util.spec_from_file_location("gateway_app", str(_gateway_app_path))
gateway_app = importlib.util.module_from_spec(spec_gateway)
sys.modules['gateway_app'] = gateway_app
spec_gateway.loader.exec_module(gateway_app)


class TestB4AssuranceWireStrings(unittest.TestCase):
    """Test that both apps parse the canonical wire strings from proto/enrollment."""
    
    def test_whoami_displays_assurance_fields(self):
        """whoami should read the assurance field from the signed gateway headers."""
        # B-4: exercise whoami_app.verify() directly with properly signed headers.
        secret = "test-secret"
        # Fixed timestamp for deterministic verification
        fixed_ts = "2026-12-27T00:00:00Z"
        # Fixed verification time matching the timestamp (UTC)
        fixed_now = datetime(2026, 12, 27, 0, 0, 0, tzinfo=timezone.utc)
        
        fields = {
            "authenticated": "1",
            "admin-email": "user@example.com",
            "device-name": "test-device",
            "zone": "example.ztlp",
            "group": "staff",
            "assurance": "secure_enclave",
            "audience": "whoami.example.com",
            "timestamp": fixed_ts,
        }
        # Sign the headers
        canonical = "\n".join(sorted(f"x-ztlp-{k}:{v}" for k, v in fields.items()))
        signature = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
        headers = {f"X-ZTLP-{k}": v for k, v in fields.items()}
        headers["X-ZTLP-Signature"] = signature

        with patch.object(whoami_app, "SECRET", secret), \
             patch.object(whoami_app, "AUDIENCE", fields["audience"]), \
             patch.object(whoami_app, "MAX_AGE", 999999):
            out = whoami_app.verify(headers, now=fixed_now)
            self.assertTrue(out["verified"], 
                            f"Signed headers must verify, got reason: {out['reason']}")
            self.assertEqual(out["assurance"], "secure_enclave")
            self.assertEqual(out["zone"], "example.ztlp")
            self.assertTrue(out["via_ztlp"])
        
        # And the device-bound / hardware spellings flow through verbatim too.
        for wire in ("device-bound", "hardware", "tpm", "software", "unknown"):
            fields["assurance"] = wire
            canonical = "\n".join(sorted(f"x-ztlp-{k}:{v}" for k, v in fields.items()))
            signature = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
            headers = {f"X-ZTLP-{k}": v for k, v in fields.items()}
            headers["X-ZTLP-Signature"] = signature
            
            with patch.object(whoami_app, "SECRET", secret), \
                 patch.object(whoami_app, "AUDIENCE", fields["audience"]), \
                 patch.object(whoami_app, "MAX_AGE", 999999):
                out = whoami_app.verify(headers, now=fixed_now)
                self.assertTrue(out["verified"], f"Re-signed header must verify for {wire}")
                self.assertEqual(out["assurance"], wire)
    
    def test_gateway_auth_poc_parse_assurance_level(self):
        """gateway-auth-poc should parse canonical wire strings to levels."""
        # Test canonical wire strings from proto
        # Note: parse_assurance_level returns (level, label, description)
        test_cases = [
            ('secure_enclave', 2),  # hardware-backed (level 2 in gateway-auth-poc)
            ('tpm', 2),              # hardware-backed
            ('yubikey', 2),          # hardware-backed
            ('fido2', 2),            # hardware-backed
            ('software', 1),         # software key
            ('unknown', 0),          # unknown (falls through to 0)
            ('hardware', 2),         # coarse legacy
        ]
        
        for wire_string, expected_level in test_cases:
            with self.subTest(wire_string=wire_string):
                level, label, desc = gateway_app.parse_assurance_level(wire_string)
                self.assertEqual(level, expected_level, 
                                f"Failed to parse '{wire_string}' as level {expected_level}")
    
    def test_gateway_auth_poc_grants_level_2_for_hardware(self):
        """gateway-auth-poc should grant /level/2 for hardware-backed assurance."""
        # Test that hardware-backed assurance levels (2+) grant access to /level/2
        # Note: parse_assurance_level returns (level, label, description)
        hardware_wire_strings = ['secure_enclave', 'tpm', 'yubikey', 'fido2', 'hardware']
        
        for wire_string in hardware_wire_strings:
            with self.subTest(wire_string=wire_string):
                level, label, desc = gateway_app.parse_assurance_level(wire_string)
                # Level 2+ should grant access to /level/2 (which requires level >= 2)
                self.assertGreaterEqual(level, 2, 
                                       f"'{wire_string}' should be hardware-backed (level >= 2)")
    
    def test_unattested_presence_is_level_3_but_labelled_unattested(self):
        level, label, desc = gateway_app.parse_assurance_level("device-bound-presence")
        self.assertEqual(level, 3)
        self.assertIn("Unattested", label)
        self.assertIn("not proven", desc)
        self.assertNotIn("Unattested", gateway_app.parse_assurance_level("hardware-presence")[1])

    def test_gateway_auth_poc_alias_mapping(self):
        """gateway-auth-poc should map legacy aliases to canonical forms."""
        # Test that legacy aliases are mapped correctly
        # Note: parse_assurance_level returns (level, label, description)
        alias_tests = [
            ('secure-enclave', 2),  # hyphen -> level 2 (hardware)
            ('hardware_key', 2),    # KeyAssurance::as_wire_str canonical
            ('level2', 2),          # numeric form
            ('l2', 2),              # numeric form
        ]
        
        for alias, expected_level in alias_tests:
            with self.subTest(alias=alias):
                # The parse_assurance_level function should handle these
                level, label, desc = gateway_app.parse_assurance_level(alias)
                self.assertEqual(level, expected_level, 
                                f"Alias '{alias}' should map to level {expected_level}")

    def test_device_bound_maps_to_level_2(self):
        """B-4 review: post-pickup device-bound (admin level-3 wire string) maps to level 2."""
        # Admin assurance maps secure_enclave to level 4, then pickup caps to 3,
        # then Records.device_data publishes "device-bound" as the level-3 wire
        # string. The gateway must accept this value so /level/2 succeeds.
        level, label, desc = gateway_app.parse_assurance_level("device-bound")
        self.assertEqual(level, 2, 
                                "'device-bound' must map to exactly level 2 (hardware-backed)")


if __name__ == '__main__':
    unittest.main(verbosity=2)
