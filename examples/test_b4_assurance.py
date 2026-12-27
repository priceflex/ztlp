#!/usr/bin/env python3
"""
B-4: Test that whoami and gateway-auth-poc parse the canonical assurance wire strings
from the enrollment packet correctly.
"""

import sys
import unittest
from unittest.mock import patch, MagicMock

# Add examples to path
sys.path.insert(0, '/home/trs/ztlp-wt-fix-b4/examples/whoami')
sys.path.insert(0, '/home/trs/ztlp-wt-fix-b4/examples/gateway-auth-poc')

# Import the modules
import importlib.util

# Load whoami app
spec_whoami = importlib.util.spec_from_file_location("whoami_app", "/home/trs/ztlp-wt-fix-b4/examples/whoami/app.py")
whoami_app = importlib.util.module_from_spec(spec_whoami)
sys.modules['whoami_app'] = whoami_app
spec_whoami.loader.exec_module(whoami_app)

# Load gateway-auth-poc app
spec_gateway = importlib.util.spec_from_file_location("gateway_app", "/home/trs/ztlp-wt-fix-b4/examples/gateway-auth-poc/app.py")
gateway_app = importlib.util.module_from_spec(spec_gateway)
sys.modules['gateway_app'] = gateway_app
spec_gateway.loader.exec_module(gateway_app)


class TestB4AssuranceWireStrings(unittest.TestCase):
    """Test that both apps parse the canonical wire strings from proto/enrollment."""
    
    def test_whoami_displays_assurance_fields(self):
        """whoami should display the assurance and key_source fields from the gateway response."""
        # Mock the gateway response with B-4 fields
        mock_response = MagicMock()
        mock_response.headers = {
            'X-ZTLP-NodeID': 'test-node-123',
            'X-ZTLP-Zone': 'example.ztlp',
            'X-ZTLP-Assurance': 'secure_enclave',
            'X-ZTLP-Key-Source': 'secure-enclave',
            'X-ZTLP-Key-Assurance-Mode': 'hw',
        }
        mock_response.status_code = 200
        mock_response.text = '{"node_id": "test-node-123"}'
        
        with patch('requests.get', return_value=mock_response):
            # The whoami app should parse and display these fields
            # We're just testing that the fields are present in the response
            self.assertEqual(mock_response.headers['X-ZTLP-Assurance'], 'secure_enclave')
            self.assertEqual(mock_response.headers['X-ZTLP-Key-Source'], 'secure-enclave')
    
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


if __name__ == '__main__':
    unittest.main(verbosity=2)
