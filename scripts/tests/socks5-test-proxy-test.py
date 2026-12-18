#!/usr/bin/env python3
"""Unit tests for the CI-only SOCKS5 relay address decoder."""
import importlib.util
import pathlib
import unittest

MODULE_PATH = pathlib.Path(__file__).with_name("socks5-test-proxy.py")
SPEC = importlib.util.spec_from_file_location("socks5_test_proxy", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class DecodeDestinationTests(unittest.TestCase):
    def test_ipv4_literal(self):
        self.assertEqual(MODULE.decode_destination(1, bytes((192, 0, 2, 10))), "192.0.2.10")

    def test_ipv6_literal(self):
        packed = bytes.fromhex("20010db8000000000000000000000001")
        self.assertEqual(MODULE.decode_destination(4, packed), "2001:db8::1")

    def test_domain_name(self):
        self.assertEqual(MODULE.decode_destination(3, b"www.gstatic.com"), "www.gstatic.com")

    def test_idn_domain_name(self):
        self.assertEqual(MODULE.decode_destination(3, "例え.テスト".encode("idna")), "xn--r8jz45g.xn--zckzah")

    def test_rejects_empty_domain(self):
        with self.assertRaises(ValueError):
            MODULE.decode_destination(3, b"")

    def test_rejects_unknown_address_type(self):
        with self.assertRaises(ValueError):
            MODULE.decode_destination(9, b"")


if __name__ == "__main__":
    unittest.main()
