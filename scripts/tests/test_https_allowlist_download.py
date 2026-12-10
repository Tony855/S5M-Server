#!/usr/bin/env python3
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import importlib.util

SPEC = importlib.util.spec_from_file_location(
    "https_allowlist_download",
    Path(__file__).resolve().parents[1] / "lib" / "https-allowlist-download.py",
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class RetryTests(unittest.TestCase):
    def test_retries_transient_http_status(self):
        response = Mock()
        opener = Mock()
        opener.open.side_effect = [
            urllib.error.HTTPError("https://example.com/a", 503, "busy", {}, None),
            response,
        ]
        self.assertIs(MODULE._open_with_retry(opener, Mock()), response)
        self.assertEqual(opener.open.call_count, 2)

    def test_retries_transport_error(self):
        response = Mock()
        opener = Mock()
        opener.open.side_effect = [urllib.error.URLError("connection reset"), response]
        self.assertIs(MODULE._open_with_retry(opener, Mock()), response)
        self.assertEqual(opener.open.call_count, 2)

    def test_does_not_retry_permanent_http_status(self):
        opener = Mock()
        opener.open.side_effect = urllib.error.HTTPError(
            "https://example.com/a", 404, "not found", {}, None
        )
        with self.assertRaises(urllib.error.HTTPError):
            MODULE._open_with_retry(opener, Mock())
        self.assertEqual(opener.open.call_count, 1)

    def test_stops_after_bounded_retries(self):
        opener = Mock()
        opener.open.side_effect = urllib.error.HTTPError(
            "https://example.com/a", 503, "busy", {}, None
        )
        with self.assertRaises(urllib.error.HTTPError):
            MODULE._open_with_retry(opener, Mock(), attempts=3)
        self.assertEqual(opener.open.call_count, 3)


if __name__ == "__main__":
    unittest.main()
