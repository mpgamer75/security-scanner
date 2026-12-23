"""Unit tests for lib/scope.py (DNS is mocked: no network)."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "lib"))
import scope  # noqa: E402

BASE = """
engagement: T-1
10.0.0.0/24
2001:db8::/32
example.com
*.example.com
!10.0.0.66
!vpn.example.com
"""


class ScopeCase(unittest.TestCase):
    dns = {}
    ptr = {}

    def setUp(self):
        for name, fake in (("resolve", lambda n: self.dns.get(n, ([], []))),):
            patcher = mock.patch.object(scope, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)

        def reverse(address):
            if address not in self.ptr:
                raise OSError
            return (self.ptr[address], [], [])
        patcher = mock.patch.object(scope.socket, "gethostbyaddr", reverse)
        patcher.start()
        self.addCleanup(patcher.stop)

    def code(self, target, text=BASE, **kwargs):
        return scope.Scope.parse(text).check(target, **kwargs)[0]


class TestTargets(ScopeCase):
    def test_addresses(self):
        for target, expected in {
            "10.0.0.5": scope.OK, "10.0.0.0/25": scope.OK, "10.0.0.0/24": scope.OK,
            "2001:db8::1": scope.OK, "10.0.0.0/23": scope.OUT_OF_SCOPE,
            "10.0.1.1": scope.OUT_OF_SCOPE, "10.0.0.66": scope.OUT_OF_SCOPE,
        }.items():
            self.assertEqual(self.code(target), expected, target)

    def test_adjacent_ranges_cover_a_wider_target(self):
        self.assertEqual(self.code("10.0.0.0/24", "10.0.0.0/25\n10.0.0.128/25"), scope.OK)

    def test_names(self):
        for target, expected in {
            "example.com": scope.OK, "www.example.com": scope.OK, "WWW.Example.com.": scope.OK,
            "vpn.example.com": scope.OUT_OF_SCOPE, "notexample.com": scope.OUT_OF_SCOPE,
            "example.com.evil.net": scope.OUT_OF_SCOPE,
        }.items():
            self.assertEqual(self.code(target), expected, target)

    def test_plain_name_does_not_cover_subdomains_nor_wildcard_the_apex(self):
        self.assertEqual(self.code("a.x.com", "x.com"), scope.OUT_OF_SCOPE)
        self.assertEqual(self.code("x.com", "*.x.com"), scope.OUT_OF_SCOPE)
        self.assertEqual(self.code("x.com", "*.x.com", passive=True), scope.OK)


class TestResolution(ScopeCase):
    dns = {
        "www.example.com": (["10.0.0.66"], []),
        "unlisted.net": (["10.0.0.7"], []),
        "half.net": (["10.0.0.7", "203.0.113.1"], []),
        "cdn.example.com": (["203.0.113.9"], ["d1.cloudfront.net"]),
        "cf.example.com": (["104.16.1.1"], []),
        "ec2.example.com": (["203.0.113.10"], []),
        "vpn.example.com": (["10.0.0.9"], []),
        "own.example.com": (["203.0.113.11"], []),
    }
    ptr = {"203.0.113.10": "ec2-203-0-113-10.compute-1.amazonaws.com"}

    def test_name_pointing_at_an_excluded_address(self):
        self.assertEqual(self.code("www.example.com"), scope.OUT_OF_SCOPE)

    def test_unlisted_name_needs_every_address_in_scope(self):
        self.assertEqual(self.code("unlisted.net"), scope.OK)
        self.assertEqual(self.code("half.net"), scope.OUT_OF_SCOPE)

    def test_third_party_hosting(self):
        for name in ("cdn.example.com", "cf.example.com", "ec2.example.com"):
            self.assertEqual(self.code(name), scope.THIRD_PARTY, name)
            self.assertEqual(self.code(name, BASE + "third-party-ok: " + name), scope.OK, name)
        self.assertEqual(self.code("cf.example.com", BASE + "104.16.1.1"), scope.OK)
        self.assertEqual(self.code("own.example.com"), scope.OK)

    def test_excluded_names_exclude_their_addresses(self):
        self.assertEqual(self.code("10.0.0.9"), scope.OUT_OF_SCOPE)
        self.assertEqual(scope.Scope.parse(BASE).excludes("10.0.0.0/24"),
                         ["10.0.0.9/32", "10.0.0.66/32"])


class TestParsing(ScopeCase):
    def test_bad_files_are_refused(self):
        for text in ("", "engagement: X", "0.0.0.0/0", "::/0", "*.com", "*", "10.0.0.999",
                     "a b", "x.com;id", "unknown-key: 1\nx.com", "window: 25:00-26:00\nx.com",
                     "window: 10:00-10:00\nx.com", "max-rate: 0\nx.com", "max-rate: 5;id\nx.com",
                     "engagement: A\nengagement: B\nx.com"):
            with self.assertRaises(scope.ScopeError, msg=repr(text)):
                scope.Scope.parse(text)

    def test_missing_file(self):
        with self.assertRaises(scope.ScopeError):
            scope.load("/nonexistent")

    def test_example_file_is_valid(self):
        path = os.path.join(os.path.dirname(__file__), "..", "..", "scope.txt.example")
        self.assertEqual(scope.load(path).meta["engagement"], "ACME-2026-01")


if __name__ == "__main__":
    unittest.main()
