"""FR-01: gateway + interface detection, tested on sample command output from each OS."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks.scanner import (  # noqa: E402
    parse_linux_route, parse_macos_route, parse_windows_route)


class LinuxRouteTest(unittest.TestCase):
    def test_via_gateway(self):
        out = "1.1.1.1 via 10.194.74.73 dev wlp4s0 src 10.194.74.251 uid 1000 \n    cache \n"
        self.assertEqual(parse_linux_route(out), ("10.194.74.73", "wlp4s0"))

    def test_iphone_hotspot(self):
        out = "1.1.1.1 via 172.20.10.1 dev wlan0 src 172.20.10.3 uid 1000\n"
        self.assertEqual(parse_linux_route(out), ("172.20.10.1", "wlan0"))

    def test_no_gateway(self):
        # directly connected (e.g. Docker-only fallback): no "via"
        self.assertEqual(parse_linux_route("172.18.0.5 dev br-lab src 172.18.0.1\n"),
                         (None, "br-lab"))

    def test_empty(self):
        self.assertEqual(parse_linux_route(""), (None, ""))


class MacRouteTest(unittest.TestCase):
    def test_default(self):
        out = ("   route to: default\ndestination: default\n       mask: default\n"
               "    gateway: 172.20.10.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE>\n")
        self.assertEqual(parse_macos_route(out), ("172.20.10.1", "en0"))

    def test_link_gateway_is_not_an_ip(self):
        out = "    gateway: link#6\n  interface: en0\n"
        self.assertEqual(parse_macos_route(out), (None, "en0"))


class WindowsRouteTest(unittest.TestCase):
    def test_route(self):
        self.assertEqual(parse_windows_route("172.20.10.1|Wi-Fi\r\n"), ("172.20.10.1", "Wi-Fi"))

    def test_directly_connected(self):
        self.assertEqual(parse_windows_route("0.0.0.0|Ethernet 2\r\n"), (None, "Ethernet 2"))

    def test_nothing(self):
        self.assertEqual(parse_windows_route(""), (None, ""))
        self.assertEqual(parse_windows_route("|\r\n"), (None, ""))


if __name__ == "__main__":
    unittest.main()
