"""Regression tests for parser/export bugs found in review, plus the scan guardrail."""
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks.cli import export_folder  # noqa: E402
from netchecks.guardrail import GuardrailError, check_target  # noqa: E402
from netchecks.parser import check_outdated, parse_scan_file  # noqa: E402


def host(ip, ports, vendor="X"):
    mac = f'<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="{vendor}"/>' if vendor else ""
    body = "".join(
        f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="{s}"/></port>'
        for p, s in ports)
    return f'<host><address addr="{ip}" addrtype="ipv4"/>{mac}<ports>{body}</ports></host>'


def nmaprun(*hosts):
    return "<nmaprun>" + "".join(hosts) + "</nmaprun>"


class OutdatedTest(unittest.TestCase):
    def test_outdated_list(self):
        cases = [
            ("vsftpd", "2.3.4", True),
            ("vsftpd", "2.3.45", False),
            ("vsftpd", "3.0.3", False),
            ("OpenSSH", "6.6.1p1 Ubuntu", True),
            ("OpenSSH", "7.3", True),
            ("OpenSSH", "7.4", False),
            ("OpenSSH", "7.10", False),
            ("OpenSSH", "8.9p1", False),
            ("Apache httpd", "2.2.34", True),
            ("Apache httpd", "1.3.42", True),
            ("Apache httpd", "2.4.1", False),
            ("Apache Tomcat", "2.0", False),
            ("Microsoft IIS httpd", "7.5", True),
            ("Microsoft IIS httpd", "6.0", True),
            ("Microsoft IIS httpd", "10.0", False),
            ("Samba smbd", "3.6.25", True),
            ("Samba smbd", "2.2.8", True),
            ("Samba smbd", "4.15", False),
            ("OpenSSH", "", False),
            ("", "1.0", False),
        ]
        for product, version, expected in cases:
            with self.subTest(product=product, version=version):
                self.assertEqual(check_outdated(product, version), expected)


class BadInputTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, name, text):
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def test_bad_port_number_is_error_not_crash(self):
        p = self.write("a.xml", nmaprun(host("192.168.1.5", [("abc", "telnet")])))
        self.assertEqual(parse_scan_file(p), {"error": "ERROR"})

    def test_not_nmap_is_error(self):
        self.assertEqual(parse_scan_file(self.write("b.xml", "<foo>hi</foo>")), {"error": "ERROR"})

    def test_empty_and_xxe_are_error(self):
        self.assertEqual(parse_scan_file(self.write("c.xml", "")), {"error": "ERROR"})
        xxe = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
               "<nmaprun>&x;</nmaprun>")
        self.assertEqual(parse_scan_file(self.write("d.xml", xxe)), {"error": "ERROR"})

    def test_export_continues_and_sorts(self):
        self.write("z_bad.xml", nmaprun(host("192.168.1.5", [("abc", "telnet")])))
        # hosts and ports deliberately out of order
        self.write("a_ok.XML", nmaprun(
            host("192.168.1.10", [("23", "telnet")]),
            host("192.168.1.9", [("3306", "mysql"), ("23", "telnet")]),
        ))
        out = os.path.join(self.dir.name, "out")
        with redirect_stdout(StringIO()):
            export_folder(self.dir.name, out)
        with open(os.path.join(out, "findings.csv")) as f:
            findings = f.read()
        with open(os.path.join(out, "scores.csv")) as f:
            scores = f.read()
        self.assertEqual(findings,
                         "file,ip,port,finding_code,severity\n"
                         "a_ok.XML,192.168.1.9,23,TELNET_OPEN,high\n"
                         "a_ok.XML,192.168.1.9,3306,DB_EXPOSED,high\n"
                         "a_ok.XML,192.168.1.10,23,TELNET_OPEN,high\n")
        self.assertEqual(scores, "file,network_score\na_ok.XML,40\nz_bad.xml,ERROR\n")


class GuardrailTest(unittest.TestCase):
    HOTSPOT = "172.20.10.0/28"

    def ok(self, target, connected=HOTSPOT, allowlist=()):
        return str(check_target(target, connected, list(allowlist) or []))

    def refused(self, target, connected=HOTSPOT, allowlist=()):
        with self.assertRaises(GuardrailError):
            check_target(target, connected, list(allowlist) or [])

    def test_inside_connected_subnet(self):
        self.assertEqual(self.ok("172.20.10.3"), "172.20.10.3/32")
        self.assertEqual(self.ok("172.20.10.0/28"), "172.20.10.0/28")

    def test_outside_connected_subnet(self):
        self.refused("172.20.11.3")
        self.refused("192.168.1.0/24")
        self.refused("10.0.0.0/8", connected="10.194.74.0/24")

    def test_public(self):
        self.refused("8.8.8.8")
        self.refused("8.8.8.0/24", connected="8.8.8.0/24")

    def test_too_big(self):
        self.refused("10.1.0.0/16", connected="10.1.0.0/16")
        self.assertEqual(self.ok("10.1.2.0/24", connected="10.1.0.0/16"), "10.1.2.0/24")

    def test_invalid(self):
        self.refused("not-an-ip")
        self.refused("fe80::1")

    def test_allowlist(self):
        import ipaddress
        allow = [ipaddress.ip_network("192.168.43.0/24")]
        self.refused("10.194.74.0/24", connected="10.194.74.0/24", allowlist=allow)
        self.assertEqual(self.ok("192.168.43.0/24", connected="192.168.43.0/24", allowlist=allow),
                         "192.168.43.0/24")


if __name__ == "__main__":
    unittest.main()
