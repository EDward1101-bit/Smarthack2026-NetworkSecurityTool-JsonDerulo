"""Regression tests for parser/export bugs found in review, plus the scan guardrail."""
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks import cli  # noqa: E402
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


def run(*hosts):
    return "<nmaprun>" + "".join(hosts) + "</nmaprun>"


def raw_host(ip, inner, mac=None, hostname=None):
    mac_xml = f'<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="{mac}"/>' if mac else ""
    name_xml = f'<hostnames><hostname name="{hostname}"/></hostnames>' if hostname is not None else ""
    return (f'<host><address addr="{ip}" addrtype="ipv4"/>{mac_xml}{name_xml}'
            f"<ports>{inner}</ports></host>")


def raw_port(n, inner="", proto="tcp", state="open"):
    return f'<port protocol="{proto}" portid="{n}"><state state="{state}"/>{inner}</port>'


class TrapTest(unittest.TestCase):
    """Edge cases a hidden test file could contain (each one failed before)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def rows(self, xml, name="t.xml"):
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(xml)
        result = parse_scan_file(path)
        rows = sorted(((f.ip, f.port, f.code) for f in result["findings"]),
                      key=lambda r: (r[0], -1 if r[1] is None else r[1], r[2]))
        return rows, result["score"]

    def test_empty_hostname_is_not_a_hostname(self):
        rows, _ = self.rows(run(raw_host("192.168.1.9", raw_port(23, '<service name="telnet"/>'),
                                         hostname="")))
        self.assertIn(("192.168.1.9", None, "UNKNOWN_DEVICE"), rows)

    def test_open_port_without_service_counts_for_unknown_device(self):
        rows, score = self.rows(run(raw_host("192.168.1.9", raw_port(5555))))
        self.assertEqual(rows, [("192.168.1.9", None, "UNKNOWN_DEVICE")])
        self.assertEqual(score, 95)

    def test_redirect_to_login_is_not_a_title(self):
        script = ('<script id="http-title" output="Did not follow redirect to https://x/login">'
                  '<elem key="redirect_url">https://x/login</elem></script>')
        rows, score = self.rows(run(raw_host("192.168.1.1", raw_port(80, '<service name="http"/>' + script),
                                             mac="Netgear")))
        self.assertEqual((rows, score), ([], 100))

    def test_title_elem_and_output_only_both_work(self):
        elem = '<script id="http-title" output="Router Login"><elem key="title">Router Login</elem></script>'
        plain = '<script id="http-title" output="Admin page"/>'
        rows, _ = self.rows(run(raw_host("192.168.1.1", raw_port(80, '<service name="http"/>' + elem)
                                         + raw_port(81, '<service name="http"/>' + plain), mac="Netgear")))
        self.assertEqual([r[1] for r in rows], [80, 81])

    def test_same_port_twice_counts_once(self):
        port = raw_port(23, '<service name="telnet"/>')
        rows, score = self.rows(run(raw_host("192.168.1.9", port + port, mac="X"),
                                    raw_host("192.168.1.9", port, mac="X")))
        self.assertEqual((rows, score), ([("192.168.1.9", 23, "TELNET_OPEN")], 80))

    def test_smb_on_other_port(self):
        rows, _ = self.rows(run(raw_host("192.168.1.9", raw_port(4455, '<service name="microsoft-ds"/>'),
                                         mac="X")))
        self.assertEqual(rows, [("192.168.1.9", 4455, "SMB_EXPOSED")])

    def test_ipv6_only_host_keeps_its_address(self):
        xml = ('<nmaprun><host><address addr="fe80::1" addrtype="ipv6"/><ports>'
               + raw_port(23, '<service name="telnet"/>') + "</ports></host></nmaprun>")
        rows, _ = self.rows(xml)
        self.assertTrue(all(ip == "fe80::1" for ip, _, _ in rows))

    def test_romanian_file_name_does_not_crash_export(self):
        name = "rețea_acasă.xml"
        with open(os.path.join(self.dir.name, name), "w", encoding="utf-8") as f:
            f.write(run(raw_host("192.168.1.9", raw_port(23, '<service name="telnet"/>'), mac="X")))
        out = os.path.join(self.dir.name, "out")
        with redirect_stdout(StringIO()):
            export_folder(self.dir.name, out)
        with open(os.path.join(out, "scores.csv"), encoding="utf-8") as f:
            self.assertIn(f"{name},80", f.read())

    def test_spaces_around_the_ip_do_not_reach_the_csv(self):
        rows, _ = self.rows(run(raw_host(" 192.168.1.9 ", raw_port(23, '<service name="telnet"/>'), mac="X")))
        self.assertEqual(rows, [("192.168.1.9", 23, "TELNET_OPEN")])

    def test_output_only_title_uses_the_first_line(self):
        redirect = '<script id="http-title" output="Did not follow redirect to http://x/login.html"/>'
        requested = '<script id="http-title" output="Welcome&#xa;Requested resource was /admin/"/>'
        admin = '<script id="http-title" output="Router Login&#xa;Requested resource was /x"/>'
        rows, _ = self.rows(run(raw_host("192.168.1.1", raw_port(80, '<service name="http"/>' + redirect)
                                         + raw_port(81, '<service name="http"/>' + requested)
                                         + raw_port(82, '<service name="http"/>' + admin), mac="Netgear")))
        self.assertEqual(rows, [("192.168.1.1", 82, "HTTP_ADMIN_CLEARTEXT")])

    def test_same_ip_twice_is_one_device(self):
        # One copy names the maker, the other does not: not an unknown device.
        # Ports from both copies are checked.
        rows, score = self.rows(run(raw_host("192.168.1.9", raw_port(23, '<service name="telnet"/>'), mac="Acme"),
                                    raw_host("192.168.1.9", raw_port(21, '<service name="ftp"/>'))))
        self.assertEqual(rows, [("192.168.1.9", 21, "FTP_CLEARTEXT"), ("192.168.1.9", 23, "TELNET_OPEN")])
        self.assertEqual(score, 70)


class ExportCommandTest(unittest.TestCase):
    """--export takes a folder (the Test Set) or single files (the jury's live re-run)."""

    def setUp(self):
        patcher = mock.patch.object(cli, "load_env_file")   # keep the real .env out of tests
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_folder_and_single_file(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a.xml", "b.xml"):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(run(raw_host("192.168.1.9", raw_port(23, '<service name="telnet"/>'), mac="X")))
            for args, expected in (([d], ["a.xml", "b.xml"]), ([os.path.join(d, "b.xml")], ["b.xml"])):
                out = os.path.join(d, "out")
                with mock.patch.object(sys, "argv", ["netchecks", "--export", *args, "--out-dir", out]), \
                        redirect_stdout(StringIO()):
                    cli.main()
                with open(os.path.join(out, "scores.csv"), encoding="utf-8") as f:
                    files = [line.split(",")[0] for line in f.read().splitlines()[1:]]
                self.assertEqual(files, expected)

    def test_missing_file_is_a_clear_error(self):
        with mock.patch.object(sys, "argv", ["netchecks", "--export", "/no/such.xml"]), \
                self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertIn("not a file", str(stop.exception.code))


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
