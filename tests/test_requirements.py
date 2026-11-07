"""Brief requirements: FR-04 ports, FR-03 device type, FR-07/FR-08 texts,
NFR-03 file size limit, and example files kept apart in the history.

Run from the repo root:  python -m unittest discover -s tests -v
"""
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks import parser as parser_module  # noqa: E402
from netchecks import ports, scanner  # noqa: E402
from netchecks.devicetype import guess_device_type, guess_for_host, is_random_mac  # noqa: E402
from netchecks.parser import parse_scan_file  # noqa: E402

VALIDATION = os.path.join(ROOT, "validation_set")
CATALOG = ("TELNET_OPEN", "RDP_EXPOSED", "VNC_EXPOSED", "DB_EXPOSED", "CAMERA_STREAM_EXPOSED",
           "OUTDATED_SERVICE", "FTP_CLEARTEXT", "HTTP_ADMIN_CLEARTEXT", "SMB_EXPOSED",
           "MQTT_EXPOSED", "UPNP_EXPOSED", "SNMP_EXPOSED", "PRINTER_RAW_EXPOSED",
           "UNKNOWN_DEVICE", "SSH_OPEN")


class PortsTest(unittest.TestCase):
    """FR-04: at least the top 1,000 TCP ports plus UDP 53, 123, 161, 1900, 5353."""

    def test_top_1000_tcp(self):
        self.assertEqual(len(ports.expand(ports.TOP_1000_TCP)), 1000)

    def test_catalog_default_ports_are_scanned(self):
        tcp = ports.tcp_ports()
        for p in (21, 22, 23, 80, 139, 443, 445, 554, 1883, 3306, 3389, 5432, 5900, 6379,
                  8080, 9100, 27017):
            self.assertIn(p, tcp)

    def test_nmap_argument(self):
        spec = ports.nmap_port_spec()
        self.assertTrue(spec.startswith("T:1,3-4,"))
        self.assertTrue(spec.endswith(",U:53,123,161,1900,5353"))
        self.assertEqual(scanner.PORTS, spec)


class DeviceTypeTest(unittest.TestCase):
    """FR-03: a device-type guess for every device of the validation set."""

    EXPECTED = {
        "V1_home_basic.xml": {"192.168.1.1": "router", "192.168.1.20": "computer",
                              "192.168.1.35": "phone"},
        "V2_smart_home.xml": {"192.168.1.1": "router", "192.168.1.40": "camera",
                              "192.168.1.41": "smart_home", "192.168.1.50": "tv"},
        "V3_small_office.xml": {"192.168.1.10": "printer", "192.168.1.20": "nas",
                                "192.168.1.30": "windows_pc", "192.168.1.40": "server"},
        "V4_legacy.xml": {"192.168.1.1": "router", "192.168.1.60": "server",
                          "192.168.1.99": "unknown"},
        "V5_nonstandard_ports.xml": {"192.168.1.5": "smart_home", "192.168.1.6": "camera",
                                     "192.168.1.7": "server", "192.168.1.8": "router",
                                     "192.168.1.9": "server"},
    }

    def test_validation_set(self):
        for name, expected in self.EXPECTED.items():
            hosts = parse_scan_file(os.path.join(VALIDATION, name))["hosts"]
            got = {h.ip: guess_for_host(h)["type"] for h in hosts}
            self.assertEqual(got, expected, name)

    def test_every_guess_says_why(self):
        hosts = parse_scan_file(os.path.join(VALIDATION, "V2_smart_home.xml"))["hosts"]
        for h in hosts:
            self.assertTrue(guess_for_host(h)["signals"], h.ip)

    def test_windows_default_name_and_random_mac(self):
        self.assertEqual(guess_device_type("DESKTOP-4F7KQ2L")["type"], "windows_pc")
        self.assertEqual(guess_device_type("laptop-ana", "Dell")["type"], "computer")
        self.assertTrue(is_random_mac("2A:79:E0:XX:XX:XX"))
        self.assertFalse(is_random_mac("50:C7:BF:XX:XX:XX"))
        self.assertEqual(guess_device_type(mac_masked="2A:79:E0:XX:XX:XX")["type"], "phone")
        self.assertEqual(guess_device_type()["type"], "unknown")


class ExplanationsTest(unittest.TestCase):
    """FR-07: at most 2 sentences, RO + EN. FR-08: 1-5 steps. No unexplained jargon."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "netchecks", "explanations.json"), encoding="utf-8") as f:
            cls.data = json.load(f)

    def test_every_catalog_code(self):
        self.assertEqual(set(self.data), set(CATALOG))

    def test_short_explanations_and_steps(self):
        for code, entry in self.data.items():
            for lang in ("en", "ro"):
                with self.subTest(code=code, lang=lang):
                    sentences = re.findall(r"[.!?](?=\s|$)", entry["description"][lang].strip())
                    self.assertLessEqual(len(sentences), 2)
                    self.assertTrue(1 <= len(entry["fixes"][lang]) <= 5)
            self.assertEqual(len(entry["fixes"]["en"]), len(entry["fixes"]["ro"]), code)

    def test_no_config_file_jargon(self):
        text = json.dumps(self.data).lower()
        for word in ("bind-address", "127.0.0.1", "my.cnf", "postgresql.conf",
                     "community string", "wan"):
            self.assertNotIn(word, text)


class FileSizeLimitTest(unittest.TestCase):
    """NFR-03: a huge file is refused before parsing, in every entry point."""

    def test_too_big_is_error_not_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "big.xml")
            with open(path, "w", encoding="utf-8") as f:
                f.write("<nmaprun>" + " " * 500 + "</nmaprun>")
            with mock.patch.object(parser_module, "MAX_SCAN_BYTES", 100), \
                    mock.patch.object(parser_module, "parse") as xml_parse:
                result = parse_scan_file(path)
            self.assertEqual(result, {"error": "ERROR", "reason": "too_big"})
            xml_parse.assert_not_called()

    def test_normal_files_still_parse(self):
        self.assertIn("findings", parse_scan_file(os.path.join(VALIDATION, "V1_home_basic.xml")))


try:
    from netchecks.web import app as web_app
except ImportError:          # fastapi not installed: skip the web tests
    web_app = None


@unittest.skipIf(web_app is None, "fastapi not installed")
class ExampleHistoryTest(unittest.TestCase):
    """Example files all use 192.168.1.0/24 but are different homes: they must not
    be compared with each other. Only a before/after pair shares a history."""

    def test_labels(self):
        self.assertEqual(web_app.example_network("validation", "V1_home_basic.xml"),
                         "example V1_home_basic")
        self.assertEqual(web_app.example_network("validation", "V6a_before.xml"), "example V6")
        self.assertEqual(web_app.example_network("validation", "V6b_after.xml"), "example V6")
        self.assertEqual(web_app.example_network("lab", "lab_before.xml"), "example lab")
        self.assertEqual(web_app.example_network("lab", "lab_after.xml"), "example lab")

    def test_examples_do_not_mix(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"NETCHECK_DB": os.path.join(tmp, "h.db")}):
                v1 = web_app.analyse_example("V1_home_basic.xml")
                v2 = web_app.analyse_example("V2_smart_home.xml")
                v6a = web_app.analyse_example("V6a_before.xml")
                v6b = web_app.analyse_example("V6b_after.xml")
        self.assertIsNone(v1["changes"])
        self.assertIsNone(v2["changes"])        # not compared with V1
        self.assertIsNone(v6a["changes"])
        self.assertEqual(v6b["changes"]["previous_file"], "V6a_before.xml")
        self.assertTrue(all("device_type" in d for d in v2["devices"]))

    def test_pair_names(self):
        cases = {"V6a_before.xml": "V6", "V6b_after.xml": "V6", "lab_before.xml": "lab",
                 "scan_01.xml": "scan", "scan_02.xml": "scan", "home-2026-11-07.xml": "home",
                 "home-20261108-183000.xml": "home", "V1_home_basic.xml": "V1_home_basic",
                 "T01.xml": "T01", "before.xml": "before"}
        for name, expected in cases.items():
            self.assertEqual(web_app.pair_name(name), expected, name)

    def test_uploaded_homes_with_same_subnet_do_not_mix(self):
        # Two different homes, both 192.168.1.0/24 (like Test Set files): no false alerts.
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"NETCHECK_DB": os.path.join(tmp, "h.db")}):
                first = web_app.analyse_and_save(
                    os.path.join(VALIDATION, "V2_smart_home.xml"), "T2_home.xml",
                    network=web_app.upload_network("T2_home.xml"))
                second = web_app.analyse_and_save(
                    os.path.join(VALIDATION, "V3_small_office.xml"), "T3_office.xml",
                    network=web_app.upload_network("T3_office.xml"))
        self.assertIsNone(first["changes"])
        self.assertIsNone(second["changes"])

    def test_fix_first_prefers_the_worst_problem_on_a_tie(self):
        # router: two Medium problems (10 + 10); plug: one High (20). Same total.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tie.xml")
            with open(path, "w", encoding="utf-8") as f:
                f.write(
                    '<nmaprun args="nmap 192.168.7.0/24">'
                    '<host><address addr="192.168.7.1" addrtype="ipv4"/>'
                    '<address addr="50:C7:BF:00:00:01" addrtype="mac" vendor="TP-Link"/>'
                    '<ports><port protocol="tcp" portid="21"><state state="open"/>'
                    '<service name="ftp"/></port><port protocol="udp" portid="1900">'
                    '<state state="open"/><service name="upnp"/></port></ports></host>'
                    '<host><address addr="192.168.7.30" addrtype="ipv4"/>'
                    '<address addr="24:0A:C4:00:00:02" addrtype="mac" vendor="Espressif"/>'
                    '<ports><port protocol="tcp" portid="23"><state state="open"/>'
                    '<service name="telnet"/></port></ports></host></nmaprun>')
            result = web_app.shape_result(parse_scan_file(path), "tie.xml")
        self.assertEqual(result["devices"][0]["ip"], "192.168.7.30")
        self.assertEqual(result["fix_first"]["finding"]["code"], "TELNET_OPEN")


if __name__ == "__main__":
    unittest.main()
