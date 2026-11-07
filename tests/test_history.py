"""History (FR-10/FR-13): device matching, before/after diff, privacy (NFR-02).

Run from the repo root:  python -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks import history  # noqa: E402
from netchecks.db import HistoryStore  # noqa: E402
from netchecks.matching import KnownDevice, match_hosts  # noqa: E402
from netchecks.models import Host, Port  # noqa: E402
from netchecks.parser import parse_scan_file  # noqa: E402

VALIDATION = os.path.join(ROOT, "validation_set")


def xml_host(ip, mac="", vendor="", hostname="", ports=()):
    addr = f'<address addr="{ip}" addrtype="ipv4"/>'
    if mac:
        addr += f'<address addr="{mac}" addrtype="mac" vendor="{vendor}"/>'
    names = f'<hostnames><hostname name="{hostname}" type="PTR"/></hostnames>' if hostname else ""
    body = "".join(
        f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="{s}"/></port>'
        for p, s in ports)
    return f"<host>{addr}{names}<ports>{body}</ports></host>"


def xml_scan(start, *hosts, target="10.0.0.0/24"):
    return (f'<nmaprun args="nmap -sV -oX - {target}" start="{start}">'
            + "".join(hosts) + "</nmaprun>")


class StoreTestCase(unittest.TestCase):
    def setUp(self):
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, name, text):
        path = os.path.join(self.dir.name, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def add(self, path):
        return history.import_scan(self.store, path)


class GoldenDiffTest(StoreTestCase):
    """The brief: V6b must show 3 resolved findings and the score going 60 -> 100."""

    def test_v6a_to_v6b(self):
        self.add(os.path.join(VALIDATION, "V6a_before.xml"))
        r = self.add(os.path.join(VALIDATION, "V6b_after.xml"))
        d = r["diff"]

        # MACs differ between the two files, but hostname + IP + vendor match.
        self.assertTrue(all(dev["match_score"] for dev in r["devices"]))
        self.assertEqual(d["score"], {"before": 60, "after": 100, "delta": 40})
        self.assertEqual(d["devices"]["new"], [])
        self.assertEqual(d["devices"]["removed"], [])
        self.assertEqual(d["devices"]["moved"], [])
        self.assertEqual(d["devices"]["unchanged"], 3)

        def keys(items):
            return [(x["ip"], x["protocol"], x["port"]) for x in items]

        self.assertEqual(keys(d["ports"]["closed"]), [("192.168.1.1", "tcp", 80),
                                                       ("192.168.1.1", "udp", 1900),
                                                       ("192.168.1.30", "tcp", 23)])
        self.assertEqual(keys(d["ports"]["opened"]), [("192.168.1.1", "tcp", 443)])
        self.assertEqual([(f["ip"], f["port"], f["code"]) for f in d["findings"]["resolved"]],
                         [("192.168.1.1", 80, "HTTP_ADMIN_CLEARTEXT"),
                          ("192.168.1.1", 1900, "UPNP_EXPOSED"),
                          ("192.168.1.30", 23, "TELNET_OPEN")])
        self.assertEqual(d["findings"]["new"], [])
        self.assertEqual(d["findings"]["still_open"], [])
        self.assertEqual([a["type"] for a in d["alerts"]], ["port_opened"])

    def test_same_file_twice_is_not_duplicated(self):
        path = os.path.join(VALIDATION, "V6a_before.xml")
        first = self.add(path)
        again = self.add(path)
        self.assertFalse(first["duplicate"])
        self.assertTrue(again["duplicate"])
        self.assertEqual(again["scan_id"], first["scan_id"])
        self.assertEqual(len(history.list_scans(self.store)), 1)
        count = self.store.conn.execute("SELECT count(*) FROM devices").fetchone()[0]
        self.assertEqual(count, 3)

    def test_broken_file_is_refused(self):
        with self.assertRaises(history.HistoryError):
            self.add(os.path.join(VALIDATION, "V7_broken.xml"))
        self.assertEqual(history.list_scans(self.store), [])

    def test_trend(self):
        self.add(os.path.join(VALIDATION, "V6a_before.xml"))
        self.add(os.path.join(VALIDATION, "V6b_after.xml"))
        self.assertEqual([(p["score"], p["delta"]) for p in history.trend(self.store, "192.168.1.0/24")],
                         [(60, None), (100, 40)])


class DeviceIdentityTest(StoreTestCase):
    def test_device_with_new_ip_is_moved_not_new(self):
        self.add(self.write("a.xml", xml_scan(1000, xml_host(
            "10.0.0.20", "AA:BB:CC:00:00:01", "Lenovo", "laptop-ioana", [(23, "telnet")]))))
        # New random MAC and a new DHCP address: only hostname + vendor are stable.
        r = self.add(self.write("b.xml", xml_scan(2000, xml_host(
            "10.0.0.35", "AA:BB:CC:00:00:99", "Lenovo", "laptop-ioana", [(23, "telnet")]))))
        d = r["diff"]
        self.assertEqual(d["devices"]["new"], [])
        self.assertEqual(d["devices"]["removed"], [])
        self.assertEqual([(m["ip_before"], m["ip_after"]) for m in d["devices"]["moved"]],
                         [("10.0.0.20", "10.0.0.35")])
        self.assertEqual([f["code"] for f in d["findings"]["still_open"]], ["TELNET_OPEN"])
        self.assertEqual(d["findings"]["resolved"], [])
        self.assertEqual(d["findings"]["new"], [])

    def test_ip_reused_by_other_vendor_is_new_device(self):
        self.add(self.write("a.xml", xml_scan(1000, xml_host(
            "10.0.0.20", "AA:BB:CC:00:00:01", "Lenovo", ports=[(23, "telnet")]))))
        r = self.add(self.write("b.xml", xml_scan(2000, xml_host(
            "10.0.0.20", "11:22:33:00:00:01", "Espressif", ports=[(1883, "mqtt")]))))
        d = r["diff"]
        self.assertEqual(len(d["devices"]["new"]), 1)
        self.assertEqual(len(d["devices"]["removed"]), 1)
        self.assertEqual([a["type"] for a in d["alerts"]], ["new_device"])
        # The Lenovo is gone, not fixed: its telnet finding must not count as resolved.
        self.assertEqual(d["findings"]["resolved"], [])
        self.assertEqual([f["code"] for f in d["findings"]["unverified"]], ["TELNET_OPEN"])
        self.assertEqual([f["code"] for f in d["findings"]["new"]], ["MQTT_EXPOSED"])

    def test_same_mac_wins_over_everything(self):
        self.add(self.write("a.xml", xml_scan(1000, xml_host(
            "10.0.0.20", "AA:BB:CC:00:00:01", "Lenovo", "old-name"))))
        r = self.add(self.write("b.xml", xml_scan(2000, xml_host(
            "10.0.0.77", "aa:bb:cc:00:00:01", "Lenovo", "new-name"))))
        self.assertEqual(r["devices"][0]["device_id"], 1)
        self.assertIn("MAC", r["devices"][0]["match"])

    def test_device_seen_again_after_missing_a_scan(self):
        laptop = xml_host("10.0.0.20", "AA:BB:CC:00:00:01", "Lenovo", "laptop")
        router = xml_host("10.0.0.1", "11:22:33:00:00:01", "TP-Link", "router")
        self.add(self.write("a.xml", xml_scan(1000, router, laptop)))
        self.add(self.write("b.xml", xml_scan(2000, router)))
        r = self.add(self.write("c.xml", xml_scan(3000, router, laptop)))
        self.assertEqual(sorted(dev["device_id"] for dev in r["devices"]), [1, 2])
        self.assertEqual([dev["name"] for dev in r["diff"]["devices"]["new"]], ["laptop"])

    def test_scans_of_different_networks_are_not_mixed(self):
        a = self.add(self.write("a.xml", xml_scan(1000, xml_host("10.0.0.20", hostname="pc"))))
        b = self.add(self.write("b.xml", xml_scan(2000, xml_host("10.0.0.20", hostname="pc"),
                                                  target="10.0.1.0/24")))
        self.assertIsNone(b["diff"])
        with self.assertRaises(history.HistoryError):
            history.diff(self.store, a["scan_id"], b["scan_id"])


class MatchingTest(unittest.TestCase):
    def test_vendor_alone_is_not_enough(self):
        plug = KnownDevice(device_id=1, vendor="Espressif", last_ip="10.0.0.30")
        other_plug = Host(ip="10.0.0.31", vendor="Espressif")
        self.assertIsNone(match_hosts([other_plug], [plug])[0].device_id)

    def test_anonymous_device_on_same_ip_matches(self):
        known = KnownDevice(device_id=7, last_ip="10.0.0.99")
        host = Host(ip="10.0.0.99", ports=[Port("tcp", 8080, "open", "http")])
        self.assertEqual(match_hosts([host], [known])[0].device_id, 7)

    def test_one_to_one_best_first(self):
        a = KnownDevice(device_id=1, hostnames={"tv"}, last_ip="10.0.0.5", vendor="LG")
        b = KnownDevice(device_id=2, last_ip="10.0.0.6", vendor="LG")
        hosts = [Host(ip="10.0.0.6", vendor="LG", hostname="tv"),   # TV moved to .6
                 Host(ip="10.0.0.7", vendor="LG")]
        m = match_hosts(hosts, [a, b])
        self.assertEqual(m[0].device_id, 1)
        self.assertIsNone(m[1].device_id)   # .7 shares only the vendor with device 2


class PrivacyTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.db = os.path.join(self.dir.name, "sub", "history.db")

    def test_raw_mac_never_stored_and_delete_all(self):
        with HistoryStore(self.db) as store:
            history.import_scan(store, os.path.join(VALIDATION, "V6a_before.xml"))
        with open(self.db, "rb") as f:
            raw = f.read()
        self.assertNotIn(b"50:C7:BF:88:24:57", raw)
        self.assertIn(b"50:C7:BF:XX:XX:XX", raw)
        self.assertTrue(os.path.exists(self.db + ".salt"))

        removed = history.delete_all(self.db)
        self.assertEqual(len(removed), 2)
        self.assertFalse(os.path.exists(self.db))
        self.assertFalse(os.path.exists(self.db + ".salt"))

    def test_salt_is_stable_across_sessions(self):
        with HistoryStore(self.db) as s1:
            h1 = s1.hash_mac("aa:bb:cc:dd:ee:ff")
        with HistoryStore(self.db) as s2:
            self.assertEqual(s2.hash_mac("AA:BB:CC:DD:EE:FF"), h1)


class ParserHostsTest(unittest.TestCase):
    def test_hosts_have_real_vendor_and_masked_mac(self):
        r = parse_scan_file(os.path.join(VALIDATION, "V6a_before.xml"))
        router = r["hosts"][0]
        self.assertEqual((router.ip, router.vendor, router.hostname, router.mac_masked),
                         ("192.168.1.1", "TP-Link", "router.lan", "50:C7:BF:XX:XX:XX"))
        self.assertEqual(router.mac_hash, "")       # no hasher given -> no hash
        self.assertEqual(r["meta"], {"target": "192.168.1.0/24", "start": 1793607841})


class DiffOrderTest(unittest.TestCase):
    """NFR-05: the same two scans give the same diff, in the same order, on every run.

    Python changes set order between runs (hash seed), so the diff runs in
    separate processes with different seeds and every output must be identical.
    """

    SCRIPT = (
        "import json, sys\n"
        f"sys.path.insert(0, {ROOT!r})\n"
        "from netchecks import history\n"
        "from netchecks.db import HistoryStore\n"
        "lab = sys.argv[1]\n"
        "with HistoryStore(':memory:') as s:\n"
        "    history.import_scan(s, lab + '/lab_before.xml')\n"
        "    r = history.import_scan(s, lab + '/lab_after.xml')\n"
        "d = r['diff']\n"
        "print(json.dumps({k: d[k] for k in ('findings', 'ports', 'alerts')}, sort_keys=True))\n"
    )

    def test_same_order_with_any_hash_seed(self):
        import subprocess
        lab = os.path.join(ROOT, "tests", "fixtures", "lab")
        outputs = set()
        for seed in ("1", "2", "3", "4", "5", "6"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            run = subprocess.run([sys.executable, "-c", self.SCRIPT, lab],
                                 capture_output=True, text=True, env=env, check=True)
            outputs.add(run.stdout)
        self.assertEqual(len(outputs), 1, "diff order depends on the hash seed")

        import json
        resolved = [f["code"] for f in json.loads(outputs.pop())["findings"]["resolved"]]
        # Two findings on port 21 come out by code, then port 2323.
        self.assertEqual(resolved, ["FTP_CLEARTEXT", "OUTDATED_SERVICE", "TELNET_OPEN"])


if __name__ == "__main__":
    unittest.main()
