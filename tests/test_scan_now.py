"""'Scan now' from the page: nmap's raw-packet permission, progress, and the scan API.

No real scan runs here: run_scan is replaced by a stand-in.
"""
import os
import shutil
import struct
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks import nmaprights, scanner  # noqa: E402

V3 = os.path.join(ROOT, "validation_set", "V3_small_office.xml")


def caps(permitted_bits, effective=True):
    """Bytes of a Linux security.capability attribute (version 2)."""
    flags = 0x02000000 | (1 if effective else 0)
    permitted = sum(1 << b for b in permitted_bits)
    return struct.pack("<IIIII", flags, permitted, 0, 0, 0)


class RawRightsTest(unittest.TestCase):
    def test_capability_bits(self):
        self.assertTrue(nmaprights.caps_allow_raw_packets(caps([13, 12])))     # setcap ...+eip
        self.assertTrue(nmaprights.caps_allow_raw_packets(caps([13])))
        self.assertFalse(nmaprights.caps_allow_raw_packets(caps([13], effective=False)))  # =p only
        self.assertFalse(nmaprights.caps_allow_raw_packets(caps([12])))       # no net_raw
        self.assertFalse(nmaprights.caps_allow_raw_packets(b"\x00\x01"))

    def test_files_without_capabilities(self):
        with tempfile.NamedTemporaryFile() as f:
            self.assertFalse(nmaprights.nmap_has_raw_rights(f.name))
        self.assertFalse(nmaprights.nmap_has_raw_rights("/no/such/nmap"))
        self.assertFalse(nmaprights.nmap_has_raw_rights(None))


@unittest.skipIf(scanner.IS_WINDOWS, "Linux / macOS behaviour")
class WithRightsTest(unittest.TestCase):
    def rights(self, has_caps, euid=1000, allow_sudo=True):
        with mock.patch("netchecks.scanner.os.geteuid", return_value=euid), \
                mock.patch("netchecks.scanner.nmap_has_raw_rights", return_value=has_caps):
            return scanner.with_rights(["/usr/bin/nmap", "-sT", "x"], allow_sudo)

    def test_capability_means_privileged_flag_and_no_password(self):
        self.assertEqual(self.rights(True), ["/usr/bin/nmap", "--privileged", "-sT", "x"])

    def test_terminal_without_capability_uses_sudo(self):
        self.assertEqual(self.rights(False)[0], "sudo")

    def test_page_never_uses_sudo(self):
        with self.assertRaises(scanner.NeedsSetup) as stop:
            self.rights(False, allow_sudo=False)
        self.assertIn("setcap", str(stop.exception))

    def test_root_runs_as_is(self):
        self.assertEqual(self.rights(False, euid=0), ["/usr/bin/nmap", "-sT", "x"])


class ProgressTest(unittest.TestCase):
    def test_nmap_lines_to_one_bar(self):
        p = scanner.progress_from_line
        self.assertEqual(p("tcp", "Connect Scan Timing: About 0.00% done; ETC: 21:50"), 5)
        self.assertEqual(p("tcp", "Connect Scan Timing: About 100.00% done"), 40)
        self.assertEqual(p("tcp", "NSE Timing: About 100.00% done"), 70)
        self.assertEqual(p("udp", "UDP Scan Timing: About 0.00% done"), 70)
        self.assertEqual(p("udp", "Service scan Timing: About 100.00% done"), 98)
        self.assertIsNone(p("tcp", "Stats: 0:00:01 elapsed; 0 hosts completed (1 up)"))
        self.assertIsNone(p("tcp", "PORT     STATE SERVICE"))


try:
    from fastapi.testclient import TestClient
    from netchecks.web import app as web
except Exception:      # fastapi/httpx not installed
    web = None


@unittest.skipIf(web is None, "fastapi test client not available")
class ScanApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Never touch the real history or output/ folder.
        patches = [mock.patch.dict(os.environ, {"NETCHECK_DB": os.path.join(self.tmp.name, "h.db")}),
                   mock.patch.object(web, "SCAN_DIR", self.tmp.name)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        with web._scan_lock:
            web._scan.clear()
            web._scan["state"] = "idle"
        self.client = TestClient(web.app)

    def wait_until(self, *states, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            status = self.client.get("/api/scan/status").json()
            if status["state"] in states:
                return status
            time.sleep(0.05)
        self.fail(f"scan did not reach {states}: {status}")

    def test_nothing_starts_without_confirmation(self):
        self.assertEqual(self.client.post("/api/scan", json={}).status_code, 400)
        self.assertEqual(self.client.get("/api/scan/status").json()["state"], "idle")

    def test_full_scan_reaches_done_and_is_saved(self):
        def fake_scan(target, out, confirm, allow_sudo, control, on_progress):
            self.assertIsNone(target)          # the whole connected network, after the guardrail
            self.assertFalse(allow_sudo)       # the page never asks for a password
            on_progress("tcp", 30)
            on_progress("tcp", 20)             # nmap's estimate went back: the bar must not
            on_progress("udp", 80)
            shutil.copy(V3, out)
            return out

        with mock.patch.object(web, "run_scan", side_effect=fake_scan), redirect_stdout(StringIO()):
            self.assertEqual(self.client.post("/api/scan", json={"confirm": True}).status_code, 200)
            status = self.wait_until("done", "error")
        self.assertEqual(status["state"], "done", status)
        self.assertEqual(status["percent"], 100)
        self.assertEqual(status["result"]["score"], 45)
        history = self.client.get("/api/history").json()
        self.assertEqual(len(history["scans"]), 1)

        # "Delete my history" also forgets the finished scan, so a reload does not show it again.
        self.client.delete("/api/history")
        self.assertEqual(self.client.get("/api/scan/status").json(), {"state": "idle"})
        self.assertIsNone(self.client.get("/api/scan/info").json()["job"].get("result"))

    def test_one_scan_at_a_time_and_cancel(self):
        started = threading.Event()

        def slow_scan(target, out, confirm, allow_sudo, control, on_progress):
            started.set()
            while not control.cancelled:
                time.sleep(0.02)
            raise scanner.ScanCancelled("stopped")

        with mock.patch.object(web, "run_scan", side_effect=slow_scan):
            self.client.post("/api/scan", json={"confirm": True})
            started.wait(5)
            self.assertEqual(self.client.post("/api/scan", json={"confirm": True}).status_code, 409)
            self.client.post("/api/scan/cancel")
            self.assertEqual(self.wait_until("cancelled", "error")["state"], "cancelled")

    def test_missing_permission_is_explained(self):
        def no_rights(*args, **kwargs):
            raise scanner.NeedsSetup("needs " + nmaprights.SETUP_COMMAND)

        with mock.patch.object(web, "run_scan", side_effect=no_rights):
            self.client.post("/api/scan", json={"confirm": True})
            status = self.wait_until("error", "done")
        self.assertEqual(status["reason"], "needs_setup")
        self.assertIn("setcap", status["message"])


if __name__ == "__main__":
    unittest.main()
