"""FR-14: the one-page PDF report (content, rendering, CLI and web).

Run from the repo root:  python -m unittest discover -s tests -v
"""
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks import history  # noqa: E402
from netchecks.db import HistoryStore  # noqa: E402

try:
    from netchecks import report
except ImportError:          # fpdf2 not installed: skip
    report = None

VALIDATION = os.path.join(ROOT, "validation_set")
FULL_MAC = re.compile(r"\b([0-9A-F]{2}:){5}[0-9A-F]{2}\b", re.IGNORECASE)


def pages(pdf):
    return len(re.findall(rb"/Type\s*/Page[^s]", pdf))


def saved(store, name, network):
    r = history.import_scan(store, os.path.join(VALIDATION, name), network)
    return history.get_scan(store, r["scan_id"]), r["diff"]


@unittest.skipIf(report is None, "fpdf2 not installed")
class ReportContentTest(unittest.TestCase):
    def setUp(self):
        self.store = HistoryStore(":memory:")
        self.addCleanup(self.store.close)

    def test_most_dangerous_first_like_the_web_page(self):
        scan, _ = saved(self.store, "V4_legacy.xml", "a")
        data = report.report_data(scan, None, "en")
        self.assertEqual(data["score"], 25)
        self.assertEqual(data["rating_label"], "At risk")
        self.assertIn("192.168.1.1", data["fix_first"]["where"])
        self.assertIn("Telnet", data["fix_first"]["heading"])
        self.assertTrue(1 <= len(data["fix_first"]["steps"]) <= 5)
        self.assertEqual([p["severity"] for p in data["problems"]],
                         ["high", "high", "medium", "medium", "medium", "low"])
        self.assertEqual(len(data["problems"]), 6)

    def test_masked_macs_only(self):
        for name in ("V1_home_basic.xml", "V2_smart_home.xml", "V3_small_office.xml", "V4_legacy.xml"):
            scan, _ = saved(self.store, name, name)
            text = repr(report.report_data(scan, None, "en"))
            self.assertIsNone(FULL_MAC.search(text), name)
            self.assertIn("XX:XX:XX", text)

    def test_before_after(self):
        saved(self.store, "V6a_before.xml", "v6")
        scan, diff = saved(self.store, "V6b_after.xml", "v6")
        data = report.report_data(scan, diff, "ro")
        self.assertIn("60 -> 100 (+40)", data["changes"]["line"])
        self.assertEqual(len(data["changes"]["fixed"]), 3)
        self.assertIsNone(data["fix_first"])
        self.assertEqual(data["rating_label"], "Bine")

    def test_romanian_text(self):
        scan, _ = saved(self.store, "V2_smart_home.xml", "b")
        data = report.report_data(scan, None, "ro")
        self.assertEqual(data["t"]["title"], "Raport de siguranță a rețelei")
        self.assertTrue(all(p["severity_label"] in ("Mare", "Mediu", "Mic", "Info") for p in data["problems"]))

    def test_huge_scan_stays_short(self):
        scan, _ = saved(self.store, "V4_legacy.xml", "a")
        host = scan["hosts"][0]
        host["findings"] = [dict(host["findings"][0], port=p) for p in range(1, 500)]
        scan["hosts"] = [dict(host, ip=f"192.168.1.{i}") for i in range(1, 40)]
        data = report.report_data(scan, None, "en")
        self.assertEqual(len(data["problems"]), report.MAX_PROBLEM_ROWS)
        self.assertEqual(data["problems_more"], 39 * 499 - report.MAX_PROBLEM_ROWS)
        self.assertEqual(data["devices_more"], 39 - report.MAX_DEVICE_ROWS)
        self.assertLessEqual(pages(report.render_pdf(data)), 2)

    def test_untrusted_scan_text_is_cleaned(self):
        scan, _ = saved(self.store, "V4_legacy.xml", "a")
        scan["hosts"][0]["hostname"] = "evil\x00\x1b[31mname" + "x" * 200
        scan["hosts"][0]["findings"][0]["evidence"] = "A" * 500
        data = report.report_data(scan, None, "en")
        self.assertFalse(any(not ch.isprintable() for ch in repr(data["devices"])))
        self.assertTrue(all(len(p["evidence"]) <= report.MAX_EVIDENCE for p in data["problems"]))
        report.render_pdf(data)   # still renders


@unittest.skipIf(report is None, "fpdf2 not installed")
class ReportPdfTest(unittest.TestCase):
    def test_every_validation_file_fits_one_page_in_both_languages(self):
        with HistoryStore(":memory:") as store:
            for name in sorted(os.listdir(VALIDATION)):
                if not name.endswith(".xml") or name == "V7_broken.xml":
                    continue
                scan, diff = saved(store, name, name[:2])
                for lang in ("en", "ro"):
                    pdf = report.build_report(scan, diff, lang)
                    self.assertTrue(pdf.startswith(b"%PDF-"), name)
                    self.assertEqual(pages(pdf), 1, f"{name} {lang}")

    def test_works_without_a_unicode_font(self):
        with HistoryStore(":memory:") as store:
            scan, _ = saved(store, "V4_legacy.xml", "a")
        pdf = report.render_pdf(report.report_data(scan, None, "ro"), font=None)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertEqual(report._to_latin1("Rețea șoaptă → „da”"), 'Retea soapta -> "da"')

    def test_file_name_is_safe(self):
        self.assertEqual(report.report_filename("V4_legacy.xml", "ro"), "netcheck-report-V4_legacy-ro.pdf")
        self.assertEqual(report.report_filename('../a"b\r\nțara.xml', "xx"),
                         "netcheck-report-a_b___ara-en.pdf")

    def test_cli(self):
        from netchecks import cli
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "r.pdf")
            argv = ["netchecks", "--report", os.path.join(VALIDATION, "V3_small_office.xml"),
                    "--report-out", out, "--lang", "ro"]
            with mock.patch.object(sys, "argv", argv), redirect_stdout(StringIO()) as printed:
                cli.main()
            with open(out, "rb") as f:
                self.assertTrue(f.read().startswith(b"%PDF-"))
            self.assertIn("score 45", printed.getvalue())

    def test_cli_broken_file(self):
        from netchecks import cli
        argv = ["netchecks", "--report", os.path.join(VALIDATION, "V7_broken.xml")]
        with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertIn("not a readable nmap XML", str(stop.exception.code))


try:
    from netchecks.web import app as web_app
except ImportError:          # fastapi not installed
    web_app = None


@unittest.skipIf(report is None or web_app is None, "fpdf2 or fastapi not installed")
class ReportWebTest(unittest.TestCase):
    def test_download(self):
        from fastapi import HTTPException
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"NETCHECK_DB": os.path.join(tmp, "h.db")}):
                web_app.analyse_example("V6a_before.xml")
                result = web_app.analyse_example("V6b_after.xml")
                response = web_app.report_pdf(result["scan_id"], "ro")
                with self.assertRaises(HTTPException) as missing:
                    web_app.report_pdf(9999, "en")
        self.assertEqual(response.media_type, "application/pdf")
        self.assertTrue(response.body.startswith(b"%PDF-"))
        self.assertIn('filename="netcheck-report-V6b_after-ro.pdf"',
                      response.headers["content-disposition"])
        self.assertEqual(missing.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()
