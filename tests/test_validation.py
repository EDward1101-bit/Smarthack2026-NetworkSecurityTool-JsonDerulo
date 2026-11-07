"""Golden test: exporting validation_set/ must reproduce the expected CSVs byte for byte.

Run from the repo root:  python -m unittest discover -s tests -v
"""
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks.cli import export_folder  # noqa: E402

VALIDATION = os.path.join(ROOT, "validation_set")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class ValidationSetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        with redirect_stdout(StringIO()):
            export_folder(VALIDATION, cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_findings_exact(self):
        got = read(os.path.join(self.tmp.name, "findings.csv"))
        self.assertEqual(got, read(os.path.join(VALIDATION, "expected_findings.csv")))
        self.assertEqual(len(got.strip().splitlines()) - 1, 24)

    def test_scores_exact(self):
        got = read(os.path.join(self.tmp.name, "scores.csv"))
        self.assertEqual(got, read(os.path.join(VALIDATION, "expected_scores.csv")))

    def test_deterministic(self):
        with tempfile.TemporaryDirectory() as d, redirect_stdout(StringIO()):
            export_folder(VALIDATION, d)
            again = read(os.path.join(d, "findings.csv"))
        self.assertEqual(again, read(os.path.join(self.tmp.name, "findings.csv")))


if __name__ == "__main__":
    unittest.main()
