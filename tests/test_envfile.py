"""Settings from .env (netchecks/envfile.py): parsing, shell wins, missing file is fine."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks.envfile import DEFAULT_PATH, load_env_file, parse_env_file  # noqa: E402


class ParseTest(unittest.TestCase):
    def test_lines(self):
        text = (
            "# a comment\n"
            "\n"
            "GEMINI_API_KEY=abc123\n"
            "export NETCHECK_DB=data/x.db\n"
            'GEMINI_MODEL="some-model"\n'
            "NETCHECK_ALLOWLIST = '172.20.10.0/28'  \n"
            "not a setting\n"
            "EMPTY=\n"
        )
        self.assertEqual(parse_env_file(text), {
            "GEMINI_API_KEY": "abc123",
            "NETCHECK_DB": "data/x.db",
            "GEMINI_MODEL": "some-model",
            "NETCHECK_ALLOWLIST": "172.20.10.0/28",
            "EMPTY": "",
        })

    def test_no_trailing_newline(self):
        self.assertEqual(parse_env_file("GEMINI_API_KEY=abc"), {"GEMINI_API_KEY": "abc"})


class LoadTest(unittest.TestCase):
    def write(self, text):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = os.path.join(d.name, ".env")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def test_sets_missing_variables_only(self):
        path = self.write("GEMINI_API_KEY=from-file\nGEMINI_MODEL=file-model\n")
        environ = {"GEMINI_MODEL": "from-shell"}
        loaded = load_env_file(path, environ)
        self.assertEqual(environ, {"GEMINI_API_KEY": "from-file", "GEMINI_MODEL": "from-shell"})
        self.assertEqual(loaded, ["GEMINI_API_KEY"])  # names only, never values

    def test_missing_file_is_not_an_error(self):
        environ = {}
        self.assertEqual(load_env_file("/nonexistent/.env", environ), [])
        self.assertEqual(environ, {})

    def test_reads_repo_root_not_current_folder(self):
        self.assertEqual(DEFAULT_PATH, os.path.join(ROOT, ".env"))


if __name__ == "__main__":
    unittest.main()
