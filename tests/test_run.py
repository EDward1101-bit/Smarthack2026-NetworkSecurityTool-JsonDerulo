"""run.py: the one-command setup decides correctly what to install, build and start."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import run  # noqa: E402


class RequirementsTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.venv = Path(d.name) / ".venv"
        self.venv.mkdir()
        self.req = Path(d.name) / "requirements.txt"
        self.req.write_text("fastapi==1.0\n")

    def test_install_needed_until_stamped(self):
        self.assertFalse(run.requirements_up_to_date(self.venv, self.req))
        (self.venv / run.STAMP).write_text(run.file_hash(self.req))
        self.assertTrue(run.requirements_up_to_date(self.venv, self.req))

    def test_changed_requirements_install_again(self):
        (self.venv / run.STAMP).write_text(run.file_hash(self.req))
        self.req.write_text("fastapi==1.0\nfpdf2==2.9.0\n")
        self.assertFalse(run.requirements_up_to_date(self.venv, self.req))


class FrontendTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.fe = Path(d.name) / "frontend"
        (self.fe / "src").mkdir(parents=True)
        self.source = self.fe / "src" / "App.jsx"
        self.source.write_text("x")
        (self.fe / "package-lock.json").write_text("{}")

    def build(self, at):
        (self.fe / "dist").mkdir(exist_ok=True)
        built = self.fe / "dist" / "index.html"
        built.write_text("<html>")
        os.utime(built, (at, at))

    def test_never_built(self):
        self.assertTrue(run.frontend_is_stale(self.fe))

    def test_built_after_last_change_is_up_to_date(self):
        os.utime(self.source, (1000, 1000))
        os.utime(self.fe / "package-lock.json", (1000, 1000))
        self.build(at=2000)
        self.assertFalse(run.frontend_is_stale(self.fe))

    def test_code_changed_after_build(self):
        self.build(at=2000)
        os.utime(self.source, (3000, 3000))
        self.assertTrue(run.frontend_is_stale(self.fe))

    def test_node_modules(self):
        self.assertTrue(run.node_modules_stale(self.fe))           # never installed
        marker = self.fe / "node_modules" / ".package-lock.json"
        marker.parent.mkdir()
        marker.write_text("{}")
        os.utime(self.fe / "package-lock.json", (1000, 1000))
        os.utime(marker, (2000, 2000))
        self.assertFalse(run.node_modules_stale(self.fe))
        os.utime(self.fe / "package-lock.json", (3000, 3000))       # lock file changed
        self.assertTrue(run.node_modules_stale(self.fe))


class CommandTest(unittest.TestCase):
    def test_no_arguments_starts_the_web_page(self):
        self.assertEqual(run.app_command([], "/v/python"), ["/v/python", "-m", "netchecks.web"])

    def test_arguments_go_to_the_command_line(self):
        self.assertEqual(run.app_command(["--export", "validation_set"], "/v/python"),
                         ["/v/python", "-m", "netchecks", "--export", "validation_set"])

    def test_venv_python_location(self):
        expected = ("Scripts", "python.exe") if os.name == "nt" else ("bin", "python")
        self.assertEqual(run.venv_python(Path("/x/.venv")).parts[-2:], expected)


if __name__ == "__main__":
    unittest.main()
