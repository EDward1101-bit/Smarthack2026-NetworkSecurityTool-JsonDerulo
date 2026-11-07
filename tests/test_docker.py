"""The one-container setup: safe defaults that must not be lost by accident.

Run from the repo root:  python -m unittest discover -s tests -v
"""
import os
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


@unittest.skipUnless(os.path.exists(os.path.join(ROOT, "Dockerfile")), "no Dockerfile in this copy")
class DockerSetupTest(unittest.TestCase):
    def test_runs_as_a_normal_user(self):            # NFR-04
        users = re.findall(r"^USER\s+(\S+)", read("Dockerfile"), re.MULTILINE)
        self.assertTrue(users)
        self.assertNotIn(users[-1], ("root", "0"))

    def test_page_only_on_this_computer(self):
        self.assertRegex(read("docker-compose.yml"), r'"127\.0\.0\.1:8000:8000"')

    def test_secrets_and_personal_data_stay_out_of_the_image(self):   # NFR-01, NFR-02
        ignored = read(".dockerignore").split()
        for entry in (".env", "data/", "output/", "input/", ".git"):
            self.assertIn(entry, ignored)
        self.assertNotRegex(read("Dockerfile"), r"(?m)^COPY\s+\.\s")   # no "COPY . ." of the whole folder


class ScanInDockerTest(unittest.TestCase):
    def test_live_scan_refused_with_a_clear_reason(self):
        from netchecks.scanner import ScanError, run_scan
        with mock.patch.dict(os.environ, {"NETCHECK_IN_DOCKER": "1"}), \
                mock.patch("netchecks.scanner.get_network_info") as net:
            with self.assertRaises(ScanError) as refused:
                run_scan("8.8.8.8", "unused.xml", confirm=True)
        self.assertIn("inside Docker", str(refused.exception))
        net.assert_not_called()


try:
    from netchecks.web import app as web_app
except ImportError:          # fastapi not installed
    web_app = None


@unittest.skipIf(web_app is None, "fastapi not installed")
class NetworkInDockerTest(unittest.TestCase):
    def test_says_docker_instead_of_a_wrong_network(self):
        with mock.patch.dict(os.environ, {"NETCHECK_IN_DOCKER": "1"}):
            self.assertEqual(web_app.network(), {"docker": True})


if __name__ == "__main__":
    unittest.main()
