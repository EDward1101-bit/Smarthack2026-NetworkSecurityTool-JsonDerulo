#!/usr/bin/env python3
"""One command to install and start NetCheck.

    python run.py                          install what is missing, then start the web page
    python run.py --export validation_set  any netchecks command (here: the Test Set export)
    python run.py --scan --confirm         a live scan (nmap asks for your password)

Every step that is already done is skipped:
  1. creates .venv and installs requirements.txt (again only when that file changes)
  2. builds the web page with npm (again only when the frontend code changes)
  3. starts the app with the Python from .venv

Needs Python 3.10+ and Node.js 18+ (Node only to build the page).
Uses only the standard library, so it works before anything is installed.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
REQUIREMENTS = ROOT / "requirements.txt"
FRONTEND = ROOT / "frontend"
STAMP = ".netcheck-requirements.sha256"   # inside .venv: which requirements.txt was installed
FRONTEND_INPUTS = ("src", "index.html", "package.json", "package-lock.json", "vite.config.js")


# ---------- small helpers (tested in tests/test_run.py) ----------

def venv_python(venv_dir=VENV):
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def requirements_up_to_date(venv_dir=VENV, requirements=REQUIREMENTS):
    stamp = venv_dir / STAMP
    return stamp.exists() and stamp.read_text().strip() == file_hash(requirements)


def newest_change(paths):
    """Latest modification time of the given files and of everything inside the given folders."""
    newest = 0.0
    for path in paths:
        if path.is_dir():
            for f in path.rglob("*"):
                if f.is_file():
                    newest = max(newest, f.stat().st_mtime)
        elif path.exists():
            newest = max(newest, path.stat().st_mtime)
    return newest


def frontend_is_stale(frontend=FRONTEND):
    """True when the page was never built, or its code changed after the last build."""
    built = frontend / "dist" / "index.html"
    if not built.exists():
        return True
    return newest_change(frontend / name for name in FRONTEND_INPUTS) > built.stat().st_mtime


def node_modules_stale(frontend=FRONTEND):
    """npm writes node_modules/.package-lock.json on every install."""
    installed = frontend / "node_modules" / ".package-lock.json"
    lock = frontend / "package-lock.json"
    return not installed.exists() or lock.stat().st_mtime > installed.stat().st_mtime


def app_command(args, python):
    """No arguments: the web page. Otherwise: the netchecks command line."""
    if args:
        return [str(python), "-m", "netchecks", *args]
    return [str(python), "-m", "netchecks.web"]


def web_port():
    """The port the page will use: NETCHECK_PORT from the shell or .env, else 8000."""
    sys.path.insert(0, str(ROOT))
    from netchecks.envfile import load_env_file   # standard library only
    env = dict(os.environ)
    load_env_file(environ=env)
    return env.get("NETCHECK_PORT", "8000")


def scan_now_hint():
    """A one-line hint when the page's "Scan now" cannot work yet, else None."""
    sys.path.insert(0, str(ROOT))
    from netchecks.nmaprights import SETUP_COMMAND, nmap_has_raw_rights   # standard library only
    nmap = shutil.which("nmap")
    if nmap is None:
        return "Note: \"Scan now\" needs nmap (Fedora/Nobara: sudo dnf install nmap)."
    if os.name != "nt" and os.geteuid() != 0 and not nmap_has_raw_rights(nmap):
        return f"Note: to use \"Scan now\" in the page, allow nmap to scan once:\n  {SETUP_COMMAND}"
    return None


def run(cmd, cwd=ROOT):
    try:
        result = subprocess.run(cmd, cwd=cwd)
    except FileNotFoundError:
        sys.exit(f"ERROR: could not start {cmd[0]}")
    if result.returncode != 0:
        sys.exit(f"ERROR: this step failed: {' '.join(cmd)}")


# ---------- the two setup steps ----------

def setup_python():
    python = venv_python()
    if not python.exists():
        print("[1/2] Creating .venv ...", flush=True)
        venv.EnvBuilder(with_pip=True, clear=VENV.exists()).create(VENV)
    if requirements_up_to_date():
        print("[1/2] Python packages: up to date", flush=True)
        return
    print("[1/2] Installing Python packages ...", flush=True)
    run([str(python), "-m", "pip", "install", "--disable-pip-version-check", "-q",
         "-r", str(REQUIREMENTS)])
    (VENV / STAMP).write_text(file_hash(REQUIREMENTS))


def setup_frontend():
    if not frontend_is_stale():
        print("[2/2] Web page: up to date", flush=True)
        return
    npm = shutil.which("npm")
    if npm is None:
        if (FRONTEND / "dist" / "index.html").exists():
            print("[2/2] Web page: Node.js not found, using the page built earlier "
                  "(it may be out of date).", flush=True)
            return
        sys.exit("ERROR: Node.js is needed to build the web page once. "
                 "Install it from https://nodejs.org (version 18 or newer), then run this again.")
    if node_modules_stale():
        print("[2/2] Installing web page packages ...", flush=True)
        run([npm, "ci", "--no-audit", "--no-fund"], cwd=FRONTEND)
    print("[2/2] Building the web page ...", flush=True)
    run([npm, "run", "build"], cwd=FRONTEND)


def main(args):
    if sys.version_info < (3, 10):
        sys.exit("ERROR: NetCheck needs Python 3.10 or newer.")
    setup_python()
    setup_frontend()
    if not args:
        hint = scan_now_hint()
        if hint:
            print(f"\n{hint}", flush=True)
        print(f"\nNetCheck is starting: open http://127.0.0.1:{web_port()}  (Ctrl+C to stop)\n",
              flush=True)
    try:
        return subprocess.call(app_command(args, venv_python()), cwd=ROOT)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
