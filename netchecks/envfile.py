"""Load settings from the .env file in the repo root (NFR-01: config via environment).

    GEMINI_API_KEY=your-key-here
    # comments and empty lines are ignored; "export KEY=value" and quotes work too

- Only <repo>/.env is read, never a .env from the current folder.
- A variable that is already set in the shell wins over the file.
- Values are never printed or logged; load_env_file() returns only the names it set.
- .env is gitignored (and gitleaks runs on every commit), so keys stay on this computer.
"""
import os
import re

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PATH = os.path.join(REPO_ROOT, ".env")

_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")


def parse_env_file(text):
    """'KEY=value' lines -> {"KEY": "value"}. Other lines are skipped."""
    values = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = _LINE.match(line)
        if not match:
            continue
        key, value = match.groups()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]  # KEY="value" or KEY='value'
        values[key] = value
    return values


def load_env_file(path=DEFAULT_PATH, environ=os.environ):
    """Put the file's variables into the environment, without overriding existing ones.

    Returns the names that were set. A missing or unreadable file is not an error:
    the app then runs with built-in answers instead of the AI.
    """
    try:
        with open(path, encoding="utf-8") as f:
            values = parse_env_file(f.read())
    except (OSError, UnicodeDecodeError):
        return []
    loaded = []
    for key, value in values.items():
        if key not in environ:
            environ[key] = value
            loaded.append(key)
    return loaded
