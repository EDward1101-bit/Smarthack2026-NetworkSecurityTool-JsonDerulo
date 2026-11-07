"""python -m netchecks.web  ->  http://127.0.0.1:8000

Listens on 127.0.0.1 only, so the page is not reachable from the network.
Runs unprivileged (NFR-04): never start it with sudo.
Settings such as GEMINI_API_KEY are read from <repo>/.env (see netchecks/envfile.py).

NETCHECK_HOST / NETCHECK_PORT change where it listens. The Docker image sets
NETCHECK_HOST=0.0.0.0 (the only way to reach a server inside a container), and
docker-compose.yml publishes it on 127.0.0.1 of the computer, so it is still
not reachable from the network.
"""
import os

import uvicorn

from netchecks.envfile import load_env_file

load_env_file()  # before the app starts, so the assistant sees GEMINI_API_KEY

host = os.environ.get("NETCHECK_HOST", "127.0.0.1").strip() or "127.0.0.1"
try:
    port = int(os.environ.get("NETCHECK_PORT", "8000"))
except ValueError:
    port = 8000
uvicorn.run("netchecks.web.app:app", host=host, port=port)
