"""python -m netchecks.web  ->  http://127.0.0.1:8000

Listens on 127.0.0.1 only, so the page is not reachable from the network.
Runs unprivileged (NFR-04): never start it with sudo.
Settings such as GEMINI_API_KEY are read from <repo>/.env (see netchecks/envfile.py).
"""
import uvicorn

from netchecks.envfile import load_env_file

load_env_file()  # before the app starts, so the assistant sees GEMINI_API_KEY
uvicorn.run("netchecks.web.app:app", host="127.0.0.1", port=8000)
