"""python -m netchecks.web  ->  http://127.0.0.1:8000

Listens on 127.0.0.1 only, so the page is not reachable from the network.
Runs unprivileged (NFR-04): never start it with sudo.
"""
import uvicorn

uvicorn.run("netchecks.web.app:app", host="127.0.0.1", port=8000)
