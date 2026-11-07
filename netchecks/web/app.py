"""Web API for the React frontend (frontend/).

It only passes along what the core already computes: findings and scores come
from parser.parse_scan_file, history from history.py, texts from
explanations.json. No rules live here.

Run:  python -m netchecks.web      (serves the API and, if built, the frontend)
"""
import os
import re
import tempfile
from dataclasses import asdict

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.staticfiles import StaticFiles

from netchecks import history
from netchecks.cli import finding_sort_key
from netchecks.db import HistoryStore, default_path
from netchecks.explainer import load_fallback_explanations
from netchecks.parser import parse_scan_file
from netchecks.scanner import ScanError, get_network_info

PACKAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(PACKAGE_DIR)
FRONTEND_DIST = os.path.join(REPO_ROOT, "frontend", "dist")
EXAMPLE_DIRS = {
    "validation": os.path.join(REPO_ROOT, "validation_set"),
    "lab": os.path.join(REPO_ROOT, "tests", "fixtures", "lab"),
}
MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # NFR-03: refuse huge files before parsing

app = FastAPI(title="NetCheck")


# ---------- helpers ----------

def build_devices(hosts, findings):
    """One entry per device, most risky first."""
    devices = {}
    for host in hosts or []:
        devices[host.ip] = {
            "ip": host.ip,
            "hostname": host.hostname,
            "vendor": host.vendor,
            "mac_masked": host.mac_masked,
            "open_ports": [
                {"protocol": p.protocol, "port": p.number, "service": p.service,
                 "product": p.product, "version": p.version}
                for p in host.ports
            ],
            "findings": [],
            "risk_points": 0,
        }
    for f in findings:
        device = devices.setdefault(f.ip, {
            "ip": f.ip, "hostname": "", "vendor": "", "mac_masked": "",
            "open_ports": None,  # None = the parser did not tell us
            "findings": [], "risk_points": 0,
        })
        device["findings"].append(asdict(f))
        device["risk_points"] += f.points

    # Worst finding first inside each device: most points, then port, then code.
    for device in devices.values():
        device["findings"].sort(key=lambda f: (-f["points"], f["port"] or -1, f["code"]))

    ip_order = {f.ip: i for i, f in enumerate(sorted(findings, key=finding_sort_key))}
    return sorted(devices.values(),
                  key=lambda d: (-d["risk_points"], ip_order.get(d["ip"], 10**6), d["ip"]))


def shape_result(result, display_name):
    """Turn a parse_scan_file() result into what the frontend shows."""
    if "error" in result:
        return {"file": display_name, "ok": False}

    findings = sorted(result["findings"], key=finding_sort_key)
    devices = build_devices(result.get("hosts"), findings)
    fix_first = None
    if devices and devices[0]["risk_points"] > 0:
        fix_first = {"device": devices[0], "finding": devices[0]["findings"][0]}

    return {
        "file": display_name,
        "ok": True,
        "score": result["score"],
        "findings": [asdict(f) for f in findings],
        "devices": devices,
        "fix_first": fix_first,
        "changes": None,
    }


def analyse_and_save(path, display_name):
    """Parse a file for the page, and save it to history (FR-10).

    "changes" holds what is new since the previous scan of the same network
    (FR-13), or None for the first scan of a network.
    """
    result = shape_result(parse_scan_file(path), display_name)
    if not result["ok"]:
        return result
    with HistoryStore() as store:
        saved = history.import_scan(store, path)
    diff = saved["diff"]
    if diff is not None:
        result["changes"] = {
            "previous_score": diff["score"]["before"],
            "previous_file": diff["before"]["source_file"],
            "alerts": diff["alerts"],
        }
    return result


def safe_name(name):
    """Keep uploaded file names readable but harmless."""
    name = os.path.basename(name or "scan.xml")
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)[:100] or "scan.xml"


def list_examples():
    examples = {}
    for group, folder in EXAMPLE_DIRS.items():
        if os.path.isdir(folder):
            for name in sorted(os.listdir(folder)):
                if name.lower().endswith(".xml"):
                    examples[name] = {"name": name, "group": group,
                                      "path": os.path.join(folder, name)}
    return examples


# ---------- API ----------

@app.get("/api/network")
def network():
    """FR-01: interface, IP, subnet and gateway of this laptop (no scan)."""
    try:
        info = get_network_info()
    except ScanError as e:
        return {"error": str(e)}
    return {"interface": info.interface, "ip": info.ip,
            "subnet": str(info.subnet), "gateway": info.gateway}


@app.get("/api/explanations")
def explanations():
    return load_fallback_explanations(os.path.join(PACKAGE_DIR, "explanations.json"))


@app.get("/api/examples")
def examples():
    return [{"name": e["name"], "group": e["group"]} for e in list_examples().values()]


@app.get("/api/examples/{name}")
def analyse_example(name: str):
    example = list_examples().get(name)  # only names from the list: no path tricks
    if example is None:
        raise HTTPException(404, "No such example file.")
    return analyse_and_save(example["path"], name)


@app.post("/api/analyse")
async def analyse(files: list[UploadFile]):
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        for upload in files:
            name = safe_name(upload.filename)
            data = await upload.read(MAX_UPLOAD_BYTES + 1)
            if len(data) > MAX_UPLOAD_BYTES:
                results.append({"file": name, "ok": False, "reason": "too_big"})
                continue
            path = os.path.join(tmp, name)
            with open(path, "wb") as f:
                f.write(data)
            results.append(analyse_and_save(path, name))
    return results


@app.get("/api/history")
def history_list():
    """All saved scans, grouped by network on the page (oldest first)."""
    if not os.path.exists(default_path()):
        # Don't create an empty database (and a new salt) just by looking.
        return {"networks": [], "scans": []}
    with HistoryStore() as store:
        return {"networks": history.list_networks(store), "scans": history.list_scans(store)}


@app.get("/api/history/compare")
def history_compare(old: int, new: int):
    with HistoryStore() as store:
        try:
            return history.diff(store, old, new)
        except history.HistoryError as e:
            raise HTTPException(400, str(e))


@app.delete("/api/history")
def history_delete():
    """NFR-02: one-click delete of the local history (database + MAC salt)."""
    return {"deleted": bool(history.delete_all())}


# The built React app (npm run build) is served at "/" when it exists.
# Registered last so it never hides the /api routes above.
if os.path.isdir(FRONTEND_DIST):
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
