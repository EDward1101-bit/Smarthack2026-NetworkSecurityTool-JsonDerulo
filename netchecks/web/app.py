"""Web API for the React frontend (frontend/).

It only passes along what the core already computes: findings and scores come
from parser.parse_scan_file, history from history.py, texts from
explanations.json. No rules live here.

Run:  python -m netchecks.web      (serves the API and, if built, the frontend)
"""
import csv
import os
import re
import tempfile
import threading
import time
from dataclasses import asdict

from fastapi import FastAPI, HTTPException, Response, UploadFile
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from netchecks import assistant, history
from netchecks.cli import finding_sort_key
from netchecks.db import HistoryStore, default_path
from netchecks.devicetype import guess_device_type, guess_for_host
from netchecks.explainer import load_fallback_explanations
from netchecks.parser import MAX_SCAN_BYTES, parse_scan_file
from netchecks.nmaprights import SETUP_COMMAND, nmap_has_raw_rights
from netchecks.scanner import (NeedsSetup, ScanCancelled, ScanControl, ScanError, find_nmap,
                               get_network_info, resolve_target, run_scan)

PACKAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(PACKAGE_DIR)
FRONTEND_DIST = os.path.join(REPO_ROOT, "frontend", "dist")
EXAMPLE_DIRS = {
    "validation": os.path.join(REPO_ROOT, "validation_set"),
    "lab": os.path.join(REPO_ROOT, "tests", "fixtures", "lab"),
}
MAX_UPLOAD_BYTES = MAX_SCAN_BYTES  # NFR-03: same limit as the parser, checked before saving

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
            "device_type": guess_for_host(host),   # FR-03: best guess, with its evidence
            "findings": [],
            "risk_points": 0,
        }
    for f in findings:
        device = devices.setdefault(f.ip, {
            "ip": f.ip, "hostname": "", "vendor": "", "mac_masked": "",
            "open_ports": None,  # None = the parser did not tell us
            "device_type": guess_device_type(),
            "findings": [], "risk_points": 0,
        })
        device["findings"].append(asdict(f))
        device["risk_points"] += f.points

    # Worst finding first inside each device: most points, then port, then code.
    for device in devices.values():
        device["findings"].sort(key=lambda f: (-f["points"], f["port"] or -1, f["code"]))

    # Most risky device first: most risk points; on a tie, the one with the worst
    # single problem (one High beats two Mediums), then the export order.
    ip_order = {f.ip: i for i, f in enumerate(sorted(findings, key=finding_sort_key))}
    return sorted(devices.values(),
                  key=lambda d: (-d["risk_points"],
                                 -max((f["points"] for f in d["findings"]), default=0),
                                 ip_order.get(d["ip"], 10**6), d["ip"]))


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


def analyse_and_save(path, display_name, network=None):
    """Parse a file for the page, and save it to history (FR-10).

    network: history label; None = the subnet the scan covered.
    "changes" holds what is new since the previous scan of the same network
    (FR-13), or None for the first scan of a network.
    """
    result = shape_result(parse_scan_file(path), display_name)
    if not result["ok"]:
        return result
    with HistoryStore() as store:
        saved = history.import_scan(store, path, network)
    result["scan_id"] = saved["scan_id"]   # used for the PDF report (FR-14)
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


def pair_name(name):
    """The part of a file name shared by the scans of one network over time.

        V6a_before.xml, V6b_after.xml        -> "V6"
        lab_before.xml, lab_after.xml        -> "lab"
        scan_01.xml, scan_02.xml             -> "scan"
        home-2026-11-07.xml, home-20261108   -> "home"
        V1_home_basic.xml                    -> "V1_home_basic"
    """
    stem = os.path.splitext(name)[0]
    stem = re.sub(r"[-_ ]?(before|after)$", "", stem, flags=re.IGNORECASE)
    stem = re.sub(r"[-_ ]?\d{4}-?\d{2}-?\d{2}([-_T]?\d{4,6})?$", "", stem)   # a date / time
    stem = re.sub(r"[-_ ]\d{1,3}$", "", stem)                                # scan_01
    stem = re.sub(r"(\d)[ab]$", r"\1", stem)                                 # V6a / V6b -> V6
    return stem or os.path.splitext(name)[0]


def example_network(group, name):
    """History label for a bundled example file.

    All validation files use the same subnet (192.168.1.0/24) but are different
    homes, so each one gets its own label; only a before/after pair shares one:
        V1_home_basic.xml          -> "example V1_home_basic"
        V6a_before.xml, V6b_after  -> "example V6"
        lab_before.xml, lab_after  -> "example lab"
    """
    return f"example {pair_name(name)}"


def upload_network(name):
    """History label for an uploaded file, for the same reason as the examples:
    files from different homes (e.g. the jury's Test Set) often share a subnet
    such as 192.168.1.0/24 and must not be compared with each other.
    A file that is already in the history (e.g. saved by --scan) keeps its label."""
    return f"file {pair_name(name)}"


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
    return analyse_and_save(example["path"], name,
                            network=example_network(example["group"], name))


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
            results.append(analyse_and_save(path, name, network=upload_network(name)))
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
    """NFR-02: one-click delete of the local history (database + MAC salt).

    A finished "Scan now" result is forgotten too, so the page does not show it again
    after a reload. A scan that is still running is left alone."""
    deleted = bool(history.delete_all())
    with _scan_lock:
        if _scan.get("state") != "running":
            _scan.clear()
            _scan["state"] = "idle"
    return {"deleted": deleted}


@app.get("/api/report/{scan_id}")
def report_pdf(scan_id: int, lang: str = "en"):
    """FR-14: one-page PDF report of a saved scan (plus what changed since the
    previous scan of the same network), to send to an IT supplier."""
    try:
        from netchecks import report   # needs fpdf2; the rest of the app works without it
    except ImportError:
        raise HTTPException(503, "The PDF report needs fpdf2: pip install -r requirements.txt")
    if not os.path.exists(default_path()):
        raise HTTPException(404, "There is no saved scan with this number.")
    lang = lang if lang in report.LANGS else "en"
    with HistoryStore() as store:
        try:
            scan = history.get_scan(store, scan_id)
            diff = history.diff_with_previous(store, scan_id)
        except history.HistoryError:
            raise HTTPException(404, "There is no saved scan with this number.")
    pdf = report.build_report(scan, diff, lang)
    name = report.report_filename(scan["source_file"], lang)
    return Response(content=pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ---------- FR-12: questions about the scan on screen (netchecks/assistant.py) ----------

class AskFinding(BaseModel):
    ip: str
    port: int | None = None
    code: str
    severity: str


class AskRequest(BaseModel):
    """The scan the user is looking at, plus a typed question OR a preset id."""
    file: str
    score: int = Field(ge=0, le=100)
    findings: list[AskFinding] = Field(default_factory=list, max_length=assistant.MAX_CSV_ROWS)
    question: str = ""
    preset: str = ""
    lang: str = "en"


def write_scan_csvs(folder, file_name, score, findings):
    """findings.csv + scores.csv for ONE scan, in the format the assistant reads.

    Only the scan on screen is written, so the assistant answers about that scan
    and not about whatever file came last in an export folder.
    """
    findings_csv = os.path.join(folder, "findings.csv")
    scores_csv = os.path.join(folder, "scores.csv")
    with open(findings_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["file", "ip", "port", "finding_code", "severity"])
        for x in findings:
            writer.writerow([file_name, x.ip, "" if x.port is None else x.port, x.code, x.severity])
    with open(scores_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["file", "network_score"])
        writer.writerow([file_name, score])
    return findings_csv, scores_csv


@app.get("/api/assistant")
def assistant_info():
    """Whether AI answers are switched on (GEMINI_API_KEY set) and the quick questions."""
    return {
        "ai_available": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
        "presets": [{"id": k, "text": v} for k, v in assistant.PRESETS.items()],
    }


@app.post("/api/ask")
def ask_question(req: AskRequest):
    lang = req.lang if req.lang in assistant.LANGS else "en"
    with tempfile.TemporaryDirectory() as tmp:
        findings_csv, scores_csv = write_scan_csvs(tmp, safe_name(req.file), req.score, req.findings)
        if req.preset:
            # Quick questions: built-in rules, no AI and no network.
            if req.preset not in assistant.PRESETS:
                raise HTTPException(400, "Unknown question.")
            return {"source": "preset",
                    "answer": assistant.answer_preset(req.preset, findings_csv, scores_csv, lang)}
        # Typed question: AI when available, checked against the scan; else built-in text.
        return assistant.ask(req.question, findings_csv, scores_csv, lang)


# ---------- "Scan now": a live scan started from the page ----------
#
# The page runs as a normal user (NFR-04), so it never uses sudo: nmap needs the one-time
# raw-packet permission from netchecks/nmaprights.py. One scan at a time, in a background
# thread; the page asks for its progress every second. The guardrail (connected network +
# NETCHECK_ALLOWLIST) applies exactly as in the terminal.

SCAN_DIR = os.path.join(REPO_ROOT, "output", "scans")
_scan_lock = threading.Lock()
_scan = {"state": "idle"}     # idle | running | done | error | cancelled
_scan_control = None


def scan_status():
    with _scan_lock:
        return dict(_scan)


def _scan_update(**fields):
    with _scan_lock:
        # The bar never goes backwards (nmap's estimates can).
        if "percent" in fields and fields["percent"] < _scan.get("percent", 0):
            fields.pop("percent")
        _scan.update(fields)


def scan_readiness():
    """(ready, reason): can the page start a full scan on this computer?"""
    nmap = find_nmap()
    if not nmap:
        return False, "no_nmap"
    if os.name != "nt" and os.geteuid() != 0 and not nmap_has_raw_rights(nmap):
        return False, "needs_setup"
    return True, None


def _scan_worker(control):
    out = os.path.join(SCAN_DIR, f"scan-{time.strftime('%Y%m%d-%H%M%S')}.xml")
    try:
        run_scan(None, out, confirm=True, allow_sudo=False, control=control,
                 on_progress=lambda stage, percent: _scan_update(stage=stage, percent=percent))
        _scan_update(stage="saving", percent=99)
        result = analyse_and_save(out, os.path.basename(out))   # history + "changes" (FR-13)
        if not result["ok"]:
            raise ScanError("nmap's result could not be read.")
        _scan_update(state="done", stage="done", percent=100, result=result)
    except ScanCancelled:
        _scan_update(state="cancelled")
    except NeedsSetup as e:
        _scan_update(state="error", reason="needs_setup", message=str(e))
    except ScanError as e:
        _scan_update(state="error", reason="scan_error", message=str(e))
    except Exception:   # never leave the page waiting forever
        _scan_update(state="error", reason="unexpected", message="The scan stopped unexpectedly.")


@app.get("/api/scan/info")
def scan_info():
    """What the "Scan now" window shows before starting: the network and whether it can scan."""
    ready, reason = scan_readiness()
    network_info, refused = None, None
    try:
        info, net = resolve_target(None)     # the guardrail decides what may be scanned
        network_info = {"interface": info.interface, "ip": info.ip, "gateway": info.gateway,
                        "target": str(net), "addresses": net.num_addresses}
    except ScanError as e:
        refused = str(e)
    return {"ready": ready, "reason": reason, "setup_command": SETUP_COMMAND,
            "network": network_info, "refused": refused, "job": scan_status()}


class ScanRequest(BaseModel):
    confirm: bool = False


@app.post("/api/scan")
def scan_start(req: ScanRequest):
    """Start scanning the connected network. Like --confirm in the terminal, nothing
    starts without confirm=true (the page sends it from its confirmation button)."""
    global _scan_control
    if not req.confirm:
        raise HTTPException(400, "A live scan needs confirm=true (only scan your own network).")
    with _scan_lock:
        if _scan.get("state") == "running":
            raise HTTPException(409, "A scan is already running.")
        _scan_control = ScanControl()
        _scan.clear()
        _scan.update(state="running", stage="tcp", percent=0, started=time.time())
    threading.Thread(target=_scan_worker, args=(_scan_control,), daemon=True).start()
    return scan_status()


@app.get("/api/scan/status")
def scan_progress():
    return scan_status()


@app.post("/api/scan/cancel")
def scan_cancel():
    if _scan_control is not None and scan_status().get("state") == "running":
        _scan_control.cancel()
    return scan_status()


# The built React app (npm run build) is served at "/" when it exists.
# Registered last so it never hides the /api routes above.
if os.path.isdir(FRONTEND_DIST):
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")
