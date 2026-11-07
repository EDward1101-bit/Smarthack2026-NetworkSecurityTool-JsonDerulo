import os
import csv
import argparse
import ipaddress
import json
import sys
from datetime import datetime

if __package__ in (None, ""):
    # Run as a script (python netchecks/cli.py): make the repo root importable.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from netchecks import history
from netchecks.db import HistoryStore, default_path
from netchecks.envfile import load_env_file
from netchecks.parser import MAX_SCAN_BYTES, parse_scan_file
from netchecks.scanner import ScanError, run_scan


# Everything the tool generates goes here: findings.csv, scores.csv and live scans
# (output/scans/). The folder is gitignored, so results and raw scans are never committed.
DEFAULT_OUT_DIR = "output"


def _ip_key(ip):
    """Sort IPs numerically (192.168.1.9 before 192.168.1.10); odd values last."""
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


def finding_sort_key(f):
    # file, IP numerically, port (empty port = UNKNOWN_DEVICE first), code
    return (f.file, _ip_key(f.ip), -1 if f.port is None else f.port, f.code)


def export_folder(folder_path, out_dir=DEFAULT_OUT_DIR):
    try:
        names = sorted(os.listdir(folder_path))
    except OSError as e:
        sys.exit(f"ERROR: cannot open folder {folder_path}: {e.strerror or e}")
    xml_files = [n for n in names
                 if n.lower().endswith(".xml") and os.path.isfile(os.path.join(folder_path, n))]
    # Say which files were left out, so a scan saved under another extension is noticed.
    skipped = [n for n in names if n not in xml_files and not n.startswith(".")]
    if skipped:
        print(f"Not .xml, skipped: {', '.join(skipped)}", file=sys.stderr)
    export_files([os.path.join(folder_path, n) for n in xml_files], out_dir)


def export_files(paths, out_dir=DEFAULT_OUT_DIR):
    """Parse each scan file and write findings.csv / scores.csv into out_dir."""
    findings = []
    scores_data = []

    for path in paths:
        filename = os.path.basename(path)
        result = parse_scan_file(path)

        if "error" in result:
            scores_data.append([filename, "ERROR"])
            if result.get("reason") == "too_big":
                print(f"{filename}: larger than {MAX_SCAN_BYTES // (1024 * 1024)} MB, not read.",
                      file=sys.stderr)
            else:
                print(f"{filename}: not a readable nmap XML file, score ERROR.", file=sys.stderr)
            continue

        scores_data.append([filename, result["score"]])
        findings.extend(result["findings"])

    findings.sort(key=finding_sort_key)

    os.makedirs(out_dir, exist_ok=True)
    findings_path = os.path.join(out_dir, "findings.csv")
    scores_path = os.path.join(out_dir, "scores.csv")
    # UTF-8 always: a file name like "rețea_acasă.xml" must not crash the export
    # on Windows, where the default encoding cannot write "ț".
    with open(findings_path, "w", newline="", encoding="utf-8") as f_csv:
        writer = csv.writer(f_csv, lineterminator="\n")
        writer.writerow(["file", "ip", "port", "finding_code", "severity"])
        for f in findings:
            # UNKNOWN_DEVICE has no port -> empty column
            writer.writerow([f.file, f.ip, "" if f.port is None else f.port, f.code, f.severity])

    with open(scores_path, "w", newline="", encoding="utf-8") as s_csv:
        writer = csv.writer(s_csv, lineterminator="\n")
        writer.writerow(["file", "network_score"])
        writer.writerows(scores_data)

    print(f"Exported {findings_path} and {scores_path} for {len(scores_data)} files.")


# ---------------------------------------------------------------- history output

def _where(item):
    port = "" if item.get("port") is None else f":{item['port']}"
    return f"{item['name']} ({item['ip']}{port})"


def format_diff(d):
    s, b, a = d["score"], d["before"], d["after"]
    sign = "+" if s["delta"] > 0 else ""
    lines = [f"Network {d['network']}: scan #{b['scan_id']} ({b['source_file']}) -> "
             f"scan #{a['scan_id']} ({a['source_file']})",
             f"  Score: {s['before']} -> {s['after']} ({sign}{s['delta']})"]

    def section(title, items, fmt):
        if items:
            lines.append(f"  {title} ({len(items)}):")
            lines.extend(f"    - {fmt(x)}" for x in items)

    section("New devices", d["devices"]["new"], lambda x: f"{x['name']} ({x['ip']})")
    section("Devices not seen any more", d["devices"]["removed"], lambda x: f"{x['name']} ({x['ip']})")
    section("Devices with a new IP", d["devices"]["moved"],
            lambda x: f"{x['name']}: {x['ip_before']} -> {x['ip_after']}")
    section("Ports opened", d["ports"]["opened"],
            lambda x: f"{x['protocol']}/{x['port']} {x['service']} on {x['name']} ({x['ip']})")
    section("Ports closed", d["ports"]["closed"],
            lambda x: f"{x['protocol']}/{x['port']} {x['service']} on {x['name']} ({x['ip']})")
    section("Resolved findings", d["findings"]["resolved"], lambda x: f"{x['code']} on {_where(x)}")
    section("New findings", d["findings"]["new"], lambda x: f"{x['code']} on {_where(x)}")
    section("Still open", d["findings"]["still_open"], lambda x: f"{x['code']} on {_where(x)}")
    section("Not re-checked (device offline)", d["findings"]["unverified"],
            lambda x: f"{x['code']} on {_where(x)}")
    if len(lines) == 2:
        lines.append("  No changes.")
    return "\n".join(lines)


def _print_import(r, as_json):
    if as_json:
        print(json.dumps(r, indent=2))
        return
    if r["duplicate"]:
        print(f"Already in history as scan #{r['scan_id']} (network {r['network']}).")
        return
    print(f"Saved as scan #{r['scan_id']} (network {r['network']}), score {r['score']}, "
          f"{len(r['devices'])} devices.")
    for alert in (r["diff"] or {}).get("alerts", []):
        if alert["type"] == "new_device":
            print(f"  ALERT: new device {alert['name']} ({alert['ip']})")
        else:
            print(f"  ALERT: new open port {alert['protocol']}/{alert['port']} {alert['service']} "
                  f"on {alert['name']} ({alert['ip']})")
    print(format_diff(r["diff"]) if r["diff"] else "  First scan of this network, nothing to compare yet.")


def run_history(action, args):
    """--history add FILE | list | diff [A B] | trend [NETWORK] | delete-all"""
    action, rest = action[0], action[1:]

    if action == "delete-all":
        path = default_path()
        if not args.confirm:
            sys.exit(f"This deletes all scan history in {path}. Add --confirm to do it.")
        removed = history.delete_all(path)
        print(f"History deleted ({len(removed)} files removed)." if removed else "No history to delete.")
        return

    with HistoryStore() as store:
        if action == "add":
            if not rest:
                sys.exit("Usage: --history add FILE [FILE ...]")
            for path in rest:
                try:
                    _print_import(history.import_scan(store, path, args.network), args.json)
                except history.HistoryError as e:
                    print(f"ERROR: {e}", file=sys.stderr)

        elif action == "list":
            scans = history.list_scans(store, args.network)
            if args.json:
                print(json.dumps(scans, indent=2))
            elif not scans:
                print("History is empty. Import a scan with --history add FILE.")
            else:
                print(f"{'#':>4}  {'network':<20} {'scanned at':<21} {'score':>5}  {'devices':>7}  file")
                for s in scans:
                    print(f"{s['scan_id']:>4}  {s['network']:<20} {s['scanned_at']:<21} "
                          f"{s['score']:>5}  {s['devices']:>7}  {s['source_file']}")

        elif action == "diff":
            try:
                if len(rest) == 2:
                    d = history.diff(store, int(rest[0]), int(rest[1]))
                elif not rest:
                    latest = history.latest_scan_id(store, args.network)
                    if latest is None:
                        sys.exit("History is empty.")
                    d = history.diff_with_previous(store, latest)
                    if d is None:
                        sys.exit("Only one scan of this network; nothing to compare yet.")
                else:
                    sys.exit("Usage: --history diff [SCAN_A SCAN_B]")
            except ValueError:
                sys.exit("Scan ids must be numbers (see --history list).")
            except history.HistoryError as e:
                sys.exit(f"ERROR: {e}")
            print(json.dumps(d, indent=2) if args.json else format_diff(d))

        elif action == "trend":
            network = rest[0] if rest else args.network
            if not network:
                nets = history.list_networks(store)
                if len(nets) != 1:
                    sys.exit("Usage: --history trend NETWORK  (networks: "
                             + ", ".join(n["network"] for n in nets) + ")")
                network = nets[0]["network"]
            points = history.trend(store, network)
            if args.json:
                print(json.dumps(points, indent=2))
            else:
                print(f"Score trend for {network}:")
                for p in points:
                    delta = "" if p["delta"] is None else f" ({'+' if p['delta'] > 0 else ''}{p['delta']})"
                    print(f"  #{p['scan_id']:<4} {p['scanned_at']}  {p['score']:>3}{delta}  {p['source_file']}")

        else:
            sys.exit(f"Unknown history action '{action}'. Use add, list, diff, trend or delete-all.")


def default_scan_out():
    """A new file per scan, inside the gitignored output/ folder (NFR-02)."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return os.path.join(DEFAULT_OUT_DIR, "scans", f"scan-{stamp}.xml")


def run_report(path, args):
    """FR-14: one-page PDF report for one scan file.

    Without --network the report covers this file only. With --network the scan
    is saved in the history under that label, and the report also shows what
    changed since the previous scan of the same network.
    """
    try:
        from netchecks import report   # needs fpdf2; imported here so --export never depends on it
    except ImportError:
        sys.exit("ERROR: the PDF report needs fpdf2. Run: pip install -r requirements.txt")
    lang = args.lang
    with HistoryStore(None if args.network else ":memory:") as store:
        try:
            saved = history.import_scan(store, path, args.network)
        except history.HistoryError as e:
            sys.exit(f"ERROR: {e}")
        scan = history.get_scan(store, saved["scan_id"])
        pdf = report.build_report(scan, saved["diff"], lang)
    out = args.report_out or os.path.join(
        "output", "reports", report.report_filename(scan["source_file"], lang))
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "wb") as f:
        f.write(pdf)
    print(f"Report saved: {out} (score {scan['score']}, {sum(len(h['findings']) for h in scan['hosts'])} problems)")


def main():
    load_env_file()  # settings from <repo>/.env; variables already set in the shell win
    parser = argparse.ArgumentParser(description="Secure Networks Local Scanner")
    parser.add_argument("--export", nargs="+", metavar="PATH",
                        help="Folder(s) and/or XML scan file(s) to export to CSV, "
                             "e.g. --export test_set or --export test_set/T3.xml")
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR,
                        help="Where to write findings.csv / scores.csv "
                             f"(default: {DEFAULT_OUT_DIR}/, gitignored)")
    parser.add_argument("--scan", nargs="?", const="", metavar="TARGET",
                        help="Live scan. TARGET = IP or subnet inside the connected network "
                             "(omit for the whole connected subnet, max /24)")
    parser.add_argument("--scan-out", metavar="FILE",
                        help="XML file for --scan (default: output/scans/scan-<date>-<time>.xml; "
                             "output/ is gitignored because raw scans hold full MAC addresses)")
    parser.add_argument("--confirm", action="store_true",
                        help="Mandatory flag for live scans and for --history delete-all")
    parser.add_argument("--history", nargs="+", metavar="ACTION",
                        help="Scan history: add FILE... | list | diff [A B] | trend [NETWORK] | "
                             "delete-all (needs --confirm). DB: $NETCHECK_DB or data/history.db")
    parser.add_argument("--network", help="Network label for history (default: the scanned subnet)")
    parser.add_argument("--json", action="store_true", help="History output as JSON")
    parser.add_argument("--report", metavar="FILE",
                        help="One-page PDF report for a scan file, to send to your IT supplier "
                             "(add --network LABEL to also compare with the previous scan)")
    parser.add_argument("--report-out", metavar="PDF",
                        help="Where to save the report (default: output/reports/netcheck-report-<file>-<lang>.pdf)")
    parser.add_argument("--lang", choices=("en", "ro"), default="en", help="Language of the report")

    args = parser.parse_args()

    if args.export:
        # One folder: the whole Test Set. One file: the jury's live re-run of a single file.
        if len(args.export) == 1 and os.path.isdir(args.export[0]):
            export_folder(args.export[0], args.out_dir)
        else:
            missing = [p for p in args.export if not os.path.isfile(p)]
            if missing:
                sys.exit(f"ERROR: not a file: {', '.join(missing)} "
                         "(give one folder, or one or more XML files)")
            export_files(args.export, args.out_dir)

    elif args.history:
        run_history(args.history, args)

    elif args.report:
        run_report(args.report, args)

    elif args.scan is not None:
        try:
            out = run_scan(args.scan or None, args.scan_out or default_scan_out(), args.confirm)
        except ScanError as e:
            sys.exit(f"ERROR: {e}")
        result = parse_scan_file(out)
        if "error" in result:
            sys.exit("ERROR: nmap output could not be parsed.")
        print(f"{len(result['findings'])} findings, network score {result['score']}")
        export_files([out], args.out_dir)
        with HistoryStore() as store:
            _print_import(history.import_scan(store, out, args.network), args.json)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
