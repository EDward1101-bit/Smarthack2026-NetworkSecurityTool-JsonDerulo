import os
import csv
import argparse
import ipaddress
import sys

if __package__ in (None, ""):
    # Run as a script (python netchecks/cli.py): make the repo root importable.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from netchecks.parser import parse_scan_file
from netchecks.scanner import ScanError, run_scan


def _ip_key(ip):
    """Sort IPs numerically (192.168.1.9 before 192.168.1.10); odd values last."""
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


def finding_sort_key(f):
    # file, IP numerically, port (empty port = UNKNOWN_DEVICE first), code
    return (f.file, _ip_key(f.ip), -1 if f.port is None else f.port, f.code)


def export_folder(folder_path, out_dir="."):
    xml_files = sorted(n for n in os.listdir(folder_path) if n.lower().endswith(".xml"))
    export_files([os.path.join(folder_path, n) for n in xml_files], out_dir)


def export_files(paths, out_dir="."):
    """Parse each scan file and write findings.csv / scores.csv into out_dir."""
    findings = []
    scores_data = []

    for path in paths:
        filename = os.path.basename(path)
        result = parse_scan_file(path)

        if "error" in result:
            scores_data.append([filename, "ERROR"])
            continue

        scores_data.append([filename, result["score"]])
        findings.extend(result["findings"])

    findings.sort(key=finding_sort_key)

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "findings.csv"), "w", newline="") as f_csv:
        writer = csv.writer(f_csv, lineterminator="\n")
        writer.writerow(["file", "ip", "port", "finding_code", "severity"])
        for f in findings:
            # UNKNOWN_DEVICE has no port -> empty column
            writer.writerow([f.file, f.ip, "" if f.port is None else f.port, f.code, f.severity])

    with open(os.path.join(out_dir, "scores.csv"), "w", newline="") as s_csv:
        writer = csv.writer(s_csv, lineterminator="\n")
        writer.writerow(["file", "network_score"])
        writer.writerows(scores_data)

    print(f"Exported findings.csv and scores.csv for {len(scores_data)} files.")


def main():
    parser = argparse.ArgumentParser(description="Secure Networks Local Scanner")
    parser.add_argument("--export", help="Folder of XML scans to process and export to CSV")
    parser.add_argument("--out-dir", default=".", help="Where to write findings.csv / scores.csv")
    parser.add_argument("--scan", nargs="?", const="", metavar="TARGET",
                        help="Live scan. TARGET = IP or subnet inside the connected network "
                             "(omit for the whole connected subnet, max /24)")
    parser.add_argument("--scan-out", default="scan.xml", help="XML file for --scan")
    parser.add_argument("--confirm", action="store_true", help="Mandatory flag for live scans")

    args = parser.parse_args()

    if args.export:
        export_folder(args.export, args.out_dir)

    elif args.scan is not None:
        try:
            out = run_scan(args.scan or None, args.scan_out, args.confirm)
        except ScanError as e:
            sys.exit(f"ERROR: {e}")
        result = parse_scan_file(out)
        if "error" in result:
            sys.exit("ERROR: nmap output could not be parsed.")
        print(f"{len(result['findings'])} findings, network score {result['score']}")
        export_files([out], args.out_dir)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
