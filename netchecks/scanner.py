"""Live nmap scan.

    python -m netchecks.scanner before --target 172.20.10.3 --confirm
        -> tests/fixtures/lab/lab_before.xml
    python -m netchecks.scanner after  --target 172.20.10.3 --confirm
        -> tests/fixtures/lab/lab_after.xml

Without --target, the whole connected subnet is scanned (max /24).
Without --confirm, it only shows what it would scan and exits.
The target always goes through guardrail.check_target (connected subnet, private,
optional NETCHECK_ALLOWLIST).

Windows: terminal opened as Administrator, nmap installed (with Npcap).
Linux/macOS: asks for sudo for nmap only; the XML file is written by the current user.
"""
import argparse
import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import sys

if __package__ in (None, ""):
    # Run as a script (python netchecks/scanner.py): make the repo root importable.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from netchecks.guardrail import GuardrailError, check_target

PORTS = "T:21,1883,2323,6379,8080,U:53,123,161,1900,5353"
IS_WINDOWS = platform.system() == "Windows"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB_FIXTURES = os.path.join(REPO_ROOT, "tests", "fixtures", "lab")


class ScanError(Exception):
    pass


def get_ip():
    """IP of the active interface (the one with the default route). Sends no packets."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 53))
        return s.getsockname()[0]
    finally:
        s.close()


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout
    except FileNotFoundError:
        return ""


def get_prefix(ip):
    """Prefix length (/24, /28 ...) for the given IP."""
    if IS_WINDOWS:
        out = _run(["powershell", "-NoProfile", "-Command",
                    f"(Get-NetIPAddress -AddressFamily IPv4 -IPAddress {ip}).PrefixLength"])
        m = re.search(r"(\d+)", out)
        return int(m.group(1)) if m else None

    # Linux
    m = re.search(rf"inet {re.escape(ip)}/(\d+)", _run(["ip", "-4", "-o", "addr"]))
    if m:
        return int(m.group(1))
    # macOS / BSD: "inet 172.20.10.3 netmask 0xfffffff0 broadcast ..."
    m = re.search(rf"inet {re.escape(ip)} netmask 0x([0-9a-fA-F]{{8}})", _run(["ifconfig"]))
    if m:
        return bin(int(m.group(1), 16)).count("1")
    return None


def get_connected_subnet():
    """(ip, subnet) of the active interface, or ScanError."""
    try:
        ip = get_ip()
    except OSError:
        raise ScanError("you are not connected to any network.")
    prefix = get_prefix(ip)
    if prefix is None:
        raise ScanError(f"could not find the subnet for {ip}.")
    return ip, ipaddress.ip_interface(f"{ip}/{prefix}").network


def find_nmap():
    path = shutil.which("nmap")
    if not path and IS_WINDOWS:
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            candidate = os.path.join(base or "", "Nmap", "nmap.exe")
            if os.path.isfile(candidate):
                return candidate
    return path


def _is_windows_admin():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def resolve_target(target=None):
    """Apply the guardrail. Returns (local_ip, connected_subnet, target)."""
    ip, subnet = get_connected_subnet()
    try:
        net = check_target(target or str(subnet), str(subnet))
    except GuardrailError as e:
        raise ScanError(f"target refused: {e}")
    return ip, subnet, net


def run_scan(target, out_path, confirm, ports=PORTS):
    """Scan `target` (after the guardrail) and write the XML to out_path.

    target=None -> the whole connected subnet. Without confirm=True nmap is not started.
    Raises ScanError on any problem.
    """
    ip, subnet, net = resolve_target(target)
    print(f"Interface: {ip}  subnet: {subnet}  target: {net} ({net.num_addresses} addresses)",
          flush=True)
    if not confirm:
        raise ScanError("add --confirm to start the scan (only on your own network).")

    nmap = find_nmap()
    if not nmap:
        raise ScanError("nmap is not installed (https://nmap.org/download).")
    if IS_WINDOWS and not _is_windows_admin():
        raise ScanError("open the terminal as Administrator (nmap -sU needs admin).")

    # -sT (full TCP connect) instead of -sS (raw SYN): a SYN scan of this machine's
    # own IP gets no replies from Docker-published ports (all "filtered"), while a
    # connect scan sees them. Same results on other hosts. -sU still needs root.
    # XML on stdout ("-oX -") so the file is written by us (the current user),
    # not by root through sudo.
    cmd = [nmap, "-sT", "-sU", "-sV", "--script", "http-title",
           "-p", ports, "--max-rate", "100", "-oX", "-", str(net)]
    if not IS_WINDOWS and os.geteuid() != 0:
        cmd.insert(0, "sudo")

    print("Scanning... (this may take a few minutes)", flush=True)
    proc = subprocess.run(cmd, stdout=subprocess.PIPE)
    if proc.returncode != 0 or not proc.stdout:
        raise ScanError(f"nmap failed (exit code {proc.returncode}).")

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(proc.stdout)
    print(f"Saved: {out_path}")
    return out_path


def main():
    ap = argparse.ArgumentParser(description="Scan for the hotspot lab.")
    ap.add_argument("phase", choices=["before", "after"])
    ap.add_argument("--target", help="IP or subnet (default: the whole connected subnet, max /24)")
    ap.add_argument("--out", help="XML file (default: tests/fixtures/lab/lab_<phase>.xml)")
    ap.add_argument("--confirm", action="store_true", help="required to start nmap")
    args = ap.parse_args()

    out = args.out or os.path.join(LAB_FIXTURES, f"lab_{args.phase}.xml")
    try:
        run_scan(args.target, out, args.confirm)
    except ScanError as e:
        sys.exit(f"Error: {e}")


if __name__ == "__main__":
    main()
