"""Inlocuieste before_vulnerabilities.sh si after_vulnerabilities.sh.

    python netchecks/scanner.py before   ->  lab_before.xml
    python netchecks/scanner.py after    ->  lab_after.xml

Windows: terminal deschis ca Administrator, nmap instalat (cu Npcap).
Linux/macOS: cere sudo pentru nmap, ca in .sh.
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

PORTS = "T:21,1883,2323,6379,8080,U:53,123,161,1900,5353"
IS_WINDOWS = platform.system() == "Windows"


def get_ip():
    """IP-ul interfetei active (cea cu ruta implicita). Nu trimite niciun pachet."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 53))
        return s.getsockname()[0]
    finally:
        s.close()


def get_prefix(ip):
    """Lungimea prefixului (/24, /28 ...) pentru IP-ul dat."""
    if IS_WINDOWS:
        cmd = ["powershell", "-NoProfile", "-Command",
               f"(Get-NetIPAddress -AddressFamily IPv4 -IPAddress {ip}).PrefixLength"]
        pattern = r"(\d+)"
    else:
        cmd = ["ip", "-4", "-o", "addr"]
        pattern = rf"inet {re.escape(ip)}/(\d+)"
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    m = re.search(pattern, out)
    return int(m.group(1)) if m else None


def find_nmap():
    path = shutil.which("nmap")
    if not path and IS_WINDOWS:
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            candidate = os.path.join(base or "", "Nmap", "nmap.exe")
            if os.path.isfile(candidate):
                return candidate
    return path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["before", "after"])
    phase = ap.parse_args().phase

    try:
        ip = get_ip()
    except OSError:
        sys.exit("Eroare: nu esti conectat la nicio retea.")
    prefix = get_prefix(ip)
    if prefix is None:
        sys.exit(f"Eroare: nu am gasit subnetul pentru {ip}.")
    subnet = str(ipaddress.ip_interface(f"{ip}/{prefix}").network)

    nmap = find_nmap()
    if not nmap:
        sys.exit("Eroare: nmap nu e instalat (https://nmap.org/download).")

    cmd = [nmap, "-v", "-sS", "-sU", "-sV", "--script", "http-title",
           "-p", PORTS, "--max-rate", "100", "-oX", f"lab_{phase}.xml", subnet]
    if not IS_WINDOWS and os.geteuid() != 0:
        cmd.insert(0, "sudo")

    rc = subprocess.run(cmd).returncode
    print(subnet)
    sys.exit(rc)


if __name__ == "__main__":
    main()
