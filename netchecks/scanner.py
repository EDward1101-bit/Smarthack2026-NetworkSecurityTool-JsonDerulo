"""Live nmap scan (library only; the single entry point is the CLI):

    python -m netchecks --scan [TARGET] --confirm [--scan-out FILE] [--network LABEL]

Without TARGET, the whole connected subnet is scanned (max /24).
Without --confirm, it only shows what it would scan and exits.
The target always goes through guardrail.check_target (connected subnet, private,
optional NETCHECK_ALLOWLIST).

Windows: terminal opened as Administrator, nmap installed (with Npcap).
Linux/macOS: asks for sudo for nmap only; the XML file is written by the current user.

Two passes, one after the other (so the 100 packets/s limit is never doubled):
  1. TCP on the whole target, full version detection (-sV) + http-title.
  2. UDP only on the devices found in pass 1, with --version-intensity 0. nmap still
     sends the probes registered for each port (SNMP, UPnP, DNS, NTP, mDNS), so the
     service names our rules need stay the same; it only skips the long list of other
     UDP probes it would otherwise try on every silent ("open|filtered") port, which
     took minutes per firewalled laptop or phone.
The two XML results are merged into one file in the usual nmap format.
"""
import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import NamedTuple

from defusedxml.ElementTree import fromstring

from netchecks.guardrail import GuardrailError, check_target
from netchecks.nmaprights import SETUP_COMMAND, nmap_has_raw_rights
from netchecks.ports import nmap_port_spec

# FR-04: nmap's top 1000 TCP ports (+ catalog ports outside them) and UDP 53,123,161,1900,5353.
PORTS = nmap_port_spec()
IS_WINDOWS = platform.system() == "Windows"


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


class NetworkInfo(NamedTuple):
    interface: str            # e.g. "wlp4s0", "en0", "Wi-Fi"; "" if unknown
    ip: str                   # this machine's address on that interface
    subnet: ipaddress.IPv4Network
    gateway: str | None       # the router (on a hotspot: the phone); None if none found


def _valid_gateway(addr):
    """Keep a real IPv4 next hop; drop "0.0.0.0" (directly connected) and junk."""
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        return None
    return None if ip.is_unspecified else str(ip)


def parse_linux_route(out):
    """`ip -4 route get 1.1.1.1` -> (gateway, interface).

    "1.1.1.1 via 10.194.74.73 dev wlp4s0 src 10.194.74.251 uid 1000"
    """
    gw = re.search(r"\bvia (\S+)", out)
    dev = re.search(r"\bdev (\S+)", out)
    return (_valid_gateway(gw.group(1)) if gw else None), (dev.group(1) if dev else "")


def parse_macos_route(out):
    """`route -n get default` -> (gateway, interface).

    "   gateway: 172.20.10.1\n  interface: en0"
    """
    gw = re.search(r"gateway:\s*(\S+)", out)
    dev = re.search(r"interface:\s*(\S+)", out)
    return (_valid_gateway(gw.group(1)) if gw else None), (dev.group(1) if dev else "")


def parse_windows_route(out):
    """Output of WINDOWS_ROUTE_CMD -> (gateway, interface). Format: "172.20.10.1|Wi-Fi"."""
    line = out.strip().splitlines()[0] if out.strip() else ""
    gw, _, alias = line.partition("|")
    return _valid_gateway(gw.strip()), alias.strip()


# Same question get_ip() asks: which route would traffic to 1.1.1.1 take?
# Nothing is sent; this only reads the routing table.
WINDOWS_ROUTE_CMD = (
    "$r = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object { $_.NextHop } "
    "| Select-Object -First 1; \"$($r.NextHop)|$($r.InterfaceAlias)\""
)


def get_route():
    """(gateway, interface) for the active route. Gateway may be None."""
    if IS_WINDOWS:
        return parse_windows_route(
            _run(["powershell", "-NoProfile", "-Command", WINDOWS_ROUTE_CMD]))
    out = _run(["ip", "-4", "route", "get", "1.1.1.1"])
    if out:
        return parse_linux_route(out)
    return parse_macos_route(_run(["route", "-n", "get", "default"]))


def get_network_info():
    """FR-01: active interface, its IP, subnet and gateway, or ScanError."""
    try:
        ip = get_ip()
    except OSError:
        raise ScanError("you are not connected to any network.")
    prefix = get_prefix(ip)
    if prefix is None:
        raise ScanError(f"could not find the subnet for {ip}.")
    gateway, interface = get_route()
    return NetworkInfo(interface, ip, ipaddress.ip_interface(f"{ip}/{prefix}").network, gateway)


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
    """Apply the guardrail. Returns (NetworkInfo, target network)."""
    info = get_network_info()
    try:
        net = check_target(target or str(info.subnet), str(info.subnet))
    except GuardrailError as e:
        raise ScanError(f"target refused: {e}")
    return info, net


def describe(info):
    """One line for the user, e.g. 'Interface: wlp4s0 (10.194.74.251)  gateway: ...'."""
    return (f"Interface: {info.interface or '?'} ({info.ip})  "
            f"gateway: {info.gateway or 'not found'}  subnet: {info.subnet}")


def split_port_spec(spec):
    """"T:21,22,U:53,161" -> ("21,22", "53,161"). Either part may be empty."""
    tcp, _, udp = spec.partition("U:")
    return tcp.removeprefix("T:").rstrip(","), udp


# Shared by both passes: <=100 packets/s (brief guideline), LAN timing.
COMMON_OPTIONS = ["-T4", "--max-rate", "100"]


def tcp_command(nmap, tcp_ports, target, xml_path, stats="15s"):
    # -sT (full TCP connect) instead of -sS (raw SYN): a SYN scan of this machine's
    # own IP gets no replies from Docker-published ports (all "filtered"), while a
    # connect scan sees them. Same results on other hosts.
    # --stats-every: nmap prints a progress line that often (the page uses 2s).
    return [nmap, "-sT", "-sV", "--script", "http-title", "-p", tcp_ports,
            *COMMON_OPTIONS, "--stats-every", stats, "-oX", xml_path, target]


def udp_command(nmap, udp_ports, hosts, xml_path, stats="15s"):
    # -Pn: the hosts were just found up by the TCP pass, no need to discover them again.
    return [nmap, "-sU", "-sV", "--version-intensity", "0", "-Pn", "-p", udp_ports,
            *COMMON_OPTIONS, "--stats-every", stats, "-oX", xml_path, *hosts]


def _ipv4(host):
    return next((a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"), "")


def up_hosts(xml_bytes):
    """IPv4 addresses of the hosts nmap found up, in scan order."""
    root = fromstring(xml_bytes)
    return [_ipv4(h) for h in root.findall("host")
            if h.find("status") is not None and h.find("status").get("state") == "up" and _ipv4(h)]


def merge_scans(tcp_xml, udp_xml):
    """One nmap XML from the two passes: each UDP host's ports are added to the same
    host (by IP) in the TCP result, so every device appears once."""
    root = fromstring(tcp_xml)
    udp_root = fromstring(udp_xml)

    # Keep the UDP <scaninfo> next to the TCP one, so the file shows both were scanned.
    children = list(root)
    infos = [i for i, c in enumerate(children) if c.tag == "scaninfo"]
    insert_at = (infos[-1] + 1) if infos else 0
    for offset, info in enumerate(udp_root.findall("scaninfo")):
        root.insert(insert_at + offset, info)

    hosts = {_ipv4(h): h for h in root.findall("host")}
    for udp_host in udp_root.findall("host"):
        udp_ports = udp_host.find("ports")
        if udp_ports is None:
            continue
        host = hosts.get(_ipv4(udp_host))
        if host is None:  # not expected (UDP only scans hosts found by TCP), but keep it
            runstats = [i for i, c in enumerate(list(root)) if c.tag == "runstats"]
            root.insert(runstats[0] if runstats else len(root), udp_host)
            continue
        ports = host.find("ports")
        if ports is None:
            ports = ET.SubElement(host, "ports")
        for child in list(udp_ports):
            ports.append(child)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


class NeedsSetup(ScanError):
    """nmap may not send raw packets and sudo is not allowed here (the web page)."""


class ScanCancelled(ScanError):
    pass


def with_rights(cmd, allow_sudo=True):
    """How nmap gets the right to send raw packets (UDP scan, finding devices):
      - already root / Windows (the Administrator check is in run_scan): as is
      - nmap has the raw-packet capability (setcap, see nmaprights.py): --privileged, no password
      - otherwise sudo, which asks for a password: terminal only, never the web page."""
    if IS_WINDOWS or os.geteuid() == 0:
        return list(cmd)
    if nmap_has_raw_rights(cmd[0]):
        return [cmd[0], "--privileged", *cmd[1:]]
    if allow_sudo:
        return ["sudo", *cmd]
    raise NeedsSetup("nmap needs a one-time permission to scan from the page. Run this "
                     f"in a terminal, then try again:  {SETUP_COMMAND}")


class ScanControl:
    """Lets another thread (the web page's Cancel button) stop a running scan."""

    def __init__(self):
        self.cancelled = False
        self.process = None

    def attach(self, process):
        self.process = process
        if self.cancelled:
            process.terminate()

    def cancel(self):
        self.cancelled = True
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()


# nmap's progress lines, e.g. "Connect Scan Timing: About 40.00% done; ETC: 21:50 (0:00:09 remaining)".
# Each step of each pass gets a slice of one 0-100 progress bar (TCP pass 0-70, UDP pass 70-100).
_TIMING = re.compile(r"^(?P<step>[A-Za-z][\w ]*?)\.? Timing: About (?P<percent>[\d.]+)% done")
PROGRESS_SLICES = {
    "tcp": [(("Ping", "ARP", "DNS"), 0, 5), (("Connect Scan", "SYN"), 5, 40),
            (("Service scan",), 40, 62), (("NSE",), 62, 70)],
    "udp": [(("UDP Scan",), 70, 85), (("Service scan",), 85, 98), (("NSE",), 98, 99)],
}
PASS_DONE = {"tcp": 70, "udp": 100}


def progress_from_line(pass_name, line):
    """Overall percent (0-100) for one nmap output line, or None if it is not a progress line."""
    match = _TIMING.match(line.strip())
    if not match:
        return None
    step, percent = match["step"], min(float(match["percent"]), 100.0)
    for words, low, high in PROGRESS_SLICES[pass_name]:
        if any(word in step for word in words):
            return round(low + (high - low) * percent / 100)
    return None


def _run_nmap(cmd, label, allow_sudo=True, on_line=None, control=None):
    """Run one nmap pass. Without on_line nmap prints its progress in the terminal;
    with on_line every output line goes to on_line (the web page's progress bar)."""
    cmd = with_rights(cmd, allow_sudo)
    print(f"{label}...", flush=True)
    start = time.monotonic()
    if on_line is None:
        rc = subprocess.run(cmd).returncode
    else:
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, bufsize=1)
        if control is not None:
            control.attach(process)
        for line in process.stdout:
            on_line(line)
        rc = process.wait()
    if control is not None and control.cancelled:
        raise ScanCancelled("the scan was stopped.")
    if rc != 0:
        raise ScanError(f"nmap failed during the {label.lower()} (exit code {rc}).")
    seconds = round(time.monotonic() - start)
    print(f"{label} done in {seconds // 60} min {seconds % 60} s.", flush=True)


def run_scan(target, out_path, confirm, ports=PORTS, on_progress=None, control=None,
             allow_sudo=True):
    """Scan `target` (after the guardrail) and write the XML to out_path.

    target=None -> the whole connected subnet. Without confirm=True nmap is not started.
    on_progress(stage, percent): called with "tcp"/"udp" and an overall 0-100 percent.
    control: a ScanControl, to cancel from another thread.
    allow_sudo=False: never ask for a password (the web page); raises NeedsSetup instead.
    Raises ScanError on any problem.
    """
    info, net = resolve_target(target)
    print(describe(info), flush=True)
    print(f"Target: {net} ({net.num_addresses} addresses)", flush=True)
    if not confirm:
        raise ScanError("add --confirm to start the scan (only on your own network).")

    nmap = find_nmap()
    if not nmap:
        raise ScanError("nmap is not installed (https://nmap.org/download).")
    if IS_WINDOWS and not _is_windows_admin():
        raise ScanError("open the terminal as Administrator (nmap -sU needs admin).")

    tcp_ports, udp_ports = split_port_spec(ports)
    stats = "2s" if on_progress else "15s"   # the page's progress bar wants frequent updates

    def follow(pass_name):
        if on_progress is None:
            return None

        def on_line(line):
            percent = progress_from_line(pass_name, line)
            if percent is not None:
                on_progress(pass_name, percent)
        return on_line

    def done(pass_name):
        if on_progress is not None:
            on_progress(pass_name, PASS_DONE[pass_name])

    started = time.monotonic()
    # nmap (through sudo) writes into our own temporary folder; we then write the final
    # file ourselves, so it belongs to the current user and not to root.
    with tempfile.TemporaryDirectory() as tmp:
        tcp_path = os.path.join(tmp, "tcp.xml")
        _run_nmap(tcp_command(nmap, tcp_ports, str(net), tcp_path, stats), "TCP scan",
                  allow_sudo, follow("tcp"), control)
        done("tcp")
        with open(tcp_path, "rb") as f:
            result = f.read()

        hosts = up_hosts(result)
        if udp_ports and hosts:
            udp_path = os.path.join(tmp, "udp.xml")
            _run_nmap(udp_command(nmap, udp_ports, hosts, udp_path, stats),
                      f"UDP scan of {len(hosts)} device(s)", allow_sudo, follow("udp"), control)
            with open(udp_path, "rb") as f:
                result = merge_scans(result, f.read())
        done("udp")

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(result)
    seconds = round(time.monotonic() - started)
    print(f"Saved: {out_path} (total {seconds // 60} min {seconds % 60} s)")
    return out_path
