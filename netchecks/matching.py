"""Decide which known device each scanned host is (pure functions, no DB).

No single identifier is reliable on a home network: phones randomise their MAC,
DHCP can hand out a different IP, and not every device has a hostname. So each
(host, known device) pair gets a weighted score from all the signals we have in
an nmap scan, and pairs are taken best-first, one-to-one.

    same MAC (salted hash)          +100   definitive on its own
    same hostname                    +60
    same IP as the device's last IP  +40
    same vendor                      +15
    vendor unknown on both sides     +10   so an anonymous device on the same IP still matches
    different vendor (both known)    -50   a different maker is almost surely a different device
    same open services               up to +20 (share of services in common)

A pair needs at least MATCH_THRESHOLD points, otherwise the host is a new device.
Examples: hostname + IP + vendor = 115; IP + vendor = 55; IP only, no vendor
anywhere = 50; vendor + same services = at most 35 (not enough on its own).

Deterministic: same inputs -> same pairs (ties broken by IP, then device id).
"""
import ipaddress
from dataclasses import dataclass, field

W_MAC = 100
W_HOSTNAME = 60
W_IP = 40
W_VENDOR = 15
W_VENDOR_BOTH_UNKNOWN = 10
W_VENDOR_DIFFERENT = -50
W_SERVICES = 20
MATCH_THRESHOLD = 50


@dataclass
class KnownDevice:
    """What the history knows about a device, as seen by the matcher."""
    device_id: int
    mac_hashes: set = field(default_factory=set)
    hostnames: set = field(default_factory=set)   # lower-case
    last_ip: str = ""
    vendor: str = ""
    services: set = field(default_factory=set)    # {(protocol, port, service)} from its last scan


@dataclass(frozen=True)
class Match:
    host_index: int          # index into the hosts list given to match_hosts
    device_id: int | None    # None -> new device
    score: int | None
    reason: str              # human-readable, e.g. "hostname + IP + vendor"


def host_services(host):
    return {(p.protocol, p.number, p.service) for p in host.ports}


def score_pair(host, device):
    """(points, [signal names]) for one scanned host vs one known device."""
    points, why = 0, []

    if host.mac_hash and host.mac_hash in device.mac_hashes:
        points += W_MAC
        why.append("MAC")
    if host.hostname and host.hostname.lower() in device.hostnames:
        points += W_HOSTNAME
        why.append("hostname")
    if host.ip and host.ip == device.last_ip:
        points += W_IP
        why.append("IP")

    hv, dv = host.vendor.strip().lower(), device.vendor.strip().lower()
    if hv and dv:
        if hv == dv:
            points += W_VENDOR
            why.append("vendor")
        else:
            points += W_VENDOR_DIFFERENT
            why.append("different vendor")
    elif not hv and not dv:
        points += W_VENDOR_BOTH_UNKNOWN

    a, b = host_services(host), device.services
    if a and b:
        overlap = round(W_SERVICES * len(a & b) / len(a | b))
        if overlap:
            points += overlap
            why.append("services")

    return points, why


def _ip_key(ip):
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


def match_hosts(hosts, devices, threshold=MATCH_THRESHOLD):
    """One Match per host, in the order of `hosts`.

    Every (host, device) pair that reaches the threshold is a candidate; the
    best-scoring candidates are taken first, and each host and each device is
    used at most once.
    """
    candidates = []
    for i, host in enumerate(hosts):
        for dev in devices:
            points, why = score_pair(host, dev)
            if points >= threshold:
                candidates.append((-points, _ip_key(host.ip), dev.device_id, i, points, why))
    candidates.sort(key=lambda c: c[:4])

    result = {}
    used_devices = set()
    for _, _, device_id, i, points, why in candidates:
        if i in result or device_id in used_devices:
            continue
        result[i] = Match(i, device_id, points, " + ".join(why))
        used_devices.add(device_id)

    return [result.get(i) or Match(i, None, None, "new device") for i in range(len(hosts))]
