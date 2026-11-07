"""Scan history API (FR-10, FR-13). Every function returns plain dicts/lists
that can go straight to json.dumps for the UI.

    with HistoryStore() as store:
        r = import_scan(store, "tests/fixtures/lab/lab_after.xml")
        r["diff"]                 # vs the previous scan of the same network, or None
        diff(store, 1, 2)
        trend(store, "192.168.1.0/24")

Devices are matched to the device registry at import (see matching.py), so a
diff is plain set arithmetic on device ids:
  - devices: new, removed, moved (same device, other IP)
  - ports:   opened / closed on devices present in both scans (+ ports of new devices)
  - findings: new, resolved, still_open, and "unverified" = the device was not
    seen in the later scan, so we cannot claim its findings were fixed.
"""
import hashlib
import ipaddress
import os
from datetime import datetime, timezone

from netchecks.db import HistoryStore, delete_all as _delete_all  # noqa: F401 (re-export)
from netchecks.devicetype import guess_device_type
from netchecks.matching import KnownDevice, match_hosts
from netchecks.parser import parse_scan_file


class HistoryError(Exception):
    pass


# ---------------------------------------------------------------- helpers

def _iso(ts=None):
    dt = datetime.fromtimestamp(ts, timezone.utc) if ts is not None else datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _ip_key(ip):
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip or "")


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def device_name(hostname, vendor):
    return hostname or (f"{vendor} device" if vendor else "unknown device")


def resolve_network(target, hosts, override=None):
    """Which network a scan belongs to: the user's label, else the nmap target
    (e.g. "192.168.1.0/24"), else the /24 around the first host."""
    if override and override.strip():
        return override.strip()
    try:
        return str(ipaddress.ip_network(target, strict=False))
    except ValueError:
        pass
    for h in hosts:
        try:
            return str(ipaddress.ip_network(f"{h.ip}/24", strict=False))
        except ValueError:
            continue
    return "unknown"


def _network_id(conn, name, create=False):
    row = conn.execute("SELECT id FROM networks WHERE name = ?", (name,)).fetchone()
    if row:
        return row["id"]
    if not create:
        return None
    return conn.execute("INSERT INTO networks(name) VALUES (?)", (name,)).lastrowid


def _known_devices(conn, network_id):
    devices = {r["id"]: KnownDevice(device_id=r["id"], vendor=r["vendor"])
               for r in conn.execute("SELECT id, vendor FROM devices WHERE network_id = ?",
                                     (network_id,))}
    if not devices:
        return []

    last_ip_seen = {}
    for r in conn.execute(
            "SELECT di.device_id, di.kind, di.value, di.last_seen FROM device_identifiers di "
            "JOIN devices d ON d.id = di.device_id WHERE d.network_id = ?", (network_id,)):
        dev = devices[r["device_id"]]
        if r["kind"] == "mac_hash":
            dev.mac_hashes.add(r["value"])
        elif r["kind"] == "hostname":
            dev.hostnames.add(r["value"])
        elif r["kind"] == "ip" and r["last_seen"] >= last_ip_seen.get(dev.device_id, ""):
            last_ip_seen[dev.device_id] = r["last_seen"]
            dev.last_ip = r["value"]

    # Open services of each device in the latest scan that saw it.
    latest_scan = {}
    for r in conn.execute(
            "SELECT sh.device_id, sh.scan_id FROM scan_hosts sh JOIN scans s ON s.id = sh.scan_id "
            "WHERE s.network_id = ? ORDER BY s.scanned_at, s.id", (network_id,)):
        latest_scan[r["device_id"]] = r["scan_id"]
    for device_id, scan_id in latest_scan.items():
        for r in conn.execute("SELECT protocol, number, service FROM scan_ports "
                              "WHERE scan_id = ? AND device_id = ?", (scan_id, device_id)):
            devices[device_id].services.add((r["protocol"], r["number"], r["service"]))

    return [devices[k] for k in sorted(devices)]


def _upsert_identifier(conn, device_id, kind, value, seen):
    if not value:
        return
    conn.execute(
        "INSERT INTO device_identifiers(device_id, kind, value, first_seen, last_seen) "
        "VALUES (?, ?, ?, ?, ?) ON CONFLICT(device_id, kind, value) DO UPDATE SET "
        "first_seen = min(first_seen, excluded.first_seen), "
        "last_seen = max(last_seen, excluded.last_seen)",
        (device_id, kind, value, seen, seen))


# ---------------------------------------------------------------- import

def import_scan(store, path, network=None):
    """Parse an nmap XML file and store it in the history.

    Returns {"scan_id", "network", "score", "duplicate", "devices", "diff"}.
    The same file (by content) imported again is not stored twice.
    Raises HistoryError if the file cannot be read.
    """
    conn = store.conn
    try:
        digest = _sha256(path)
    except OSError as e:
        raise HistoryError(f"cannot read {path}: {e.strerror or e}")

    row = conn.execute("SELECT id FROM scans WHERE file_sha256 = ?", (digest,)).fetchone()
    if row:
        out = _import_result(store, row["id"])
        out["duplicate"] = True
        return out

    result = parse_scan_file(path, mac_hasher=store.hash_mac)
    if "error" in result:
        raise HistoryError(f"{os.path.basename(path)} is not a readable nmap XML scan.")

    hosts = result["hosts"]
    net_name = resolve_network(result["meta"]["target"], hosts, network)
    seen = _iso(result["meta"]["start"])

    with conn:  # one transaction: all or nothing
        network_id = _network_id(conn, net_name, create=True)
        matches = match_hosts(hosts, _known_devices(conn, network_id))

        scan_id = conn.execute(
            "INSERT INTO scans(network_id, scanned_at, imported_at, source_file, file_sha256, score) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (network_id, seen, _iso(), os.path.basename(path), digest, result["score"])).lastrowid

        device_by_ip = {}
        for host, m in zip(hosts, matches):
            device_id = m.device_id
            if device_id is None:
                device_id = conn.execute(
                    "INSERT INTO devices(network_id, first_seen, last_seen, vendor) "
                    "VALUES (?, ?, ?, ?)", (network_id, seen, seen, host.vendor)).lastrowid
            else:
                conn.execute(
                    "UPDATE devices SET first_seen = min(first_seen, ?), "
                    "last_seen = max(last_seen, ?), "
                    "vendor = CASE WHEN ? <> '' THEN ? ELSE vendor END WHERE id = ?",
                    (seen, seen, host.vendor, host.vendor, device_id))
            _upsert_identifier(conn, device_id, "mac_hash", host.mac_hash, seen)
            _upsert_identifier(conn, device_id, "hostname", host.hostname.lower(), seen)
            _upsert_identifier(conn, device_id, "ip", host.ip, seen)

            conn.execute(
                "INSERT INTO scan_hosts(scan_id, device_id, ip, mac_masked, vendor, hostname, "
                "match_score, match_reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, device_id, host.ip, host.mac_masked, host.vendor, host.hostname,
                 m.score, m.reason))
            for p in host.ports:
                conn.execute(
                    "INSERT OR IGNORE INTO scan_ports(scan_id, device_id, protocol, number, "
                    "service, product, version) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (scan_id, device_id, p.protocol, p.number, p.service, p.product, p.version))
            device_by_ip.setdefault(host.ip, device_id)

        for f in result["findings"]:
            conn.execute(
                "INSERT INTO scan_findings(scan_id, device_id, ip, port, code, severity, points, "
                "evidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, device_by_ip[f.ip], f.ip, f.port, f.code, f.severity, f.points,
                 f.evidence))

    out = _import_result(store, scan_id)
    out["duplicate"] = False
    return out


def _import_result(store, scan_id):
    scan = get_scan(store, scan_id)
    return {
        "scan_id": scan_id,
        "network": scan["network"],
        "score": scan["score"],
        "devices": [{"device_id": h["device_id"], "name": h["name"], "ip": h["ip"],
                     "match": h["match_reason"], "match_score": h["match_score"]}
                    for h in scan["hosts"]],
        "diff": diff_with_previous(store, scan_id),
    }


# ---------------------------------------------------------------- read

def list_networks(store):
    return [dict(r) for r in store.conn.execute(
        "SELECT n.name AS network, count(s.id) AS scans, max(s.scanned_at) AS last_scan "
        "FROM networks n LEFT JOIN scans s ON s.network_id = n.id GROUP BY n.id ORDER BY n.name")]


def list_scans(store, network=None):
    sql = ("SELECT s.id AS scan_id, n.name AS network, s.scanned_at, s.imported_at, "
           "s.source_file, s.score, "
           "(SELECT count(*) FROM scan_hosts h WHERE h.scan_id = s.id) AS devices, "
           "(SELECT count(*) FROM scan_findings f WHERE f.scan_id = s.id) AS findings "
           "FROM scans s JOIN networks n ON n.id = s.network_id ")
    args = ()
    if network:
        sql += "WHERE n.name = ? "
        args = (network,)
    sql += "ORDER BY n.name, s.scanned_at, s.id"
    return [dict(r) for r in store.conn.execute(sql, args)]


def _scan_row(conn, scan_id):
    row = conn.execute(
        "SELECT s.*, n.name AS network FROM scans s JOIN networks n ON n.id = s.network_id "
        "WHERE s.id = ?", (scan_id,)).fetchone()
    if row is None:
        raise HistoryError(f"there is no scan #{scan_id} in the history.")
    return row


def get_scan(store, scan_id):
    """One scan with its devices, their open ports and findings."""
    conn = store.conn
    s = _scan_row(conn, scan_id)
    hosts = {}
    for r in conn.execute("SELECT * FROM scan_hosts WHERE scan_id = ?", (scan_id,)):
        hosts[r["device_id"]] = {
            "device_id": r["device_id"], "name": device_name(r["hostname"], r["vendor"]),
            "ip": r["ip"], "mac_masked": r["mac_masked"], "vendor": r["vendor"],
            "hostname": r["hostname"], "match_score": r["match_score"],
            "match_reason": r["match_reason"], "ports": [], "findings": []}
    for r in conn.execute("SELECT * FROM scan_ports WHERE scan_id = ? ORDER BY protocol, number",
                          (scan_id,)):
        hosts[r["device_id"]]["ports"].append(
            {"protocol": r["protocol"], "port": r["number"], "service": r["service"],
             "product": r["product"], "version": r["version"]})
    for r in conn.execute("SELECT * FROM scan_findings WHERE scan_id = ? ORDER BY port, code",
                          (scan_id,)):
        hosts[r["device_id"]]["findings"].append(
            {"port": r["port"], "code": r["code"], "severity": r["severity"],
             "points": r["points"], "evidence": r["evidence"]})
    for h in hosts.values():   # FR-03: best guess of the kind of device
        h["device_type"] = guess_device_type(h["hostname"], h["vendor"], h["ports"],
                                             h["mac_masked"])
    return {
        "scan_id": s["id"], "network": s["network"], "scanned_at": s["scanned_at"],
        "imported_at": s["imported_at"], "source_file": s["source_file"], "score": s["score"],
        "hosts": sorted(hosts.values(), key=lambda h: _ip_key(h["ip"])),
    }


def previous_scan_id(store, scan_id):
    """The scan of the same network just before this one (by scan time), or None."""
    s = _scan_row(store.conn, scan_id)
    row = store.conn.execute(
        "SELECT id FROM scans WHERE network_id = ? AND (scanned_at < ? OR (scanned_at = ? AND id < ?)) "
        "ORDER BY scanned_at DESC, id DESC LIMIT 1",
        (s["network_id"], s["scanned_at"], s["scanned_at"], s["id"])).fetchone()
    return row["id"] if row else None


def latest_scan_id(store, network=None):
    sql = "SELECT s.id FROM scans s JOIN networks n ON n.id = s.network_id "
    args = ()
    if network:
        sql += "WHERE n.name = ? "
        args = (network,)
    row = store.conn.execute(sql + "ORDER BY s.scanned_at DESC, s.id DESC LIMIT 1", args).fetchone()
    return row["id"] if row else None


def trend(store, network):
    """Score over time for one network: [{scan_id, scanned_at, source_file, score, delta}]."""
    out, prev = [], None
    for s in list_scans(store, network):
        out.append({"scan_id": s["scan_id"], "scanned_at": s["scanned_at"],
                    "source_file": s["source_file"], "score": s["score"],
                    "delta": None if prev is None else s["score"] - prev})
        prev = s["score"]
    return out


# ---------------------------------------------------------------- diff

def _summary(scan):
    return {k: scan[k] for k in ("scan_id", "scanned_at", "source_file", "score")}


def diff(store, a, b):
    """What changed from scan `a` (before) to scan `b` (after)."""
    before, after = get_scan(store, a), get_scan(store, b)
    if before["network"] != after["network"]:
        raise HistoryError(f"scan #{a} ({before['network']}) and scan #{b} "
                           f"({after['network']}) are from different networks.")

    hb = {h["device_id"]: h for h in before["hosts"]}
    ha = {h["device_id"]: h for h in after["hosts"]}
    both = hb.keys() & ha.keys()

    def dev(h):
        return {"device_id": h["device_id"], "name": h["name"], "ip": h["ip"],
                "mac_masked": h["mac_masked"], "vendor": h["vendor"], "hostname": h["hostname"]}

    new_devices = [dict(dev(ha[d]), ports=ha[d]["ports"]) for d in ha.keys() - hb.keys()]
    removed_devices = [dict(dev(hb[d]), ports=hb[d]["ports"]) for d in hb.keys() - ha.keys()]
    moved = [{"device_id": d, "name": ha[d]["name"], "ip_before": hb[d]["ip"],
              "ip_after": ha[d]["ip"], "match_reason": ha[d]["match_reason"]}
             for d in both if hb[d]["ip"] != ha[d]["ip"]]

    def ports(hosts, ids):
        return {(d, p["protocol"], p["port"]): dict(p, device_id=d, name=hosts[d]["name"],
                                                   ip=hosts[d]["ip"])
                for d in ids for p in hosts[d]["ports"]}

    pb = ports(hb, both)
    pa = ports(ha, ha.keys())                    # ports of new devices count as opened
    opened = [pa[k] for k in pa.keys() - pb.keys()]
    closed = [pb[k] for k in pb.keys() - pa.keys()]

    def findings(hosts, ids):
        return {(d, f["port"], f["code"]): dict(f, device_id=d, name=hosts[d]["name"],
                                                ip=hosts[d]["ip"])
                for d in ids for f in hosts[d]["findings"]}

    fb = findings(hb, hb.keys())
    fa = findings(ha, ha.keys())
    gone = hb.keys() - ha.keys()
    new_f = [fa[k] for k in fa.keys() - fb.keys()]
    resolved = [fb[k] for k in fb.keys() - fa.keys() if k[0] not in gone]
    unverified = [fb[k] for k in fb.keys() - fa.keys() if k[0] in gone]
    still_open = [fa[k] for k in fa.keys() & fb.keys()]

    # Every list is sorted by a full key, so the same two scans always give the
    # same output (NFR-05): findings on one port are ordered by code, and the same
    # port number on tcp and udp by protocol. Set order alone changes between runs.
    def by_ip(items, *extra):
        return sorted(items, key=lambda x: (_ip_key(x["ip"]),) + tuple(
            -1 if x.get(k) is None else x.get(k) for k in extra))

    alerts = ([{"type": "new_device", "device_id": d["device_id"], "name": d["name"], "ip": d["ip"]}
               for d in by_ip(new_devices)] +
              [{"type": "port_opened", "device_id": p["device_id"], "name": p["name"],
                "ip": p["ip"], "protocol": p["protocol"], "port": p["port"],
                "service": p["service"]}
               for p in by_ip(opened, "port", "protocol") if p["device_id"] in both])

    result = {
        "network": after["network"],
        "before": _summary(before),
        "after": _summary(after),
        "score": {"before": before["score"], "after": after["score"],
                  "delta": after["score"] - before["score"]},
        "devices": {"new": by_ip(new_devices), "removed": by_ip(removed_devices),
                    "moved": sorted(moved, key=lambda m: _ip_key(m["ip_after"])),
                    "unchanged": len(both) - len(moved)},
        "ports": {"opened": by_ip(opened, "port", "protocol"),
                  "closed": by_ip(closed, "port", "protocol")},
        "findings": {"new": by_ip(new_f, "port", "code"),
                     "resolved": by_ip(resolved, "port", "code"),
                     "still_open": by_ip(still_open, "port", "code"),
                     "unverified": by_ip(unverified, "port", "code")},
        "alerts": alerts,
    }
    result["counts"] = {
        "new_devices": len(new_devices), "removed_devices": len(removed_devices),
        "moved_devices": len(moved), "opened_ports": len(opened), "closed_ports": len(closed),
        "new_findings": len(new_f), "resolved_findings": len(resolved),
        "still_open_findings": len(still_open), "unverified_findings": len(unverified),
    }
    return result


def diff_with_previous(store, scan_id):
    prev = previous_scan_id(store, scan_id)
    return None if prev is None else diff(store, prev, scan_id)


def delete_all(path=None):
    """NFR-02: delete the whole local history (DB + MAC salt)."""
    return _delete_all(path)
