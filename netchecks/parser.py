import os
import re
from defusedxml.ElementTree import parse
from netchecks.models import Port, Host, Finding

# NFR-03: refuse huge files before parsing them. A /24 scan of the top 1000 ports
# is well under 1 MB; 20 MB leaves plenty of room and stops memory abuse.
MAX_SCAN_BYTES = 20 * 1024 * 1024

def version_tuple(version):
    """Leading numeric part of a version string as a tuple of ints.

    "7.4p1 Debian" -> (7, 4), "6.6.1p1" -> (6, 6, 1), "2.2.X" -> (2, 2), "" -> None.
    Compared as tuples so 7.10 > 7.4 (float() would say 7.1 < 7.4).
    """
    m = re.match(r"\s*(\d+(?:\.\d+)*)", version or "")
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def check_outdated(product, version):
    """Checks version against the official outdated list.

    vsftpd 2.3.4; OpenSSH < 7.4; Apache httpd 2.2.x or older;
    Microsoft IIS 7.5 or older; Samba 3.x or older.
    """
    v = version_tuple(version)
    if not product or v is None:
        return False
    p = product.lower()

    if "vsftpd" in p:
        return v == (2, 3, 4)
    if "openssh" in p:
        return v < (7, 4)
    if "apache httpd" in p:          # not Tomcat, ActiveMQ, ... (product "Apache httpd")
        return v[:2] <= (2, 2)
    if "iis" in p:
        return v[:2] <= (7, 5)
    if "samba" in p:
        return v[0] <= 3
    return False


def mask_mac(mac):
    """"50:c7:bf:88:24:57" -> "50:C7:BF:XX:XX:XX" (keeps only the vendor prefix)."""
    parts = (mac or "").upper().split(":")
    if len(parts) != 6:
        return ""
    return ":".join(parts[:3] + ["XX"] * 3)


def scan_meta(root):
    """Target and start time of the scan, from the <nmaprun> attributes."""
    args = (root.get("args") or "").split()
    try:
        start = int(root.get("start", ""))
    except ValueError:
        start = None
    return {"target": args[-1] if args else "", "start": start}


def _http_title(script):
    """The page title from nmap's http-title script.

    nmap puts the real title in <elem key="title">. When the server only
    redirects, there is no title elem, and the output is a message such as
    "Did not follow redirect to https://x/login": that is not a page title.
    Hand-made files with only the output attribute still work: there the title is
    the first line, because nmap adds "Requested resource was <url>" on the next
    line, and a URL like /admin/ is not the page title.
    """
    elems = script.findall("elem")
    for elem in elems:
        if elem.get("key") == "title":
            return elem.text or ""
    if any(elem.get("key") == "redirect_url" for elem in elems):
        return ""
    lines = (script.get("output") or "").strip().splitlines()
    first = lines[0].strip() if lines else ""
    if first.lower().startswith("did not follow redirect"):
        return ""
    return first


def _merge_same_ip(hosts, identified):
    """The same IP listed twice in one file is one device: join its details and ports.

    Without this, a copy without the vendor would still get UNKNOWN_DEVICE although
    the other copy names the maker. Hosts without an IP are kept as they are.
    """
    merged, flags, by_ip = [], [], {}
    for host, known in zip(hosts, identified):
        if not host.ip or host.ip not in by_ip:
            if host.ip:
                by_ip[host.ip] = len(merged)
            merged.append(host)
            flags.append(known)
            continue
        i = by_ip[host.ip]
        first = merged[i]
        flags[i] = flags[i] or known
        for name in ("mac_masked", "mac_hash", "vendor", "hostname"):
            if not getattr(first, name):
                setattr(first, name, getattr(host, name))
        have = {(p.protocol, p.number) for p in first.ports}
        first.ports.extend(p for p in host.ports if (p.protocol, p.number) not in have)
    return merged, flags


def parse_scan_file(file_path, mac_hasher=None):
    """Never raises: anything wrong with the file gives {"error": "ERROR"},
    so one bad file cannot stop the export of the others.

    mac_hasher: optional function raw MAC -> salted hash (history identity).
    The raw MAC never leaves this function; hosts only carry the masked MAC
    and the hash.
    """
    try:
        if os.path.getsize(file_path) > MAX_SCAN_BYTES:
            return {"error": "ERROR", "reason": "too_big"}
        return _parse_scan_file(file_path, mac_hasher)
    except Exception:
        return {"error": "ERROR"}


def _parse_scan_file(file_path, mac_hasher=None):
    filename = os.path.basename(file_path)

    root = parse(file_path).getroot()
    if root is None or root.tag != "nmaprun":
        return {"error": "ERROR"}     # valid XML but not an nmap scan

    hosts = []
    identified = []                   # per host: has a MAC vendor or a hostname element

    # PHASE 1: Data Extraction into Models
    for host_node in root.findall("host"):
        ip_addr = ""
        mac = ""
        vendor = ""

        ipv6_addr = ""
        for address in host_node.findall("address"):
            # strip(): a stray space in addr=" 192.168.1.2 " must not reach the CSV.
            addrtype = (address.get("addrtype") or "").strip().lower()
            addr = (address.get("addr") or "").strip()
            if addrtype == "ipv4":
                ip_addr = addr
            elif addrtype == "ipv6" and not ipv6_addr:
                ipv6_addr = addr
            elif addrtype == "mac":
                mac = addr
                vendor = (address.get("vendor") or "").strip()
        ip_addr = ip_addr or ipv6_addr   # an IPv6-only host still gets an address in the CSV

        # A <hostname name=""/> element is not a hostname: only a real name counts.
        hostname = ""
        hostnames = host_node.find("hostnames")
        if hostnames is not None:
            hostname = next((h.get("name").strip() for h in hostnames.findall("hostname")
                             if (h.get("name") or "").strip()), "")

        identified.append(bool(vendor) or bool(hostname))
        host_obj = Host(
            ip=ip_addr if ip_addr else "",
            mac_masked=mask_mac(mac),
            mac_hash=mac_hasher(mac) if (mac_hasher and mac) else "",
            vendor=vendor,
            hostname=hostname,
        )
        
        ports_node = host_node.find("ports")
        seen_ports = set()
        if ports_node is not None:
            for port_node in ports_node.findall("port"):
                state = port_node.find("state")
                if state is None or state.get("state") != "open":
                    continue

                port_id = int(port_node.get("portid", 0))
                protocol = port_node.get("protocol", "").lower()
                if (protocol, port_id) in seen_ports:
                    continue          # the same port listed twice is still one door
                seen_ports.add((protocol, port_id))

                # An open port without a <service> element is still an open port
                # (it counts for UNKNOWN_DEVICE); it just matches no service rule.
                service_node = port_node.find("service")
                if service_node is None:
                    service_node = {}
                service_name = service_node.get("name", "").strip().lower()
                product = service_node.get("product", "")
                version = service_node.get("version", "")
                tunnel = service_node.get("tunnel", "").strip().lower()

                http_title = ""
                for script in port_node.findall("script"):
                    if script.get("id") == "http-title":
                        http_title = _http_title(script)
                        break

                port_obj = Port(
                    protocol=protocol, number=port_id, state="open",
                    service=service_name, product=product, version=version,
                    tunnel=tunnel, http_title=http_title
                )
                host_obj.ports.append(port_obj)
        hosts.append(host_obj)

    hosts, identified = _merge_same_ip(hosts, identified)

    # PHASE 2: Evaluate Rules and Generate Finding Models
    findings = []
    for host, is_identified in zip(hosts, identified):
        smb_ports = []
        
        for port in host.ports:
            # Generate the explicit evidence string required by FR-06
            evidence = f"{port.protocol}/{port.number} {port.service} {port.product} {port.version}".strip()
            
            finding = None
            if port.service == "telnet":
                finding = ("TELNET_OPEN", "high", 20)
            elif port.service == "ms-wbt-server":
                finding = ("RDP_EXPOSED", "high", 20)
            elif port.service == "vnc":
                finding = ("VNC_EXPOSED", "high", 20)
            elif port.service in ["mysql", "postgresql", "redis", "mongodb"]:
                finding = ("DB_EXPOSED", "high", 20)
            elif port.service == "rtsp":
                finding = ("CAMERA_STREAM_EXPOSED", "high", 20)
            elif port.service == "ftp":
                finding = ("FTP_CLEARTEXT", "medium", 10)
            elif port.service == "mqtt":
                finding = ("MQTT_EXPOSED", "medium", 10)
            elif port.service == "upnp" and port.protocol == "udp":
                finding = ("UPNP_EXPOSED", "medium", 10)
            elif port.service == "snmp" and port.protocol == "udp":
                finding = ("SNMP_EXPOSED", "medium", 10)
            elif port.service == "jetdirect":
                finding = ("PRINTER_RAW_EXPOSED", "low", 5)
            elif port.service == "ssh":
                finding = ("SSH_OPEN", "info", 0)
            elif port.service in ["microsoft-ds", "netbios-ssn"]:
                smb_ports.append(port.number)

            if finding:
                findings.append(Finding(
                    file=filename, ip=host.ip, port=port.number,
                    code=finding[0], severity=finding[1], points=finding[2], evidence=evidence
                ))

            # Complex Rule: HTTP Admin Cleartext
            if port.service == "http" and port.tunnel != "ssl":
                if any(k in port.http_title.lower() for k in ["login", "admin", "config", "setup", "router", "settings"]):
                    findings.append(Finding(
                        file=filename, ip=host.ip, port=port.number,
                        code="HTTP_ADMIN_CLEARTEXT", severity="medium", points=10, 
                        evidence=f"http-title: {port.http_title}"
                    ))

            # Complex Rule: Outdated Service
            if check_outdated(port.product, port.version):
                findings.append(Finding(
                    file=filename, ip=host.ip, port=port.number,
                    code="OUTDATED_SERVICE", severity="high", points=20,
                    evidence=f"{port.product} {port.version}"
                ))

        # Complex Rule: SMB Deduplication
        # One finding per device: port 445 if open, else 139, else (SMB moved to
        # another port) the lowest port where nmap saw it.
        if smb_ports:
            if 445 in smb_ports:
                smb_port = 445
            elif 139 in smb_ports:
                smb_port = 139
            else:
                smb_port = min(smb_ports)
            findings.append(Finding(
                file=filename, ip=host.ip, port=smb_port,
                code="SMB_EXPOSED", severity="medium", points=10,
                evidence=f"tcp/{smb_port} smb"
            ))

        # Complex Rule: Unknown Device
        if not is_identified and len(host.ports) > 0:
            findings.append(Finding(
                file=filename, ip=host.ip, port=None,
                code="UNKNOWN_DEVICE", severity="low", points=5,
                evidence="No MAC vendor, no hostname"
            ))

    # The same host listed twice in a file must not count its problems twice.
    unique, seen = [], set()
    for f in findings:
        if (f.ip, f.port, f.code) not in seen:
            seen.add((f.ip, f.port, f.code))
            unique.append(f)
    findings = unique

    total_points = sum(f.points for f in findings)
    network_score = max(0, 100 - total_points)

    return {
        "findings": findings,
        "score": network_score,
        "hosts": hosts,
        "meta": scan_meta(root),
    }
