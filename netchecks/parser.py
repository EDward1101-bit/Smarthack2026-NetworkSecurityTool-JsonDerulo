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

        for address in host_node.findall("address"):
            if address.get("addrtype") == "ipv4":
                ip_addr = address.get("addr")
            elif address.get("addrtype") == "mac":
                mac = address.get("addr", "")
                vendor = address.get("vendor", "")

        hostname = ""
        has_hostname = False
        hostnames = host_node.find("hostnames")
        if hostnames is not None and len(hostnames.findall("hostname")) > 0:
            has_hostname = True
            hostname = next((h.get("name") for h in hostnames.findall("hostname")
                             if h.get("name")), "")

        identified.append(bool(vendor) or has_hostname)
        host_obj = Host(
            ip=ip_addr if ip_addr else "",
            mac_masked=mask_mac(mac),
            mac_hash=mac_hasher(mac) if (mac_hasher and mac) else "",
            vendor=vendor,
            hostname=hostname,
        )
        
        ports_node = host_node.find("ports")
        if ports_node is not None:
            for port_node in ports_node.findall("port"):
                state = port_node.find("state")
                if state is None or state.get("state") != "open":
                    continue
                    
                port_id = int(port_node.get("portid", 0))
                protocol = port_node.get("protocol", "")
                
                service_node = port_node.find("service")
                if service_node is None:
                    continue
                    
                service_name = service_node.get("name", "").lower()
                product = service_node.get("product", "")
                version = service_node.get("version", "")
                tunnel = service_node.get("tunnel", "")
                
                http_title = ""
                for script in port_node.findall("script"):
                    if script.get("id") == "http-title":
                        http_title = script.get("output", "")
                        break
                        
                port_obj = Port(
                    protocol=protocol, number=port_id, state="open",
                    service=service_name, product=product, version=version,
                    tunnel=tunnel, http_title=http_title
                )
                host_obj.ports.append(port_obj)
        hosts.append(host_obj)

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
        if smb_ports:
            smb_port = 445 if 445 in smb_ports else 139
            if smb_port in smb_ports:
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

    total_points = sum(f.points for f in findings)
    network_score = max(0, 100 - total_points)

    return {
        "findings": findings,
        "score": network_score,
        "hosts": hosts,
        "meta": scan_meta(root),
    }
