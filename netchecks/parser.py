import os
import re
from defusedxml.ElementTree import parse
from models import Port, Host, Finding

def check_outdated(product, version):
    """Checks version against the official outdated list."""
    if not product or not version:
        return False
    p, v = product.lower(), version.lower()
    
    if "vsftpd" in p and "2.3.4" in v:
        return True
    if "openssh" in p:
        m = re.search(r'(\d+\.\d+)', v)
        if m and float(m.group(1)) < 7.4:
            return True
    if "apache httpd" in p or "apache" in p:
        if v.startswith("2.2") or v.startswith("2.1") or v.startswith("2.0") or v.startswith("1."):
            return True
    if "iis" in p or "microsoft iis" in p:
        m = re.search(r'(\d+\.\d+)', v)
        if m and float(m.group(1)) <= 7.5:
            return True
    if "samba" in p and v.startswith("3."):
        return True
    return False

def parse_scan_file(file_path):
    filename = os.path.basename(file_path)
    
    try:
        tree = parse(file_path)
        root = tree.getroot()
        if root is None:
            return {"error": "ERROR"}
    except Exception:
        return {"error": "ERROR"}
        
    hosts = []
    
    # PHASE 1: Data Extraction into Models
    for host_node in root.findall("host"):
        ip_addr = ""
        has_mac_vendor = False
        
        for address in host_node.findall("address"):
            if address.get("addrtype") == "ipv4":
                ip_addr = address.get("addr")
            elif address.get("addrtype") == "mac":
                if address.get("vendor"):
                    has_mac_vendor = True
                    
        has_hostname = False
        hostnames = host_node.find("hostnames")
        if hostnames is not None and len(hostnames.findall("hostname")) > 0:
            has_hostname = True
            
        host_obj = Host(
            ip=ip_addr if ip_addr else "",
            vendor="HasVendor" if has_mac_vendor else "", 
            hostname="HasHostname" if has_hostname else ""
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
    for host in hosts:
        smb_ports = []
        
        for port in host.ports:
            # Generate the explicit evidence string required by FR-06
            evidence = f"{port.protocol}/{port.number} {port.service} {port.product} {port.version}".strip()
            
            finding = None
            if port.service == "telnet":
                finding = ("TELNET_OPEN", "High", 20)
            elif port.service == "ms-wbt-server":
                finding = ("RDP_EXPOSED", "High", 20)
            elif port.service == "vnc":
                finding = ("VNC_EXPOSED", "High", 20)
            elif port.service in ["mysql", "postgresql", "redis", "mongodb"]:
                finding = ("DB_EXPOSED", "High", 20)
            elif port.service == "rtsp":
                finding = ("CAMERA_STREAM_EXPOSED", "High", 20)
            elif port.service == "ftp":
                finding = ("FTP_CLEARTEXT", "Medium", 10)
            elif port.service == "mqtt":
                finding = ("MQTT_EXPOSED", "Medium", 10)
            elif port.service == "upnp" and port.protocol == "udp":
                finding = ("UPNP_EXPOSED", "Medium", 10)
            elif port.service == "snmp" and port.protocol == "udp":
                finding = ("SNMP_EXPOSED", "Medium", 10)
            elif port.service == "jetdirect":
                finding = ("PRINTER_RAW_EXPOSED", "Low", 5)
            elif port.service == "ssh":
                finding = ("SSH_OPEN", "Info", 0)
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
                        code="HTTP_ADMIN_CLEARTEXT", severity="Medium", points=10, 
                        evidence=f"http-title: {port.http_title}"
                    ))

            # Complex Rule: Outdated Service
            if check_outdated(port.product, port.version):
                findings.append(Finding(
                    file=filename, ip=host.ip, port=port.number,
                    code="OUTDATED_SERVICE", severity="High", points=20,
                    evidence=f"{port.product} {port.version}"
                ))

        # Complex Rule: SMB Deduplication
        if smb_ports:
            smb_port = 445 if 445 in smb_ports else 139
            if smb_port in smb_ports:
                findings.append(Finding(
                    file=filename, ip=host.ip, port=smb_port,
                    code="SMB_EXPOSED", severity="Medium", points=10,
                    evidence=f"tcp/{smb_port} smb"
                ))

        # Complex Rule: Unknown Device
        if not host.vendor and not host.hostname and len(host.ports) > 0:
            findings.append(Finding(
                file=filename, ip=host.ip, port=None,
                code="UNKNOWN_DEVICE", severity="Low", points=5,
                evidence="No MAC vendor, no hostname"
            ))

    total_points = sum(f.points for f in findings)
    network_score = max(0, 100 - total_points)

    return {
        "findings": findings,
        "score": network_score
    }