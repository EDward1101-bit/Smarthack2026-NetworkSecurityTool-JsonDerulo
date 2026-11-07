import os
import csv
import argparse
import ipaddress
from typing import Dict, List, Any
from parser import parse_scan_file
from models import Finding

def is_ip_allowed(target_cidr, allowlist):
    try:
        target_net = ipaddress.IPv4Network(target_cidr, strict=False)
        if target_net.is_global:
            print("ERROR: Public IP ranges are strictly forbidden.")
            return False
            
        for allowed in allowlist:
            allowed_net = ipaddress.IPv4Network(allowed, strict=False)
            if target_net.subnet_of(allowed_net):
                return True
                
        print(f"ERROR: Target {target_cidr} is outside the explicit allowlist.")
        return False
    except ValueError:
        print("ERROR: Invalid IP range format.")
        return False

def export_folder(folder_path):
    findings_data = []
    scores_data = []
    
    for filename in os.listdir(folder_path):
        if not filename.endswith(".xml"):
            continue
            
        file_path = os.path.join(folder_path, filename)
        result = parse_scan_file(file_path)
        
        if "error" in result:
            scores_data.append([filename, "ERROR"])
            continue
            
        findings: List[Finding] = result.get("findings", []) # type: ignore
        scores_data.append([filename, result.get("score")])
        
        for f in findings:
            # Handles the UNKNOWN_DEVICE requirement w ere port is None
            port_str = str(f.port) if f.port is not None else ""
            findings_data.append([
                f.file, f.ip, port_str, f.code, f.severity
            ])
            
    with open("findings.csv", "w", newline="") as f_csv:
        writer = csv.writer(f_csv)
        writer.writerow(["file", "ip", "port", "finding_code", "severity"])
        writer.writerows(findings_data)
        
    with open("scores.csv", "w", newline="") as s_csv:
        writer = csv.writer(s_csv)
        writer.writerow(["file", "network_score"])
        writer.writerows(scores_data)
        
    print(f"Exported findings.csv and scores.csv for {len(scores_data)} files.")

def main():
    parser = argparse.ArgumentParser(description="Secure Networks Local Scanner")
    parser.add_argument("--export", help="Folder of XML scans to process and export to CSV")
    parser.add_argument("--scan", help="Subnet to scan live (e.g., 10.194.74.0/24)")
    parser.add_argument("--confirm", action="store_true", help="Mandatory flag for live scans")
    
    args = parser.parse_args()
    
    if args.export:
        export_folder(args.export)
        
    elif args.scan:
        if not args.confirm:
            print("ERROR: Live scans require the --confirm flag.")
            return
            
        allowlist = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] 
        
        if is_ip_allowed(args.scan, allowlist):
            print(f"Starting safe local scan on {args.scan}...")
        
if __name__ == "__main__":
    main()