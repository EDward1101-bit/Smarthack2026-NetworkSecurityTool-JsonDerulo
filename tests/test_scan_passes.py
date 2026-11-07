"""Live scan in two passes (TCP, then UDP on the devices found) and the merge of both results."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from netchecks import scanner  # noqa: E402
from netchecks.parser import parse_scan_file  # noqa: E402
from netchecks.ports import expand  # noqa: E402


def host(ip, ports, state="up", mac=""):
    addr = f'<address addr="{ip}" addrtype="ipv4"/>'
    if mac:
        addr += f'<address addr="{mac}" addrtype="mac" vendor="TP-Link"/>'
    body = "".join(
        f'<port protocol="{proto}" portid="{num}"><state state="{st}"/><service name="{svc}"/></port>'
        for proto, num, st, svc in ports)
    return f'<host><status state="{state}"/>{addr}<ports>{body}</ports></host>'


def scan(kind, *hosts):
    return (f'<nmaprun args="nmap -oX - 192.168.1.0/24" start="1"><scaninfo type="{kind}" protocol="x"/>'
            + "".join(hosts) + '<runstats><finished elapsed="1"/></runstats></nmaprun>').encode()


TCP = scan("connect",
           host("192.168.1.1", [("tcp", 23, "open", "telnet")], mac="50:C7:BF:00:00:01"),
           host("192.168.1.9", [("tcp", 22, "open", "ssh")], mac="50:C7:BF:00:00:09"),
           host("192.168.1.50", [], state="down"))
UDP = scan("udp",
           host("192.168.1.1", [("udp", 1900, "open", "upnp"), ("udp", 161, "open", "snmp"),
                                ("udp", 53, "open|filtered", "domain")]))


class CommandTest(unittest.TestCase):
    def test_port_split(self):
        tcp, udp = scanner.split_port_spec(scanner.PORTS)
        self.assertEqual(udp, "53,123,161,1900,5353")
        self.assertGreaterEqual(len(expand(tcp)), 1000)          # FR-04: top 1000 TCP
        self.assertNotIn("U:", tcp)

    def test_tcp_pass(self):
        cmd = scanner.tcp_command("nmap", "21,22", "192.168.1.0/24", "/tmp/t.xml")
        for flag in ("-sT", "-sV", "http-title", "-T4"):
            self.assertIn(flag, cmd)
        self.assertNotIn("-sU", cmd)
        self.assertEqual(cmd[cmd.index("--max-rate") + 1], "100")  # brief: <= 100 packets/s
        self.assertEqual(cmd[-1], "192.168.1.0/24")

    def test_udp_pass_only_on_found_hosts(self):
        cmd = scanner.udp_command("nmap", "53,161", ["192.168.1.1", "192.168.1.9"], "/tmp/u.xml")
        for flag in ("-sU", "-sV", "-Pn"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[cmd.index("--version-intensity") + 1], "0")
        self.assertEqual(cmd[cmd.index("--max-rate") + 1], "100")
        self.assertEqual(cmd[-2:], ["192.168.1.1", "192.168.1.9"])
        self.assertNotIn("--script", cmd)


class MergeTest(unittest.TestCase):
    def test_up_hosts(self):
        self.assertEqual(scanner.up_hosts(TCP), ["192.168.1.1", "192.168.1.9"])

    def test_merged_file_gives_tcp_and_udp_findings_once_per_device(self):
        merged = scanner.merge_scans(TCP, UDP)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "merged.xml")
            with open(path, "wb") as f:
                f.write(merged)
            result = parse_scan_file(path)

        self.assertNotIn("error", result)
        self.assertEqual([h.ip for h in result["hosts"]], ["192.168.1.1", "192.168.1.9", "192.168.1.50"])
        codes = sorted((f.ip, f.port, f.code) for f in result["findings"])
        self.assertEqual(codes, [
            ("192.168.1.1", 23, "TELNET_OPEN"),
            ("192.168.1.1", 161, "SNMP_EXPOSED"),
            ("192.168.1.1", 1900, "UPNP_EXPOSED"),
            ("192.168.1.9", 22, "SSH_OPEN"),
        ])
        self.assertEqual(result["score"], 100 - 20 - 10 - 10)
        self.assertEqual(merged.count(b"<scaninfo"), 2)
        self.assertEqual(result["meta"]["target"], "192.168.1.0/24")  # history groups by this


if __name__ == "__main__":
    unittest.main()
