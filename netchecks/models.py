from dataclasses import dataclass, field

@dataclass(frozen=True)
class Port:
    protocol: str            # "tcp" | "udp"
    number: int
    state: str               # "open", "filtered", "open|filtered", ...
    service: str = ""        # nmap service name, e.g. "http", "telnet"
    product: str = ""        # e.g. "vsftpd"
    version: str = ""        # e.g. "2.3.4"
    tunnel: str = ""         # "ssl" when nmap saw TLS
    http_title: str = ""     # from the http-title script, untrusted text

@dataclass
class Host:
    ip: str
    mac_masked: str = ""     # "AA:BB:CC:XX:XX:XX"
    mac_hash: str = ""       # salted hash, for history identity only
    vendor: str = ""
    hostname: str = ""
    ports: list[Port] = field(default_factory=list)

@dataclass(frozen=True)
class Finding:
    file: str
    ip: str
    port: int | None         # None for UNKNOWN_DEVICE
    code: str                # catalog code, e.g. "TELNET_OPEN"
    severity: str            # "high" | "medium" | "low" | "info"
    points: int
    evidence: str            # e.g. "tcp/2323 telnet BusyBox telnetd"