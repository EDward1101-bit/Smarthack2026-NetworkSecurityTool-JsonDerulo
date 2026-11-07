"""FR-03: a best guess of what kind of device each host is.

Only evidence from the scan is used: the hostname, the maker (nmap's vendor
from the MAC prefix), the open services, and whether the MAC is a random one
(phones hide their real MAC). Every signal adds points to one type; the type
with most points wins. Pure and deterministic: same host -> same guess.

    guess_device_type("router.lan", "TP-Link", [("tcp", 53, "domain", "dnsmasq")])
    -> {"type": "router", "signals": [{"kind": "hostname", "value": "router.lan"}, ...]}

"signals" says why, so the UI can show it ("name: router.lan, maker: TP-Link").
It is a guess and the UI must say so; it never changes findings or the score.
"""
import re

# Types, in the order used to break a tie (more specific first).
TYPES = ("printer", "camera", "router", "nas", "tv", "smart_home", "windows_pc",
         "server", "phone", "computer")
UNKNOWN = "unknown"
MIN_POINTS = 2          # below this the evidence is too weak: "unknown"

W_HOSTNAME = 4          # people name devices after what they are
W_VENDOR = 2
W_SERVICE = 3
W_SERVICE_WEAK = 1
W_RANDOM_MAC = 2

# Hostname words match anywhere in the name ("office-printer", "oldsrv"), except the
# WHOLE_WORD ones, which must be a whole part of it ("living-room-tv", not "tvbox").
HOSTNAME_WORDS = {
    "router": ("router", "gateway", "modem", "fritz", "openwrt", "access-point",
               "accesspoint", "mesh", "repeater", "ap"),
    "camera": ("ipcam", "camera", "webcam", "doorbell", "cam", "nvr", "dvr"),
    "printer": ("print", "laserjet", "officejet", "deskjet", "npi"),
    "tv": ("chromecast", "roku", "firetv", "appletv", "bravia", "webos", "smarttv", "tv"),
    "smart_home": ("plug", "bulb", "lamp", "light", "smarthub", "hub", "sensor", "shelly",
                   "sonoff", "tasmota", "thermostat", "alexa", "echo", "nest", "esp",
                   "homeassistant", "zigbee"),
    "nas": ("diskstation", "synology", "qnap", "nas"),
    "phone": ("iphone", "ipad", "android", "galaxy", "pixel", "redmi", "phone", "tablet"),
    "computer": ("laptop", "macbook", "imac", "notebook", "thinkpad", "desk", "pc"),
    "server": ("server", "srv", "raspberrypi", "backup", "cache", "db"),
}

# Maker names (nmap vendor, lower case, matched as a substring).
VENDOR_WORDS = {
    "router": ("tp-link", "tplink", "netgear", "ubiquiti", "mikrotik", "zyxel", "linksys",
               "d-link", "avm", "technicolor", "sagemcom", "arris", "tenda", "cisco"),
    "camera": ("hikvision", "dahua", "axis comm", "reolink", "amcrest", "hanwha", "foscam",
               "ezviz"),
    "printer": ("brother", "canon", "epson", "lexmark", "xerox", "kyocera", "ricoh"),
    "tv": ("roku", "vizio", "hisense", "tcl", "sony"),
    "smart_home": ("espressif", "tuya", "shelly", "itead", "signify", "philips lighting"),
    "nas": ("synology", "qnap", "western digital"),
    "phone": ("samsung", "xiaomi", "oneplus", "oppo", "vivo", "motorola", "huawei", "honor"),
    "computer": ("dell", "lenovo", "intel", "asustek", "acer", "micro-star", "microsoft",
                 "gigabyte", "hewlett", "hp", "apple"),
    "server": ("raspberry pi", "supermicro"),
}

# Open services: nmap service name -> (type, points).
SERVICE_SIGNS = {
    "jetdirect": ("printer", W_SERVICE), "ipp": ("printer", W_SERVICE),
    "printer": ("printer", W_SERVICE),
    "rtsp": ("camera", W_SERVICE),
    "domain": ("router", W_SERVICE - 1),       # a DNS server at home is almost always the router
    "upnp": ("router", W_SERVICE_WEAK),
    "mqtt": ("smart_home", W_SERVICE),
    "afp": ("nas", W_SERVICE_WEAK + 1), "nfs": ("nas", W_SERVICE_WEAK + 1),
    "ms-wbt-server": ("windows_pc", W_SERVICE), "msrpc": ("windows_pc", W_SERVICE - 1),
    "ssh": ("server", W_SERVICE_WEAK), "ftp": ("server", W_SERVICE_WEAK),
    "mysql": ("server", W_SERVICE - 1), "postgresql": ("server", W_SERVICE - 1),
    "redis": ("server", W_SERVICE - 1), "mongodb": ("server", W_SERVICE - 1),
    "iphone-sync": ("phone", W_SERVICE),
}
# Ports that give a device away even when nmap names the service oddly.
PORT_SIGNS = {
    8008: ("tv", W_SERVICE), 8009: ("tv", W_SERVICE),   # Chromecast / Android TV
    8060: ("tv", W_SERVICE),                            # Roku
    9100: ("printer", W_SERVICE), 631: ("printer", W_SERVICE), 515: ("printer", W_SERVICE),
    554: ("camera", W_SERVICE),
    62078: ("phone", W_SERVICE),                        # iPhone / iPad sync
    1883: ("smart_home", W_SERVICE),                    # MQTT, even as "mosquitto version ..."
}


WHOLE_WORD = {"ap", "cam", "nvr", "dvr", "tv", "esp", "nas", "pc", "db", "npi", "mesh",
              "echo", "nest", "hub"}
# Windows names a new PC "DESKTOP-" or "LAPTOP-" + 7 random letters/digits.
WINDOWS_DEFAULT_NAME = re.compile(r"^(desktop|laptop)-(?=[a-z0-9]*[0-9])[a-z0-9]{7}$",
                                  re.IGNORECASE)


def _hostname_matches(hostname, word):
    name = hostname.lower()
    if word in WHOLE_WORD:
        return word in re.split(r"[^a-z0-9]+", name)
    return word in name


def is_random_mac(mac_masked):
    """A MAC whose first byte has the "locally administered" bit set was made up
    by the device (phones do this for privacy). Works on the masked MAC."""
    try:
        return bool(int((mac_masked or "")[:2], 16) & 0x02)
    except ValueError:
        return False


def _norm_port(p):
    """Accept a parser Port, a (protocol, number, service[, product]) tuple, or a dict
    from history/web ({"protocol", "port", "service", "product"})."""
    if isinstance(p, dict):
        return p.get("protocol", ""), p.get("port", p.get("number")), \
            (p.get("service") or "").lower(), p.get("product") or ""
    if isinstance(p, tuple):
        protocol, number, service = p[:3]
        return protocol, number, (service or "").lower(), (p[3] if len(p) > 3 else "")
    return p.protocol, p.number, (p.service or "").lower(), p.product or ""


def guess_device_type(hostname="", vendor="", ports=(), mac_masked=""):
    points = {t: 0 for t in TYPES}
    signals = {t: [] for t in TYPES}

    def add(kind_type, pts, signal):
        points[kind_type] += pts
        if signal not in signals[kind_type]:
            signals[kind_type].append(signal)

    hostname = hostname or ""
    if hostname:
        for t, words in HOSTNAME_WORDS.items():
            if any(_hostname_matches(hostname, w) for w in words):
                add(t, W_HOSTNAME, {"kind": "hostname", "value": hostname})
        if WINDOWS_DEFAULT_NAME.match(hostname.split(".")[0]):
            add("windows_pc", W_HOSTNAME, {"kind": "hostname", "value": hostname})

    v = (vendor or "").lower()
    if v:
        for t, words in VENDOR_WORDS.items():
            if any(w in v for w in words):
                add(t, W_VENDOR, {"kind": "vendor", "value": vendor})

    ports = [_norm_port(p) for p in ports]
    windows_smb = False
    for protocol, number, service, product in ports:
        sign = SERVICE_SIGNS.get(service) or PORT_SIGNS.get(number)
        if sign is None and "mosquitto" in service:
            sign = ("smart_home", W_SERVICE)
        if service in ("microsoft-ds", "netbios-ssn") and "windows" in product.lower():
            windows_smb = True
            sign = ("windows_pc", W_SERVICE - 1)
        elif service in ("microsoft-ds", "netbios-ssn"):
            sign = ("nas", W_SERVICE_WEAK)        # Samba file sharing: often a NAS
        if sign:
            add(sign[0], sign[1], {"kind": "port", "value": f"{protocol}/{number} {service}".strip()})

    if not ports and is_random_mac(mac_masked):
        add("phone", W_RANDOM_MAC, {"kind": "random_mac", "value": mac_masked})

    best = max(TYPES, key=lambda t: (points[t], -TYPES.index(t)))
    if points[best] < MIN_POINTS:
        return {"type": UNKNOWN, "signals": []}

    # A computer that offers Remote Desktop or Windows file sharing is a Windows computer.
    if best == "computer" and (points["windows_pc"] > 0 or windows_smb):
        merged = signals["computer"] + [x for x in signals["windows_pc"]
                                        if x not in signals["computer"]]
        return {"type": "windows_pc", "signals": merged}
    return {"type": best, "signals": signals[best]}


def guess_for_host(host):
    """Same as guess_device_type, for a parser Host."""
    return guess_device_type(host.hostname, host.vendor, host.ports, host.mac_masked)
