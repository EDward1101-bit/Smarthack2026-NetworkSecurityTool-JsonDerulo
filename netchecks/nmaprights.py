"""Can nmap send raw packets without sudo? (Linux file capabilities)

A full scan (UDP ports, device makers/MACs) needs raw packets. Instead of running the
app as root, only nmap gets that one right, once, on the demo laptop:

    sudo setcap cap_net_raw,cap_net_admin+eip $(command -v nmap)     (undo: sudo setcap -r ...)

Then the web page's "Scan now" (which runs as a normal user, NFR-04) and terminal
scans run nmap with --privileged and no password. Updating nmap removes the right;
run the command again after an update.

Standard library only: run.py uses this before anything is installed.
"""
import os
import struct

CAP_NET_RAW = 13
FLAG_EFFECTIVE = 0x000001          # the "+e" in setcap: the rights are active when nmap starts

SETUP_COMMAND = "sudo setcap cap_net_raw,cap_net_admin+eip $(command -v nmap)"
UNDO_COMMAND = "sudo setcap -r $(command -v nmap)"


def caps_allow_raw_packets(xattr):
    """Read the security.capability attribute of a file (Linux vfs_cap_data):
    a 32-bit flags word, then the 'permitted' rights. True if raw packets are allowed."""
    if len(xattr) < 8:
        return False
    flags, permitted = struct.unpack_from("<II", xattr, 0)
    return bool(flags & FLAG_EFFECTIVE) and bool(permitted & (1 << CAP_NET_RAW))


def nmap_has_raw_rights(nmap_path):
    """True when setcap gave nmap the raw-packet right (Linux). False elsewhere or on error."""
    if not nmap_path or not hasattr(os, "getxattr"):
        return False
    try:
        return caps_allow_raw_packets(os.getxattr(nmap_path, "security.capability"))
    except OSError:   # no capabilities set, or the file system does not support them
        return False
