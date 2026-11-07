"""FR-02 guardrail: decide whether a live scan target is allowed.

Rules (all must pass):
  - target is an IPv4 address or network
  - the network we are connected to is private (never scan from a public address)
  - target lies inside the connected subnet (default allowlist)
  - if NETCHECK_ALLOWLIST is set (comma-separated CIDRs, e.g. "172.20.10.0/28"),
    target must also lie inside one of those
  - target is at most MAX_ADDRESSES addresses (a /24)

Pure: no network access, so it can be unit-tested.
"""
import ipaddress
import os

MAX_ADDRESSES = 256


class GuardrailError(Exception):
    pass


def check_target(target, connected_subnet, allowlist=None):
    """Return the target as an IPv4Network, or raise GuardrailError explaining why not."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        raise GuardrailError(f"'{target}' is not a valid IP address or network.")
    if net.version != 4:
        raise GuardrailError("Only IPv4 targets are supported.")

    connected = ipaddress.ip_network(connected_subnet, strict=False)
    if not connected.is_private:
        raise GuardrailError(f"Connected network {connected} is not private; refusing to scan.")
    if net.is_global or not net.subnet_of(connected):
        raise GuardrailError(f"{net} is outside the network we are connected to ({connected}).")

    if allowlist is None:
        allowlist = allowlist_from_env()
    if allowlist and not any(net.subnet_of(a) for a in allowlist):
        raise GuardrailError(
            f"{net} is not in NETCHECK_ALLOWLIST ({', '.join(map(str, allowlist))}).")

    if net.num_addresses > MAX_ADDRESSES:
        raise GuardrailError(
            f"{net} has {net.num_addresses} addresses; the limit is {MAX_ADDRESSES} (/24). "
            "Pass a smaller --target.")
    return net


def allowlist_from_env():
    raw = os.environ.get("NETCHECK_ALLOWLIST", "")
    try:
        return [ipaddress.ip_network(x.strip(), strict=False) for x in raw.split(",") if x.strip()]
    except ValueError:
        raise GuardrailError(f"NETCHECK_ALLOWLIST is invalid: {raw!r}")
