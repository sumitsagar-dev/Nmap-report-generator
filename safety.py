"""Safety checks for the optional, explicitly invoked lab scanner."""
from __future__ import annotations

import ipaddress

AUTHORIZED_LAB_SUBNET = ipaddress.ip_network("192.168.56.0/24")


def validate_lab_target(target: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Return target only if it is an individual IP in the authorised lab subnet."""
    try:
        address = ipaddress.ip_address(target)
    except ValueError as exc:
        raise ValueError(f"'{target}' is not a valid IP address") from exc
    if address not in AUTHORIZED_LAB_SUBNET:
        raise ValueError(f"'{address}' is outside authorised lab subnet {AUTHORIZED_LAB_SUBNET}")
    return address
