"""Trust boundary: which request sources count as "us".

The access log records where each use of a secret came from. Uses from inside the
boundary are our own workloads: they can block a revoke (a straggler we would break).
Uses from outside it are not ours unless a consumer declared that address in the
inventory (an external partner, a hosted CI runner). Anything else using a leaked key
from outside is treated as the attacker: it never blocks a revoke, and the fence
blocks it as soon as the leak is confirmed live.
"""

from __future__ import annotations

import ipaddress

# The sandbox's internal network. A real deployment configures its own ranges.
INTERNAL = ("10.0.0.0/8", "127.0.0.0/8")


def inside(source: str, cidrs) -> bool:
    try:
        ip = ipaddress.ip_address(source)
    except ValueError:
        return False  # a source we cannot parse is not trusted
    for c in cidrs:
        try:
            if ip in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False
