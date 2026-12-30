"""LAN address resolution.

The ``host`` in the QR must be LAN-reachable for a phone -- never a container IP or
localhost. The primary LAN IP is found with the stdlib UDP-socket trick: a datagram
socket is "connected" to a public address so the OS picks the outbound interface, then
its source IP is read back. No datagram is ever sent, so this makes no network call.
"""

from __future__ import annotations

import ipaddress
import socket

# Any routable address works; UDP connect only selects an interface, it sends nothing.
_ROUTE_HINT = ("8.8.8.8", 80)


def primary_lan_ip() -> str | None:
    """Return the host's primary LAN IPv4, or ``None`` if only loopback is available."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(_ROUTE_HINT)  # no packet sent; sets the default route
        ip = sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()
    if not ip or ip.startswith("127."):  # loopback is not LAN-reachable
        return None
    return ip


def is_own_address(host: str) -> bool:
    """Does ``host`` name this machine: its hostname, or an address on any interface?

    A name that is not this machine's hostname is resolved, as the reachability probe
    does; a ``.local`` name is not, there or here.
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        wanted = host.lower().rstrip(".")
        name = socket.gethostname().lower()
        if wanted in (name, name.split(".")[0], mdns_host().lower()):
            return True
        if wanted.endswith(".local"):
            return False
        try:
            found = socket.getaddrinfo(host, None, type=socket.SOCK_DGRAM)
        except (OSError, UnicodeError):
            return False
        return any(_is_own_ip(sockaddr[0]) for *_, sockaddr in found)
    return _is_own_ip(host)


def _is_own_ip(ip: str) -> bool:
    """Try to bind a datagram socket to ``ip``: works only for this machine's own."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.bind((ip, 0))
    except OSError:
        return False
    return True


def mdns_host() -> str:
    """Return the host's mDNS ``.local`` name (the ``--mdns`` host, stable across DHCP changes)."""
    name = socket.gethostname().split(".")[0]
    return f"{name}.local"
