"""Rendering: Endpoint to deep link and QR.

Consumes an :class:`~tinca_tag.endpoint.Endpoint` and produces the
``tinca://connect?...`` URL and the QR (ASCII / PNG / SVG). Offline: no network calls.
"""

from .brand import branded_svg
from .qr import FormatClash, check_kind, make_qr, png_bytes, save, terminal_str
from .url import SCHEME, InvalidHost, connect_url, validate_host

__all__ = [
    "SCHEME",
    "FormatClash",
    "branded_svg",
    "check_kind",
    "InvalidHost",
    "connect_url",
    "validate_host",
    "make_qr",
    "png_bytes",
    "save",
    "terminal_str",
]
