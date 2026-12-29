"""The branded SVG: the connect QR on a Tinca card, with the install line.

Rounded dots, circle eyes in a darker gold, the Tinca mark in the centre, and a dark
card under the code with the robot name, the bridge it points at, the scan line and
where to get Tinca. Written
with the stdlib from segno's module matrix: no new dependency, no network call.

Colours are Tinca's own: the mark is drawn with the app's geometry and the brand's
colours for it on a light background; the eye rings use the mark's deeper
gold ``#B8860B``; the install line on the dark card uses the app's gold ``#E0A800``; the
card uses the app's background ``#0A0A0B``. The dots stay near-black: gold on white is
2.1:1 contrast, too weak for a camera on a print, and the bright gold also failed as
eye rings once blurred like a soft print.

The centre is cleared, not overdrawn, and the code is error level H (about 30%
recoverable), so the logo costs well under that budget; the round-trip test decodes
the real file, with a must-fail control.
"""

from __future__ import annotations

import unicodedata
from urllib.parse import parse_qs, urlsplit
from xml.sax.saxutils import escape

from .qr import make_qr

CARD_HINT = "No Tinca yet? Get it at aurilabs.tech/tinca"
SCAN_LINE = "Scan with your phone camera to open in Tinca"

_U = 10  # SVG units per module
_QUIET = 4  # modules of white around the code (the QR spec's minimum)
_CLEAR = 0.24  # share of the code's width cleared for the mark
_MARK = 0.21  # share of the code's width the mark spans

_INK, _PAPER = "#0A0A0B", "#FFFFFF"
_GOLD = "#E0A800"
_CARD, _CARD_EDGE = "#0A0A0B", "#2A2A2F"
_TITLE, _SUBTLE = "#F2F2F3", "#8A8A95"
# The Tinca mark on a light background: grey arm, gold arm and stem, deeper gold rings;
# the knockouts take the ground (white here). The grey was picked on paper: a lighter
# #DEDDE0 nearly vanished, a darker #8A8A95 competed with the gold.
_ARM_GREY, _ARM_GOLD, _RING = "#B4B3BA", "#C8941F", "#B8860B"
_FONT = "Inter, 'Helvetica Neue', Helvetica, Arial, sans-serif"
# How the card names each protocol the deep-link contract carries.
_BRIDGE_NAMES = {"rosbridge": "rosbridge", "foxglove-ws": "Foxglove"}


def bridge_line(url: str) -> str | None:
    """The card's bridge line for ``url``, e.g. "rosbridge · 192.168.1.50:9090".

    Read back from the link itself, so the line always says what the code holds, for
    every caller; the address is also what to type into Tinca by hand if the scan
    fails, with "· secure" when the link asks for TLS. A link with no known protocol,
    no host or no numeric port gets no line.
    """
    query = parse_qs(urlsplit(url).query)

    def param(key: str) -> str:
        return _xml_safe((query.get(key) or [""])[0])

    bridge = _BRIDGE_NAMES.get(param("protocol"))
    host, port = param("host"), param("port")
    if bridge is None or not host or not port.isdigit():
        return None
    # Typed in by hand, a TLS bridge needs Secure switched on, so the card says so.
    secure = " · secure" if param("secure") == "1" else ""
    return f"{bridge} · {host}:{port}{secure}"


def _xml_safe(text: str) -> str:
    """Drop the characters XML 1.0 forbids (most C0 controls), which escape() keeps."""
    return "".join(
        ch
        for ch in text
        if ch in "\t\n\r"
        or 0x20 <= ord(ch) <= 0xD7FF
        or 0xE000 <= ord(ch) <= 0xFFFD
        or ord(ch) >= 0x10000
    )


def _ems(text: str, bold: bool = False) -> float:
    """Rough rendered width in ems with no font metrics, erring wide: wide (CJK) glyphs
    about 1 em, capitals and digits about 0.72, the rest about 0.6 in a sans-serif;
    bold about 8% wider."""

    def em(ch: str) -> float:
        if unicodedata.east_asian_width(ch) in "WF":
            return 1.0
        return 0.72 if ch.isupper() or ch.isdigit() else 0.6

    return sum(em(ch) for ch in text) * (1.08 if bold else 1.0)


def _n(v: float) -> str:
    """A compact SVG number."""
    return f"{v:.2f}".rstrip("0").rstrip(".")


def _cell(x: float, y: float, r: float, tl: bool, tr: bool, br: bool, bl: bool) -> str:
    """Path for one module, rounding only the corners with no dark neighbour."""
    s = _U
    d = [f"M{_n(x + (r if tl else 0))} {_n(y)}H{_n(x + s - (r if tr else 0))}"]
    if tr:
        d.append(f"a{_n(r)} {_n(r)} 0 0 1 {_n(r)} {_n(r)}")
    d.append(f"V{_n(y + s - (r if br else 0))}")
    if br:
        d.append(f"a{_n(r)} {_n(r)} 0 0 1 {_n(-r)} {_n(r)}")
    d.append(f"H{_n(x + (r if bl else 0))}")
    if bl:
        d.append(f"a{_n(r)} {_n(r)} 0 0 1 {_n(-r)} {_n(-r)}")
    d.append(f"V{_n(y + (r if tl else 0))}")
    if tl:
        d.append(f"a{_n(r)} {_n(r)} 0 0 1 {_n(r)} {_n(-r)}")
    d.append("Z")
    return "".join(d)


def _mark(cx: float, cy: float, box: float) -> list[str]:
    """The Tinca mark (viewBox 96x128) centred on (cx, cy), its drawn shape ``box`` wide.

    The drawn shape runs x 4..92 (the crossbar) and y 24..107 (knob top to node bottom);
    the glow is left out, it is a faint tint that vanishes on white.
    """
    k = box / 88
    mid = (24 + 107) / 2

    def x(v: float) -> str:
        return _n(cx + (v - 48) * k)

    def y(v: float) -> str:
        return _n(cy + (v - mid) * k)

    def rect(x0, y0, w, h, fill):
        return (
            f'<rect x="{x(x0)}" y="{y(y0)}" width="{_n(w * k)}" height="{_n(h * k)}" '
            f'rx="{_n(4 * k)}" fill="{fill}"/>'
        )

    def circle(cy0, r, fill):
        return f'<circle cx="{x(48)}" cy="{y(cy0)}" r="{_n(r * k)}" fill="{fill}"/>'

    # Layer order per the spec: grey arm, gold arm, stem, knob, node.
    return [
        rect(58, 38, 34, 8, _ARM_GREY),
        rect(4, 38, 54, 8, _ARM_GOLD),
        rect(44, 42, 8, 58, _ARM_GOLD),
        circle(42, 18, _RING),
        circle(42, 14, _PAPER),
        circle(100, 7, _RING),
        circle(100, 4.5, _PAPER),
    ]


def branded_svg(url: str, *, name: str | None = None, hint: bool = True, _clear=_CLEAR) -> str:
    """Return the branded SVG document for ``url``.

    ``name`` (the ``--name`` label) titles the card; under it, the bridge line names
    the protocol and port the link holds; ``hint=False`` (``--no-hint``) drops the
    install line. ``_clear`` exists for the must-fail test control only.
    """
    matrix = [list(row) for row in make_qr(url).matrix]
    n = len(matrix)
    eyes = [(0, 0), (0, n - 7), (n - 7, 0)]

    def in_eye(r: int, c: int) -> bool:
        return any(er <= r < er + 7 and ec <= c < ec + 7 for er, ec in eyes)

    def cleared(r: int, c: int) -> bool:
        half = n * _clear / 2
        return abs(c - n / 2 + 0.5) < half and abs(r - n / 2 + 0.5) < half

    def dark(r: int, c: int) -> bool:
        return (
            0 <= r < n
            and 0 <= c < n
            and bool(matrix[r][c])
            and not in_eye(r, c)
            and not cleared(r, c)
        )

    side = (n + 2 * _QUIET) * _U  # the white panel
    pad = side * 0.06
    radius = side * 0.06
    origin = pad + _QUIET * _U  # top-left of module (0, 0)

    cells = []
    for r in range(n):
        for c in range(n):
            if dark(r, c):
                up, dn, lf, rt = dark(r - 1, c), dark(r + 1, c), dark(r, c - 1), dark(r, c + 1)
                cells.append(
                    _cell(
                        origin + c * _U,
                        origin + r * _U,
                        _U * 0.45,
                        not (up or lf),
                        not (up or rt),
                        not (dn or rt),
                        not (dn or lf),
                    )
                )

    body = [f'<path d="{"".join(cells)}" fill="{_INK}"/>']
    for er, ec in eyes:
        cx, cy = origin + (ec + 3.5) * _U, origin + (er + 3.5) * _U
        # Darker gold rings: bright gold eyes stop decoding on a soft print.
        for rad, fill in ((3.5, _RING), (2.5, _PAPER), (1.5, _INK)):
            body.append(f'<circle cx="{_n(cx)}" cy="{_n(cy)}" r="{_n(rad * _U)}" fill="{fill}"/>')
    centre = origin + n * _U / 2
    body.extend(_mark(centre, centre, n * _MARK * _U))

    # Card text, top to bottom: (text, size as a share of the panel, weight, colour).
    lines = []
    name = _xml_safe(name or "")
    if name:
        lines.append((name, 0.075, 600, _TITLE))
    bridge = bridge_line(url)
    if bridge:
        lines.append((bridge, 0.045, 500, _TITLE))
    lines.append((SCAN_LINE, 0.04, 400, _SUBTLE))
    if hint:
        lines.append((CARD_HINT, 0.038, 600, _GOLD))

    width = side + 2 * pad
    cursor = pad + side + side * 0.03
    text = []
    for content, share, weight, fill in lines:
        # A long name shrinks until it spans at most 90% of the card. The estimate has no
        # font metrics, so a shrunk line also tells the renderer its exact width.
        # The other lines are smaller and capped by their length below; a long host on
        # the bridge line, capitals included, stayed inside the card in a render (12-20).
        span = width * 0.9
        ems = _ems(content, weight >= 600)
        fit = content == name and side * share * ems > span
        if fit:
            size = span / ems
        else:
            size = min(side * share, span / (0.6 * len(content)))
        length = f' textLength="{_n(span)}" lengthAdjust="spacingAndGlyphs"' if fit else ""
        cursor += size * 1.75
        text.append(
            f'<text x="{_n(width / 2)}" y="{_n(cursor - size * 0.5)}" font-family="{_FONT}" '
            f'font-size="{_n(size)}" font-weight="{weight}" fill="{fill}" '
            f'text-anchor="middle"{length}>{escape(content)}</text>'
        )
    height = cursor + pad * 0.8

    return "".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{_n(width)}" height="{_n(height)}" '
            f'viewBox="0 0 {_n(width)} {_n(height)}" role="img">',
            "<title>Tinca connect QR</title>",
            f'<rect x="1" y="1" width="{_n(width - 2)}" height="{_n(height - 2)}" '
            f'rx="{_n(radius + pad)}" fill="{_CARD}" stroke="{_CARD_EDGE}" stroke-width="2"/>',
            f'<rect x="{_n(pad)}" y="{_n(pad)}" width="{_n(side)}" height="{_n(side)}" '
            f'rx="{_n(radius)}" fill="{_PAPER}"/>',
            *body,
            *text,
            "</svg>\n",
        ]
    )
