"""Deep-link URL to QR.

Offline rendering with ``segno`` only (a core dep). Error correction is fixed at level
H (~30%) so the centred Tinca logo on the branded SVG (:mod:`.brand`) does not break
decode (verified by the round-trip tests). No network calls happen here.
"""

from __future__ import annotations

import io
from pathlib import Path

import segno

# Level H tolerates a centered logo; the QR round-trip tests pin that it still decodes.
ERROR_LEVEL = "h"

# Map output format to the kind segno expects, so callers pass a friendly name.
_KINDS = {"png", "svg", "txt"}

# Extensions that name a file format a viewer, printer or print shop would trust: a
# file under one of these must hold that format. Other dotted names claim nothing.
FORMAT_EXTENSIONS = frozenset(
    {
        *_KINDS,
        *("svgz", "jpg", "jpeg", "gif", "webp", "bmp", "tif", "tiff", "heic", "avif"),
        *("pdf", "eps", "html", "htm"),
    }
)
# Left out on purpose: short ones that also end ordinary names (.ai, .ps, .md).


class FormatClash(ValueError):
    """The requested format is not the one the file name says (``kind`` vs ``path``)."""

    def __init__(self, kind: str, path: str | Path) -> None:
        super().__init__(kind, path)  # both in args, so pickling rebuilds it
        self.kind = kind
        self.path = Path(path)

    def __str__(self) -> str:
        return f"{self.kind} output does not match the file name {self.path}"


def check_kind(kind: str, path: str | Path) -> None:
    """Raise :class:`FormatClash` when ``path`` names a file format other than ``kind``.

    A viewer, printer or print shop trusts the extension, so PNG bytes under a .jpg
    or .txt name are as broken as SVG text under a .png one. The check ignores case.
    A name whose last dot ends in no file format (none, an IP, a version such as
    ``arm_v1.2``) claims no format and takes ``kind`` as it is.
    """
    suffix = Path(path).suffix.lstrip(".").lower()
    if suffix in FORMAT_EXTENSIONS and suffix != kind:
        raise FormatClash(kind, Path(path))


def make_qr(url: str) -> segno.QRCode:
    """Build the QR symbol for ``url`` at the fixed error-correction level."""
    return segno.make(url, error=ERROR_LEVEL)


def terminal_str(url: str, *, border: int = 2, compact: bool = True) -> str:
    """Return the QR as a compact terminal string (the default ``qr`` output)."""
    buf = io.StringIO()
    make_qr(url).terminal(out=buf, border=border, compact=compact)
    return buf.getvalue()


def png_bytes(url: str, *, scale: int = 8, border: int = 4) -> bytes:
    """Return PNG bytes for ``url`` (used by file output and the QR round-trip tests)."""
    buf = io.BytesIO()
    make_qr(url).save(buf, kind="png", scale=scale, border=border)
    return buf.getvalue()


def save(
    url: str,
    path: str | Path,
    *,
    kind: str | None = None,
    name: str | None = None,
    hint: bool = True,
    scale: int = 8,
    border: int = 4,
) -> Path:
    """Write the QR for ``url`` to ``path``.

    ``kind`` ("png", "svg" or "txt", a text QR) overrides the format; otherwise it is
    inferred from the file extension, and a name that claims no format (see
    :func:`check_kind`) is a PNG. An unsupported ``kind``, or an inferred one such as
    "jpg", raises ``ValueError``. An SVG is the branded Tinca card (:mod:`.brand`),
    titled ``name``, with the install line unless ``hint`` is false; a PNG is the plain code, and
    ``name`` and ``hint`` do not apply to it. ``scale`` and ``border`` apply to the PNG
    only: the card has its own fixed proportions. Returns the resolved path.

    Raises :class:`FormatClash` before writing anything when ``kind`` contradicts the
    file's extension (see :func:`check_kind`).
    """
    path = Path(path)
    if kind is None:
        suffix = path.suffix.lstrip(".").lower()
        kind = suffix if suffix in FORMAT_EXTENSIONS else "png"
    if kind not in _KINDS:
        raise ValueError(f"unsupported output kind: {kind!r} (expected png, svg or txt)")
    check_kind(kind, path)
    if kind == "svg":
        from .brand import branded_svg  # brand builds on make_qr above

        path.write_text(branded_svg(url, name=name, hint=hint), encoding="utf-8")
    else:
        make_qr(url).save(str(path), kind=kind, scale=scale, border=border)
    return path
