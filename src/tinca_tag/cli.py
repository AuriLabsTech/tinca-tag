"""Command-line entry point.

``tinca-tag qr`` detects the running bridge, echoes what it found for confirmation
so a wrong guess is caught before it is shared, and renders the Tinca connect QR.
``tinca-tag doctor`` diagnoses the setup and guides remediation, and doubles as a
health check. Offline: the only sockets touched are the robot's own bridge on the LAN.
"""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import site
import sys
from pathlib import Path

from . import __version__
from .detect import Detection, bridge_choices, detect
from .diagnose import Diagnosis, diagnose
from .render import (
    FormatClash,
    InvalidHost,
    check_kind,
    connect_url,
    save,
    terminal_str,
    validate_host,
)

# The QR holds an offline tinca:// link, which dead-ends on a phone without Tinca.
# This line tells the person holding the phone where to get the app.
# Printed text only: nothing here makes a network call.
INSTALL_HINT = "No Tinca yet? Get it at https://aurilabs.tech/tinca"
SCAN_PROMPT = "Scan with your phone camera."


def _add_detection_flags(p: argparse.ArgumentParser) -> None:
    """The bridge-detection flags shared by ``qr`` and ``doctor``."""
    p.add_argument("--host", help="LAN host/IP to emit (default: this host's LAN IP)")
    p.add_argument("--port", type=int, help="bridge port (default: detected)")
    p.add_argument(
        "--protocol",
        choices=["rosbridge", "foxglove-ws"],
        help="bridge protocol (default: detected via the WS handshake)",
    )
    secure = p.add_mutually_exclusive_group()
    secure.add_argument(
        "--secure",
        dest="secure",
        action="store_true",
        default=None,
        help="force secure (wss). Default: detected.",
    )
    secure.add_argument(
        "--no-secure",
        dest="secure",
        action="store_false",
        help="force plaintext (ws).",
    )
    p.add_argument("--mdns", action="store_true", help="emit <hostname>.local as the host")
    p.add_argument("--timeout", type=float, default=1.0, help="per-probe timeout in seconds")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tinca-tag",
        description="Scan-to-connect QR codes for ROS 2 robots, for the Tinca app.",
    )
    parser.add_argument("--version", action="version", version=f"tinca-tag {__version__}")
    sub = parser.add_subparsers(dest="command")

    qr = sub.add_parser("qr", help="detect a bridge and print a connect QR")
    _add_detection_flags(qr)
    qr.add_argument("--name", help="friendly robot name (additive &name= param / sticker label)")
    out = qr.add_mutually_exclusive_group()
    out.add_argument("--png", dest="kind", action="store_const", const="png", help="write a PNG")
    out.add_argument("--svg", dest="kind", action="store_const", const="svg", help="write an SVG")
    qr.add_argument("--out", "-o", help="output file path (implies a file format)")
    qr.add_argument(
        "--no-hint",
        action="store_true",
        help="leave out the line saying where to get Tinca (terminal and SVG card)",
    )
    qr.set_defaults(func=cmd_qr)

    doc = sub.add_parser("doctor", help="diagnose the bridge setup and guide remediation")
    _add_detection_flags(doc)
    doc.set_defaults(func=cmd_doctor)

    return parser


def _resolve_output(kind: str | None, out: str | None) -> tuple[str | None, Path | None]:
    """Decide (kind, path): None kind means ASCII to stdout.

    Raises render's ``FormatClash`` when the --out name has an extension other than
    the format to write (a flag that contradicts it, or one the CLI cannot write such
    as .jpg or .txt), so the CLI can refuse it before detection runs.
    """
    if out:
        suffix = Path(out).suffix.lstrip(".").lower()
        resolved = kind or (suffix if suffix in ("png", "svg") else "png")
        check_kind(resolved, out)
        return resolved, Path(out)
    if kind:
        return kind, Path(f"tinca-qr.{kind}")
    return None, None


def _annotate_host(det: Detection) -> str:
    host = det.endpoint.host
    if host == det.lan_ip:
        return "LAN IP"
    if host.endswith(".local"):
        return "mDNS"
    return "provided"


def _yes_no(value: bool | None) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


def _echo(det: Detection, url: str) -> None:
    """Print the detected config for confirmation before emitting."""
    ep = det.endpoint
    lines = [
        "tinca-tag: detected bridge",
        f"  host      {ep.host}  ({_annotate_host(det)})",
        f"  port      {ep.port}",
        f"  protocol  {ep.protocol}",
        f"  secure    {_yes_no(ep.secure)}",
        f"  reachable {_yes_no(det.reachable)}{', from this machine' if det.reachable else ''}",
        f"  source    {det.source}",
        f"  link      {url}",
    ]
    print("\n".join(lines), file=sys.stderr)
    for note in det.notes:
        print(note, file=sys.stderr)


def cmd_qr(args: argparse.Namespace) -> int:
    if args.host:
        try:
            validate_host(args.host)
        except InvalidHost as exc:
            print(f"tinca-tag: invalid --host: {exc}", file=sys.stderr)
            return 2
    try:
        kind, path = _resolve_output(args.kind, args.out)
    except FormatClash:
        suffix = Path(args.out).suffix.lower()
        if not args.kind:
            print(
                f"tinca-tag: --out {args.out} asks for a {suffix} file, and tinca-tag "
                "writes .png or .svg. Rename it .png or .svg.",
                file=sys.stderr,
            )
        else:
            other = "svg" if args.kind == "png" else "png"
            fix = f", or use --{other}" if suffix == f".{other}" else ""
            print(
                f"tinca-tag: --{args.kind} does not match --out {args.out}. "
                f"Name the file .{args.kind}{fix}.",
                file=sys.stderr,
            )
        return 2

    det = detect(
        host=args.host,
        port=args.port,
        protocol=args.protocol,
        secure=args.secure,
        mdns=args.mdns,
        timeout=args.timeout,
    )

    if not det.ok:
        if len(det.bridges) > 1:
            print("\n".join(bridge_choices(det.bridges, args.rerun)), file=sys.stderr)
        for note in det.notes:
            print(note, file=sys.stderr)
        return 1

    url = connect_url(det.endpoint, name=args.name)
    _echo(det, url)

    hint = not args.no_hint
    if kind is None:
        sys.stdout.write(terminal_str(url))
        sys.stdout.flush()  # piped, stdout is buffered: keep the line under the QR
        print(f"{SCAN_PROMPT} {INSTALL_HINT}" if hint else SCAN_PROMPT, file=sys.stderr)
    else:
        try:
            written = save(url, path, kind=kind, name=args.name, hint=hint)
        except OSError as exc:
            print(f"tinca-tag: could not write {path}: {exc.strerror or exc}", file=sys.stderr)
            return 1
        print(f"Saved {kind.upper()} QR to {written}")
        if hint:
            print(INSTALL_HINT, file=sys.stderr)
    return 0


_MARKERS = {"ok": "[ok]", "warn": "[warn]", "fail": "[fail]", "skip": "[skip]"}


def _doctor_summary(diag: Diagnosis) -> str:
    if diag.exit_code != 0:
        return "Not ready. Fix the failing check above, then re-run tinca-tag doctor."
    det = diag.detection
    if det.ok and det.reachable is True:
        open_question = any(c.name == "firewall" and c.status == "warn" for c in diag.checks)
        but = ", but check the firewall above" if open_question else ""
        return f"Ready on the robot's side{but}. Run tinca-tag qr to emit the connect QR."
    return "Reachability not verified from here. Re-run tinca-tag doctor on the host to confirm."


def _doctor_report(diag: Diagnosis) -> str:
    """Render the diagnosis as a plain-text health report (markers, no emojis)."""
    lines = ["tinca-tag doctor", ""]
    for check in diag.checks:
        lines.append(f"  {_MARKERS[check.status]:<7}{check.name:<11}{check.detail}")
        lines.extend(f"         {step}" for step in check.remediation)
    lines.append("")
    lines.append(_doctor_summary(diag))
    return "\n".join(lines)


def cmd_doctor(args: argparse.Namespace) -> int:
    if args.host:
        try:
            validate_host(args.host)
        except InvalidHost as exc:
            print(f"tinca-tag: invalid --host: {exc}", file=sys.stderr)
            return 2

    det = detect(
        host=args.host,
        port=args.port,
        protocol=args.protocol,
        secure=args.secure,
        mdns=args.mdns,
        timeout=args.timeout,
    )
    diag = diagnose(
        det, host=args.host, port=args.port, rerun=args.rerun, sudo_rerun=args.sudo_rerun
    )
    print(_doctor_report(diag))
    return diag.exit_code


def _sudo_command(argv: list[str]) -> str:
    """This run again, as root. With the full path: pipx installs into the user's own
    folder, which sudo does not search."""
    if sys.argv[0].endswith(".py"):  # python -m tinca_tag.cli
        program = [sys.executable, "-m", "tinca_tag.cli"]
    else:
        program = [os.path.abspath(shutil.which(sys.argv[0]) or sys.argv[0])]
    # After a plain `pip install` the package is in the user's ~/.local, where root's
    # Python does not look.
    package_home = str(Path(__file__).resolve().parent.parent)
    if package_home == os.path.realpath(site.getusersitepackages()):
        program = ["env", f"PYTHONPATH={package_home}", *program]
    return shlex.join(["sudo", *program, *argv])


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``tinca-tag`` command."""
    parser = build_parser()
    argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(argv)
    # The command as typed, so a "pick one" list can suggest it back with --port added.
    args.rerun = "tinca-tag " + shlex.join(argv)
    args.sudo_rerun = _sudo_command(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
