"""Bridge and endpoint detection.

Produces a validated :class:`~tinca_tag.endpoint.Endpoint` by reading the actual running
config, in source precedence: explicit flags override; otherwise a WS-handshake probe of
the default ports (9090/8765) and then this host's other listening ports settles port,
protocol, and secure. Every candidate is probed; if more than one bridge answers, no
endpoint is chosen and the caller lists them (:func:`bridge_choices`). The emitted
``host`` is always the LAN address (never a container IP or localhost), probed from this
machine. That catches a bridge bound to loopback, but never meets this machine's own
firewall, so an active ufw is reported beside it (see ``firewall.py``).

The pip CLI lives on these rungs (process/socket enumeration, default-port probe, flags);
the ros2 ament variant adds the authoritative ROS-param rung on top. I/O is injected so
the rung logic is unit-testable without a network.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..endpoint import Endpoint, Protocol
from . import container, firewall, lan, sockets
from . import ws as ws_probe

DEFAULT_PORTS = (9090, 8765)  # rosbridge, foxglove
LOCAL_HOST = "127.0.0.1"
_MAX_NONDEFAULT_PORTS = 25  # bound how many listening ports we WS-probe (no silent cap)
# A port found by scanning is usually not a bridge, and some non-bridge listeners accept
# the connection and never answer; a bridge on this host answers its handshake in
# milliseconds. Defaults and an explicit --port keep the caller's full timeout; a remote
# --host target is probed on those only, never on ports scanned here.
_SCAN_TIMEOUT = 0.3


@dataclass
class Detection:
    """The result of detection: an Endpoint (when found) plus echo/diagnostic context."""

    endpoint: Endpoint | None
    source: str  # how the fields were resolved, for the confirmation echo
    lan_ip: str | None
    reachable: bool | None  # <host>:<port> answered this machine; None = not checked
    in_container: bool
    notes: list[str] = field(default_factory=list)
    # Every bridge the probe found on the target. More than one means no endpoint was
    # chosen: the user picks with --port (see bridge_choices).
    bridges: list[FoundBridge] = field(default_factory=list)
    # ufw is on, on the machine the QR points at, so the phone may be blocked even when
    # ``reachable`` is True.
    ufw_enabled: bool = False

    @property
    def ok(self) -> bool:
        return self.endpoint is not None


@dataclass(frozen=True)
class FoundBridge:
    port: int
    protocol: Protocol
    secure: bool


def bridge_choices(bridges: list[FoundBridge], command: str) -> list[str]:
    """Bullet list of the bridges found, each with the command that picks it."""
    labels = [f"• {b.protocol}{' (TLS)' if b.secure else ''} on port {b.port}" for b in bridges]
    width = max(len(label) for label in labels)
    lines = [f"Found {len(bridges)} bridges. Pick one and re-run:"]
    lines.extend(
        f"  {label.ljust(width)}    {command} --port {b.port}" for label, b in zip(labels, bridges)
    )
    return lines


def _candidate_ports(port: int | None, listening: list[int]) -> list[int]:
    """Ordered, de-duplicated ports to probe: an explicit port, else defaults + listening."""
    if port is not None:
        return [port]
    ordered = list(DEFAULT_PORTS)
    extra = [p for p in listening if p not in ordered][:_MAX_NONDEFAULT_PORTS]
    return ordered + extra


def _no_detection(lan_ip: str | None, inside: bool, *, scanned: bool = True) -> Detection:
    if scanned:
        port_hint = [
            "  On a nonstandard port? Pass --port <port> --protocol rosbridge|foxglove-ws."
        ]
    else:
        port_hint = [
            "  Could not list this machine's listening ports, so only 9090 and 8765 were tried.",
            "  On another port? Pass --port <port> --protocol rosbridge|foxglove-ws.",
        ]
    notes = [
        "No ROS 2 bridge detected.",
        "  Is rosbridge or foxglove_bridge running on this machine?",
        *port_hint,
        "  Pointing at another machine? Pass --host <ip> --port <port>.",
        "  For a guided check, run `tinca-tag doctor`.",
    ]
    return Detection(
        endpoint=None,
        source="none",
        lan_ip=lan_ip,
        reachable=None,
        in_container=inside,
        notes=notes,
    )


def detect(
    *,
    host: str | None = None,
    port: int | None = None,
    protocol: Protocol | None = None,
    secure: bool | None = None,
    mdns: bool = False,
    timeout: float = 1.0,
    probe_fn=ws_probe.probe,
    lan_ip_fn=lan.primary_lan_ip,
    mdns_fn=lan.mdns_host,
    ports_fn=sockets.listening_ports,
    in_container_fn=container.in_container,
    scan_available_fn=sockets.enumeration_available,
    ufw_enabled_fn=firewall.ufw_enabled,
    own_address_fn=lan.is_own_address,
) -> Detection:
    """Resolve a LAN-reachable :class:`Endpoint`, from the running config, defaults last."""
    notes: list[str] = []
    inside = in_container_fn()
    lan_ip = lan_ip_fn()

    # 1. The host that goes in the QR -- always LAN-reachable, since the phone dials it.
    if host:
        emit_host = host
    elif mdns:
        emit_host = mdns_fn()
    else:
        emit_host = lan_ip

    # 2. Resolve port / protocol / secure: flags win, else probe.
    known_port, known_proto, known_secure = port, protocol, secure
    source: str
    found: list[FoundBridge] = []

    if known_port is not None and known_proto is not None and known_secure is not None:
        source = "flags"
    else:
        # Without --port this host's ports are scanned. The "could not list ports"
        # warning is given only when neither --port nor --host was passed:
        # with --host the user already pointed at a machine.
        local_scan_due = port is None and not host
        listening = ports_fn() if port is None else []
        candidate_ports = _candidate_ports(port, listening)
        targets = [LOCAL_HOST]
        if host and host not in targets:
            targets.append(host)  # remote / inside-container target

        # Probe every candidate, not just until the first answer: with several bridges up
        # (two containers on one laptop), the first one is not necessarily the one meant.
        hits: list[tuple[str, int, ws_probe.ProbeResult]] = []
        for target in targets:
            # Ports scanned here say nothing about a remote robot: probe its defaults only.
            ports_here = candidate_ports if target == LOCAL_HOST else _candidate_ports(port, [])
            for candidate in ports_here:
                scanned = port is None and candidate not in DEFAULT_PORTS and target == LOCAL_HOST
                probe_timeout = min(timeout, _SCAN_TIMEOUT) if scanned else timeout
                result = probe_fn(target, candidate, timeout=probe_timeout)
                if result is None:
                    continue
                # --protocol narrows a scan; with --port it is an override. --secure stays
                # an override only (TLS proxy in front of a plain bridge).
                if port is None and protocol is not None and result.protocol != protocol:
                    continue
                hits.append((target, candidate, result))
            if hits:
                break

        found = [FoundBridge(c, r.protocol, r.secure) for _, c, r in hits]
        if len(hits) > 1:
            # Never guess: a QR for the wrong bridge is a broken QR.
            return Detection(
                endpoint=None,
                source="probe",
                lan_ip=lan_ip,
                reachable=None,
                in_container=inside,
                bridges=found,
            )
        if hits:
            target, candidate, result = hits[0]
            known_port = port if port is not None else candidate
            known_proto = protocol if protocol is not None else result.protocol
            known_secure = secure if secure is not None else result.secure
            source = f"probe ({target}:{candidate})"
            if local_scan_due and not scan_available_fn():
                # A default-port hit can hide a second bridge the failed scan missed.
                notes.extend(
                    [
                        "Note: could not list this machine's listening ports, so only "
                        "9090 and 8765 were tried.",
                        "  Another bridge may be running; pass --port <port> to pick it.",
                    ]
                )
        elif known_port is not None and known_proto is not None:
            # Enough was specified to emit; we just could not confirm secure -> default 0.
            known_secure = secure if secure is not None else False
            source = "flags"
            notes.append(
                f"Could not probe {LOCAL_HOST}:{known_port}; assuming secure=0 "
                "(pass --secure to override)."
            )
        else:
            scanned = not local_scan_due or scan_available_fn()
            return _no_detection(lan_ip, inside, scanned=scanned)

    # 3. We need a LAN-reachable host to emit.
    if not emit_host:
        return Detection(
            endpoint=None,
            source=source,
            lan_ip=lan_ip,
            reachable=None,
            in_container=inside,
            notes=["Could not determine this host's LAN IP. Pass --host <ip> or --mdns."],
        )

    endpoint = Endpoint(
        host=emit_host, port=known_port, protocol=known_proto, secure=bool(known_secure)
    )

    # 4. Reachability: does the emitted host answer from here?
    reachable: bool | None = None
    if inside:
        notes.append(
            f"Running inside a container; cannot verify a phone can reach {emit_host}. "
            "Run on the host for a verified QR."
        )
    elif emit_host.endswith(".local"):
        notes.append(f"Cannot verify .local reachability from here ({emit_host}).")
    else:
        reachable = probe_fn(emit_host, endpoint.port, timeout=timeout) is not None
        if not reachable:
            notes.append(
                f"Warning: {emit_host}:{endpoint.port} did not answer from here. "
                "The phone may not connect (port not published / firewall). "
                "`tinca-tag doctor` explains why."
            )

    # This machine's firewall matters only when the QR points at this machine.
    # Checked last: own_address_fn may look a name up.
    ufw_on = (
        not inside and ufw_enabled_fn() and (not host or host == lan_ip or own_address_fn(host))
    )
    if ufw_on and reachable is not False:  # the warning above already names the firewall
        notes.append(
            "Note: the ufw firewall is on and may block the phone. If Tinca can't "
            "connect, run `tinca-tag doctor`."
        )

    return Detection(
        endpoint=endpoint,
        source=source,
        lan_ip=lan_ip,
        reachable=reachable,
        in_container=inside,
        notes=notes,
        bridges=found,
        ufw_enabled=ufw_on,
    )


__all__ = ["Detection", "FoundBridge", "bridge_choices", "detect", "DEFAULT_PORTS"]
