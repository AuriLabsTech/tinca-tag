"""Is the ufw firewall on here, and does it let a phone reach the bridge's port?

A probe from this machine cannot tell: Linux carries traffic to an own address over
loopback, which ufw always accepts, so the bridge answers here even when a phone is
blocked. ufw's on/off setting is world-readable (:func:`ufw_enabled`); its rules are not,
so :func:`port_verdict` answers only when run as root. Both only read ufw's files: no
command is run and nothing is changed.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from . import sockets

UFW_CONF = Path("/etc/ufw/ufw.conf")
UFW_ETC = Path("/etc/ufw")
UFW_DEFAULTS = Path("/etc/default/ufw")

_TUPLE = "### tuple ###"  # ufw keeps each rule in this form above the iptables lines
_ALLOW = ("allow", "limit")
_DENY = ("deny", "reject")
_POLICIES = {"ACCEPT": "allow", "DROP": "deny", "REJECT": "deny"}


def ufw_enabled(conf: Path = UFW_CONF) -> bool:
    """True when ufw's config says it is on; False when off, absent or unreadable."""
    try:
        text = conf.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return _setting(text, "ENABLED").lower() == "yes"


def _setting(text: str, wanted: str) -> str:
    """The value of a shell-style ``KEY="value"`` line; empty when absent."""
    found = ""
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == wanted:
            found = value.strip().strip("\"'")
    return found


@dataclass(frozen=True)
class PortVerdict:
    """What ufw's rules say about a phone connecting to one TCP port."""

    # "partial": it depends on where the phone connects from, see ``rules``.
    # "unknown": something here cannot be judged, see ``reason``.
    state: Literal["allowed", "blocked", "partial", "unknown", "needs-root"]
    # A rule denies the port to everyone. ``ufw allow`` appends, so it would not get past
    # it. False for a rule against some addresses: `ufw allow` works and keeps that ban.
    by_rule: bool = False
    # The action of a rule for exactly this port, open to all, as typed ("allow log").
    # ufw will not add another one while it is there, not even ahead of a deny rule.
    existing: str = ""
    rules: tuple[str, ...] = ()  # "partial" only: in ufw's order, the first match wins
    reason: str = ""


@dataclass(frozen=True)
class _Rule:
    action: str  # "allow" or "deny"
    only: str  # which connections it covers, e.g. "from 10.0.0.0/8"; empty means all
    exact: str = ""  # the action as typed, when written as `ufw <action> <port>`


def port_verdict(
    port: int,
    host: str,
    *,
    etc: Path = UFW_ETC,
    defaults: Path = UFW_DEFAULTS,
    engine_fn=sockets.container_engine,
) -> PortVerdict:
    """Would ufw let another machine connect to ``port`` at ``host`` (this machine)?"""
    try:
        user_rules = _read(etc / "user.rules")
        hand_written = _read(etc / "before.rules") + "\n" + _read(etc / "after.rules")
        policy = _POLICIES.get(_setting(_read(defaults), "DEFAULT_INPUT_POLICY").upper())
    except PermissionError:
        return PortVerdict("needs-root")
    except OSError:
        return PortVerdict("unknown", reason="ufw's rule files could not be read")

    engine = engine_fn(port)
    if engine:
        return PortVerdict(
            "unknown",
            reason=f"{engine} publishes this port, so ufw's rules for it may not apply",
        )
    if ":" in host:
        return PortVerdict("unknown", reason="doctor reads ufw's IPv4 rules only")
    if any(_may_decide(line, port) for line in hand_written.splitlines()):
        return PortVerdict(
            "unknown",
            reason=f"{etc}/before.rules or after.rules has an added rule that may cover this port",
        )
    if policy is None:
        return PortVerdict("unknown", reason=f"no default policy found in {defaults}")
    try:
        rules = _rules_for(user_rules, port, host)
    except ValueError as exc:
        return PortVerdict("unknown", reason=f"doctor cannot read this ufw rule: {exc}")
    return _decide(rules, policy)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _decide(rules: list[_Rule], policy: str) -> PortVerdict:
    narrow: list[_Rule] = []
    last, last_is_rule = policy, False
    for rule in rules:
        if not rule.only:  # covers every connection: nothing after it is reached
            last, last_is_rule = rule.action, True
            break
        narrow.append(rule)
    by_rule = last == "deny" and last_is_rule
    existing = next((rule.exact for rule in rules if rule.exact), "")
    if any(rule.action != last for rule in narrow):
        listed = [f"{rule.action} {rule.only}" for rule in narrow]
        listed.append(f"{last} everything else")
        return PortVerdict("partial", by_rule, existing, tuple(listed))
    if last == "allow":
        return PortVerdict("allowed", existing=existing)
    return PortVerdict("blocked", by_rule, existing)


def _rules_for(text: str, port: int, host: str) -> list[_Rule]:
    """The incoming rules that cover ``port``, in order. ``ValueError`` names a bad line."""
    rules = []
    for line in text.splitlines():
        if not line.startswith(_TUPLE):
            continue
        body = line[len(_TUPLE) :].partition(" comment=")[0].strip()
        try:
            rule = _parse_rule(body.split(), port, host)
        except ValueError as exc:
            raise ValueError(body) from exc
        if rule:
            rules.append(rule)
    return rules


def _parse_rule(fields: list[str], port: int, host: str) -> _Rule | None:
    """One rule, or ``None`` when it is not about a phone connecting to ``port``.

    Fields: action, protocol, port, address, source port, source, then optionally two
    application names, then the direction (absent in files from old ufw versions).
    """
    if not 6 <= len(fields) <= 9:
        raise ValueError("unexpected number of fields")
    action, proto, dport, dst, sport, src = fields[:6]
    direction, _, interface = (fields[-1] if len(fields) in (7, 9) else "in").partition("_")
    if action.startswith("route:") or direction == "out" or proto not in ("any", "tcp"):
        return None
    if direction != "in":
        raise ValueError("unknown direction")
    if not _covers(dport, port):
        return None
    typed = action.replace("_", " ")  # allow_log, deny_log-all
    action = typed.partition(" ")[0]
    if action not in _ALLOW + _DENY:
        raise ValueError("unknown action")
    exact = proto == "any" and dport == str(port) and len(fields) < 8  # 8 or 9: an app rule

    only = []
    source = ipaddress.ip_network(src, strict=False)
    if source.is_loopback or interface == "lo":
        return None  # this machine talking to itself, never a phone
    if source.prefixlen:
        only.append(f"from {src}")
    if sport != "any":
        only.append(f"from source port {sport}")
    if interface:
        only.append(f"on interface {interface}")
    target = ipaddress.ip_network(dst, strict=False)
    if target.prefixlen:
        exact = False
        try:
            address = ipaddress.ip_address(host)
        except ValueError:  # a name: which address the phone will use is not known here
            only.append(f"to {dst}")
        else:
            if address not in target:
                return None
    return _Rule(
        "allow" if action in _ALLOW else "deny",
        " ".join(only),
        typed if exact and not only else "",
    )


def _covers(spec: str, port: int) -> bool:
    """Is ``port`` in a port list such as ``8765``, ``80,8000:9000`` or ``any``?

    iptables also takes ranges with an open end, ``8000:`` or ``:9000``.
    """
    if spec == "any":
        return True
    ranges = []
    for part in spec.split(","):
        first, colon, last = part.partition(":")
        if colon:
            ranges.append((int(first or 0), int(last or 65535)))
        else:
            ranges.append((int(first), int(first)))
    return any(first <= port <= last for first, last in ranges)


# The chains that see incoming connections, in before.rules and after.rules.
_INPUT_CHAINS = ("INPUT", "ufw-before-input", "ufw-not-local", "ufw-after-input")
_PORT_FLAGS = (
    "--dport",
    "--dports",
    "--destination-port",
    "--destination-ports",
    "--ports",
)
# Written by ufw itself: what is left of the traffic not addressed to this machine.
_STOCK_DROP = "-A ufw-not-local -j DROP"


def _may_decide(line: str, port: int) -> bool:
    """May this iptables line decide about a new TCP connection to ``port``?

    True unless it surely does not, so that a rule someone added by hand is never
    overlooked. False for every line ufw ships in these files.
    """
    words = line.replace("=", " ").split()
    if len(words) < 2 or words[0] not in ("-A", "-I") or words[1] not in _INPUT_CHAINS:
        return False
    if " ".join(words) == _STOCK_DROP:
        return False
    options = dict(zip(words, words[1:]))
    target = options.get("-j") or options.get("--jump") or options.get("-g") or ""
    if target in ("", "LOG", "NFLOG", "RETURN") or target.startswith("ufw-"):
        return False
    if "!" in words:  # a negation turns the tests below around
        return True
    if (options.get("-p") or options.get("--protocol") or "tcp") not in ("tcp", "all", "6", "0"):
        return False
    if (options.get("-i") or options.get("--in-interface")) == "lo":
        return False
    states = options.get("--ctstate") or options.get("--state")
    if states and not {"NEW", "UNTRACKED"} & set(states.split(",")):
        return False
    ports = [options[flag] for flag in _PORT_FLAGS if flag in options]
    try:
        return all(_covers(spec, port) for spec in ports)
    except ValueError:  # a service name, e.g. "http": it may be this port
        return True
