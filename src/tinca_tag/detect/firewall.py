"""Is the ufw firewall switched on here?

A probe from this machine cannot tell: Linux carries traffic to an own address over
loopback, which ufw always accepts, so the bridge answers here even when a phone is
blocked. ufw's on/off setting is world-readable; its rules and ``ufw status`` need root.
So this says that the firewall may block the phone, never that it does.
"""

from __future__ import annotations

from pathlib import Path

UFW_CONF = Path("/etc/ufw/ufw.conf")


def ufw_enabled(conf: Path = UFW_CONF) -> bool:
    """True when ufw's config says it is on; False when off, absent or unreadable."""
    try:
        text = conf.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    enabled = False
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == "ENABLED":
            enabled = value.strip().strip("\"'").lower() == "yes"
    return enabled
