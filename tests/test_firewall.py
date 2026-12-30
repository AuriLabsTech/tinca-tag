"""The ufw warning: a blocked phone must not be told that all is well.

Seen live with real bridges: with ufw on and the port not allowed, a second machine could
not connect while doctor said "Ready. The phone can reach this bridge." The probe of this
host's own address travels over loopback, which ufw always accepts.
"""

import pytest

from tinca_tag import cli
from tinca_tag.detect import Detection, detect, firewall, lan
from tinca_tag.detect.ws import ProbeResult
from tinca_tag.diagnose import diagnose
from tinca_tag.endpoint import Endpoint

LAN = "192.168.1.50"
UFW_CONF = "# /etc/ufw/ufw.conf\n#\n\n# Set to yes to start on boot.\nENABLED={}\n\nLOGLEVEL=low\n"


# --- reading ufw.conf -------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"), [("yes", True), ("no", False), ('"yes"', True), ("YES", True)]
)
def test_ufw_enabled_reads_the_setting(tmp_path, value, expected):
    conf = tmp_path / "ufw.conf"
    conf.write_text(UFW_CONF.format(value))
    assert firewall.ufw_enabled(conf) is expected


def test_ufw_enabled_ignores_a_commented_setting(tmp_path):
    conf = tmp_path / "ufw.conf"
    conf.write_text("# ENABLED=yes\nENABLED=no\n")
    assert firewall.ufw_enabled(conf) is False


def test_ufw_enabled_is_false_without_ufw(tmp_path):
    assert firewall.ufw_enabled(tmp_path / "missing.conf") is False


# --- detect() ---------------------------------------------------------------------


def _detect(*, ufw=True, inside=False, **kwargs):
    return detect(
        probe_fn=lambda host, port, timeout: (
            ProbeResult("foxglove-ws", False) if port == 8765 else None
        ),
        lan_ip_fn=lambda: LAN,
        mdns_fn=lambda: "robot.local",
        ports_fn=lambda: [],
        in_container_fn=lambda: inside,
        scan_available_fn=lambda: True,
        ufw_enabled_fn=lambda: ufw,
        **kwargs,
    )


@pytest.mark.parametrize("kwargs", [{}, {"mdns": True}, {"host": LAN}])
def test_detect_notes_an_active_firewall_on_this_machine(kwargs):
    det = _detect(**kwargs)
    assert det.ufw_enabled is True
    notes = "\n".join(det.notes)
    assert "ufw" in notes
    assert "tinca-tag doctor" in notes


@pytest.mark.parametrize("kwargs", [{"ufw": False}, {"inside": True}, {"host": "10.0.0.9"}])
def test_detect_is_silent_when_the_firewall_is_off_or_not_the_robots(kwargs):
    det = _detect(**kwargs)
    assert det.ufw_enabled is False
    assert "ufw" not in "\n".join(det.notes)


def test_detect_notes_the_firewall_for_this_machines_other_address():
    # Ethernet is the default route, the phone is on the robot's own hotspot.
    det = _detect(host="192.168.50.1", own_address_fn=lambda host: host == "192.168.50.1")
    assert det.ufw_enabled is True


def test_own_address_knows_this_machines_addresses_and_name(monkeypatch):
    monkeypatch.setattr(lan.socket, "gethostname", lambda: "Robot.lan")
    for host in ("127.0.0.1", "robot.local", "ROBOT.local.", "robot", "robot.lan"):
        assert lan.is_own_address(host) is True, host


def test_own_address_rejects_other_machines_without_a_lookup(monkeypatch):
    def no_lookup(*args, **kwargs):
        raise AssertionError("an address or a .local name was looked up")

    monkeypatch.setattr(lan.socket, "getaddrinfo", no_lookup)
    # 192.0.2.0/24 and 2001:db8::/32 are reserved for documentation: never assigned here.
    for host in ("192.0.2.7", "2001:db8::7", "other-robot.local", "other-robot.local."):
        assert lan.is_own_address(host) is False, host


@pytest.mark.parametrize(("address", "expected"), [("127.0.0.1", True), ("192.0.2.7", False)])
def test_own_address_follows_a_dns_name(monkeypatch, address, expected):
    # The router's DNS, or /etc/hosts, may give this machine a name it does not know.
    monkeypatch.setattr(lan.socket, "gethostname", lambda: "robot")
    monkeypatch.setattr(
        lan.socket, "getaddrinfo", lambda *args, **kwargs: [(2, 2, 17, "", (address, 0))]
    )
    assert lan.is_own_address("arm.home") is expected


def test_own_address_is_false_for_a_name_nobody_knows(monkeypatch):
    def unknown(*args, **kwargs):
        raise lan.socket.gaierror("not known")

    monkeypatch.setattr(lan.socket, "getaddrinfo", unknown)
    assert lan.is_own_address("nowhere.home") is False


def test_detect_looks_no_name_up_when_the_firewall_is_off():
    def no_lookup(host):
        raise AssertionError("checked the host with ufw off")

    assert _detect(ufw=False, host="arm.home", own_address_fn=no_lookup).ufw_enabled is False


# --- doctor -----------------------------------------------------------------------


def _detection(**kwargs):
    base = dict(
        endpoint=Endpoint(host=LAN, port=8765, protocol="foxglove-ws", secure=False),
        source="probe (127.0.0.1:8765)",
        lan_ip=LAN,
        reachable=True,
        in_container=False,
        ufw_enabled=True,
    )
    base.update(kwargs)
    return Detection(**base)


def _diagnose(detection, *, bind="exposed"):
    return diagnose(
        detection,
        bind_status_fn=lambda port: bind,
        enumeration_available_fn=lambda: True,
        listening_count_fn=lambda: 1,
        ros_distro_fn=lambda: "humble",
        bridge_installed_fn=lambda distro: ["foxglove_bridge"],
        firewall_fn=lambda port, host: firewall.PortVerdict("needs-root"),
        sudo_rerun="sudo /home/bob/.local/bin/tinca-tag doctor",
    )


def _firewall_checks(diag):
    return [check for check in diag.checks if check.name == "firewall"]


def test_doctor_warns_about_an_active_firewall_without_failing():
    diag = _diagnose(_detection())
    (check,) = _firewall_checks(diag)
    assert check.status == "warn"
    assert "sudo /home/bob/.local/bin/tinca-tag doctor" in "\n".join(check.remediation)
    assert diag.exit_code == 0  # the port may well be allowed already: not a failure


def test_doctor_has_no_firewall_check_when_ufw_is_off():
    assert _firewall_checks(_diagnose(_detection(ufw_enabled=False))) == []


def test_doctor_warns_beside_the_loopback_fix():
    # Once rebound to 0.0.0.0, the firewall is the next thing in the way.
    assert _firewall_checks(_diagnose(_detection(reachable=False), bind="loopback"))


@pytest.mark.parametrize("bind", ["exposed", "absent"])
def test_doctor_does_not_give_the_firewall_advice_twice(bind):
    diag = _diagnose(_detection(reachable=False), bind=bind)
    text = "\n".join(line for check in diag.checks for line in check.remediation)
    assert text.count("ufw allow 8765") == 1


# --- what the commands print ------------------------------------------------------


def _run(monkeypatch, capsys, command, detection):
    monkeypatch.setattr(cli, "detect", lambda **kwargs: detection)
    monkeypatch.setattr(cli, "diagnose", lambda det, **kwargs: _diagnose(det))
    assert cli.main([command]) == 0
    captured = capsys.readouterr()
    return captured.out + captured.err


@pytest.mark.parametrize("ufw", [True, False])
def test_doctor_never_claims_the_phone_can_connect(monkeypatch, capsys, ufw):
    out = _run(monkeypatch, capsys, "doctor", _detection(ufw_enabled=ufw))
    assert "phone can reach" not in out
    assert "robot's side" in out


def test_doctor_summary_points_at_the_firewall_warning(monkeypatch, capsys):
    summary = _run(monkeypatch, capsys, "doctor", _detection()).strip().splitlines()[-1]
    assert "firewall" in summary


def test_qr_says_where_the_bridge_was_reached_from(monkeypatch, capsys):
    out = _run(monkeypatch, capsys, "qr", _detection())
    assert "reachable yes, from this machine" in out
