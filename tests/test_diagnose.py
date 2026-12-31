"""diagnose() decision tree: the pure logic behind `tinca-tag doctor`.

Fact-gatherers are injected (bind status / proc availability / listening count / ROS
env / installed bridges), so every branch runs with no network and no containers. The
doctor vantage integration tests cover the two container-only modes (port-not-published,
installed-but-not-running).
"""

from tinca_tag.detect import Detection
from tinca_tag.diagnose import Check, Diagnosis, diagnose
from tinca_tag.endpoint import Endpoint

FOX = Endpoint(host="192.168.1.50", port=8765, protocol="foxglove-ws", secure=False)
ROS = Endpoint(host="192.168.1.50", port=9090, protocol="rosbridge", secure=False)


def _found(endpoint=FOX, *, reachable=True, in_container=False, lan_ip="192.168.1.50"):
    return Detection(
        endpoint=endpoint,
        source=f"probe (127.0.0.1:{endpoint.port})",
        lan_ip=lan_ip,
        reachable=reachable,
        in_container=in_container,
        notes=[],
    )


def _none(*, lan_ip="192.168.1.50", in_container=False):
    return Detection(
        endpoint=None,
        source="none",
        lan_ip=lan_ip,
        reachable=None,
        in_container=in_container,
        notes=[],
    )


def _diagnose(detection, **overrides):
    kwargs = dict(
        host=None,
        port=None,
        bind_status_fn=lambda port: "exposed",
        enumeration_available_fn=lambda: True,
        listening_count_fn=lambda: 2,
        ros_distro_fn=lambda: "humble",
        bridge_installed_fn=lambda distro: ["foxglove_bridge"],
    )
    kwargs.update(overrides)
    return diagnose(detection, **kwargs)


def _check(diag: Diagnosis, name: str) -> Check:
    for check in diag.checks:
        if check.name == name:
            return check
    raise AssertionError(f"no check named {name!r} in {[c.name for c in diag.checks]}")


def _remediation(check: Check) -> str:
    return "\n".join(check.remediation)


# --- bridge found: reachability ladder (bind, firewall, container) ---------------


def test_reachable_on_host_is_healthy():
    diag = _diagnose(_found())
    assert _check(diag, "bridge").status == "ok"
    assert _check(diag, "vantage").status == "ok"
    assert _check(diag, "reachable").status == "ok"
    assert diag.healthy is True
    assert diag.exit_code == 0


def test_unreachable_loopback_bound_names_bind_fix():
    diag = _diagnose(_found(reachable=False), bind_status_fn=lambda port: "loopback")
    reach = _check(diag, "reachable")
    assert reach.status == "fail"
    assert "loopback" in reach.detail.lower()
    assert "0.0.0.0" in _remediation(reach)
    assert diag.exit_code == 1


def test_unreachable_exposed_bind_names_firewall():
    diag = _diagnose(_found(reachable=False), bind_status_fn=lambda port: "exposed")
    reach = _check(diag, "reachable")
    assert reach.status == "fail"
    assert "firewall" in reach.detail.lower()
    assert "ufw allow 8765" in _remediation(reach)
    assert "curl http://localhost:8765/" in _remediation(reach)
    assert diag.exit_code == 1


def test_in_container_warns_and_steers_to_host_without_failing():
    diag = _diagnose(_found(reachable=None, in_container=True))
    vantage = _check(diag, "vantage")
    assert vantage.status == "warn"
    assert "container" in vantage.detail.lower()
    assert "host" in _remediation(vantage).lower()
    # a warn does not fail the run: only a fail sets exit code 1
    assert _check(diag, "reachable").status == "warn"
    assert diag.exit_code == 0


# --- no bridge: installed? running? ROS present? ----------------------------------


def test_no_bridge_installed_not_running_prints_foxglove_launch():
    diag = _diagnose(_none(), bridge_installed_fn=lambda distro: ["foxglove_bridge"])
    bridge = _check(diag, "bridge")
    assert bridge.status == "fail"
    assert "not running" in bridge.detail.lower()
    assert (
        "ros2 launch foxglove_bridge foxglove_bridge_launch.xml port:=8765 include_hidden:=true"
    ) in _remediation(bridge)
    assert diag.exit_code == 1


def test_no_bridge_installed_rosbridge_prints_its_launch():
    diag = _diagnose(_none(), bridge_installed_fn=lambda distro: ["rosbridge_server"])
    bridge = _check(diag, "bridge")
    assert (
        "ros2 launch rosbridge_server rosbridge_websocket_launch.xml port:=9090"
        " send_action_goals_in_new_thread:=true call_services_in_new_thread:=true"
    ) in _remediation(bridge)


# rosbridge on Humble (2.0.8) defaults both to false, so a cancel waits behind the
# running goal (measured by ros-mobile-bridge, 2026-10-14). Every printed rosbridge
# launch carries both; newer distros already default them to true.
_THREADED = "send_action_goals_in_new_thread:=true call_services_in_new_thread:=true"


def test_no_bridge_not_installed_rosbridge_alternative_is_threaded():
    diag = _diagnose(_none(), bridge_installed_fn=lambda distro: [])
    rem = _remediation(_check(diag, "bridge"))
    rosbridge_lines = [line for line in rem.splitlines() if "ros2 launch rosbridge_server" in line]
    assert rosbridge_lines and all(_THREADED in line for line in rosbridge_lines)


def test_loopback_bind_fix_for_rosbridge_is_threaded():
    diag = _diagnose(_found(ROS, reachable=False), bind_status_fn=lambda port: "loopback")
    rem = _remediation(_check(diag, "reachable"))
    assert "address:=0.0.0.0 port:=9090" in rem
    assert _THREADED in rem


def test_foxglove_launch_has_no_rosbridge_args():
    diag = _diagnose(_found(reachable=False), bind_status_fn=lambda port: "loopback")
    assert "new_thread" not in _remediation(_check(diag, "reachable"))


# foxglove_bridge hides every action endpoint (`_action/...`) unless include_hidden
# is true, so a stock launch has no goal, cancel or status.
def test_loopback_bind_fix_for_foxglove_includes_hidden():
    diag = _diagnose(_found(reachable=False), bind_status_fn=lambda port: "loopback")
    rem = _remediation(_check(diag, "reachable"))
    assert "address:=0.0.0.0 port:=8765 include_hidden:=true" in rem


def test_no_bridge_not_installed_foxglove_launch_includes_hidden():
    diag = _diagnose(_none(), bridge_installed_fn=lambda distro: [])
    rem = _remediation(_check(diag, "bridge"))
    foxglove_lines = [line for line in rem.splitlines() if "ros2 launch foxglove_bridge" in line]
    assert foxglove_lines and all("include_hidden:=true" in line for line in foxglove_lines)


def test_no_bridge_not_installed_recommends_foxglove_apt():
    diag = _diagnose(_none(), bridge_installed_fn=lambda distro: [])
    bridge = _check(diag, "bridge")
    assert bridge.status == "fail"
    assert "no bridge installed" in bridge.detail.lower()
    rem = _remediation(bridge)
    assert "sudo apt install ros-humble-foxglove-bridge" in rem
    # foxglove is the default recommendation; rosbridge is only the alternative
    assert rem.index("foxglove") < rem.index("rosbridge")


def test_no_bridge_mentions_container_publish():
    # port-not-published surfaces here from the on-host vantage (the Troubleshooting
    # page's Docker step)
    rem = _remediation(_check(_diagnose(_none()), "bridge"))
    assert "network_mode: host" in rem
    assert "unpublished port" in rem


def test_no_ros_links_docs_without_apt_wall():
    diag = _diagnose(_none(), ros_distro_fn=lambda: None, bridge_installed_fn=lambda d: [])
    bridge = _check(diag, "bridge")
    assert bridge.status == "fail"
    assert "ros 2" in bridge.detail.lower()
    rem = _remediation(bridge)
    assert "apt install" not in rem  # no install wall when ROS is absent
    # docs links instead: how to install ROS 2, and Tinca's Troubleshooting page
    assert "https://docs.ros.org/" in rem
    assert "https://aurilabs.tech/tinca/docs/troubleshooting" in rem


# --- no bridge: conditional false-negative hint ------------------------------


def test_hint_absent_when_on_host_scan_found_nothing():
    diag = _diagnose(_none())  # on-host Linux, enumerated fine
    hint = _remediation(_check(diag, "bridge")) + _check(diag, "bridge").detail
    assert "--port" not in hint


def test_hint_suggests_port_for_remote_target():
    diag = _diagnose(_none(), host="10.0.0.9")
    assert any("--port" in "\n".join(c.remediation) for c in diag.checks)


def test_hint_suggests_port_when_ports_cannot_be_enumerated():
    diag = _diagnose(_none(), enumeration_available_fn=lambda: False)
    text = "\n".join("\n".join(c.remediation) for c in diag.checks)
    assert "--port" in text
    # A failed scan on a supported OS (nettop timing out on macOS) is not the OS's
    # fault; the hint must not say it is.
    assert "this OS" not in text


def test_found_bridge_warns_when_ports_cannot_be_enumerated():
    # Seen live on macOS: a default-port bridge was found while the scan that
    # would have shown a second one could not run. Still exit 0: the found bridge works.
    diag = _diagnose(_found(ROS), enumeration_available_fn=lambda: False)
    scan = _check(diag, "scan")
    assert scan.status == "warn"
    assert "only 9090 and 8765 were tried" in scan.detail
    assert "--port <port>" in _remediation(scan)
    assert diag.exit_code == 0


def test_found_bridge_has_no_scan_check_when_ports_were_listed():
    diag = _diagnose(_found(ROS))
    assert "scan" not in [c.name for c in diag.checks]


def test_found_bridge_has_no_scan_check_for_explicit_port_or_host():
    for overrides in ({"port": 9090}, {"host": "10.0.0.9"}):
        diag = _diagnose(_found(ROS), enumeration_available_fn=lambda: False, **overrides)
        assert "scan" not in [c.name for c in diag.checks]


def test_hint_surfaces_scan_cap_truncation():
    diag = _diagnose(_none(), listening_count_fn=lambda: 40)  # over the 25-port cap
    joined = "\n".join("\n".join(c.remediation) + c.detail for c in diag.checks)
    assert "--port" in joined
    assert "25" in joined


# --- exit-code semantics ----------------------------------------------------------


def test_several_bridges_fail_the_bridge_check_with_choices():
    from tinca_tag.detect import FoundBridge

    det = _none()
    det.bridges = [FoundBridge(9090, "rosbridge", False), FoundBridge(8766, "foxglove-ws", False)]
    diag = _diagnose(det)
    bridge = next(c for c in diag.checks if c.name == "bridge")
    assert bridge.status == "fail"
    assert "2 bridges" in bridge.detail
    text = "\n".join(bridge.remediation)
    assert "tinca-tag doctor --port 8766" in text
    assert "install" not in text.lower()  # not the no-bridge advice
    assert diag.exit_code == 1


def test_exit_code_is_one_iff_any_fail():
    assert _diagnose(_found()).exit_code == 0
    assert _diagnose(_found(reachable=None, in_container=True)).exit_code == 0  # warn only
    assert _diagnose(_found(reachable=False)).exit_code == 1
    assert _diagnose(_none()).exit_code == 1
