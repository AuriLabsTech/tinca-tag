"""What ufw's own rule files say about the bridge's port, read when doctor runs as root.

The rule lines are copied from ufw on Ubuntu 22.04 and 24.04, which write the same format.
"""

import pytest

from tinca_tag import cli
from tinca_tag.detect import Detection, firewall, sockets
from tinca_tag.diagnose import diagnose
from tinca_tag.endpoint import Endpoint

LAN = "192.168.1.50"
ANY = "0.0.0.0/0"
# The incoming lines ufw ships in before.rules, on both Ubuntu versions.
STOCK_BEFORE = """# rules.before
*filter
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT
-A ufw-before-forward -p icmp --icmp-type echo-request -j ACCEPT
-A ufw-before-output -o lo -j ACCEPT
-A ufw-before-input -p udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m addrtype --dst-type BROADCAST -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-before-input -p udp -d 224.0.0.251 --dport 5353 -j ACCEPT
COMMIT
"""
STOCK_AFTER = """*filter
-A ufw-after-input -p udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp --dport 445 -j ufw-skip-to-policy-input
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input
COMMIT
"""


def _rule(action="allow", proto="any", port="8765", dst=ANY, sport="any", src=ANY, end="in"):
    return f"### tuple ### {action} {proto} {port} {dst} {sport} {src} {end}"


@pytest.fixture
def verdict(tmp_path):
    def run(*rules, policy="DROP", port=8765, host=LAN, before=STOCK_BEFORE, engine=""):
        etc = tmp_path / "ufw"
        etc.mkdir()
        (etc / "user.rules").write_text("*filter\n### RULES ###\n\n" + "\n".join(rules) + "\n")
        (etc / "before.rules").write_text(before)
        (etc / "after.rules").write_text(STOCK_AFTER)
        defaults = tmp_path / "default-ufw"
        defaults.write_text(f'IPV6=yes\nDEFAULT_INPUT_POLICY="{policy}"\n')
        return firewall.port_verdict(
            port, host, etc=etc, defaults=defaults, engine_fn=lambda port: engine
        )

    return run


@pytest.mark.parametrize(
    "rule",
    [
        _rule(),
        _rule(proto="tcp"),
        _rule(proto="tcp", port="8000:9000"),
        _rule(proto="tcp", port="80,8765"),
        _rule(proto="tcp", port="80,8000:9000"),
        _rule(port="any"),
        _rule("limit", proto="tcp"),
        _rule("allow_log"),
        _rule("allow_log-all"),
        _rule(dst=LAN),
        _rule(proto="tcp", end="in comment=6d7920627269646765"),
        _rule(proto="tcp", end="Foo%20Bar - in"),
        "### tuple ### allow tcp 8765 0.0.0.0/0 any 0.0.0.0/0",  # ufw's old format
    ],
)
def test_a_rule_that_covers_the_port_allows_it(verdict, rule):
    assert verdict(rule).state == "allowed"


@pytest.mark.parametrize(
    "rule",
    [
        _rule(port="9090"),
        _rule(proto="udp"),
        _rule(proto="tcp", port="8000:8764"),
        _rule(end="out"),
        _rule("route:allow"),
        _rule(dst="10.0.0.1"),
        _rule(end="in_lo"),
        _rule(src="127.0.0.0/8"),
    ],
)
def test_a_rule_for_something_else_leaves_the_port_blocked(verdict, rule):
    found = verdict(rule)
    assert found.state == "blocked"
    assert not found.by_rule  # the default policy blocks it, so `ufw allow` is enough


def test_no_rules_follow_the_default_policy(verdict):
    assert verdict().state == "blocked"


@pytest.mark.parametrize(("policy", "state"), [("ACCEPT", "allowed"), ("REJECT", "blocked")])
def test_the_default_policy_decides_without_a_rule(verdict, policy, state):
    assert verdict(policy=policy).state == state


@pytest.mark.parametrize("action", ["deny", "reject", "deny_log"])
def test_the_first_matching_rule_wins(verdict, action):
    found = verdict(_rule(action, proto="tcp", port="8000:9000"), _rule())
    assert found.state == "blocked"
    assert found.by_rule


def test_an_allow_before_a_deny_wins(verdict):
    assert verdict(_rule(), _rule("deny", port="8000:9000")).state == "allowed"


def test_a_rule_for_one_network_is_named_not_judged(verdict):
    found = verdict(_rule(src="192.168.1.0/24"))
    assert found.state == "partial"
    assert found.rules == ("allow from 192.168.1.0/24", "deny everything else")
    assert not found.by_rule


def test_a_rule_for_one_interface_is_named(verdict):
    found = verdict(_rule(end="in_wlan0"))
    assert found.state == "partial"
    assert found.rules[0] == "allow on interface wlan0"


def test_one_blocked_network_among_the_allowed_is_named(verdict):
    found = verdict(_rule("deny", port="any", src="10.9.9.0/24"), _rule())
    assert found.state == "partial"
    assert found.rules == ("deny from 10.9.9.0/24", "allow everything else")


def test_a_banned_address_does_not_count_as_the_rule_that_blocks(verdict):
    # `ufw allow` opens the port and keeps the ban; `prepend` would let 10.9.9.9 in.
    found = verdict(_rule("deny", src="10.9.9.9"))
    assert found.state == "blocked"
    assert not found.by_rule


@pytest.mark.parametrize(
    ("action", "existing"),
    [("allow", "allow"), ("deny", "deny"), ("limit", "limit"), ("allow_log", "allow log")],
)
def test_a_rule_for_exactly_this_port_is_reported(verdict, action, existing):
    # ufw skips a new rule for the port while one like it exists anywhere in the list.
    found = verdict(_rule("deny", proto="tcp", port="8000:9000"), _rule(action))
    assert found.existing == existing


def test_a_similar_rule_is_not_reported_as_the_same(verdict):
    found = verdict(_rule("deny", port="8000:9000"), _rule(proto="tcp"), _rule(src="10.0.0.0/8"))
    assert found.existing == ""


def test_a_narrow_allow_before_a_wide_allow_changes_nothing(verdict):
    assert verdict(_rule(src="10.9.9.9"), _rule()).state == "allowed"


@pytest.mark.parametrize("rule", ["### tuple ### allow tcp", _rule("shrug"), _rule(src="nonsense")])
def test_a_rule_it_cannot_read_gives_no_verdict(verdict, rule):
    assert verdict(rule, _rule()).state == "unknown"


def test_an_unknown_policy_gives_no_verdict(verdict):
    assert verdict(policy="WHATEVER").state == "unknown"


@pytest.mark.parametrize(
    "match",
    [
        "-p tcp --dport 8765 -j ACCEPT",
        "-p tcp --dport 8000: -j ACCEPT",
        "-p tcp --dport :9000 -j ACCEPT",
        "-p tcp -m multiport --dports http,8765 -j ACCEPT",
        "-p tcp -m multiport --ports 8765 -j ACCEPT",
        "-p tcp ! --dport 22 -j ACCEPT",
        "-p tcp -m conntrack --ctstate NEW --dport 8765 -j ACCEPT",
        "-i wlan0 -j ACCEPT",
        "-s 192.168.1.0/24 -j DROP",
        "-s 192.168.1.0/24 -j my-own-chain",
    ],
)
def test_a_hand_written_rule_that_may_cover_the_port_gives_no_verdict(verdict, match):
    before = STOCK_BEFORE + f"-A ufw-before-input {match}\n"
    assert verdict(before=before).state == "unknown"


@pytest.mark.parametrize(
    "line",
    [
        "-A ufw-before-input -p tcp --dport 22 -j ACCEPT",
        "-A ufw-before-input -p udp --dport 8765 -j ACCEPT",
        "-A ufw-before-input -s 10.0.0.1 -j LOG",
        "-A ufw-before-forward -i wlan0 -j ACCEPT",
        "# -A ufw-before-input -i wlan0 -j ACCEPT",
    ],
)
def test_a_hand_written_rule_for_something_else_is_ignored(verdict, line):
    assert verdict(before=STOCK_BEFORE + line + "\n").state == "blocked"


@pytest.mark.parametrize("engine", ["Docker", "Podman"])
def test_a_port_a_container_engine_publishes_gives_no_verdict(verdict, engine):
    # Measured: a port Docker publishes answers a second machine with ufw on and no rule
    # for it; one that Podman publishes is blocked. Both are forwarded, so ufw's rules for
    # incoming connections do not decide.
    found = verdict(_rule(), engine=engine)
    assert found.state == "unknown"
    assert engine in found.reason


def test_an_ipv6_host_gives_no_verdict(verdict):
    assert verdict(_rule(), host="2001:db8::7").state == "unknown"


def test_a_rule_for_one_address_is_not_guessed_for_a_name(verdict):
    found = verdict(_rule(dst="10.0.0.1"), host="robot.local")
    assert found.state == "partial"
    assert found.rules[0] == "allow to 10.0.0.1"


def test_without_root_there_is_no_verdict_to_give(tmp_path, monkeypatch):
    def refuse(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(firewall.Path, "read_text", refuse)
    found = firewall.port_verdict(8765, LAN, etc=tmp_path, engine_fn=lambda port: "")
    assert found.state == "needs-root"


def test_missing_rule_files_give_no_verdict(tmp_path):
    found = firewall.port_verdict(8765, LAN, etc=tmp_path, engine_fn=lambda port: "")
    assert found.state == "unknown"


# --- who holds the port -----------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [("docker-proxy", "Docker"), ("dockerd", "Docker"), ("conmon", "Podman"), ("python3", "")],
)
def test_a_container_engine_is_recognised_by_the_process_holding_the_port(
    tmp_path, monkeypatch, name, expected
):
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid\n"
    row = "   0: 00000000:223D 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 4242 1\n"
    (tmp_path / "net").mkdir()
    (tmp_path / "net" / "tcp").write_text(head + row)
    (tmp_path / "77" / "fd").mkdir(parents=True)
    (tmp_path / "77" / "comm").write_text(name + "\n")
    # The kernel cuts names at 15 bytes, which can split an accented letter.
    (tmp_path / "12").mkdir()
    (tmp_path / "12" / "comm").write_bytes("robot-contrôlé".encode()[:15] + b"\n")
    (tmp_path / "77" / "fd" / "3").symlink_to("socket:[4242]")
    readlink = sockets.os.readlink

    def one_closes(path):  # dockerd opens and closes others while they are read
        if str(path).endswith("/gone"):
            raise FileNotFoundError(2, "No such file or directory")
        return readlink(path)

    monkeypatch.setattr(sockets.os, "readlink", one_closes)
    monkeypatch.setattr(
        sockets.Path, "iterdir", lambda self: iter([self / "gone", self / "3"]), raising=True
    )
    monkeypatch.setattr(sockets, "PROC_NET_TCP", tmp_path / "net" / "tcp")
    assert sockets.container_engine(8765, proc=tmp_path) == expected
    assert sockets.container_engine(9090, proc=tmp_path) == ""


# --- doctor -----------------------------------------------------------------------


def _diagnose(found, **kwargs):
    detection = Detection(
        endpoint=Endpoint(host=LAN, port=8765, protocol="foxglove-ws", secure=False),
        source="probe (127.0.0.1:8765)",
        lan_ip=LAN,
        reachable=True,
        in_container=False,
        ufw_enabled=True,
    )
    return diagnose(
        detection,
        enumeration_available_fn=lambda: True,
        firewall_fn=lambda port, host: found,
        **kwargs,
    )


def _firewall_check(diag):
    (check,) = [check for check in diag.checks if check.name == "firewall"]
    return check, "\n".join(check.remediation)


def test_doctor_says_when_the_firewall_allows_the_port():
    diag = _diagnose(firewall.PortVerdict("allowed"))
    check, _ = _firewall_check(diag)
    assert check.status == "ok"
    assert "allows port 8765" in check.detail
    assert "firewall above" not in cli._doctor_summary(diag)


def test_doctor_fails_when_the_firewall_blocks_the_port():
    diag = _diagnose(firewall.PortVerdict("blocked"))
    check, text = _firewall_check(diag)
    assert check.status == "fail"
    assert diag.exit_code == 1
    assert "sudo ufw allow 8765" in text


@pytest.mark.parametrize(
    ("existing", "commands"),
    [
        ("", ["sudo ufw prepend allow 8765"]),
        ("deny", ["sudo ufw delete deny 8765", "sudo ufw prepend allow 8765"]),
    ],
)
def test_doctor_puts_the_port_ahead_of_a_rule_that_blocks_it(existing, commands):
    # `ufw allow` adds its rule at the end, after the one that blocks, and changes nothing.
    # Deleting the blocking rule could open other ports it covers.
    found = firewall.PortVerdict("blocked", by_rule=True, existing=existing)
    check, _ = _firewall_check(_diagnose(found))
    assert [line.strip() for line in check.remediation if "sudo" in line] == commands


def test_doctor_lists_rules_that_depend_on_where_the_phone_is():
    rules = ("allow from 192.168.1.0/24", "deny everything else")
    diag = _diagnose(firewall.PortVerdict("partial", rules=rules))
    check, text = _firewall_check(diag)
    assert check.status == "warn"
    assert diag.exit_code == 0
    assert all(rule in text for rule in rules)


def test_doctor_shortens_a_long_list_of_rules():
    # Tools such as fail2ban can add one deny rule per address.
    rules = tuple(f"deny from 203.0.113.{n}" for n in range(200)) + ("allow everything else",)
    _, text = _firewall_check(_diagnose(firewall.PortVerdict("partial", rules=rules)))
    assert len(text.splitlines()) < 15
    assert "allow everything else" in text
    assert "195 more" in text


def test_doctor_always_shows_the_rule_that_lets_someone_in():
    bans = tuple(f"deny from 203.0.113.{n}" for n in range(8))
    rules = (*bans, "allow from 192.168.1.0/24", "deny everything else")
    _, text = _firewall_check(_diagnose(firewall.PortVerdict("partial", rules=rules)))
    assert "allow from 192.168.1.0/24" in text
    assert "4 more" in text


def test_doctor_does_not_open_the_port_to_banned_addresses():
    rules = ("deny from 203.0.113.7", "allow everything else")
    found = firewall.PortVerdict("partial", existing="allow", rules=rules)
    _, text = _firewall_check(_diagnose(found))
    assert "prepend" not in text
    assert "ufw allow" not in text
    assert "sudo ufw status numbered" in text


def test_doctor_gives_no_verdict_on_a_rule_it_cannot_judge():
    check, text = _firewall_check(_diagnose(firewall.PortVerdict("unknown", reason="odd rule")))
    assert check.status == "warn"
    assert "odd rule" in check.detail + text


def test_doctor_without_root_prints_the_command_that_reads_the_rules():
    command = "sudo /home/bob/.local/bin/tinca-tag doctor"
    diag = _diagnose(firewall.PortVerdict("needs-root"), sudo_rerun=command)
    check, text = _firewall_check(diag)
    assert check.status == "warn"
    assert command in text


# --- the sudo command -------------------------------------------------------------


def test_the_sudo_command_has_the_full_path_and_the_same_flags(monkeypatch, tmp_path):
    # pipx installs into the user's own folder, which sudo does not search.
    script = tmp_path / "my bin" / "tinca-tag"
    script.parent.mkdir()
    script.write_text("#!/bin/sh\n")
    script.chmod(0o755)
    expected = f"sudo '{script}' doctor --port 9091"
    monkeypatch.setattr(cli.sys, "argv", [str(script)])
    assert cli._sudo_command(["doctor", "--port", "9091"]) == expected
    monkeypatch.setattr(cli.sys, "argv", ["tinca-tag"])
    monkeypatch.setenv("PATH", str(script.parent))
    assert cli._sudo_command(["doctor", "--port", "9091"]) == expected


def test_the_sudo_command_carries_a_pip_user_install(monkeypatch):
    # Seen on Ubuntu 22.04 after a plain `pip install`: root's Python does not look in the
    # user's ~/.local, and the bare command ends in ModuleNotFoundError.
    home = str(cli.Path(cli.__file__).resolve().parent.parent)
    monkeypatch.setattr(cli.site, "getusersitepackages", lambda: home)
    monkeypatch.setattr(cli.sys, "argv", ["/home/bob/.local/bin/tinca-tag"])
    expected = ["sudo", "env", f"PYTHONPATH={home}", "/home/bob/.local/bin/tinca-tag", "doctor"]
    assert cli.shlex.split(cli._sudo_command(["doctor"])) == expected


def test_the_sudo_command_for_a_module_run_uses_this_python(monkeypatch):
    monkeypatch.setattr(cli.sys, "argv", ["/x/tinca_tag/cli.py"])
    monkeypatch.setattr(cli.sys, "executable", "/venv/bin/python")
    assert cli._sudo_command(["doctor"]) == "sudo /venv/bin/python -m tinca_tag.cli doctor"
