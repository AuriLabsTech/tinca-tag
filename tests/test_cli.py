"""CLI wiring for `tinca-tag qr`: echo, URL, output formats, exit codes.

`detect` is patched to keep these offline; the detection rungs themselves are covered by
test_detect_orchestration and the live-bridge integration suite.
"""

import pytest

from tinca_tag import cli
from tinca_tag.detect import Detection
from tinca_tag.endpoint import Endpoint

FOX = Endpoint(host="192.168.1.50", port=8765, protocol="foxglove-ws", secure=False)


def _ok_detection(endpoint=FOX, **kwargs):
    base = dict(
        endpoint=endpoint,
        source="probe (127.0.0.1:8765)",
        lan_ip="192.168.1.50",
        reachable=True,
        in_container=False,
        notes=[],
    )
    base.update(kwargs)
    return Detection(**base)


def _patch_detect(monkeypatch, detection):
    monkeypatch.setattr(cli, "detect", lambda **kwargs: detection)


def test_qr_ascii_to_stdout(monkeypatch, capsys):
    _patch_detect(monkeypatch, _ok_detection())
    assert cli.main(["qr"]) == 0
    out = capsys.readouterr()
    assert "█" in out.out  # an actual QR was drawn
    assert "detected bridge" in out.err
    assert "tinca://connect?host=192.168.1.50&port=8765&secure=0&protocol=foxglove-ws" in out.err


def test_qr_ascii_says_where_to_get_tinca(monkeypatch, capsys):
    # The QR dead-ends on a phone without Tinca; the line under it says where
    # to get the app. It goes to stderr so stdout stays the QR alone.
    _patch_detect(monkeypatch, _ok_detection())
    assert cli.main(["qr"]) == 0
    out = capsys.readouterr()
    hint = "Scan with your phone camera. No Tinca yet? Get it at https://aurilabs.tech/tinca"
    assert hint in out.err
    assert "aurilabs.tech" not in out.out


def test_qr_hint_comes_after_the_qr_when_piped(monkeypatch):
    # Piped, stdout is block-buffered and stderr is not: without a flush the line
    # meant to sit under the QR lands above it in `qr 2>&1 | tee qr.log`.
    log = []

    class Buffered:
        def __init__(self):
            self.pending = []

        def write(self, s):
            self.pending.append(s)

        def flush(self):
            log.extend(self.pending)
            self.pending.clear()

    class Unbuffered:
        def write(self, s):
            log.append(s)

        def flush(self):
            pass

    out = Buffered()
    monkeypatch.setattr(cli.sys, "stdout", out)
    monkeypatch.setattr(cli.sys, "stderr", Unbuffered())
    _patch_detect(monkeypatch, _ok_detection())
    assert cli.main(["qr"]) == 0
    out.flush()  # what the interpreter does at exit
    text = "".join(log)
    assert text.index("█") < text.index("No Tinca yet?")


def test_qr_file_output_says_where_to_get_tinca(monkeypatch, capsys, tmp_path):
    # No QR is on screen in file mode, so the line does not tell anyone to scan.
    _patch_detect(monkeypatch, _ok_detection())
    assert cli.main(["qr", "--out", str(tmp_path / "robot.png")]) == 0
    err = capsys.readouterr().err
    assert "No Tinca yet? Get it at https://aurilabs.tech/tinca" in err
    assert "Scan with your phone camera" not in err


def test_qr_failure_prints_no_install_hint(monkeypatch, capsys):
    _patch_detect(monkeypatch, _ok_detection(endpoint=None, notes=["no bridge"]))
    assert cli.main(["qr"]) == 1
    assert "aurilabs.tech" not in capsys.readouterr().err


def test_qr_name_appended_to_link(monkeypatch, capsys):
    _patch_detect(monkeypatch, _ok_detection())
    assert cli.main(["qr", "--name", "My Robot"]) == 0
    err = capsys.readouterr().err
    assert "&name=My+Robot" in err


def test_qr_writes_png(monkeypatch, capsys, tmp_path):
    _patch_detect(monkeypatch, _ok_detection())
    target = tmp_path / "robot.png"
    assert cli.main(["qr", "--out", str(target)]) == 0
    assert target.exists()
    assert target.read_bytes().startswith(b"\x89PNG\r\n")
    assert "Saved PNG QR" in capsys.readouterr().out


def test_qr_png_flag_default_filename(monkeypatch, capsys, tmp_path):
    _patch_detect(monkeypatch, _ok_detection())
    monkeypatch.chdir(tmp_path)
    assert cli.main(["qr", "--png"]) == 0
    assert (tmp_path / "tinca-qr.png").exists()


def test_qr_writes_svg(monkeypatch, capsys, tmp_path):
    _patch_detect(monkeypatch, _ok_detection())
    target = tmp_path / "robot.svg"
    assert cli.main(["qr", "--out", str(target), "--svg"]) == 0
    assert target.exists()
    assert b"<svg" in target.read_bytes()


def test_qr_out_into_a_missing_folder_is_a_clean_error(monkeypatch, capsys, tmp_path):
    # A path that cannot be written gets one line and exit 1, not a traceback.
    _patch_detect(monkeypatch, _ok_detection())
    target = tmp_path / "missing" / "robot.png"
    assert cli.main(["qr", "--out", str(target)]) == 1
    out = capsys.readouterr()
    assert f"tinca-tag: could not write {target}:" in out.err
    assert "Saved" not in out.out
    assert "aurilabs.tech" not in out.err


@pytest.mark.parametrize(
    ("flag", "name"),
    [("--svg", "robot.png"), ("--png", "robot.svg"), ("--svg", "robot.PNG")],
)
def test_qr_format_flag_clashing_with_the_out_suffix_is_refused(
    monkeypatch, capsys, tmp_path, flag, name
):
    # `--svg --out robot.png` used to write SVG text into a .png that viewers refuse.
    # The clash is refused before detection runs, and nothing is written.
    def no_detect(**kwargs):
        raise AssertionError("detection ran before the arguments were checked")

    monkeypatch.setattr(cli, "detect", no_detect)
    target = tmp_path / name
    assert cli.main(["qr", flag, "--out", str(target)]) == 2
    err = capsys.readouterr().err
    assert f"tinca-tag: {flag} does not match --out {target}" in err
    assert not target.exists()


@pytest.mark.parametrize(
    ("flags", "name", "message"),
    [
        ([], "sticker.jpg", "--out {t} asks for a .jpg file, and tinca-tag writes .png or .svg."),
        ([], "robot.txt", "--out {t} asks for a .txt file, and tinca-tag writes .png or .svg."),
        (["--png"], "sticker.JPEG", "--png does not match --out {t}. Name the file .png."),
        (["--svg"], "robot.txt", "--svg does not match --out {t}. Name the file .svg."),
    ],
)
def test_qr_out_name_it_cannot_write_is_refused(
    monkeypatch, capsys, tmp_path, flags, name, message
):
    # `--out sticker.jpg` used to write PNG bytes under a .jpg name, which a viewer or
    # print shop trusting the extension may refuse. The CLI writes only .png and .svg,
    # so another format's extension is refused before detection runs, and nothing is
    # written. The message is about the name, and a flag's own extension is the fix.
    def no_detect(**kwargs):
        raise AssertionError("detection ran before the arguments were checked")

    monkeypatch.setattr(cli, "detect", no_detect)
    target = tmp_path / name
    assert cli.main(["qr", *flags, "--out", str(target)]) == 2
    err = capsys.readouterr().err
    assert f"tinca-tag: {message.format(t=target)}" in err
    assert not target.exists()


@pytest.mark.parametrize(
    ("flags", "start"), [(["--svg"], b"<svg"), ([], b"\x89PNG"), (["--png"], b"\x89PNG")]
)
@pytest.mark.parametrize(
    "name",
    ["robot", "qr-10.0.0.5", "arm_v1.2", "robot.final", "qr-aurilabs.ai", "arm.ps", "lab.md"],
)
def test_qr_out_name_without_a_format_extension_takes_the_flag(
    monkeypatch, capsys, tmp_path, flags, start, name
):
    # A name whose dot does not end in a file format (none, an IP, a version) claims
    # no format: it takes the flag's (PNG with none).
    _patch_detect(monkeypatch, _ok_detection())
    target = tmp_path / name
    assert cli.main(["qr", *flags, "--out", str(target)]) == 0
    assert target.read_bytes().startswith(start)


def test_qr_svg_is_the_branded_card(monkeypatch, capsys, tmp_path):
    # The SVG is the Tinca card; the name titles it.
    _patch_detect(monkeypatch, _ok_detection())
    target = tmp_path / "robot.svg"
    assert cli.main(["qr", "--out", str(target), "--name", "SO-101 arm"]) == 0
    svg = target.read_text()
    assert ">SO-101 arm</text>" in svg
    assert "No Tinca yet? Get it at aurilabs.tech/tinca" in svg


def test_qr_png_stays_the_plain_code(monkeypatch, capsys, tmp_path):
    # Only the SVG is branded for now; the PNG is the plain code.
    from tinca_tag.render import png_bytes

    _patch_detect(monkeypatch, _ok_detection())
    target = tmp_path / "robot.png"
    assert cli.main(["qr", "--out", str(target)]) == 0
    url = "tinca://connect?host=192.168.1.50&port=8765&secure=0&protocol=foxglove-ws"
    assert target.read_bytes() == png_bytes(url)


def test_no_hint_drops_the_install_line_in_the_terminal(monkeypatch, capsys):
    _patch_detect(monkeypatch, _ok_detection())
    assert cli.main(["qr", "--no-hint"]) == 0
    err = capsys.readouterr().err
    assert "Scan with your phone camera." in err
    assert "aurilabs.tech" not in err


def test_no_hint_drops_the_install_line_on_the_card(monkeypatch, capsys, tmp_path):
    _patch_detect(monkeypatch, _ok_detection())
    target = tmp_path / "robot.svg"
    assert cli.main(["qr", "--out", str(target), "--no-hint"]) == 0
    assert "aurilabs.tech" not in target.read_text()
    assert "aurilabs.tech" not in capsys.readouterr().err


def test_qr_no_detection_returns_1(monkeypatch, capsys):
    det = Detection(
        endpoint=None,
        source="none",
        lan_ip="192.168.1.50",
        reachable=None,
        in_container=False,
        notes=["No ROS 2 bridge detected."],
    )
    _patch_detect(monkeypatch, det)
    assert cli.main(["qr"]) == 1
    assert "No ROS 2 bridge detected." in capsys.readouterr().err


def test_qr_invalid_host_returns_2(monkeypatch, capsys):
    # detection should never be reached; validation rejects first
    _patch_detect(monkeypatch, _ok_detection())
    assert cli.main(["qr", "--host", "ws://192.168.1.50"]) == 2
    assert "invalid --host" in capsys.readouterr().err


def test_unreachable_warning_still_emits(monkeypatch, capsys):
    det = _ok_detection(reachable=False, notes=["Warning: ... did not answer ..."])
    _patch_detect(monkeypatch, det)
    assert cli.main(["qr"]) == 0
    err = capsys.readouterr().err
    assert "reachable no" in err
    assert "did not answer" in err


def test_doctor_healthy_reports_ok_and_exits_0(monkeypatch, capsys):
    _patch_detect(monkeypatch, _ok_detection())
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "tinca-tag doctor" in out
    assert "[ok]" in out
    assert "\nReady on the robot's side." in out


def test_doctor_unreachable_reports_fail_and_exits_1(monkeypatch, capsys):
    # bridge found but the LAN probe failed; on-host, exposed bind -> firewall
    det = _ok_detection(reachable=False)
    _patch_detect(monkeypatch, det)
    monkeypatch.setattr(cli, "diagnose", _real_diagnose_with(bind="exposed"))
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "[fail]" in out
    assert "ufw allow 8765" in out
    assert "Not ready." in out


def test_doctor_no_bridge_guides_and_exits_1(monkeypatch, capsys):
    det = Detection(
        endpoint=None,
        source="none",
        lan_ip="192.168.1.50",
        reachable=None,
        in_container=False,
        notes=[],
    )
    _patch_detect(monkeypatch, det)
    monkeypatch.setattr(
        cli, "diagnose", _real_diagnose_with(ros_distro="humble", installed=["foxglove_bridge"])
    )
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "ros2 launch foxglove_bridge" in out
    assert "Not ready." in out


def _real_diagnose_with(*, bind="exposed", ros_distro=None, installed=None):
    """Wrap the real diagnose() with injected fact-gatherers for CLI-level tests."""
    from tinca_tag.diagnose import diagnose as _diagnose

    def _wrapped(detection, **kwargs):
        kwargs.setdefault("bind_status_fn", lambda port: bind)
        kwargs.setdefault("enumeration_available_fn", lambda: True)
        kwargs.setdefault("listening_count_fn", lambda: 1)
        kwargs.setdefault("ros_distro_fn", lambda: ros_distro)
        kwargs.setdefault("bridge_installed_fn", lambda distro: list(installed or []))
        return _diagnose(detection, **kwargs)

    return _wrapped


def _several_bridges():
    from tinca_tag.detect import FoundBridge

    return Detection(
        endpoint=None,
        source="probe",
        lan_ip="192.168.1.50",
        reachable=None,
        in_container=False,
        notes=[],
        bridges=[FoundBridge(9090, "rosbridge", False), FoundBridge(8766, "foxglove-ws", False)],
    )


def test_qr_with_several_bridges_lists_them_and_draws_no_qr(monkeypatch, capsys):
    _patch_detect(monkeypatch, _several_bridges())
    assert cli.main(["qr"]) == 1
    out = capsys.readouterr()
    assert "█" not in out.out  # no QR: it might point at the wrong bridge
    assert "• foxglove-ws on port 8766" in out.err
    assert "tinca-tag qr --port 8766" in out.err


def test_qr_choices_keep_the_flags_the_user_typed(monkeypatch, capsys):
    _patch_detect(monkeypatch, _several_bridges())
    assert cli.main(["qr", "--host", "192.168.1.80", "--name", "my arm", "--png"]) == 1
    err = capsys.readouterr().err
    assert "tinca-tag qr --host 192.168.1.80 --name 'my arm' --png --port 8766" in err


def test_doctor_with_several_bridges_lists_them(monkeypatch, capsys):
    _patch_detect(monkeypatch, _several_bridges())
    monkeypatch.setattr(cli, "diagnose", _real_diagnose_with(bind="exposed"))
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "• rosbridge on port 9090" in out
    assert "tinca-tag doctor --port 9090" in out


def test_doctor_choices_keep_the_flags_the_user_typed(monkeypatch, capsys):
    _patch_detect(monkeypatch, _several_bridges())
    monkeypatch.setattr(cli, "diagnose", _real_diagnose_with(bind="exposed"))
    assert cli.main(["doctor", "--timeout", "2"]) == 1
    assert "tinca-tag doctor --timeout 2 --port 9090" in capsys.readouterr().out


def test_bare_invocation_prints_help(capsys):
    assert cli.main([]) == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "tinca-tag" in capsys.readouterr().out
