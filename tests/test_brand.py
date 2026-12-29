"""The branded SVG: the QR on a Tinca card, with the install line on the card.

The round-trip rasterizes the real SVG file with resvg and decodes it with zxing-cpp,
so what is tested is what a phone camera sees on screen or on a print. A must-fail
control (the centre cleared twice as wide) proves the decode check can fail.
"""

import io
import xml.etree.ElementTree as ET

import pytest

from tinca_tag.endpoint import Endpoint
from tinca_tag.render.brand import branded_svg
from tinca_tag.render.url import connect_url

resvg = pytest.importorskip("resvg_py")
zxingcpp = pytest.importorskip("zxingcpp")
PIL_Image = pytest.importorskip("PIL.Image")

URL = connect_url(Endpoint(host="192.168.1.50", port=9090, protocol="rosbridge", secure=False))
NAMED = connect_url(
    Endpoint(host="10.0.0.2", port=8765, protocol="foxglove-ws", secure=True), name="SO-101 arm"
)
HINT = "No Tinca yet? Get it at aurilabs.tech/tinca"


def _decode(svg: str) -> list[str]:
    # A module is 10 SVG units; zoom 0.8 renders it 8 px wide whatever the code's size.
    # At about 6 px zxing fails on grid alignment even for a plain code, so smaller
    # would measure the harness, not the design.
    png = resvg.svg_to_bytes(svg_string=svg, zoom=0.8, background="#ffffff")
    image = PIL_Image.open(io.BytesIO(png))
    return [r.text for r in zxingcpp.read_barcodes(image)]


@pytest.mark.parametrize("url", [URL, NAMED])
def test_branded_svg_decodes_to_the_link(url):
    assert _decode(branded_svg(url)) == [url]


def test_branded_svg_decodes_without_card_text():
    assert _decode(branded_svg(URL, hint=False)) == [URL]


def test_branded_svg_survives_a_soft_print():
    # A grey, blurred copy stands in for a cheap print seen by a phone. Bright gold
    # eye rings (#E0A800) fail here while darker ones pass: the finder eyes are what a
    # camera locks onto first, so their contrast is what a soft print takes away.
    from PIL import ImageFilter

    png = resvg.svg_to_bytes(svg_string=branded_svg(URL), zoom=0.8, background="#ffffff")
    soft = PIL_Image.open(io.BytesIO(png)).convert("L").filter(ImageFilter.GaussianBlur(2.5))
    assert [r.text for r in zxingcpp.read_barcodes(soft)] == [URL]


def test_control_centre_twice_as_wide_does_not_decode():
    # Proves the round-trip above can go red: the same drawing with the logo's clear
    # zone doubled covers too much of the code to recover.
    assert _decode(branded_svg(URL, _clear=0.48)) == []


def _texts(svg: str) -> list[str]:
    root = ET.fromstring(svg)
    return ["".join(t.itertext()) for t in root.iter("{http://www.w3.org/2000/svg}text")]


def test_card_carries_scan_line_and_install_line():
    texts = _texts(branded_svg(URL))
    assert "Scan with your phone camera to open in Tinca" in texts
    assert HINT in texts


def test_no_hint_drops_the_install_line_only():
    texts = _texts(branded_svg(URL, hint=False))
    assert "Scan with your phone camera to open in Tinca" in texts
    assert not any("aurilabs.tech" in t for t in texts)


def test_name_is_the_card_title_and_is_escaped():
    svg = branded_svg(URL, name='Arm <2> & "Co"')
    assert _texts(svg)[0] == 'Arm <2> & "Co"'  # parsed back intact, so it was escaped


def _title_size(svg: str) -> float:
    root = ET.fromstring(svg)
    return float(next(root.iter("{http://www.w3.org/2000/svg}text")).get("font-size"))


def test_long_name_gets_a_smaller_title_so_it_stays_on_the_card():
    long = "Warehouse picking arm number seventeen, north bay, second shift"
    assert _title_size(branded_svg(URL, name=long)) < _title_size(branded_svg(URL, name="Arm"))


def test_wide_script_name_is_sized_wider_than_latin():
    # CJK glyphs are about 1 em wide, not 0.6, so the same count must shrink more.
    wide = _title_size(branded_svg(URL, name="机" * 20))
    assert wide < _title_size(branded_svg(URL, name="a" * 20))


def test_control_characters_in_the_name_keep_the_svg_well_formed():
    # XML 1.0 forbids most C0 controls; a name pasted from a terminal can carry them.
    svg = branded_svg(URL, name="Arm\x1b[0m\x00")
    assert _texts(svg)[0] == "Arm[0m"


def test_save_writes_the_branded_card_for_svg(tmp_path):
    # The rule lives in render, so every caller of save() gets the card, not only the CLI.
    from tinca_tag.render import save

    path = save(URL, tmp_path / "robot.svg", name="Arm", hint=False)
    assert _texts(path.read_text()) == [
        "Arm",
        "rosbridge · 192.168.1.50:9090",
        "Scan with your phone camera to open in Tinca",
    ]


@pytest.mark.parametrize(
    ("kind", "name"),
    [("svg", "robot.png"), ("png", "robot.SVG"), ("png", "sticker.jpg"), ("png", "robot.txt")],
)
def test_save_refuses_a_kind_that_clashes_with_the_file_name(tmp_path, kind, name):
    # A file whose extension names another format (SVG text in a .png, PNG bytes in a
    # .svg, .jpg or .txt) is one viewers, printers and print shops refuse.
    # The rule lives in render, so library callers get it too, not only the CLI.
    from tinca_tag.render import FormatClash, save

    target = tmp_path / name
    with pytest.raises(FormatClash):
        save(URL, target, kind=kind)
    assert not target.exists()


@pytest.mark.parametrize("name", ["robot", "qr-10.0.0.5", "arm_v1.2"])
def test_save_infers_png_when_the_name_claims_no_format(tmp_path, name):
    # Same rule as the CLI: a dot that does not end in a file format is not a format.
    from tinca_tag.render import save

    path = save(URL, tmp_path / name)
    assert path.read_bytes().startswith(b"\x89PNG")


def test_format_clash_survives_a_process_boundary():
    # A caller running save() in a worker process gets the error back pickled.
    import pickle

    from tinca_tag.render import FormatClash

    err = pickle.loads(pickle.dumps(FormatClash("svg", "a.png")))
    assert (err.kind, str(err.path)) == ("svg", "a.png")
    assert str(err) == "svg output does not match the file name a.png"


def test_long_capitals_title_stays_inside_the_card():
    # Bold capitals are wider than an average glyph. Render and look at the card's
    # side margins on the title's band: no title-coloured pixel may reach them.
    svg = branded_svg(URL, name="WAREHOUSE PICKING ARM NUMBER SEVENTEEN NORTH BAY")
    title = next(ET.fromstring(svg).iter("{http://www.w3.org/2000/svg}text"))
    y, size = float(title.get("y")), float(title.get("font-size"))
    png = resvg.svg_to_bytes(svg_string=svg, zoom=1.0, background="#000000")
    image = PIL_Image.open(io.BytesIO(png)).convert("L")
    margin = int(image.width * 0.05)
    band = range(int(y - size), int(y + size * 0.3))
    edges = [x for x in range(image.width) if x < margin or x >= image.width - margin]
    assert max(image.getpixel((x, r)) for r in band for x in edges) < 128


def test_name_of_only_control_characters_adds_no_title_line():
    assert len(_texts(branded_svg(URL, name="\x00\x01"))) == 3


def test_no_name_no_title_line():
    assert len(_texts(branded_svg(URL))) == 3


def test_bridge_line_sits_under_the_name():
    # A lab rig shows two cards side by side: the line tells them apart.
    assert _texts(branded_svg(URL, name="Arm"))[:2] == ["Arm", "rosbridge · 192.168.1.50:9090"]


def test_bridge_line_leads_the_card_with_no_name():
    assert _texts(branded_svg(URL))[0] == "rosbridge · 192.168.1.50:9090"


def test_bridge_line_names_foxglove():
    assert _texts(branded_svg(NAMED))[0] == "Foxglove · 10.0.0.2:8765 · secure"


def test_bridge_line_says_secure_only_for_a_secure_link():
    # Typed in by hand, a TLS bridge needs Secure switched on; a plain one does not.
    assert "secure" not in _texts(branded_svg(URL))[0]


def test_bridge_line_carries_an_mdns_host():
    url = connect_url(Endpoint(host="arm.local", port=9090, protocol="rosbridge", secure=False))
    assert _texts(branded_svg(url))[0] == "rosbridge · arm.local:9090"


@pytest.mark.parametrize(
    "url",
    [
        "tinca://connect?host=10.0.0.2&port=9090&secure=0",
        "tinca://connect?host=10.0.0.2&port=9090&secure=0&protocol=mqtt",
        "tinca://connect?host=10.0.0.2&secure=0&protocol=rosbridge",
        "tinca://connect?host=10.0.0.2&port=90x&secure=0&protocol=rosbridge",
        "tinca://connect?port=9090&secure=0&protocol=rosbridge",
    ],
)
def test_no_bridge_line_when_the_link_does_not_say(url):
    # The line repeats what the code holds; a link without a known protocol, a host
    # and a numeric port gets no line rather than a guess: only the two fixed lines.
    assert len(_texts(branded_svg(url))) == 2


def test_control_characters_in_the_host_keep_the_svg_well_formed():
    # branded_svg takes any URL; a percent-encoded control character must not reach XML.
    svg = branded_svg("tinca://connect?host=arm%00x&port=9090&secure=0&protocol=rosbridge")
    assert _texts(svg)[0] == "rosbridge · armx:9090"


def test_long_host_is_printed_whole():
    # The address is what a person types if the scan fails, so it is never cut short.
    host = "warehouse-picking-arm-number-seventeen-north-bay.local"
    url = connect_url(Endpoint(host=host, port=9090, protocol="rosbridge", secure=False))
    assert _texts(branded_svg(url))[0] == f"rosbridge · {host}:9090"


def test_bridge_line_card_still_decodes():
    assert _decode(branded_svg(NAMED, name="SO-101 arm")) == [NAMED]


def test_uses_the_app_light_logo_and_gold_eyes():
    # The mark in Tinca's brand colours for a light background (the grey nearly
    # vanished on paper as #DEDDE0); #E0A800 is the install line on the dark card.
    svg = branded_svg(URL).upper()
    assert "#DEDDE0" not in svg
    for colour in ("#B4B3BA", "#C8941F", "#B8860B", "#E0A800"):
        assert colour in svg
