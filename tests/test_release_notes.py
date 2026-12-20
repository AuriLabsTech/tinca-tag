"""scripts/release_notes.py: the release workflow's tag checks and notes.

It runs before anything is published, so a bad tag publishes nothing.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "release_notes.py"
_spec = importlib.util.spec_from_file_location("release_notes", SCRIPT)
rn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rn)

CHANGELOG = """# Changelog

## [Unreleased]

### Added

- Something not out yet.

## [0.1.22] - 2027-02-01

### Fixed

- The 0.1.22 fix.

## [0.1.2] - 2027-01-01

### Added

- The 0.1.2 feature.

## [0.1.0] - 2026-12-02

First release.

## [0.0.9] - 2026-11-01
"""

PYPROJECT = '[project]\nname = "tinca-tag"\nversion = "{v}"\n\n[tool.x]\nversion = "9.9.9"\n'


def test_section_is_the_lines_under_the_heading_up_to_the_next():
    assert rn.section(CHANGELOG, "0.1.0") == "First release."


def test_section_matches_the_version_exactly_not_as_a_prefix():
    # rmb's weak spot (12-20): a prefix match on 0.1.2 also takes 0.1.22.
    assert rn.section(CHANGELOG, "0.1.2") == "### Added\n\n- The 0.1.2 feature."


def test_a_hash_line_inside_a_code_block_is_not_a_heading():
    text = "## [0.2.0]\n\n- run:\n\n```\n## a shell comment\n```\n- more\n\n## [0.1.0]\n\nOld."
    assert rn.section(text, "0.2.0") == "- run:\n\n```\n## a shell comment\n```\n- more"


def test_section_dots_are_literal():
    with pytest.raises(rn.ReleaseError, match="no section"):
        rn.section(CHANGELOG, "0x1x0")


def test_missing_section_is_refused():
    with pytest.raises(rn.ReleaseError, match=r"no section .*0\.3\.0"):
        rn.section(CHANGELOG, "0.3.0")


def test_empty_section_is_refused():
    with pytest.raises(rn.ReleaseError, match="empty"):
        rn.section(CHANGELOG, "0.0.9")


def test_project_version_is_read_from_the_project_table():
    assert rn.project_version(PYPROJECT.format(v="0.2.0")) == "0.2.0"


@pytest.mark.parametrize(
    ("tag", "prerelease"),
    [("v0.2.0", False), ("v0.2.0.dev1", True), ("v0.2.0rc1", True), ("v1.0.0", False)],
)
def test_prerelease_tags_are_dev_and_rc(tag, prerelease):
    assert rn.is_prerelease(tag) is prerelease


def test_notes_for_a_final_tag():
    assert rn.notes("v0.1.0", CHANGELOG, PYPROJECT.format(v="0.1.0")) == "First release."


def test_tag_must_equal_the_project_version():
    # The version lives in pyproject.toml, not the tag: a tag on an unbumped commit
    # would rebuild the old version.
    with pytest.raises(rn.ReleaseError, match="0.1.0.*0.2.0"):
        rn.notes("v0.2.0", CHANGELOG, PYPROJECT.format(v="0.1.0"))


def test_tag_without_v_is_refused():
    with pytest.raises(rn.ReleaseError, match="v"):
        rn.notes("0.1.0", CHANGELOG, PYPROJECT.format(v="0.1.0"))


def test_prerelease_tag_needs_no_section():
    # dev and rc tags go to TestPyPI only and get no Release page.
    assert rn.notes("v0.2.0.dev1", CHANGELOG, PYPROJECT.format(v="0.2.0.dev1")) == ""


def test_prerelease_tag_still_checks_the_version():
    with pytest.raises(rn.ReleaseError):
        rn.notes("v0.2.0.dev2", CHANGELOG, PYPROJECT.format(v="0.2.0.dev1"))


def test_command_line_prints_notes_and_fails_with_a_message(tmp_path):
    (tmp_path / "CHANGELOG.md").write_text(CHANGELOG)
    (tmp_path / "pyproject.toml").write_text(PYPROJECT.format(v="0.1.0"))
    ok = subprocess.run(
        [sys.executable, str(SCRIPT), "v0.1.0"], cwd=tmp_path, capture_output=True, text=True
    )
    assert (ok.returncode, ok.stdout) == (0, "First release.\n")
    bad = subprocess.run(
        [sys.executable, str(SCRIPT), "v0.3.0"], cwd=tmp_path, capture_output=True, text=True
    )
    assert bad.returncode == 1 and "0.3.0" in bad.stderr and bad.stdout == ""


def test_this_repo_has_a_section_for_its_released_version():
    # The real files parse: 0.1.0 is released and has its section.
    root = SCRIPT.parents[1]
    assert rn.section((root / "CHANGELOG.md").read_text(), "0.1.0")
