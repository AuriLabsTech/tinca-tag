"""Check a release tag and print its notes from CHANGELOG.md.

Usage: python scripts/release_notes.py <tag>   (run from the repository root)

The publish workflow runs this before anything is published, so a bad tag publishes
nothing. It fails (exit 1, the reason on stderr) when the tag is not ``v`` plus the
version in pyproject.toml, or, for a final tag, when CHANGELOG.md has no section for
the version or the section is empty. For a final tag it prints the section, which
becomes the GitHub Release text. A pre-release tag (dev or rc) goes to TestPyPI only and
gets no Release, so it prints nothing. Standard library only.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path


class ReleaseError(Exception):
    """The tag cannot be released as it stands."""


def section(changelog: str, version: str) -> str:
    """The text under ``## [version]`` up to the next ``## `` heading, trimmed.

    The heading is matched as a literal string with its closing bracket, so 0.1.2
    never takes 0.1.22's section.
    """
    heading = f"## [{version}]"
    lines = changelog.splitlines()
    starts = [i for i, line in enumerate(lines) if line.startswith(heading)]
    if not starts:
        raise ReleaseError(f"CHANGELOG.md has no section for {version} ('{heading}')")
    body = []
    fenced = False  # a "## " line inside a ``` code block is not a heading
    for line in lines[starts[0] + 1 :]:
        if line.lstrip().startswith("```"):
            fenced = not fenced
        elif line.startswith("## ") and not fenced:
            break
        body.append(line)
    text = "\n".join(body).strip()
    if not text:
        raise ReleaseError(f"CHANGELOG.md's section for {version} is empty")
    return text


def project_version(pyproject: str) -> str:
    """The ``version`` in pyproject.toml's ``[project]`` table."""
    table = re.search(r"^\[project\]\s*$(.*?)(?=^\[|\Z)", pyproject, re.M | re.S)
    match = table and re.search(r'^version\s*=\s*"([^"]+)"', table.group(1), re.M)
    if not match:
        raise ReleaseError("pyproject.toml has no [project] version")
    return match.group(1)


def is_prerelease(tag: str) -> bool:
    return "dev" in tag or "rc" in tag


def notes(tag: str, changelog: str, pyproject: str) -> str:
    """Check ``tag`` and return its Release notes ("" for a pre-release tag)."""
    if not tag.startswith("v"):
        raise ReleaseError(f"tag {tag!r} does not start with v")
    version = project_version(pyproject)
    if tag[1:] != version:
        raise ReleaseError(
            f"tag {tag} does not match pyproject.toml's version {version}: "
            f"bump the version to {tag[1:]} first"
        )
    if is_prerelease(tag):
        return ""
    return section(changelog, version)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: python scripts/release_notes.py <tag>", file=sys.stderr)
        return 2
    root = Path.cwd()
    try:
        text = notes(
            argv[0],
            (root / "CHANGELOG.md").read_text(encoding="utf-8"),
            (root / "pyproject.toml").read_text(encoding="utf-8"),
        )
    except ReleaseError as err:
        print(f"release_notes: {err}", file=sys.stderr)
        return 1
    if text:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
