#!/usr/bin/env python3
"""Cut CHANGELOG.md: turn what is under [Unreleased] into a dated version section.

An HTML comment right under the heading stays with it.

Usage: cut_changelog.py --version V --date YYYY-MM-DD FILE
Exit 0 cut, 3 already cut (file untouched), 2 refused (message on stderr, file untouched).
"""

# ruff: noqa: EM101, EM102, TRY003 - the messages are the CLI's output, kept next to their checks
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_IDS = r"[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*"
VERSION = re.compile(rf"\d+\.\d+\.\d+(-{_IDS})?(\+{_IDS})?")  # SemVer 2.0
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
EXIT_REFUSED = 2
EXIT_CUT_ALREADY = 3


class CutError(Exception):
    """The changelog cannot be cut; the message names why."""


class AlreadyCut(Exception):  # noqa: N818 - a state, not an error
    """A section for the version already exists."""


def _check_args(text: str, version: str, date: str) -> None:
    if "\r" in text:
        raise CutError("CHANGELOG.md has carriage returns (CRLF line endings)")
    if not VERSION.fullmatch(version):
        raise CutError(f"version {version!r} is not a SemVer 2.0 version")
    if not DATE.fullmatch(date):
        raise CutError(f"date {date!r} is not YYYY-MM-DD")


def _heading_end(lines: list[str]) -> int:
    """Index of the line after the [Unreleased] heading and after its HTML comment, if any."""
    head = lines.index("## [Unreleased]") + 1
    i = head
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i >= len(lines) or not lines[i].startswith("<!--"):
        return head
    while "-->" not in lines[i]:
        i += 1
        if i >= len(lines):
            raise CutError("the [Unreleased] comment block is never closed with -->")
    return i + 1


def cut(text: str, version: str, date: str) -> str:
    _check_args(text, version, date)
    lines = text.split("\n")
    if "## [Unreleased]" not in lines:
        raise CutError("no '## [Unreleased]' heading")
    prefix = f"## [{version}]"
    if any(ln == prefix or ln.startswith(prefix + " ") for ln in lines):
        raise AlreadyCut(version)
    end = _heading_end(lines)
    nxt = end
    while nxt < len(lines) and not lines[nxt].startswith("## ["):
        nxt += 1
    if not any(ln.startswith(("- ", "* ")) for ln in lines[end:nxt]):
        raise CutError("nothing under [Unreleased]")
    body = end
    while not lines[body].strip():
        body += 1
    return "\n".join([*lines[:end], "", f"{prefix} - {date}", "", *lines[body:]])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--version", required=True)
    ap.add_argument("--date", required=True)
    ap.add_argument("file", type=Path)
    args = ap.parse_args(argv)
    try:
        # Bytes, decoded: keeps a "\r" for the CRLF check (read_text(newline=) needs Python 3.13).
        out = cut(args.file.read_bytes().decode("utf-8"), args.version, args.date)
    except AlreadyCut:
        sys.stdout.write(f"already cut: [{args.version}]\n")
        return EXIT_CUT_ALREADY
    except CutError as e:
        sys.stderr.write(f"cut_changelog: {e}\n")
        return EXIT_REFUSED
    args.file.write_text(out, encoding="utf-8", newline="")
    sys.stdout.write(f"cut: [{args.version}] - {args.date}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
