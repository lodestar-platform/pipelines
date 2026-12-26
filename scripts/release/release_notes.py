#!/usr/bin/env python3
"""Write a release's notes from its CHANGELOG.md block.

Usage: release_notes.py --version V --repo R --tag T FILE > notes.md
Exit 0 written, 2 refused (message on stderr).
"""

# ruff: noqa: EM102, TRY003, T201, PLR0913 - the messages are the CLI's output, kept next to their checks
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

EXIT_REFUSED = 2
# A link target is found by its "](": a link's text can hold a code span with brackets, which
# splits the line before the rewrite sees it. Only an image ("![alt](...)") needs its opening.
LINK = re.compile(r"(?:(!)\[[^\]]*)?\]\(([^)\s]*)")
REF_DEF = re.compile(r"^(\s{0,3}\[[^\]]+\]:\s*<?)([^\s>]*)")
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
CODE_SPAN = re.compile(r"(`+)(?:(?!\1).)+?\1")
FENCE = re.compile(r"\s{0,3}(`{3,}|~{3,})")


class NotesError(Exception):
    """The notes cannot be written; the message names why."""


def _block(changelog: str, version: str) -> list[str]:
    lines = changelog.splitlines()
    head = re.compile(rf"## \[{re.escape(version)}\](?: |$)")
    start = next((i for i, ln in enumerate(lines) if head.match(ln)), None)
    if start is None:
        raise NotesError(f"CHANGELOG.md has no [{version}] section")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")), len(lines))
    body = lines[start + 1 : end]
    if not any(ln.strip() for ln in body):
        raise NotesError(f"CHANGELOG.md's [{version}] section is empty")
    return body


def _target(t: str, base: str, tag: str, *, image: bool = False) -> str:
    if t.startswith("#"):
        return f"{base}/blob/{tag}/CHANGELOG.md{t}"
    if not t or SCHEME.match(t) or t.startswith("//"):
        return t
    kind = "raw" if image else "blob"
    return f"{base}/{kind}/{tag}/{t.removeprefix('./')}"


def _rewrite(text: str, base: str, tag: str) -> str:
    def link(m: re.Match[str]) -> str:
        head = m.group(0)[: m.start(2) - m.start(0)]
        return head + _target(m.group(2), base, tag, image=m.group(1) is not None)

    return LINK.sub(link, text)


def _links(lines: list[str], repo: str, tag: str) -> list[str]:
    base = f"https://github.com/{repo}"
    out: list[str] = []
    fence = ""
    for ln in lines:
        m = FENCE.match(ln)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence):
                fence = ""
            out.append(ln)
        elif m:
            fence = m.group(1)
            out.append(ln)
        elif ref := REF_DEF.match(ln):
            out.append(f"{ref.group(1)}{_target(ref.group(2), base, tag)}{ln[ref.end() :]}")
        else:
            parts: list[str] = []
            pos = 0
            for span in CODE_SPAN.finditer(ln):
                parts.append(_rewrite(ln[pos : span.start()], base, tag))
                parts.append(span.group(0))
                pos = span.end()
            parts.append(_rewrite(ln[pos:], base, tag))
            out.append("".join(parts))
    return out


def notes(changelog: str, version: str, *, repo: str, tag: str) -> str:
    body = "\n".join(_links(_block(changelog, version), repo, tag)).strip("\n")
    return body.rstrip() + "\n"


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--version", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("file", type=Path)
    a = p.parse_args()
    try:
        out = notes(a.file.read_text(encoding="utf-8"), a.version, repo=a.repo, tag=a.tag)
    except NotesError as e:
        print(e, file=sys.stderr)
        return EXIT_REFUSED
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
