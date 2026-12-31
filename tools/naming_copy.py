#!/usr/bin/env python3
# lodestar-copy 1.0.0 sha256=c587e598a1d692c96e971ad03398b36084eeeb69e0aa56ae98330f1ec783fa06
"""The shared part of NAMING.md, and the scripts that repositories copy: seal one, check a copy, or look for old copies.

Usage: python3 -I tools/naming_copy.py seal VERSION [FILE]
       python3 -I tools/naming_copy.py check [FILE]
       python3 -I tools/naming_copy.py drift [FILE]

  seal   write VERSION and the checksum of the shared part on line 1
  check  exit 1 when the shared part and line 1 do not belong together
  drift  compare FILE with the public copies on GitHub, exit 1 when one is old or was edited

FILE is NAMING.md of the working folder when it is not given. A repository with a copy keeps this script beside it.
A FILE that ends in .py is a copied script: line 2 holds its version and the checksum of all its other lines, and its
copies lie at tools/<name>. A repository without a copy of a script is no finding.
Exit codes: 0 in order, 1 a finding (one line each), 2 misuse or a copy that cannot be read
"""

import hashlib
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

START, END = "<!-- naming:shared:start -->", "<!-- naming:shared:end -->"
HEADER = re.compile(r"<!-- lodestar-naming (\d+\.\d+\.\d+) sha256=([0-9a-f]{64}) -->")
SEAL = re.compile(r"# lodestar-copy (\d+\.\d+\.\d+) sha256=([0-9a-f]{64})")
# The public copies. `deploy` is private and a repository outside the organization checks itself.
COPIES = ("infra", "pipelines", "charts", "lodestar-platform.github.io")
# The template copies scripts, never NAMING.md.
SCRIPT_COPIES = (*COPIES, "fullstack_template")
ADDRESS = "https://raw.githubusercontent.com/lodestar-platform/{}/main/{}"


class Unreadable(Exception):
    pass


def shared(text: str) -> str:
    """The lines between the two markers, without them."""
    lines = text.splitlines(keepends=True)
    bare = [line.rstrip("\n") for line in lines]
    if bare.count(START) != 1 or bare.count(END) != 1 or bare.index(START) > bare.index(END):
        raise Unreadable("the shared part does not stand between its two markers, once")
    return "".join(lines[bare.index(START) + 1 : bare.index(END)])


def checksum(text: str, script: bool = False) -> str:
    if script:
        lines = text.splitlines(keepends=True)
        body = "".join(lines[:1] + lines[2:])
    else:
        body = shared(text)
    return hashlib.sha256(body.encode()).hexdigest()


def header(text: str, script: bool = False) -> tuple[str, str]:
    """(version, checksum) of line 1, or of line 2 of a script."""
    lines = text.split("\n", 2)
    number = 1 if script else 0
    found = (SEAL if script else HEADER).fullmatch(lines[number] if number < len(lines) else "")
    if not found:
        form = "# lodestar-copy" if script else "<!-- lodestar-naming"
        raise Unreadable(f"line {number + 1} is not `{form} X.Y.Z sha256=...`")
    return found[1], found[2]


def problem(text: str, script: bool = False) -> str:
    """Why the copy is not in order, or nothing."""
    version, written = header(text, script)
    if checksum(text, script) != written:
        part = "script" if script else "shared part"
        return f"the {part} is not the one of version {version}: it was edited by hand"
    return ""


def fetch(name: str, path: str = "NAMING.md") -> str:
    with urllib.request.urlopen(ADDRESS.format(name, path), timeout=30) as answer:
        return answer.read().decode()


def drift(text: str, script: str = "") -> tuple[list[str], list[str], int]:
    """(findings, copies that could not be read, copies that were compared). `script` is the name of a copied script."""
    findings, unread, compared = [], [], 0
    version, written = header(text, bool(script))
    for name in SCRIPT_COPIES if script else COPIES:
        try:
            copy = fetch(name, f"tools/{script}" if script else "NAMING.md")
            compared += 1
            theirs, _ = header(copy, bool(script))
            wrong = problem(copy, bool(script))
        except urllib.error.HTTPError as error:
            if not (script and error.code == 404):
                unread.append(f"{name}: {error}")
            continue
        except (OSError, UnicodeDecodeError, Unreadable) as error:
            unread.append(f"{name}: {error}")
            continue
        if wrong:
            findings.append(f"{name}: {wrong}")
        elif checksum(copy, bool(script)) != written:
            findings.append(f"{name}: version {theirs}, and the source has {version}")
    return findings, unread, compared


def main(args: list[str]) -> int:
    action = args[0] if args else ""
    rest = args[1:]
    version = rest.pop(0) if action == "seal" and rest else ""
    if action not in ("seal", "check", "drift") or len(rest) > 1:
        print(__doc__, file=sys.stderr)
        return 2
    if action == "seal" and not re.fullmatch(r"\d+\.\d+\.\d+", version):
        print("naming_copy: seal needs a version X.Y.Z", file=sys.stderr)
        return 2
    path = Path(rest[0] if rest else "NAMING.md")
    script = path.suffix == ".py"
    compared = 0
    try:
        text = path.read_text(encoding="utf-8")
        if action == "seal":
            header(text, script)
            lines = text.split("\n")
            if script:
                lines[1] = f"# lodestar-copy {version} sha256={checksum(text, script)}"
            else:
                lines[0] = f"<!-- lodestar-naming {version} sha256={checksum(text)} -->"
            path.write_text("\n".join(lines), encoding="utf-8")
            print(f"sealed: {path}, version {version}")
            return 0
        wrong = problem(text, script)
        findings, unread = [wrong] if wrong else [], []
        if action == "drift" and not wrong:
            findings, unread, compared = drift(text, path.name if script else "")
    except (OSError, UnicodeDecodeError, Unreadable) as error:
        print(f"naming_copy: {path}: {error}", file=sys.stderr)
        return 2
    for line in findings + unread:
        print(f"naming_copy: {line}", file=sys.stderr)
    if findings:
        return 1
    if unread:
        return 2
    copies = f", and so are {compared} copies" if action == "drift" else ""
    print(f"ok: {path} is version {header(text, script)[0]}{copies}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
