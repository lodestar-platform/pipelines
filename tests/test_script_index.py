"""scripts/README.md has one line for every tracked script, and no line is left over."""

import posixpath
import re
import subprocess
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = re.compile(r"\.(sh|py|jq|mjs)$")


def index_faults(tracked: list[str], page: str) -> list[str]:
    """What differs between the tracked scripts and the first column of the page's tables."""
    tests = re.compile(r"(^|/)tests?/")
    scripts = {name for name in tracked if SCRIPT.search(name) and not tests.search(name)}
    first = re.findall(r"^\| \[[^\]]+\]\(([^)]+)\) \|", page, re.M)
    named = Counter(posixpath.normpath(posixpath.join("scripts", target)) for target in first)
    return sorted(
        [f"{name}: no line" for name in scripts - set(named)]
        + [f"{name}: no such script" for name in set(named) - scripts]
        + [f"{name}: {count} lines" for name, count in named.items() if count > 1]
    )


def test_every_script_has_one_line():
    tracked = subprocess.check_output(["git", "ls-files"], cwd=ROOT, text=True).splitlines()
    page = (ROOT / "scripts/README.md").read_text(encoding="utf-8")
    assert index_faults(tracked, page) == []


def test_a_missing_a_double_and_a_leftover_line_are_found():
    page = "| [a.sh](a.sh) | x |\n| [a.sh](a.sh) | x |\n| [gone.sh](gone.sh) | x |\n"
    assert index_faults(["scripts/a.sh", "scripts/b.py", "tests/c.py"], page) == [
        "scripts/a.sh: 2 lines",
        "scripts/b.py: no line",
        "scripts/gone.sh: no such script",
    ]
