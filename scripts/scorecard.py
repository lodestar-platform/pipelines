#!/usr/bin/env python3
"""The verdict of the scorecard gate on Scorecard's JSON result.

Usage: scorecard.py RESULTS LIMIT
  RESULTS   the file that ossf/scorecard-action wrote with results_format json
  LIMIT     the least total, more than 0 and at most 10; then each check of TOP must also be 10.
            `none` only reports

A check without a result (-1, or not in the file) is never a 10. Scorecard leaves such checks out
of its total, so the summary names each.

Exit codes: 0 passed or only reported; 1 below a limit; 2 misuse, or no readable result.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from scan_guard import Refused, shown, summary

TOP = ("Dangerous-Workflow", "Token-Permissions", "Binary-Artifacts", "Vulnerabilities")


def number(value: object) -> bool:
    return type(value) in (int, float)


def read(path: Path) -> tuple[float, dict[str, object]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    score, checks = data["score"], data["checks"]
    # Not `score < 0 or score > 10`: NaN is neither.
    if not (number(score) and 0 <= score <= 10):
        raise Refused(f"no total: {score!r}")
    found = {one["name"]: one["score"] for one in checks}
    if not found or len(found) != len(checks):
        raise Refused("no check, or one that is there twice")
    return float(score), found


def limit_of(text: str) -> float | None:
    if text == "none":
        return None
    try:
        limit = float(text)
    except ValueError:
        limit = 0.0
    if not 0 < limit <= 10:
        raise Refused(f"the limit {text!r} is neither `none` nor a number up to 10")
    return limit


def judge(path: Path, limit: float | None) -> int:
    score, checks = read(path)
    problems = []
    if limit is not None and score < limit:
        problems.append(f"the total is {score}, and the least is {limit}")
    summary(f"Scorecard: `{score}` in total; the least is `{limit or 'not set'}`")
    for name, found in sorted(checks.items()):
        said = f"`{found}`" if number(found) and found >= 0 else "no result; the total omits it"
        summary(f"`{shown(name)}`: {said}")
    for name in TOP:
        found = checks.get(name)
        if not (number(found) and found == 10):
            problems.append(f"{name} must be 10, and is {shown(found)}")
    if limit is None:
        return 0
    for problem in problems:
        print(f"::error title=Scorecard::{problem}")
        summary(f"**{problem}**")
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.partition("\n\nA check")[0], file=sys.stderr)
        return 2
    try:
        return judge(Path(argv[0]), limit_of(argv[1]))
    except Exception as error:  # a result that cannot be read is not green
        print(f"::error title=Scorecard::{shown(error)}")
        summary(f"**Scorecard gave no verdict:** {shown(error)}")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
