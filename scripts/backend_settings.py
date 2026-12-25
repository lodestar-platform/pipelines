#!/usr/bin/env python3
"""Check the settings of reusable-backend before any job uses them.

Usage: backend_settings.py, with
  PYTHON_VERSION             one version, `3.N`
  PYTHON_VERSIONS            a JSON list of versions whose unit tests block; at least one
  ADVISORY_PYTHON_VERSIONS   a JSON list of versions whose unit tests only warn; may be []
  UNIT_TOOLS                 names for the project's scripts/tools.sh install, one space between
  COVERAGE_FLOOR             a whole number from 1 to 100
  OPENAPI_FILE               the committed OpenAPI file, a path inside the project
  OPENAPI_BASE_FILE          the path of that file in the base

Writes the checked values to GITHUB_OUTPUT. No setting can switch a gate off.
Exit codes: 0 written, 2 refused: nothing is written.
"""

from __future__ import annotations

import json
import os
import re
import sys

from parts import folder

VERSION = r"3\.(0|[1-9][0-9]?)"
TOOLS = r"[a-z][a-z0-9-]*( [a-z][a-z0-9-]*)*"
FLOOR = r"100|[1-9][0-9]?"


def text(name: str, pattern: str) -> str:
    value = os.environ.get(name, "")
    if not re.fullmatch(pattern, value):
        raise ValueError(f"{name.lower().replace('_', '-')}: refused")
    return value


def versions(name: str, least: int) -> list[str]:
    refused = ValueError(f"{name.lower().replace('_', '-')}: a JSON list of different `3.N`")
    try:
        found = json.loads(os.environ.get(name, ""))
    except ValueError as error:
        raise refused from error
    ok = isinstance(found, list) and len(found) >= least
    ok = ok and all(isinstance(v, str) and re.fullmatch(VERSION, v) for v in found)
    if not ok or len(set(found)) != len(found):
        raise refused
    return found


def main() -> int:
    try:
        blocking = versions("PYTHON_VERSIONS", 1)
        advisory = versions("ADVISORY_PYTHON_VERSIONS", 0)
        if set(blocking) & set(advisory):
            raise ValueError("advisory-python-versions: a version of python-versions is in it")
        tools = text("UNIT_TOOLS", TOOLS)
        openapi, base = (
            folder(os.environ.get(name, ""), name.lower().replace("_", "-"))
            for name in ("OPENAPI_FILE", "OPENAPI_BASE_FILE")
        )
        lines = [
            f"python-version={text('PYTHON_VERSION', VERSION)}",
            f"python-versions={json.dumps(blocking)}",
            f"advisory-python-versions={json.dumps(advisory)}",
            f"unit-tools={tools}",
            f"unit-tools-key={tools.replace(' ', '-')}",
            f"coverage-floor={text('COVERAGE_FLOOR', FLOOR)}",
            f"openapi-file={openapi}",
            f"openapi-base-file={base}",
        ]
    except ValueError as error:
        print(f"backend_settings: {error}", file=sys.stderr)
        return 2
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
