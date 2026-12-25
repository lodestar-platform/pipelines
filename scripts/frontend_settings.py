#!/usr/bin/env python3
"""Check the settings of the frontend and docs workflows before any job uses them.

Usage: frontend_settings.py, in the project's checkout, with
  DIRECTORY        the folder of the part
  CHANGED          `true` or `false`: whether its jobs run, so it must be there
  ASTRO_DIRECTORY  the static frontend's folder, or empty
  DOCKERFILE       a file of the project, or empty
  PORT             1 to 65535, or empty
  PYTHON_VERSION   one version, `3.N`, or empty

A path lies inside the project and behind no link. Writes the checked values, `present` and
`astro-present` to GITHUB_OUTPUT. No setting can switch a gate off.
Exit codes: 0 written, 2 refused: nothing is written.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from parts import folder

PORT = r"6553[0-5]|655[0-2]\d|65[0-4]\d\d|6[0-4]\d{3}|[1-5]\d{4}|[1-9]\d{0,3}"


def inside(name: str) -> tuple[str, Path]:
    what = name.lower().replace("_", "-")
    value = folder(os.environ.get(name, ""), what)
    path = Path.cwd().resolve() / value
    if path.resolve() != path or path.is_symlink():
        raise ValueError(f"{what}: {value} is or lies behind a link")
    return value, path


def matching(name: str, pattern: str) -> str:
    value = os.environ[name]
    if not re.fullmatch(pattern, value):
        raise ValueError(f"{name.lower().replace('_', '-')}: refused")
    return value


def main() -> int:
    try:
        value, path = inside("DIRECTORY")
        changed = os.environ.get("CHANGED", "")
        if changed not in ("true", "false"):
            raise ValueError("changed: true or false")
        if changed == "true" and not path.is_dir():
            raise ValueError(f"directory: {value} is not a folder of the project")
        lines = [f"directory={value}", f"present={str(path.is_dir()).lower()}"]
        if os.environ.get("ASTRO_DIRECTORY"):
            value, path = inside("ASTRO_DIRECTORY")
            lines += [f"astro-directory={value}", f"astro-present={str(path.is_dir()).lower()}"]
        if os.environ.get("DOCKERFILE"):
            value, path = inside("DOCKERFILE")
            if not path.is_file():
                raise ValueError(f"dockerfile: {value} is not a file of the project")
            lines.append(f"dockerfile={value}")
        if os.environ.get("PORT"):
            lines.append(f"port={matching('PORT', PORT)}")
        if os.environ.get("PYTHON_VERSION"):
            lines.append(f"python-version={matching('PYTHON_VERSION', r'3\.(0|[1-9]\d?)')}")
    except ValueError as error:
        print(f"frontend_settings: {error}".replace("::", ": :"), file=sys.stderr)
        return 2
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
