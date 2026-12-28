#!/usr/bin/env python3
"""Check the settings of the chart, image and shell workflows before any job uses them.

Usage: part_settings.py, in the project's checkout, with any of
  CHART_DIRECTORY         the chart's folder; it must be there
  CHARTS_FOLDER           the folder of several charts, instead of it (`.` is the root): each
                          folder directly below it with a Chart.yaml; without one it is refused
  POLICY_DIRECTORY        the folder of the Kyverno policies and their tests
  BATS_DIRECTORIES        folders of bats files, one space between
  BATS_TOOLS              names for the project's scripts/tools.sh install, one space between
  UNSIGNED_BASE_IMAGES    a file of the project: the unsigned base images it accepts
  HEALTHCHECK_EXEMPT_IDS  image ids that may declare no health check, one space between
  KIND_CLUSTER            the name of the kind cluster
  KIND_TOOLS, LIVE_TOOLS  as BATS_TOOLS, for the kind and live-suite jobs
  FRONTEND_DIRECTORY, ASTRO_DIRECTORY
                          the frontends' folders
  PYTHON_VERSION          3.N

A path lies inside the project and behind no link. Writes each given value to GITHUB_OUTPUT, and
`bats-tools-key` for a cache key; for the chart or charts `charts`, the chart gate's matrix as
JSON (each with `directory` and the job's `name`). No setting can switch a gate off.
Exit codes: 0 written, 2 refused: nothing is written.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from frontend_settings import inside
from parts import charts_prefix, direct_charts, folder

NAMES = r"[a-z][a-z0-9-]*( [a-z][a-z0-9-]*)*"


def checked(name: str, value: str) -> list[str]:
    what = name.lower().replace("_", "-")
    if name == "KIND_CLUSTER":
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", value):
            raise ValueError(f"{what}: a cluster name")
        return [f"{what}={value}"]
    if name == "PYTHON_VERSION":
        if not re.fullmatch(r"3\.[0-9]{1,2}", value):
            raise ValueError(f"{what}: one version, 3.N")
        return [f"{what}={value}"]
    if name in ("KIND_TOOLS", "LIVE_TOOLS"):
        if not re.fullmatch(NAMES, value):
            raise ValueError(f"{what}: names with one space between")
        return [f"{what}={value}"]
    if name == "BATS_TOOLS":
        if not re.fullmatch(NAMES, value):
            raise ValueError(f"{what}: names with one space between")
        return [f"{what}={value}", f"{what}-key={value.replace(' ', '-')}"]
    if name == "HEALTHCHECK_EXEMPT_IDS":
        if not re.fullmatch(NAMES, value):
            raise ValueError(f"{what}: image ids with one space between")
        return [f"{what}={value}"]
    if name == "BATS_DIRECTORIES":
        for one in value.split(" "):
            path = Path.cwd().resolve() / folder(one, what)
            if path.resolve() != path:
                raise ValueError(f"{what}: {one} is or lies behind a link")
        return [f"{what}={value}"]
    _, path = inside(name)
    if name == "CHART_DIRECTORY" and not path.is_dir():
        raise ValueError(f"{what}: {value} is not a folder of the project")
    if name == "UNSIGNED_BASE_IMAGES" and not path.is_file():
        raise ValueError(f"{what}: {value} is not a file of the project")
    return [f"{what}={value}"]


JOB = "Helm lint and template"


def matrix(charts: list[tuple[str, str]]) -> str:
    found = [{"directory": directory, "name": name} for directory, name in charts]
    return f"charts={json.dumps(found)}"


def several(value: str) -> list[str]:
    """The matrix of CHARTS_FOLDER."""
    prefix = charts_prefix(value)
    top = Path.cwd().resolve()
    names = [f"{p.parent.relative_to(top)}/Chart.yaml" for p in top.glob(f"{prefix}*/Chart.yaml")]
    charts = direct_charts(names, prefix)
    for name in sorted(names):
        if name.removesuffix("/Chart.yaml") not in charts:  # no job would check it
            raise ValueError(f"charts-folder: {name}: rename its folder to letters, digits, . _ -")
    for chart in charts:
        if (top / chart / "Chart.yaml").resolve() != top / chart / "Chart.yaml":
            raise ValueError(f"charts-folder: {chart} is or lies behind a link")
    if not charts:
        raise ValueError(f"charts-folder: no chart in {value}: a folder with a Chart.yaml each")
    return [matrix([(chart, f"{JOB} ({chart.removeprefix(prefix)})") for chart in charts])]


def main() -> int:
    lines = []
    try:
        for name in (
            "CHART_DIRECTORY",
            "POLICY_DIRECTORY",
            "BATS_DIRECTORIES",
            "BATS_TOOLS",
            "UNSIGNED_BASE_IMAGES",
            "HEALTHCHECK_EXEMPT_IDS",
            "KIND_CLUSTER",
            "KIND_TOOLS",
            "LIVE_TOOLS",
            "FRONTEND_DIRECTORY",
            "ASTRO_DIRECTORY",
            "PYTHON_VERSION",
        ):
            if name == "CHART_DIRECTORY" and (value := os.environ.get("CHARTS_FOLDER")):
                if os.environ.get(name, "charts/app") != "charts/app":
                    raise ValueError("set chart-directory or charts-folder, not both")
                lines += several(value)
            elif os.environ.get(name):
                lines += checked(name, os.environ[name])
                if name == "CHART_DIRECTORY":
                    lines.append(matrix([(os.environ[name], JOB)]))
    except ValueError as error:
        print(f"part_settings: {error}".replace("::", ": :"), file=sys.stderr)
        return 2
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write("".join(f"{line}\n" for line in lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
