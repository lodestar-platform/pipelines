#!/usr/bin/env python3
"""What the chart gate checks: the `chart` block of project.yaml, and the files the chart has.

Usage: chart_settings.py, in the project's checkout with its whole history, with
  CHART_DIRECTORY  the chart's folder (default charts/app)
  EVENT_NAME, BASE_SHA, BASE_REF, DEFAULT_BRANCH   the event and its base

The block, each key optional:
  resource_floor    the least resources of the default render (1 or more; without it: 1)
  bootstrap_script  the admin bootstrap, rendered for each environment
  rules             true: alert and recording rules, with their promtool tests
  render_modes      the <mode> of each <chart>/ci/<mode>-values.yaml
  gmp_environment   the environment of the bootstrap with the GMP ClusterRules
  crd_sources       true: <chart>/ci/crds/sources.tsv and the schemas made from it
  secretstore_dir   the folder of the secretstore-*.yaml manifests
  cloudflared_dir   the folder of the tunnel connector's manifests
  ci_tests          true: make ci-chart-tests
On a pull request the base's block counts too (and, towards another branch, the default branch's):
the higher floor, every switch and mode that either side has; a path the checkout does not name
stays the base's. A file of a part that is not declared, and a declared part without its file, is
refused.

Writes floor, bootstrap, rules, gateway, gmp, crds, secretstores, cloudflared, ci-tests and ct
(project or default) to GITHUB_OUTPUT. Exit codes: 0 written, 2 refused: nothing is written.
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

from gate_planner import clean, read_yaml
from parts import FOLDERS, folder
from plan_run import PROJECT, Refused, base_file, default_tip, entry, head_file, tracked
from suites import base_commit

SWITCHES = ("rules", "crd_sources", "ci_tests")
PATHS = ("bootstrap_script", "secretstore_dir", "cloudflared_dir")
KEYS = {"resource_floor", "render_modes", "gmp_environment", *SWITCHES, *PATHS}
# Where each part lies when nothing says otherwise: a file there asks for its line.
BOOTSTRAP = "scripts/k8s-bootstrap.sh"
DIRS = {
    "secretstore_dir": ("deploy/external-secrets", "secretstore-*.yaml"),
    "cloudflared_dir": ("deploy/cloudflared", "*.yaml"),
}
CT = ".github/ct.yaml"
NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
CHART_TESTS = re.compile(
    r"^(?![ \t#])[^=#\n]*(?<![\w-])ci-chart-tests(?![\w-])[^=#\n]*:(?!=)", re.M
)


def block(data: object, what: str) -> dict:
    """The checked `chart` block of a project.yaml; {} when there is none."""
    found = data.get("chart") if isinstance(data, dict) else None
    if isinstance(data, dict) and "chart" not in data:
        return {}
    if not isinstance(found, dict) or set(found) - KEYS:
        raise Refused(f"{what}: chart is a mapping with {', '.join(sorted(KEYS))}")
    where = f"{what}: chart"
    out = dict(found)
    floor = out.get("resource_floor", 1)
    if type(floor) is not int or not 1 <= floor <= 9999:
        raise Refused(f"{where}.resource_floor: a whole number from 1 to 9999")
    for key in SWITCHES:
        if type(out.get(key, False)) is not bool:
            raise Refused(f"{where}.{key}: true or false")
    modes = out.get("render_modes", [])
    if not isinstance(modes, list) or not all(
        isinstance(m, str) and NAME.fullmatch(m) for m in modes
    ):
        raise Refused(f"{where}.render_modes: a list of names")
    gmp = out.get("gmp_environment")
    if "gmp_environment" in out and not (isinstance(gmp, str) and NAME.fullmatch(gmp)):
        raise Refused(f"{where}.gmp_environment: a name")
    for key in PATHS:
        if key in out:
            try:
                out[key] = folder(str(out[key]), f"{where}.{key}")
            except ValueError as error:
                raise Refused(str(error)) from error
    return out


def merged(head: dict, bases: list[dict]) -> dict:
    """The stricter of the checkout's block and the bases'."""
    sides = [head, *bases]
    out = {
        "resource_floor": max(side.get("resource_floor", 1) for side in sides),
        "render_modes": sorted({m for side in sides for m in side.get("render_modes", [])}),
    }
    for key in SWITCHES:
        out[key] = any(side.get(key, False) for side in sides)
    for key in PATHS:
        out[key] = next((side[key] for side in sides if key in side), "")
    # Both environments are rendered when they differ.
    gmp = [side["gmp_environment"] for side in sides if "gmp_environment" in side]
    if not gmp and out["bootstrap_script"] and out["rules"]:
        gmp = ["prod"]
    out["gmp"] = list(dict.fromkeys(gmp))
    return out


def base_block(commit: str, scratch: Path) -> dict:
    path = base_file(commit, PROJECT, scratch, None, "- unreadable\n")
    # A base that cannot be read could have asked for anything: refused, not taken as empty.
    return block(read_yaml(path), f"the base's {PROJECT}") if path else {}


def there(path: str) -> bool:
    return os.path.lexists(path)


def files(where: str, pattern: str) -> list[Path]:
    return sorted(Path(where).glob(pattern))


def problems(chart: str, found: dict) -> list[str]:
    """Each file of a part without its line, and each line without its files."""
    said = []

    def undeclared(what: object, line: str) -> None:
        said.append(
            f"{what} is there, and nothing would check it: add `{line}` under chart: in {PROJECT}"
        )

    def missing(line: str, what: str) -> None:
        said.append(f"chart.{line} is declared, but {what} is not there")

    script = found["bootstrap_script"]
    if not script and there(BOOTSTRAP):
        undeclared(BOOTSTRAP, f"bootstrap_script: {BOOTSTRAP}")
    if script and not Path(script).is_file():
        missing("bootstrap_script", script)

    own = files(f"{chart}/tests/rules", "**/*.test.yaml")
    outside = files("tests/rules", "**/*.test.yaml")
    if outside:
        said.append(f"{outside[0]}: rule tests run from {chart}/tests/rules only; move it there")
    if own and not found["rules"]:
        undeclared(own[0], "rules: true")
    if found["rules"] and not files(f"{chart}/tests/rules", "*.test.yaml"):
        missing("rules", f"{chart}/tests/rules/*.test.yaml")

    modes = {p.name.removesuffix("-values.yaml") for p in files(f"{chart}/ci", "*-values.yaml")}
    for mode in sorted(modes - set(found["render_modes"])):
        undeclared(f"{chart}/ci/{mode}-values.yaml", f"render_modes: [{', '.join(sorted(modes))}]")
    for mode in sorted(set(found["render_modes"]) - modes):
        missing("render_modes", f"{chart}/ci/{mode}-values.yaml")

    sources = f"{chart}/ci/crds/sources.tsv"
    schemas = files(f"{chart}/ci/crds", "**/*.json")
    if not found["crd_sources"] and (there(sources) or schemas):
        undeclared(sources if there(sources) else schemas[0], "crd_sources: true")
    if found["crd_sources"] and not Path(sources).is_file():
        missing("crd_sources", sources)

    for key, (default, pattern) in DIRS.items():
        named = found[key]
        if named != default and files(default, pattern):
            undeclared(files(default, pattern)[0], f"{key}: {default}")
        if named and not files(named, pattern):
            missing(key, f"{named}/{pattern}")

    if not found["ci_tests"]:
        units = files(f"{chart}/tests", "*_test.yaml")
        makefiles = [
            n for n in tracked("HEAD") if re.search(r"(^|/)((GNUm|M|m)akefile|[^/]+\.mk)$", n)
        ]
        target = [n for n in makefiles if CHART_TESTS.search(Path(n).read_text(errors="replace"))]
        if units or target:
            undeclared(units[0] if units else f"ci-chart-tests in {target[0]}", "ci_tests: true")

    environments = files(chart, "values.*.yaml")
    if not environments and (found["render_modes"] or script):
        said.append(
            f"no {chart}/values.<env>.yaml: the modes and the bootstrap render per environment"
        )
    if found["gmp"] and not script:
        missing("gmp_environment", "a bootstrap_script")
    return said


def settings() -> tuple[dict[str, str], str]:
    variable, default = FOLDERS["chart"]
    chart = folder(os.environ.get(variable) or default, variable)
    head = block(read_yaml(Path(head_file(PROJECT))), PROJECT)
    base = base_commit()
    bases = []
    if base:
        bases.append(base)
        branch = os.environ.get("DEFAULT_BRANCH", "")
        if os.environ.get("BASE_REF", "") != branch:
            bases.append(default_tip(branch))
    with tempfile.TemporaryDirectory() as scratch:
        found = merged(head, [base_block(commit, Path(scratch)) for commit in bases])
    said = problems(chart, found)
    # Without the project's file the default one is used: losing it would be silent.
    if not there(CT) and any(entry(commit, CT) for commit in bases):
        said.append(f"{CT} is on the base and not here: the default configuration would replace it")
    if said:
        raise Refused("\n".join(said))
    out = {
        "floor": str(found["resource_floor"]),
        "bootstrap": found["bootstrap_script"],
        "rules": str(found["rules"]).lower(),
        # The template chart's renders with every optional object and the Cloud SQL Auth Proxy.
        "gateway": str("gateway" in found["render_modes"]).lower(),
        "gmp": " ".join(found["gmp"]),
        "crds": str(found["crd_sources"]).lower(),
        "secretstores": found["secretstore_dir"],
        "cloudflared": found["cloudflared_dir"],
        "ci-tests": str(found["ci_tests"]).lower(),
        "ct": "project" if there(CT) else "default",
    }
    shown = "".join(f"- chart `{key}`: `{clean(value) or 'off'}`\n" for key, value in out.items())
    return out, shown


def main() -> int:
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    try:
        out, shown = settings()
    except Exception as error:  # never a part of the settings
        for line in str(error).split("\n"):
            print(f"chart_settings: {clean(line)}", file=sys.stderr)
        return 2
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
        file.write(shown)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
        file.write("".join(f"{key}={value}\n" for key, value in out.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
