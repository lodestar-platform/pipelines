#!/usr/bin/env python3
"""What the chart gate checks: the `chart` block of project.yaml, and the files the chart has.

Usage: chart_settings.py, in the project's checkout with its whole history, with
  CHART_DIRECTORY  the chart's folder (default charts/app)
  CHARTS_FOLDER    set when that chart is one of several (`.` or their folder)
  EVENT_NAME, BASE_SHA, BASE_REF, DEFAULT_BRANCH   the event and its base

The block, each key optional:
  resource_floor    the least resources of the default render (1 or more; without it: 1)
  bootstrap_script  the admin bootstrap, rendered for each environment
  rules             the flavours of the alert and recording rules: prometheus-operator, gmp
  render_modes      the <mode> of each <chart>/ci/<mode>-values.yaml
  optional_objects  true: the renders with every optional object and the Cloud SQL Auth Proxy
  gmp_environment   the environment of the bootstrap with the GMP ClusterRules
  crd_sources       true: <chart>/ci/crds/sources.tsv and the schemas made from it
  secretstore_dir   the folder of the secretstore-*.yaml manifests
  cloudflared_dir   the folder of the tunnel connector's manifests
  ci_tests          true: make ci-chart-tests
  libraries         the chart libraries: name, repository (oci://ghcr.io/OWNER/REPO) and source
                    (OWNER/REPO, whose release signs them); read by chart_libraries.py
A file of a part that is not declared, and a declared part without its file, is refused. A pull
request may drop a part's line together with its files: that is named in a warning. It cannot leave
the files without the line, move a declared path away from a file that stays, or lower the floor:
on a pull request the higher floor of its own and the base's counts (and, towards another branch,
the default branch's), and each side's GMP environment is rendered.

With CHARTS_FOLDER the block holds for every chart: the keys of the one-chart template
(bootstrap_script, rules, render_modes, optional_objects, gmp_environment) are refused and its
default files ask for nothing; every ci/*.yaml is a values file; crd_sources holds for charts with
ci/crds; a ci/*.yml is refused. A library chart needs ci_tests and is not rendered; a chart that a
base has as another type may not become one. Writes also every-values and library; without
CHARTS_FOLDER library is false, so that Helm refuses to render such a chart.

Writes floor, floor-notice, bootstrap, rules, switches, optional, gmp, crds, secretstores,
cloudflared, ci-tests and ct (project or default) to GITHUB_OUTPUT. Exit codes: 0 written,
2 refused: nothing is written.
"""

from __future__ import annotations

import os
import re
import sys
import tarfile
import tempfile
from fnmatch import fnmatchcase
from pathlib import Path

import yaml
from gate_planner import clean, read_yaml
from parts import CHART_PATHS, FOLDERS, charts_prefix, direct_charts, folder
from plan_run import PROJECT, Refused, base_file, command, default_tip, entry, head_file, tracked
from suites import base_commit

SWITCHES = ("optional_objects", "crd_sources", "ci_tests")
_OCI_NAME = r"[a-z0-9]+([._-][a-z0-9]+)*"
# The keys of one entry of `libraries`.
LIBRARY = {
    "name": r"[a-z0-9]+(-[a-z0-9]+)*",
    "repository": rf"oci://ghcr\.io/{_OCI_NAME}/{_OCI_NAME}",
    "source": r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+",
}
# The rule objects of each flavour.
FLAVOURS = {
    "prometheus-operator": ("PrometheusRule",),
    "gmp": ("Rules", "ClusterRules", "GlobalRules"),
}
KEYS = {
    "resource_floor",
    "rules",
    "render_modes",
    "gmp_environment",
    "libraries",
    *SWITCHES,
    *CHART_PATHS,
}
# Where each part lies when nothing says otherwise: a file there asks for its line.
BOOTSTRAP = "scripts/k8s-bootstrap.sh"
DIRS = {
    "secretstore_dir": ("deploy/external-secrets", "secretstore-*.yaml"),
    "cloudflared_dir": ("deploy/cloudflared", "*.yaml"),
}
# Values that only a chart with the optional renders has: the switches of those renders set them.
OPTIONAL_VALUES = (
    "waf.enabled",
    "edge.gateway.gke.enabled",
    "cloudSqlProxy.enabled",
    "externalDatabase.manageSecret",
)
CT = ".github/ct.yaml"
ONE_CHART = ("bootstrap_script", "rules", "render_modes", "optional_objects", "gmp_environment")
NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
CHART_TESTS = re.compile(
    r"^(?![ \t#])[^=#\n]*(?<![\w-])ci-chart-tests(?![\w-])[^=#\n]*:(?!=)", re.M
)
RULE_KIND = re.compile(
    r"""(?:^[ \t-]*|[{,][ \t]*)["']?kind["']?[ \t]*:[ \t]*["']?"""
    r"(PrometheusRule|Rules|ClusterRules|GlobalRules)(?![\w-])",
    re.M,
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
    rules = out.get("rules", [])
    if not isinstance(rules, list) or not all(r in list(FLAVOURS) for r in rules):
        raise Refused(f"{where}.rules: a list of {', '.join(FLAVOURS)}")
    modes = out.get("render_modes", [])
    if not isinstance(modes, list) or not all(
        isinstance(m, str) and NAME.fullmatch(m) for m in modes
    ):
        raise Refused(f"{where}.render_modes: a list of names, each {NAME.pattern}")
    libraries = out.get("libraries", [])
    if not (
        isinstance(libraries, list)
        and all(
            isinstance(one, dict)
            and set(one) == set(LIBRARY)
            and all(isinstance(one[k], str) and re.fullmatch(p, one[k]) for k, p in LIBRARY.items())
            for one in libraries
        )
        and len({one["name"] for one in libraries}) == len(libraries)
    ):
        raise Refused(
            f"{where}.libraries: a list, each entry name, repository "
            "(oci://ghcr.io/OWNER/REPO) and source (OWNER/REPO), each name once"
        )
    gmp = out.get("gmp_environment")
    if "gmp_environment" in out and not (isinstance(gmp, str) and NAME.fullmatch(gmp)):
        raise Refused(f"{where}.gmp_environment: a name")
    for key in CHART_PATHS:
        if key in out:
            try:
                out[key] = folder(str(out[key]), f"{where}.{key}")
            except ValueError as error:
                raise Refused(str(error)) from error
    return out


def base_block(commit: str, scratch: Path) -> dict:
    path = base_file(commit, PROJECT, scratch, None, "- unreadable\n")
    # A base that cannot be read could have asked for anything: refused, not taken as empty.
    return block(read_yaml(path), f"the base's {PROJECT}") if path else {}


def there(path: str) -> bool:
    return os.path.lexists(path)


def files(where: str, pattern: str) -> list[Path]:
    return sorted(Path(where).glob(pattern))


def rule_templates(chart: str) -> tuple[dict[str, str], dict[str, str]]:
    """rule kind -> a template that writes it, switched on or not: the chart's own, a subchart's."""
    own: dict[str, str] = {}
    below: dict[str, str] = {}

    def look(found: dict[str, str], name: str, text: str) -> None:
        for kind in RULE_KIND.findall(text):
            found.setdefault(kind, name)

    for found, pattern in ((own, "templates/**/*"), (below, "charts/**/templates/**/*")):
        for path in files(chart, pattern):
            if path.is_file():
                look(found, str(path), path.read_text(errors="replace"))
    for archive in files(f"{chart}/charts", "*.tgz"):
        with tarfile.open(archive) as packed:
            for member in packed:
                if member.isfile() and "/templates/" in member.name:
                    text = packed.extractfile(member).read().decode("utf-8", "replace")  # type: ignore[union-attr]
                    look(below, f"{archive}: {member.name}", text)
    return own, below


def chart_values(chart: str) -> dict:
    path = Path(chart, "values.yaml")
    if not path.is_file():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def has_value(values: object, dotted: str) -> bool:
    for name in dotted.split("."):
        if not isinstance(values, dict) or name not in values:
            return False
        values = values[name]
    return True


def template_monitoring(values: dict) -> bool:
    """Whether values.yaml has the template chart's monitoring values, in their form."""
    found = values.get("monitoring")
    return (
        isinstance(found, dict)
        and "flavour" in found
        and all(isinstance(found.get(key), bool) for key in ("prometheusRule", "serviceMonitor"))
    )


def problems(chart: str, found: dict, charts: list[str]) -> list[str]:
    """Each file of a part without its line, and each line without its files.

    `charts`: all the charts of charts-folder, empty for the one chart of chart-directory."""
    said = [
        f"chart.{key} is for one chart (chart-directory), not for charts-folder"
        for key in ONE_CHART
        if charts and key in found
    ]

    def undeclared(what: object, line: str) -> None:
        said.append(
            f"{what} is there, and nothing would check it: add `{line}` under chart: in {PROJECT}"
        )

    def missing(line: str, what: str) -> None:
        said.append(f"chart.{line} is declared, but {what} is not there")

    script = found.get("bootstrap_script", "")
    if not charts and script != BOOTSTRAP and there(BOOTSTRAP):
        undeclared(BOOTSTRAP, f"bootstrap_script: {BOOTSTRAP}")
    if script and not Path(script).is_file():
        missing("bootstrap_script", script)

    # A library of charts-folder is never rendered: the keys for renders are refused there, and its
    # own ci-chart-tests (required below) see its objects.
    library = bool(charts) and is_library(chart)
    rules = found.get("rules", [])

    def wanted(flavour: str) -> str:
        return f"rules: [{', '.join(f for f in FLAVOURS if f in rules or f == flavour)}]"

    templates, _ = rule_templates(chart)
    for flavour, kinds in FLAVOURS.items():
        if flavour not in rules and not library:
            for kind in kinds:
                if kind in templates:
                    undeclared(f"a {kind} in {templates[kind]}", wanted(flavour))
    base = f"{chart}/tests/rules"
    for path in files(base, "**/*.test.yaml"):
        inside = path.relative_to(base).parts[:-1]
        if not inside:
            if not rules:
                undeclared(path, "rules: [prometheus-operator, gmp]")
        elif len(inside) > 1 or inside[0] not in FLAVOURS:
            said.append(f"{path}: no run reads this folder; use {base} or one named for a flavour")
        elif inside[0] not in rules:
            undeclared(path, wanted(inside[0]))
    outside = files("tests/rules", "**/*.test.yaml")
    if outside:
        said.append(f"{outside[0]}: rule tests run from {base} only; move it there")
    if rules and not files(base, "*.test.yaml"):
        missing("rules", f"{base}/*.test.yaml")

    declared = set(found.get("render_modes", []))
    modes = set()
    for path in [] if charts else files(f"{chart}/ci", "*values.y*ml"):
        mode = path.name.removesuffix("-values.yaml")
        if mode != path.name and NAME.fullmatch(mode):
            modes.add(mode)
        else:
            said.append(f"{path}: a mode's file is ci/<mode>-values.yaml, the mode {NAME.pattern}")
    for mode in sorted(modes - declared):
        undeclared(f"{chart}/ci/{mode}-values.yaml", f"render_modes: [{', '.join(sorted(modes))}]")
    for mode in sorted(declared - modes):
        missing("render_modes", f"{chart}/ci/{mode}-values.yaml")

    crds = f"{chart}/ci/crds"
    sources = f"{crds}/sources.tsv"
    if not found.get("crd_sources") and tracked("HEAD", crds):
        undeclared(crds, "crd_sources: true")
    if found.get("crd_sources") and not any(
        Path(one, "ci/crds/sources.tsv").is_file() for one in charts or [chart]
    ):
        missing("crd_sources", sources)

    for key, (default, pattern) in DIRS.items():
        named = found.get(key, "")
        if not charts and named != default and files(default, pattern):
            undeclared(files(default, pattern)[0], f"{key}: {default}")
        if named and not files(named, pattern):
            missing(key, f"{named}/{pattern}")
        if named and charts and all(is_library(one) for one in charts):
            said.append(f"chart.{key}: every chart is a library, so no job would validate {named}")

    if not found.get("ci_tests"):
        units = files(f"{chart}/tests", "*_test.yaml")
        makefiles = [
            n for n in tracked("HEAD") if re.search(r"(^|/)((GNUm|M|m)akefile|[^/]+\.mk)$", n)
        ]
        target = [n for n in makefiles if CHART_TESTS.search(Path(n).read_text(errors="replace"))]
        if units or target:
            undeclared(units[0] if units else f"ci-chart-tests in {target[0]}", "ci_tests: true")

    patterns = ["values-*.yaml", "values-*.yml", "values.*.yml", *(["ci/*.yml"] if charts else [])]
    for pattern in patterns:
        for path in files(chart, pattern):
            said.append(f"{path}: no render reads it; an environment's file is values.<env>.yaml")

    optional = found.get("optional_objects")
    if not optional and not library:
        values = chart_values(chart)
        keys = [key for key in OPTIONAL_VALUES if has_value(values, key)]
        if len(keys) > 1:
            undeclared(f"{' and '.join(keys)} in {chart}/values.yaml", "optional_objects: true")
    elif optional and not Path(chart, "ci/gateway-values.yaml").is_file():
        missing("optional_objects", f"{chart}/ci/gateway-values.yaml")

    if not files(chart, "values.*.yaml") and (declared or script or optional):
        said.append(
            f"no {chart}/values.<env>.yaml: the modes and the bootstrap render per environment"
        )
    if "gmp_environment" in found and not (script and "gmp" in rules):
        missing("gmp_environment", "a bootstrap_script and gmp in rules")
    return said


def is_library(chart: str) -> bool:
    path = Path(chart, "Chart.yaml")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
    return isinstance(data, dict) and data.get("type") == "library"


def was_no_library(commit: str, chart: str) -> bool:
    """Whether the commit has the chart, as anything but a library."""
    path = f"{chart}/Chart.yaml"
    if not entry(commit, path):
        return False
    data = yaml.safe_load(command("git", "cat-file", "blob", f"{commit}:{path}"))
    return not (isinstance(data, dict) and data.get("type") == "library")


def subchart_rules(chart: str, rules: list[str]) -> list[str]:
    """A subchart's rules of a flavour that is not named: its switch may be off, so only said."""
    own, below = rule_templates(chart)
    return [
        f"a {kind} in {below[kind]} is checked only if a render holds it, and then needs "
        f"{flavour} in chart.rules"
        for flavour, kinds in FLAVOURS.items()
        if flavour not in rules
        for kind in kinds
        if kind in below and kind not in own
    ]


def dropped(head: dict, base: dict) -> list[str]:
    """The parts that the base declares and the checkout no longer does."""
    said = [key for key in (*SWITCHES, *CHART_PATHS) if base.get(key) and not head.get(key)]
    for key in ("rules", "render_modes"):
        gone = [one for one in base.get(key, []) if one not in head.get(key, [])]
        said += [f"{key}: {', '.join(gone)}"] if gone else []
    return said


def changed(head: dict, base: dict) -> list[str]:
    """Settings of the base that the checkout changes to something that checks other things."""
    keys = [key for key in CHART_PATHS if base.get(key) and head.get(key)]
    keys = [key for key in keys if head[key] != base[key]]
    floor = base.get("resource_floor")
    if floor is not None and head.get("resource_floor", 1) < floor:
        keys.append("resource_floor")
    elif floor is not None and "resource_floor" not in head:
        keys.append("resource_floor")
    if "gmp_environment" in base and head.get("gmp_environment") != base["gmp_environment"]:
        keys.append("gmp_environment")
    return [f"chart.{key}: {base[key]} is now {head.get(key, 'not set')}" for key in keys]


def moved(head: dict, base: dict) -> list[str]:
    """A declared path of the base that the checkout no longer names while its files stay."""
    said = []
    for key in CHART_PATHS:
        if key not in base or head.get(key) == base[key]:
            continue
        found = tracked("HEAD", base[key])
        if key in DIRS:
            # Only what the gate read there: other files may stay in the folder.
            pattern = DIRS[key][1]
            found = [
                name
                for name in found
                if name.rpartition("/")[0] == base[key]
                and fnmatchcase(name.rpartition("/")[2], pattern)
            ]
        if found:
            said.append(
                f"chart.{key}: the base names {base[key]}, which is still there: "
                "remove it or keep the line"
            )
    return said


def environments(commit: str, chart: str) -> set[str]:
    pattern = re.compile(rf"{re.escape(chart)}/(values\.[^/]+\.yaml)")
    return {m[1] for name in tracked(commit, chart) if (m := pattern.fullmatch(name))}


def settings() -> tuple[dict[str, str], str, list[str]]:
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
        blocks = [base_block(commit, Path(scratch)) for commit in bases]
    # The checkout is checked as the push after this run will be; the bases only add to that.
    several = os.environ.get("CHARTS_FOLDER")
    prefix = charts_prefix(several) if several else ""
    charts = direct_charts(tracked("HEAD"), prefix) if several else []
    said = problems(chart, head, charts)
    # The renders are skipped for a library among several charts alone.
    library = bool(several) and is_library(chart)
    if library and any(was_no_library(commit, chart) for commit in bases):
        said.append(
            f"{chart} is a library here and not on the base: its renders would end unnoticed. "
            "Add the library as a chart of its own name"
        )
    if library and not head.get("ci_tests"):
        said.append(
            f"{chart} is a library chart, which nothing renders: it needs a test of its own, "
            f"make ci-chart-tests on a chart that uses it: add `ci_tests: true` under chart: in "
            f"{PROJECT}"
        )
    warnings = []
    for commit, old in zip(bases, blocks, strict=True):
        said += moved(head, old)
        if several:
            gone = set(direct_charts(tracked(commit), prefix)) - set(charts)
            warnings += [f"no more checks for the chart {one}" for one in sorted(gone)]
        warnings += [f"no more checks for the chart's {what}" for what in dropped(head, old)]
        warnings += changed(head, old)
        before = environments(commit, chart)
        left = {path.name for path in files(chart, "values.*.yaml")}
        if before and not left:
            said.append(f"the base has {chart}/values.<env>.yaml files, and none is left")
        elif before - left:
            warnings.append(f"no more renders for {', '.join(sorted(before - left))}")
    # Without the project's file the default one is used: losing it would be silent.
    if not there(CT) and any(entry(commit, CT) for commit in bases):
        said.append(f"{CT} is on the base and not here: the default configuration would replace it")
    if said:
        raise Refused("\n".join(dict.fromkeys(said)))
    rules = [f for f in FLAVOURS if f in head.get("rules", [])]
    script = head.get("bootstrap_script", "")
    gmp = []
    if script and "gmp" in rules:
        names = [side["gmp_environment"] for side in (head, *blocks) if "gmp_environment" in side]
        gmp = [n for n in names if Path(chart, f"values.{n}.yaml").is_file()]
        # A name without a values file is still rendered when the checkout asks for it.
        gmp = list(dict.fromkeys([head.get("gmp_environment", "prod"), *gmp]))
    warnings += subchart_rules(chart, rules)
    values = chart_values(chart)
    out = {
        "floor": str(max(side.get("resource_floor", 1) for side in (head, *blocks))),
        "floor-notice": str(not any("resource_floor" in side for side in (head, *blocks))).lower(),
        "bootstrap": script,
        "rules": " ".join(rules),
        # The template chart's --set switches, for a chart that has values for them.
        "switches": str(template_monitoring(values)).lower(),
        "optional": str(head.get("optional_objects", False)).lower(),
        "gmp": " ".join(gmp),
        "crds": str(
            head.get("crd_sources", False) and Path(chart, "ci/crds/sources.tsv").is_file()
        ).lower(),
        "secretstores": head.get("secretstore_dir", ""),
        "cloudflared": head.get("cloudflared_dir", ""),
        "ci-tests": str(head.get("ci_tests", False)).lower(),
        "ct": "project" if there(CT) else "default",
        "every-values": str(bool(several)).lower(),
        "library": str(library).lower(),
    }
    shown = "".join(f"- chart `{key}`: `{clean(value) or 'off'}`\n" for key, value in out.items())
    warnings = list(dict.fromkeys(warnings))
    shown += "".join(f"**{clean(warning)}**\n\n" for warning in warnings)
    return out, shown, warnings


def main() -> int:
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    try:
        out, shown, warnings = settings()
    except Exception as error:  # never a part of the settings
        for line in str(error).split("\n"):
            print(f"chart_settings: {clean(line)}", file=sys.stderr)
        return 2
    for warning in warnings:
        print(f"::warning title=Chart checks::{clean(warning)}")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
        file.write(shown)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
        file.write("".join(f"{key}={value}\n" for key, value in out.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
