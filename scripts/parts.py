"""The parts of a project, and which gates each call of reusable-ci runs for which part.

This is the one table: plan_run.py and final_check.py read it, and a test compares it with the calls
in reusable-ci.yml. A part is `run`, `unchanged`, `absent` or `removed` (by this pull request) in
the plan; anything else counts as `run`.
"""

from __future__ import annotations

import re

SKIPPABLE = ("unchanged", "absent", "removed")
# For each part: its name in .github/changes.yml.
FILTERS = {
    "backend": "backend",
    "frontend": "frontend",
    "frontend-astro": "frontend_astro",
    "docs": "docs",
    "chart": "chart",
    "images": "images",
    "shell": "shell",
    "policies": "policies",
    # The cluster tests are there with the chart, the live suite with the images.
    "kind": "kind",
    "live": "live",
}
# Parts that no changed-file filter narrows: their tests read the whole project.
ALWAYS = ("shell", "policies")
# The folders of the project's bats files: the planner's variable, and the default.
BATS = ("BATS_DIRECTORIES", "infra/security/local/tests tests/scripts")
# The image manifest; with the tracked Dockerfiles it says that a project has images.
IMAGE_MANIFEST = ".github/container-images.yml"
# A project has a backend when one of these is there.
BACKEND_MARKS = ("src", "pyproject.toml", "uv.lock", "alembic.ini")
# The backend is `unchanged` only when git shows no change here either.
BACKEND_PATHS = (*BACKEND_MARKS, "alembic", "tests")
# The docs checks read these too.
DOCS_PATHS = (
    "lychee.toml",
    "Makefile",
    *(f":(glob)**/*{s}" for s in (".md", ".markdown", ".mdx", ".rst", ".adoc")),
)
# Documentation by its file name.
DOC_SUFFIXES = (".md", ".markdown", ".mdx", ".rst", ".adoc")
# The usual files at the top: alone they do not say that a project has documentation.
USUAL_DOCS = tuple(
    f"{name}{suffix}"
    for name in (
        "README CHANGELOG LICENSE CONTRIBUTING SECURITY CODE_OF_CONDUCT AGENTS CLAUDE NAMING"
    ).split()
    for suffix in DOC_SUFFIXES
)
# The paths that the `chart` block of project.yaml declares.
CHART_PATHS = ("bootstrap_script", "secretstore_dir", "cloudflared_dir")
# What `unchanged` needs git to leave alone beside a part's folder.
ALSO_UNCHANGED = {
    "chart": (
        "project.yaml",
        "Makefile",
        "scripts",
        "deploy",
        "infra",
        ".github",
        "tools",
        "mise.toml",
        "mise.lock",
    ),
}
# For images, also what the Dockerfiles copy in; the manifest's own contexts come on top.
ALSO_UNCHANGED["images"] = (
    *BACKEND_PATHS,
    "README.md",
    "LICENSE",
    "VERSION",
    ".dockerignore",
    ".hadolint.yaml",
    ".hadolint.yml",
    ".github",
    "scripts",
    "tools",
    "mise.toml",
    "mise.lock",
)
# The cluster tests and the live suite read what the images are built from, and more.
ALSO_UNCHANGED["kind"] = ALSO_UNCHANGED["live"] = (
    *ALSO_UNCHANGED["images"],
    "project.yaml",
    "Makefile",
    "deploy",
    "infra",
)
# Such a file says that there is a part.
MANIFESTS = ("pyproject.toml", "package.json")
# The parts that hold `lint` and `unit-tests`.
CODE_PARTS = ("backend", "frontend", "frontend-astro")
# How the summary names what a pull request removes; `site` is the docs site's folder.
NAMES = {
    "backend": "backend",
    "frontend": "frontend",
    "frontend-astro": "static frontend",
    "docs": "documentation",
    "site": "docs site",
    "chart": "chart",
    "images": "images",
    "shell": "shell tests",
    "policies": "policy tests",
    "kind": "cluster tests",
    "live": "live suite",
    "iac": "infrastructure code",
}
# The parts whose folder a project may name: the variable of the planner, and the default.
FOLDERS = {
    "frontend": ("FRONTEND_DIRECTORY", "frontend-nextjs"),
    "frontend-astro": ("ASTRO_DIRECTORY", "frontend-astro"),
    "docs": ("DOCS_DIRECTORY", "docs-site"),
    "chart": ("CHART_DIRECTORY", "charts/app"),
    "policies": ("POLICY_DIRECTORY", "deploy/policies"),
}
# The committed OpenAPI file that oasdiff compares: the planner's variable, and the default.
OPENAPI = ("OPENAPI_FILE", "frontend-nextjs/lib/api/openapi.json")
# call -> gate -> the parts that start it; () is a gate that always runs.
CALLS = {
    "backend": dict.fromkeys(
        ("lint", "migration-lint", "unit-tests", "api-compatibility", "integration-tests"),
        ("backend",),
    ),
    "frontend": {
        # The guards of both frontends run in this call.
        "lint": ("frontend", "frontend-astro"),
        "unit-tests": ("frontend",),
        # The OpenAPI drift check needs both: the backend dumps the schema.
        "api-compatibility": ("frontend", "backend"),
        "accessibility": ("frontend",),
        "lighthouse": ("frontend",),
    },
    "frontend-astro": dict.fromkeys(
        ("lint", "unit-tests", "accessibility", "lighthouse"), ("frontend-astro",)
    ),
    "docs-site": {"docs": ("docs",)},
    "pr-title": {"pr-title": ()},
    "chart": {"chart": ("chart",)},
    "container-hardening": {"container-hardening": ("images",)},
    # ZAP scans the app that the cluster job deployed.
    "kind": {"kind": ("kind",), "dast": ("kind",)},
    "live-suite": {"live-suite": ("live",)},
    # It always runs: secret templates and bats tests read the whole project.
    "shell-policy-tests": {"shell-policy-tests": ()},
    # The scans that only read code run whatever changed: each reads the whole project or its
    # history.
    "security": dict.fromkeys(
        (
            "secret-scan",
            "workflow-hardening",
            "dependency-review",
            "chart-libraries",
            "pins",
            "iac-scan",
            "kubernetes-scan",
            "advisory-scanners",
            "sast",
            "scorecard",
        ),
        (),
    ),
}
# (call, gate) -> parts of which one must be there, changed or not, or the call has nothing to run
# for the gate: the drift check compares the backend's schema with a frontend's types.
ALSO = {("frontend", "api-compatibility"): ("frontend", "frontend-astro")}
# The reason for a gate whose parts are all absent; a gate takes the first that its policy allows.
NO_PART = {
    "backend": "no-backend",
    "frontend": "no-frontend",
    "docs": "no-docs",
    "chart": "no-chart",
    "images": "no-images",
    "kind": "no-chart",
    "live": "no-images",
}

_NAME = r"[A-Za-z0-9_][A-Za-z0-9._-]*"


def charts_prefix(value: str) -> str:
    """The folder of several charts as a path prefix: "" for `.`, else with its final `/`."""
    try:
        return "" if value == "." else f"{folder(value, 'charts-folder')}/"
    except ValueError as error:
        raise ValueError("charts-folder: `.` or a folder of the project, without `..`") from error


def direct_charts(names, prefix: str) -> list[str]:
    """The charts of the folder, from the tracked files: each folder directly below it."""
    pattern = re.compile(rf"{re.escape(prefix)}({_NAME})/Chart\.yaml")
    return sorted({prefix + found[1] for name in names if (found := pattern.fullmatch(name))})


def gate_parts() -> dict[str, tuple[str, ...]]:
    """gate -> every part that holds it in some call."""
    found: dict[str, tuple[str, ...]] = {}
    for gates in CALLS.values():
        for gate, parts in gates.items():
            found[gate] = tuple(dict.fromkeys(found.get(gate, ()) + parts))
    return found


def runs(states: dict, parts: tuple[str, ...]) -> bool:
    """Whether a gate held by these parts has to run."""
    return not parts or any(states.get(part) not in SKIPPABLE for part in parts)


def held(states: dict, call: str, gate: str) -> bool:
    """Whether this call has to run the gate; a call or gate without a row always has to."""
    there = ALSO.get((call, gate))
    if there and all(states.get(part) in ("absent", "removed") for part in there):
        return False
    return runs(states, CALLS.get(call, {}).get(gate, ()))


def folder(value: str, what: str) -> str:
    """A path inside the project: names with `/` between them; no `..`, no leading `/`."""
    if not re.fullmatch(rf"{_NAME}(/{_NAME})*", value):
        raise ValueError(f"{what}: a folder or file inside the project")
    return value
