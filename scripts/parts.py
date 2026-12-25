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
}
# A project has a backend when one of these is there.
BACKEND_MARKS = ("src", "pyproject.toml", "uv.lock", "alembic.ini")
# The backend is `unchanged` only when git shows no change here either.
BACKEND_PATHS = (*BACKEND_MARKS, "alembic", "tests")
# Such a file says that there is a part; MANIFEST_FOLDERS may hold one beside the parts' folders.
MANIFESTS = ("pyproject.toml", "package.json")
MANIFEST_FOLDERS = ("src", "alembic", "tests")
# The parts that hold `lint` and `unit-tests`.
CODE_PARTS = ("backend", "frontend", "frontend-astro")
# How the summary names what a pull request removes; `site` is the docs site's folder.
NAMES = {
    "backend": "backend",
    "frontend": "frontend",
    "frontend-astro": "static frontend",
    "docs": "documentation",
    "site": "docs site",
}
# The parts whose folder a project may name: the variable of the planner, and the default.
FOLDERS = {
    "frontend": ("FRONTEND_DIRECTORY", "frontend-nextjs"),
    "frontend-astro": ("ASTRO_DIRECTORY", "frontend-astro"),
    "docs": ("DOCS_DIRECTORY", "docs-site"),
}
# call -> gate -> the parts that start it; () is a gate that always runs.
CALLS = {
    "backend": dict.fromkeys(
        ("lint", "migration-lint", "unit-tests", "integration-tests"), ("backend",)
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
}
# The reason for a gate whose parts are all absent; a gate takes the first that its policy allows.
NO_PART = {"backend": "no-backend", "frontend": "no-frontend", "docs": "no-docs"}

_NAME = r"[A-Za-z0-9_][A-Za-z0-9._-]*"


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


def folder(value: str, what: str) -> str:
    """A path inside the project: names with `/` between them; no `..`, no leading `/`."""
    if not re.fullmatch(rf"{_NAME}(/{_NAME})*", value):
        raise ValueError(f"{what}: a folder or file inside the project")
    return value
