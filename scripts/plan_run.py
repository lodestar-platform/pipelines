#!/usr/bin/env python3
"""The planning job: the gate plan and the changed parts of the project in the current folder.

Usage: plan_run.py, with
  EVENT_NAME       pull_request; push, schedule and workflow_dispatch plan for main
  BASE_SHA         the pull request's base commit (fetched from origin when it is not here)
  BASE_REF         the pull request's base branch
  DEFAULT_BRANCH   the repository's default branch

Writes `plan` (the JSON of gate_planner.py) and `changes` (`{"<name>": true|false}` for each name of
.github/changes.yml) to GITHUB_OUTPUT, and the plan to GITHUB_STEP_SUMMARY. A gate is switched off
here only for what this job sees itself (NEEDS_PARTS). docs/gates.md says the rules.

Exit codes: 0 done, 2 refused: nothing is written to GITHUB_OUTPUT.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from gate_planner import clean

OWN = Path(__file__).resolve().parents[1]
PROJECT = "project.yaml"
OVERRIDES = ".github/gate-overrides.yaml"
FILTERS = ".github/changes.yml"
DATABASE = "alembic.ini"
# A gate is `paths-unchanged` when every name of the filter file listed for it is false.
NEEDS_PARTS = dict.fromkeys(
    ("lint", "unit-tests", "migration-lint", "integration-tests"), ("backend",)
)


class Refused(Exception):
    """The run cannot be planned."""


def command(*argv: str, stdin: str | None = None) -> str:
    done = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE, text=True, check=False)
    if done.returncode != 0:
        raise Refused(f"{Path(argv[0]).name} {argv[1]} failed with {done.returncode}")
    return done.stdout


def entry(commit: str, name: str) -> str:
    """The mode of the path in the commit, "" when it is not there."""
    return command("git", "ls-tree", commit, "--", name).partition(" ")[0]


def fetched(sha: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise Refused("BASE_SHA is not a full commit")
    here = ["git", "cat-file", "-e", f"{sha}^{{commit}}"]
    if subprocess.run(here, capture_output=True, check=False).returncode != 0:
        retry = str(OWN / "scripts/ci/retry.sh")
        command(
            "bash", retry, "3", "5", "60", "git", "fetch", "--no-tags", "--quiet", "origin", sha
        )
        command(*here)
    return sha


def base_file(commit: str, name: str, folder: Path, absent: str | None, broken: str) -> Path | None:
    """The base's copy of a file. A link or an empty file counts as broken, never as absent."""
    mode, text = entry(commit, name), absent
    if mode:
        text = command("git", "cat-file", "blob", f"{commit}:{name}") if mode[:3] == "100" else ""
        text = text or broken
    if text is None:
        return None
    path = folder / Path(name).name
    path.write_text(text, encoding="utf-8")
    return path


def head_file(name: str) -> str:
    """A file of the checkout that is no link and lies behind none."""
    path = Path.cwd().resolve() / name
    if path.resolve() != path or not path.is_file():
        raise Refused(f"{name}: not a regular file of the project")
    return name


def changed_parts(base: str | None, filtered: bool) -> dict[str, bool]:
    """The answers of changes.sh; no name at all when neither side has a filter file."""
    if not (entry("HEAD", FILTERS) or (base and entry(base, FILTERS))):
        return {}
    compare = [base, "HEAD"] if base and filtered else ["--all"]
    out = command("bash", str(OWN / "scripts/ci/changes.sh"), *compare)
    return {name: value == "true" for name, _, value in (li.partition("=") for li in out.split())}


def plan_of(folder: Path) -> tuple[str, dict[str, bool]]:
    event = os.environ.get("EVENT_NAME", "")
    pull_request = event == "pull_request"
    if not pull_request and event not in ("push", "schedule", "workflow_dispatch"):
        raise Refused(f"no plan for the event {event!r}")
    base = fetched(os.environ.get("BASE_SHA", "")) if pull_request else None
    default = os.environ.get("DEFAULT_BRANCH", "")
    # A pull request can move to another base branch and keep its results: filter only towards main.
    filtered = bool(default) and os.environ.get("BASE_REF", "") == default
    changes = changed_parts(base, filtered)

    context = "pull_request" if pull_request else "main"
    argv = ["--context", context, "--project", head_file(PROJECT)]
    if os.path.lexists(OVERRIDES):
        argv += ["--overrides", head_file(OVERRIDES)]
    if base:
        project = base_file(base, PROJECT, folder, None, "- unreadable\n")
        argv += ["--base-project", str(project)] if project else ["--base-absent"]
        overrides = base_file(base, OVERRIDES, folder, "[]\n", "{}\n")
        argv += ["--base-overrides", str(overrides)]

    off = {}
    if pull_request and filtered:
        off = {
            gate: "paths-unchanged"
            for gate, parts in NEEDS_PARTS.items()
            if all(changes.get(part) is False for part in parts)
        }
    if not os.path.lexists(DATABASE) and not (base and entry(base, DATABASE)):
        off["migration-lint"] = "no-database"
    for gate, reason in off.items():
        argv += ["--not-applicable", f"{gate}={reason}"]
    argv += ["--today", datetime.now(UTC).date().isoformat()]
    plan = command(sys.executable, str(OWN / "scripts/gate_planner.py"), "plan", *argv)
    return plan.strip(), changes


def main() -> int:
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    os.environ.pop("PROJECT_ROOT", None)
    try:
        with tempfile.TemporaryDirectory() as folder:
            plan, changes = plan_of(Path(folder))
        planner = str(OWN / "scripts/gate_planner.py")
        summary = command(sys.executable, planner, "summary", stdin=plan)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(summary)
            out.writelines(f"- changed `{name}`: `{value}`\n" for name, value in changes.items())
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"plan={plan}\nchanges={json.dumps(changes)}\n")
    except Exception as error:  # never a partial plan
        print(f"plan_run: {clean(error)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
