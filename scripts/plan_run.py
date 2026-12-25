#!/usr/bin/env python3
"""The planning job: the gate plan and the changed parts of the project in the current folder.

Usage: plan_run.py, with
  EVENT_NAME       pull_request; push, schedule and workflow_dispatch plan for main
  REF              github.ref of those three: the default branch, or a tag of a commit that is on it
  MERGED           whether the pull request is merged; only `false` is planned
  BASE_SHA         the pull request's base commit (fetched from origin when it is not here)
  BASE_REF         the pull request's base branch
  DEFAULT_BRANCH   the repository's default branch

  FRONTEND_DIRECTORY, ASTRO_DIRECTORY, DOCS_DIRECTORY
                   the folders of those parts (default: parts.py); another one must be there

Writes `plan` (the JSON of gate_planner.py, with `parts`: each part of parts.py as run, unchanged
or absent) and `changes` (`{"<name>": true|false}` for each name of .github/changes.yml) to
GITHUB_OUTPUT, and the plan to GITHUB_STEP_SUMMARY. A gate is switched off here only for what this
job sees itself: the parts and alembic.ini. docs/gates.md says the rules.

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

import parts as project_parts
from gate_planner import MODES, PROFILES, clean, load_gates, stricter_settings

OWN = Path(__file__).resolve().parents[1]
PROJECT = "project.yaml"
OVERRIDES = ".github/gate-overrides.yaml"
FILTERS = ".github/changes.yml"
DATABASE = "alembic.ini"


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


def default_tip(default: str) -> str:
    """The newest commit of the default branch, from the checkout (which holds every branch)."""
    if not default:
        raise Refused("DEFAULT_BRANCH is empty")
    ref = f"refs/remotes/origin/{default}^{{commit}}"
    return command("git", "rev-parse", "--verify", "--quiet", "--end-of-options", ref).strip()


def on_default_branch(ref: str, default: str) -> None:
    """Refuse any other ref: the result would count for a pull request's commit too."""
    if default and ref == f"refs/heads/{default}":
        return
    if not ref.startswith("refs/tags/"):
        raise Refused(f"{ref!r} is neither the default branch nor a tag")
    there = ["git", "merge-base", "--is-ancestor", "HEAD", default_tip(default)]
    if subprocess.run(there, check=False).returncode != 0:
        raise Refused(f"the commit of {ref!r} is not on the default branch")


def both(one: dict, two: dict) -> dict:
    """The stricter of two plans, gate by gate."""
    gates = {}
    for gate, mine in one["gates"].items():
        other = two["gates"][gate]
        weaker = MODES.index(mine["mode"]) < MODES.index(other["mode"])
        reason = f"from the default branch: {other['reason']}"
        gates[gate] = {**other, "reason": reason} if weaker else mine
    more = [item for item in two["overrides"] if item not in one["overrides"]]
    return {
        **one,
        "profile": max(one["profile"], two["profile"], key=PROFILES.index),
        "gates": gates,
        "settings": stricter_settings(one["settings"], two["settings"]),
        "overrides": one["overrides"] + more,
        "notes": one["notes"] + [note for note in two["notes"] if note not in one["notes"]],
    }


def base_file(commit: str, name: str, folder: Path, absent: str | None, broken: str) -> Path | None:
    """The base's copy of a file. A link or an empty file counts as broken, never as absent."""
    mode, text = entry(commit, name), absent
    if mode:
        try:
            blob = (
                command("git", "cat-file", "blob", f"{commit}:{name}") if mode[:3] == "100" else ""
            )
        except UnicodeDecodeError:
            blob = ""
        text = blob or broken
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


def part_states(bases: list[str], unchanged: dict[str, bool]) -> dict[str, str]:
    """`absent` when neither the checkout nor a base has it; `unchanged` only by the filters."""
    commits = ["HEAD", *bases]

    def there(name: str) -> bool:
        return any(entry(commit, name) for commit in commits)

    states = {}
    for part, name in project_parts.FILTERS.items():
        if part in project_parts.FOLDERS:
            variable, default = project_parts.FOLDERS[part]
            own = project_parts.folder(os.environ.get(variable) or default, variable)
            present = there(own)
            # A wrong name must not switch a part off.
            if not present and own != default:
                raise Refused(f"{variable}: {own!r} is not in the project")
        else:
            present = any(there(mark) for mark in project_parts.BACKEND_MARKS)
        state = "unchanged" if unchanged.get(name) is False else "run"
        states[part] = state if present else "absent"
    return states


def not_needed(states: dict[str, str]) -> dict[str, str]:
    """The gates that no part has to run, each with a reason its policy allows. Else it stays on."""
    off, rules = {}, load_gates()
    for gate, holders in project_parts.gate_parts().items():
        if project_parts.runs(states, holders):
            continue
        if any(states[part] == "unchanged" for part in holders):
            off[gate] = "paths-unchanged"
            continue
        reasons = [project_parts.NO_PART.get(part) for part in holders]
        allowed = [r for r in reasons if r in rules[gate]["not_applicable"]]
        if allowed:
            off[gate] = allowed[0]
    return off


def planned(folder: Path, base: str | None, off: dict[str, str]) -> dict:
    """The plan of gate_planner.py for the checkout, on a pull request against one base commit."""
    argv = ["--context", "pull_request" if base else "main", "--project", head_file(PROJECT)]
    if os.path.lexists(OVERRIDES):
        argv += ["--overrides", head_file(OVERRIDES)]
    if base:
        project = base_file(base, PROJECT, folder, None, "- unreadable\n")
        argv += ["--base-project", str(project)] if project else ["--base-absent"]
        overrides = base_file(base, OVERRIDES, folder, "[]\n", "{}\n")
        argv += ["--base-overrides", str(overrides)]
    for gate, reason in off.items():
        argv += ["--not-applicable", f"{gate}={reason}"]
    argv += ["--today", datetime.now(UTC).date().isoformat()]
    return json.loads(command(sys.executable, str(OWN / "scripts/gate_planner.py"), "plan", *argv))


def plan_of(folder: Path) -> tuple[str, dict[str, bool]]:
    event = os.environ.get("EVENT_NAME", "")
    pull_request = event == "pull_request"
    if not pull_request and event not in ("push", "schedule", "workflow_dispatch"):
        raise Refused(f"no plan for the event {event!r}")
    default = os.environ.get("DEFAULT_BRANCH", "")
    # An event of a merged pull request checks out the base branch, but reports on the old head.
    if pull_request and os.environ.get("MERGED", "") != "false":
        raise Refused("the pull request is merged")
    if not pull_request:
        on_default_branch(os.environ.get("REF", ""), default)
    base = fetched(os.environ.get("BASE_SHA", "")) if pull_request else None
    # A pull request can move to another base branch and keep its results: filter only towards main.
    filtered = bool(default) and os.environ.get("BASE_REF", "") == default
    changes = changed_parts(base, filtered)

    # Towards another branch the default branch's bar holds too, for the same reason.
    bases = [base] if filtered or not base else [base, default_tip(default)]
    unchanged = changes if pull_request and filtered else {}
    states = part_states([b for b in bases if b], unchanged)
    off = not_needed(states)
    if not os.path.lexists(DATABASE) and not any(b and entry(b, DATABASE) for b in bases):
        off["migration-lint"] = "no-database"
    plan = planned(folder, bases[0], off)
    if len(bases) > 1:
        plan = both(plan, planned(folder, bases[1], off))
    plan["parts"] = states
    # The runner reads "##[" anywhere in a log line; escaped, the JSON means the same.
    return json.dumps(plan, sort_keys=True).replace("#[", "#\\u005b"), changes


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
            found = json.loads(plan)["parts"]
            out.writelines(f"- part `{name}`: `{state}`\n" for name, state in found.items())
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"plan={plan}\nchanges={json.dumps(changes)}\n")
    except Exception as error:  # never a partial plan
        print(f"plan_run: {clean(error)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
