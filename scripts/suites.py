#!/usr/bin/env python3
"""The jobs of the kind and live-suite gates: make targets of the project, from project.yaml.

Usage: suites.py kind|live, in the project's checkout with its whole history, with
  EVENT_NAME, BASE_SHA, BASE_REF   the event; on a pull request the base commit and its branch

project.yaml lists the jobs under `kind_suites` or `live_suites`. Each entry is one job:
  targets    make targets, run in this order (required)
  node       kind only, required: the leg of tools/kind-nodes.tsv whose image the cluster runs
  frontend   nextjs (default), astro or none; the targets get it as KIND_FRONTEND and FRONTEND_KIND
  browser    true installs that frontend's Playwright before the targets
The first job of the newest node (else the first job) also runs the ZAP baseline: `dast` in its row.
The list of the checkout runs. A target that only the base's list holds, for the same node and
frontend, is named, also in one warning.

Writes `matrix` (for strategy.matrix) and `base` (the base commit, checked; empty outside a pull
request) to GITHUB_OUTPUT. Exit codes: 0 done; 2 no list, a wrong one or a wrong base: nothing is
written.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from gate_planner import clean, read_yaml
from plan_run import EVENTS, PROJECT, Refused, base_file, fetched, head_file

OWN = Path(__file__).resolve().parents[1]
# No `=` (a make variable) and no leading `-` (an option of make).
TARGET = re.compile(r"[a-z][a-z0-9_.-]*")
FRONTENDS = ("nextjs", "astro", "none")


def legs() -> list[str]:
    rows = (OWN / "tools/kind-nodes.tsv").read_text(encoding="utf-8").splitlines()
    return [row.split("\t")[0] for row in rows if row and not row.startswith("#")]


def entries(data: object, what: str) -> list[dict]:
    """The checked list of the gate; anything else, an empty list too, is refused."""
    key = f"{what}_suites"
    found = data.get(key) if isinstance(data, dict) else None
    if not isinstance(found, list) or not found:
        raise Refused(f"{PROJECT}: {key} must list at least one job: nothing would be tested")
    known = {"targets", "frontend", "browser"} | ({"node"} if what == "kind" else set())
    jobs = []
    for number, entry in enumerate(found, 1):
        where = f"{PROJECT}: {key}, entry {number}"
        if not isinstance(entry, dict) or set(entry) - known:
            raise Refused(f"{where}: a mapping with {', '.join(sorted(known))}")
        targets = entry.get("targets")
        if not isinstance(targets, list) or not targets:
            raise Refused(f"{where}: targets is a filled list of make targets")
        if not all(isinstance(t, str) and TARGET.fullmatch(t) for t in targets):
            raise Refused(f"{where}: a target is [a-z][a-z0-9_.-]*")
        job = {"frontend": entry.get("frontend", "nextjs"), "browser": entry.get("browser", False)}
        if job["frontend"] not in FRONTENDS or not isinstance(job["browser"], bool):
            raise Refused(f"{where}: frontend is {', '.join(FRONTENDS)}; browser is true or false")
        if job["browser"] and job["frontend"] == "none":
            raise Refused(f"{where}: browser needs a frontend")
        if what == "kind":
            job["dast"] = False
            job["node"] = entry.get("node")
            if job["node"] not in legs():
                raise Refused(f"{where}: node is one of {', '.join(legs())}")
        label = ", ".join(job[k] for k in ("node", "frontend") if k in job)
        job["name"] = f"{label}: {' '.join(targets)}"
        jobs.append({**job, "targets": " ".join(targets)})
    if what == "kind":
        # One job runs the ZAP baseline; no key of the project chooses it or leaves it out.
        next((job for job in jobs if job["node"] == "newest"), jobs[0])["dast"] = True
    return jobs


def ran(jobs: list[dict]) -> list[str]:
    """One line for each target: where it runs."""
    found = []
    for job in jobs:
        label = job["name"].partition(":")[0]
        found += [f"{label}: {target}" for target in job["targets"].split(" ")]
    return list(dict.fromkeys(found))


def git_ok(*argv: str) -> bool:
    return subprocess.run(["git", *argv], capture_output=True, check=False).returncode == 0


def base_commit() -> str:
    """The base of a pull request: a commit of its base branch that the checkout is built on."""
    event = os.environ.get("EVENT_NAME", "")
    if event not in EVENTS:
        raise Refused(f"no suites for the event {event!r}")
    if event != "pull_request":
        return ""
    base = fetched(os.environ.get("BASE_SHA", ""))
    branch = f"refs/remotes/origin/{os.environ.get('BASE_REF', '')}"
    if not git_ok("merge-base", "--is-ancestor", base, branch):
        raise Refused("BASE_SHA is not a commit of the base branch")
    if not git_ok("merge-base", "--is-ancestor", base, "HEAD"):
        raise Refused("the checkout is not built on the base commit")
    return base


def left_out(base: str, what: str, jobs: list[dict]) -> str:
    """What the summary says about the base's list."""
    if not base:
        return ""
    with tempfile.TemporaryDirectory() as folder:
        path = base_file(base, PROJECT, Path(folder), None, "- unreadable\n")
        try:
            old = entries(read_yaml(path) if path else None, what)
        except Exception:  # the base only says what to name; its list runs nothing
            return f"The base has no readable {what}_suites: nothing to compare with.\n"
    gone = [line for line in ran(old) if line not in ran(jobs)]
    if not gone:
        return ""
    named = clean("; ".join(gone))
    print(
        "::warning title=Suites removed::This pull request no longer runs "
        f"these {what} suites: {named}"
    )
    listed = "".join(f"- `{clean(line)}`\n" for line in gone)
    return f"**This pull request no longer runs these {what} suites:**\n\n{listed}"


def main(argv: list[str]) -> int:
    os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
    try:
        if argv not in (["kind"], ["live"]):
            raise Refused("usage: suites.py kind|live")
        what = argv[0]
        jobs = entries(read_yaml(Path(head_file(PROJECT))), what)
        base = base_commit()
        said = left_out(base, what, jobs)
        said += "".join(f"- runs `{clean(job['name'])}`\n" for job in jobs)
        if what == "kind":
            (zap,) = [job["targets"] for job in jobs if job["dast"]]
            said += f"- the ZAP baseline (`dast`) runs after `{clean(zap)}`\n"
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as out:
            out.write(said)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"matrix={json.dumps({'include': jobs})}\nbase={base}\n")
    except Exception as error:  # nothing is better than a part of the list
        print(f"suites: {clean(error)}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
