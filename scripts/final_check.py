#!/usr/bin/env python3
"""The last job of a run: did every gate run and pass, as the plan says?

A call or a gate in it may be skipped only when the gate is off, or the plan's `parts` says that
every part that starts it there is unchanged or absent (parts.py). A required gate that no part
starts fails. A gate that the policy gives to the release workflow is named, not judged: that
workflow stops the release itself. That holds only when the project calls it (`release-caller`
of the plan, on main); else no job runs the gate.

Usage: final_check.py --plan FILE --needs FILE --jobs FILE
  --plan   the JSON of gate_planner.py plan
  --needs  toJSON(needs) of the final job
  --jobs   {"<job>": ["<gate>", ...], ...}; [] is a job that must simply succeed.
           A job with gates is a call of a workflow, and its output `report` says what each gate did

Exit codes: 0 passed, 1 problems (one line each), 2 a file that cannot be read.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import parts as project_parts
from gate_planner import CONTEXTS, MODES, PROFILES, PlanError, clean, load_gates, need

RESULTS = ("success", "failure", "cancelled", "skipped")
# No job of the shared CI runs these: a project has its own workflow for them, or none.
# They are never required (gate_planner.py).
PROJECTS_OWN = frozenset({"ai-review"})


def no_repeats(pairs: list) -> dict:
    result = dict(pairs)
    need(len(result) == len(pairs), "a repeated key")
    return result


def read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_repeats)
    except (OSError, ValueError, RecursionError, PlanError) as error:
        raise PlanError(f"{path}: cannot read it: {error}") from error
    need(isinstance(data, dict) and data, f"{path}: not a filled object")
    return data


def read_plan(path: Path) -> tuple[dict[str, str], dict, bool]:
    """The mode of every gate, the state of each part, and whether the project releases images."""
    plan = read_json(path)
    missing = sorted({"profile", "context", "gates", "settings", "overrides"} - set(plan))
    need(not missing, f"{path}: missing {', '.join(missing)}")
    need(plan["context"] in CONTEXTS and plan["profile"] in PROFILES, f"{path}: a bad plan")
    gates = plan["gates"]
    need(
        isinstance(gates, dict) and set(gates) == set(load_gates()),
        f"{path}: the plan must hold every gate of the policy and no other",
    )
    rules = load_gates()
    for gate, cell in gates.items():
        ok = (
            isinstance(cell, dict)
            and cell.get("mode") in MODES
            and isinstance(cell.get("reason"), str)
            and cell["reason"].strip()
        )
        need(bool(ok), f"{path}: gate {gate} needs a known mode and a reason")
        if rules[gate]["floor"] and plan["context"] in rules[gate]["runs"]:
            no_images = gate == "signed-images" and (cell["mode"], cell["reason"]) == (
                "off",
                "no-images",
            )
            need(
                cell["mode"] == "required" or no_images,
                f"{path}: floor gate {gate} must be required",
            )
    states = plan.get("parts")
    modes = {gate: cell["mode"] for gate, cell in gates.items()}
    caller = plan.get("release-caller", False)  # a plan that does not say has no caller
    need(type(caller) is bool, f"{path}: release-caller must be true or false")
    return modes, states if isinstance(states, dict) else {}, caller


def read_report(cell: dict) -> dict | None:
    """The report of a called workflow: `needs.<job>.outputs.report`, gate to result."""
    try:
        data = json.loads(cell["outputs"]["report"], object_pairs_hook=no_repeats)
    except (KeyError, TypeError, ValueError, RecursionError, PlanError):
        return None
    return data if isinstance(data, dict) else None


def expected(modes: dict, states: dict, job: str, gate: str) -> bool:
    """Whether this job had to run the gate; one that parts.py does not know always has to."""
    return modes.get(gate, "required") != "off" and project_parts.held(states, job, gate)


def check_report(
    modes: dict, where: str, gates: list, report: dict | None, skippable: set
) -> tuple[list, list]:
    """Each gate by what its own jobs did: GitHub calls a call with a skipped job a success."""
    if report is None:
        return [f"{where}: no readable report of its gates"], []
    problems = [
        f"{where}: the report names a gate of no job: {g!r}" for g in set(report) - set(gates)
    ]
    warnings = []
    for gate in gates:
        mode, found = modes.get(gate, "required"), report.get(gate)
        if gate not in report:
            problems.append(f"{where}: gate {gate}: not reported")
        elif found not in RESULTS:
            problems.append(f"{where}: gate {gate}: unknown result {found!r}")
        elif found == "success" or (found == "skipped" and gate in skippable):
            continue
        elif found == "skipped":
            problems.append(f"{where}: gate {gate} ({mode}): its job was skipped")
        elif mode == "required":
            problems.append(f"{where}: gate {gate} ({mode}): {found}")
        else:
            warnings.append(f"{where}: gate {gate} ({mode}): {found}")
    return problems, warnings


def elsewhere(modes: dict[str, str], jobs: dict) -> dict[str, str]:
    """The gates that are on, have no job here and belong to the release workflow."""
    here = {gate for gates in jobs.values() for gate in gates}
    rules = load_gates()
    return {
        gate: rules[gate]["workflow"]
        for gate, mode in sorted(modes.items())
        if mode != "off" and gate not in here and rules.get(gate, {}).get("workflow")
    }


def check(
    modes: dict[str, str], states: dict, needs: dict, jobs: dict, releases: bool
) -> tuple[list[str], list[str]]:
    problems, warnings = [], []
    for job in sorted(set(needs) - set(jobs)):
        problems.append(f"job `{job}` (gates unknown): in needs but not in the job map")
    for job, gates in sorted(jobs.items()):
        shown = ", ".join(f"{gate} {modes.get(gate, 'unknown')}" for gate in gates) or "no gate"
        where = f"job `{job}` ({shown})"
        problems += [f"{where}: gate {g} is not in the plan" for g in gates if g not in modes]
        if job not in needs:
            problems.append(f"{where}: in the job map but not in needs")
            continue
        result = needs[job].get("result") if isinstance(needs[job], dict) else None
        if result not in RESULTS:
            problems.append(f"{where}: unknown result {result!r}")
        elif not gates:
            if result != "success":
                problems.append(f"{where}: ended in {result}, and it must succeed")
        elif result == "skipped":
            had_to = [gate for gate in gates if expected(modes, states, job, gate)]
            if had_to:
                problems.append(f"{where}: skipped, but it had to run {', '.join(had_to)}")
        else:
            # An advisory failure leaves a call successful, so a failed call is something else.
            if result != "success":
                problems.append(f"{where}: ended in {result}")
            skippable = {gate for gate in gates if not expected(modes, states, job, gate)}
            found, noted = check_report(modes, where, gates, read_report(needs[job]), skippable)
            problems += found
            warnings += noted
    run_by = {gate for gates in jobs.values() for gate in gates}
    for gate, mode in sorted(modes.items()):
        if mode != "off" and gate not in run_by and gate not in elsewhere(modes, jobs):
            line = f"gate {gate} ({mode}): no job runs it"
            own = gate in PROJECTS_OWN and mode == "advisory"
            (warnings if own else problems).append(line)
    if not releases:
        for gate in elsewhere(modes, jobs):
            line = (
                f"gate {gate} ({modes[gate]}): no workflow of the project calls "
                "reusable-build-sign-attest.yml"
            )
            (problems if modes[gate] == "required" else warnings).append(line)
    for gate, mode in sorted(modes.items()):
        holding = [job for job, gates in jobs.items() if gate in gates]
        if mode == "off" or not holding:
            continue
        if not any(expected(modes, states, job, gate) for job in holding):
            line = f"gate {gate} ({mode}): no part of the project runs it"
            (problems if mode == "required" else warnings).append(line)
    return problems, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0], allow_abbrev=False)
    for name in ("plan", "needs", "jobs"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        modes, states, releases = read_plan(args.plan)
        needs, jobs = read_json(args.needs), read_json(args.jobs)
        for job, gates in jobs.items():
            ok = isinstance(gates, list) and all(isinstance(g, str) for g in gates)
            need(ok and len(set(gates)) == len(gates), f"{args.jobs}: {job} needs a list of gates")
        problems, warnings = check(modes, states, needs, jobs, releases)
    except Exception as error:  # anything that cannot be judged is a failure
        print(f"final_check: {clean(error)}", file=sys.stderr)
        return 2
    for line in problems:
        print(clean(line))
    for line in warnings:
        print(clean(f"warning: {line}"))
    for gate, workflow in elsewhere(modes, jobs).items() if releases else []:
        print(clean(f"gate {gate} ({modes[gate]}): runs in {workflow}.yml, before the release"))
    if problems:
        return 1
    print(f"final_check: {len(jobs)} jobs, passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
