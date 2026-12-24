#!/usr/bin/env python3
"""The last job of a called workflow: one result for each gate, from the results of its own jobs.

Usage: gate_report.py, with
  NEEDS  toJSON(needs) of the job
  GATES  {"<gate>": ["<job>", ...], ...}

Writes `report={"<gate>": "success|failure|cancelled|skipped", ...}` to GITHUB_OUTPUT; the worst
result of a gate's jobs wins. GitHub calls a job with `continue-on-error` a success, so a job says
with its output `failed` that a step of it failed.

Exit codes: 0 written, 2 refused: nothing is written, and the final check then fails.
"""

from __future__ import annotations

import json
import os
import sys

WORST_FIRST = ("failure", "cancelled", "skipped", "success")


def result_of(cell: dict) -> str:
    result = cell["result"]
    failed = result == "success" and (cell.get("outputs") or {}).get("failed")
    return "failure" if failed else result


def main() -> int:
    try:
        needs, gates = (json.loads(os.environ[name]) for name in ("NEEDS", "GATES"))
        if not (isinstance(gates, dict) and gates):
            raise ValueError("GATES is not a filled object")
        report = {}
        for gate, jobs in gates.items():
            if not (isinstance(jobs, list) and jobs):
                raise ValueError(f"{gate}: needs a list of jobs")
            # An unknown result is not in WORST_FIRST, so it is refused here.
            report[gate] = min((result_of(needs[job]) for job in jobs), key=WORST_FIRST.index)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            out.write(f"report={json.dumps(report)}\n")
    except Exception as error:  # no report is better than a wrong one
        print(f"gate_report: {error!r}"[:200].replace("::", ": :"), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
