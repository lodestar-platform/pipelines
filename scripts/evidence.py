#!/usr/bin/env python3
"""Turn the results of an image's checks into the documents that the workflow signs.

Usage:
  evidence.py KIND --commit SHA --profile P --mode M --tool-version V --out FILE REPORT...
  M     required or advisory
  KIND  vulnerability-scan  --fail-on LEVEL, and one `grype -o json` report for each platform
        licences            `grant check -o json` reports (a `grant list` report judged nothing)
        dast                the report.json and the zap.json that scan-dast.sh leaves
        test-summary        GitHub's API answers: the commit's runs, and the jobs of each run that
                            counts; --allow-commit-ref lets a canary call the CI by commit

docs/evidence.md says what each document holds. No network, no git.

Exit codes: 0 written; 1 the check failed and its mode is required; 2 misuse, or a report that
cannot be judged. After 1 and 2 there is no file at --out.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import scan_guard

SCHEMAS = Path(__file__).resolve().parents[1] / "policy" / "predicates"
LEVELS = ("negligible", "low", "medium", "high", "critical")  # the weakest first
RISKS = ("informational", "low", "medium", "high")  # ZAP's riskcode 0 to 3
CI = "lodestar-platform/pipelines/.github/workflows/reusable-ci.yml"
FINAL_TAG = r"refs/tags/v(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}"
STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
TYPES = {"object": dict, "array": list, "string": str, "integer": int, "null": type(None)}


class Misuse(Exception):
    """Nothing can be said from this input."""


def need(ok: object, message: str) -> None:
    if not ok:
        raise Misuse(message)


def take(node: object, key: str, kind: type):
    """node[key], of exactly this type."""
    need(isinstance(node, dict) and type(node.get(key)) is kind, f"a report without `{key}`")
    return node[key]


def read(path: str) -> dict:
    try:
        found = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        raise Misuse(f"{path}: cannot read it: {error}") from error
    need(isinstance(found, dict), f"{path}: not a report")
    return found


def vulnerability_scan(args) -> tuple[bool, dict]:
    counts = dict.fromkeys((*reversed(LEVELS), "unknown"), 0)
    ignored, built, platforms = 0, [], []
    for path in args.reports:
        report = read(path)
        descriptor = take(report, "descriptor", dict)
        need(descriptor.get("name") == "grype", f"{path}: not a Grype report")
        built.append(take(take(take(descriptor, "db", dict), "status", dict), "built", str))
        need(re.fullmatch(STAMP, built[-1]), f"{path}: no date of the database")
        for match in take(report, "matches", list):
            severity = take(take(match, "vulnerability", dict), "severity", str).lower()
            need(severity in counts, f"{path}: an unknown severity")
            counts[severity] += 1
        if report.get("ignoredMatches") is not None:
            ignored += len(take(report, "ignoredMatches", list))
        platforms.append(Path(path).name.removesuffix(".json"))
    need(len(set(platforms)) == len(platforms), "two reports of the same name")
    failed = any(counts[level] for level in LEVELS[LEVELS.index(args.fail_on) :])
    rest = {"ignored": ignored, "databaseBuilt": min(built), "platforms": platforms}
    return not failed, {"failOn": args.fail_on, **counts, **rest}


def licences(args) -> tuple[bool, dict]:
    summary = {"packages": 0, "denied": 0, "unlicensed": 0}
    passed = True
    for path in args.reports:
        report = read(path)
        need(report.get("tool") == "grant", f"{path}: not a grant report")
        targets = take(take(report, "run", dict), "targets", list)
        need(targets, f"{path}: nothing was checked")
        for target in targets:
            evaluation = take(target, "evaluation", dict)
            status = take(evaluation, "status", str)
            need(status in ("compliant", "noncompliant"), f"{path}: not judged: {status}")
            packages = take(take(evaluation, "summary", dict), "packages", dict)
            need(status != "compliant" or not packages.get("denied"), f"{path}: contradicts itself")
            summary["packages"] += take(packages, "total", int)
            summary["denied"] += take(packages, "denied", int)
            summary["unlicensed"] += take(packages, "unlicensed", int)
            passed = passed and status == "compliant"
    return passed, summary


def dast(args) -> tuple[bool, dict]:
    need(len(args.reports) == 2, "dast takes report.json and zap.json")
    verdicts, scans = [], []
    for path in args.reports:
        report = read(path)
        if report.get("@programName") == "ZAP":
            scans.append(report)
        else:
            need(report.get("tool") == "OWASP ZAP baseline", f"{path}: not a report of ZAP")
            verdicts.append((path, report))
    need(len(verdicts) == 1 and len(scans) == 1, "dast takes report.json and zap.json")
    path, verdict = verdicts[0]
    # The status as the gate reads it. Findings are only reported: the scan has to finish.
    status = scan_guard.status_of(Path(path))
    need(status != "no report", f"{path}: no status")
    finished = {"GREEN": (0,), "RED": (1, 2)}.get(status, ())
    summary = dict.fromkeys(reversed(RISKS), 0)
    sites = take(scans[0], "site", list)
    need(sites, "zap.json: the scan reached nothing")
    for site in sites:
        for alert in take(site, "alerts", list):
            risk = take(alert, "riskcode", str)
            need(risk in ("0", "1", "2", "3"), "zap.json: an unknown riskcode")
            summary[RISKS[int(risk)]] += 1
    return verdict.get("exit_code") in finished, summary


def called_by(run: dict, commit_too: bool) -> str | None:
    """How the run calls the shared CI: `tag`, `commit`, or None when it does not count."""
    for called in run.get("referenced_workflows") or []:
        if take(called, "path", str).partition("@")[0] != CI:
            continue
        ref = str(called.get("ref") or "")
        if re.fullmatch(FINAL_TAG, ref):
            return "tag"
        # A call by commit has that commit as its ref, or no ref at all.
        if commit_too and re.fullmatch(r"[0-9a-f]{40}", ref or str(called.get("sha"))):
            return "commit"
    return None


def pages(found: list[dict], key: str) -> tuple[dict, int]:
    """The items of all pages by id, and the number that GitHub says there are."""
    items = {take(item, "id", int): item for page in found for item in take(page, key, list)}
    return items, max((take(page, "total_count", int) for page in found), default=0)


def test_summary(args) -> tuple[bool, dict]:
    run_pages, job_pages = [], {}
    for path in args.reports:
        report = read(path)
        if "workflow_runs" in report:
            run_pages.append(report)
        else:
            need("jobs" in report, f"{path}: neither runs nor jobs")
            for job in take(report, "jobs", list):
                job_pages.setdefault(take(job, "run_id", int), []).append(report)
    all_runs, total = pages(run_pages, "workflow_runs")
    need(total <= len(all_runs), "a page of runs is missing")
    runs, calls = [], set()
    for number, run in sorted(all_runs.items()):
        if take(run, "head_sha", str) != args.commit or take(run, "event", str) != "push":
            continue
        if how := called_by(run, args.allow_commit_ref):
            calls.add(how)
            runs.append((number, run))
    need(runs, "no run of the shared CI on a push of this commit")
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    passed = True
    for number, _ in runs:
        jobs, total = pages(job_pages.get(number, []), "jobs")
        jobs = [job for job in jobs.values() if job.get("run_id") == number]
        need(total <= len(jobs), f"run {number}: a page of jobs is missing")
        final = []
        for job in jobs:
            need("conclusion" in job, f"run {number}: a job without `conclusion`")
            conclusion = job["conclusion"]
            if take(job, "name", str).endswith("CI OK"):
                final.append(conclusion)
            # Without a conclusion the job still runs: the one that writes this may be one.
            if conclusion is not None:
                word = {"success": "passed", "skipped": "skipped"}.get(conclusion, "failed")
                counts[word] += 1
        need(final, f"run {number}: no job `CI OK`")
        passed = passed and all(one == "success" for one in final)
    listed = [
        {"id": number, "workflow": take(run, "path", str), "conclusion": run.get("conclusion")}
        for number, run in runs
    ]
    args.candidate = "commit" in calls
    return passed, {"runs": listed, "jobs": counts}


# kind -> how it is judged, and the tool that the document names.
KINDS = {
    "vulnerability-scan": (vulnerability_scan, "grype"),
    "licences": (licences, "grant"),
    "dast": (dast, "zap"),
    "test-summary": (test_summary, "github-actions"),
}


def check(value: object, schema: dict, where: str = "the document") -> None:
    """The keywords that the predicate schemas use, and no others."""
    kinds = schema.get("type")
    if kinds:
        kinds = kinds if isinstance(kinds, list) else [kinds]
        need(type(value) in [TYPES.get(k, bool) for k in kinds], f"{where}: a wrong type")
    need("const" not in schema or value == schema["const"], f"{where}: a wrong value")
    need("enum" not in schema or value in schema["enum"], f"{where}: a wrong value")
    if "pattern" in schema:
        need(re.fullmatch(schema["pattern"], str(value)), f"{where}: a wrong form")
    if "minimum" in schema:
        need(value >= schema["minimum"], f"{where}: too small")
    if isinstance(value, dict):
        properties = schema["properties"]
        need(set(value) <= set(properties), f"{where}: an extra field")
        need(set(schema["required"]) <= set(value), f"{where}: a missing field")
        for key, item in value.items():
            check(item, properties[key], f"{where}.{key}")
    if isinstance(value, list):
        need(len(value) >= schema.get("minItems", 0), f"{where}: too few")
        for item in value:
            check(item, schema["items"], f"{where}[]")


def write(out: Path, document: dict) -> None:
    handle, name = tempfile.mkstemp(dir=out.parent, prefix=f".{out.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            json.dump(document, file, indent=2)
            file.write("\n")
        os.chmod(name, 0o644)
        os.replace(name, out)
    finally:
        Path(name).unlink(missing_ok=True)


def forget(argv: list[str]) -> None:
    """Remove an earlier document at --out, so that no failure leaves it to be signed."""
    for number, word in enumerate(argv):
        flag, equals, value = word.partition("=")
        if flag != "--out":
            continue
        out = Path(value if equals else "".join(argv[number + 1 : number + 2]))
        others = argv[:number] + argv[number + (1 if equals else 2) :]
        if out.is_file() and not any(Path(o).exists() and out.samefile(o) for o in others):
            out.unlink()
        else:
            need(not out.is_file(), "--out is one of the reports")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="evidence.py", allow_abbrev=False)
    parser.add_argument("kind", choices=KINDS)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--mode", required=True, choices=("required", "advisory"))
    parser.add_argument("--tool-version", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--fail-on", choices=LEVELS)
    parser.add_argument("--allow-commit-ref", action="store_true")
    parser.add_argument("reports", nargs="+", metavar="REPORT")
    try:
        forget(argv)
        args = parser.parse_intermixed_args(argv)
        judge, tool = KINDS[args.kind]
        need(
            (args.fail_on is not None) == (args.kind == "vulnerability-scan"),
            "--fail-on belongs to vulnerability-scan, which needs it",
        )
        need(not args.allow_commit_ref or args.kind == "test-summary", "--allow-commit-ref")
        args.candidate = False
        passed, summary = judge(args)
        document = {
            "result": "passed" if passed else "failed",
            "mode": args.mode,
            "profile": args.profile,
            "commit": args.commit,
            "finishedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tool": {"name": tool, "version": args.tool_version},
            "summary": summary,
        }
        if args.candidate:
            document["candidate"] = True
        schema = SCHEMAS / f"{args.kind}.schema.json"
        check(document, json.loads(schema.read_text(encoding="utf-8")))
        if not passed and args.mode == "required":
            print(f"evidence: {args.kind} failed and is required: nothing written", file=sys.stderr)
            return 1
        write(args.out, document)
    except Exception as error:  # what cannot be judged is no evidence
        print(f"evidence: {scan_guard.shown(error)}", file=sys.stderr)
        return 2
    if not passed:
        print(f"evidence: {args.kind} failed, written as failed (advisory)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
