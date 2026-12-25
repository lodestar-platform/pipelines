"""The evidence of an image: what `evidence.py` writes, and what it refuses to call passed."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "evidence.py"
SCHEMAS = ROOT / "policy" / "predicates"
NAMES = ("dast", "licences", "test-summary", "vulnerability-scan")
SHA = "a" * 40
OTHER_SHA = "b" * 40
CI = "lodestar-platform/pipelines/.github/workflows/reusable-ci.yml"
ENOENT = object()


def grype(*severities, ignored=0, built="2026-12-21T06:26:26Z"):
    return {
        "matches": [
            {"vulnerability": {"id": f"X-{n}", "severity": s}} for n, s in enumerate(severities)
        ],
        "ignoredMatches": [{"vulnerability": {"severity": "Critical"}}] * ignored,
        "descriptor": {"name": "grype", "version": "0.121.3", "db": {"status": {"built": built}}},
    }


def grant(total=3, denied=0, unlicensed=1, status=None):
    status = status or ("noncompliant" if denied else "compliant")
    packages = {"total": total, "denied": denied, "unlicensed": unlicensed}
    evaluation = {"status": status, "summary": {"packages": packages}}
    return {"tool": "grant", "version": "0.6.8", "run": {"targets": [{"evaluation": evaluation}]}}


def zap(*risks):
    alerts = [{"pluginid": str(n), "riskcode": str(r)} for n, r in enumerate(risks)]
    return {"@programName": "ZAP", "site": [{"@name": "http://127.0.0.1:1", "alerts": alerts}]}


def verdict(status="GREEN", code=0):
    return {"tool": "OWASP ZAP baseline", "status": status, "exit_code": code, "alerts": 0}


def workflow_run(number=1, ref="refs/tags/v1.2.3", sha=SHA, event="push", path=CI, **more):
    called = {"path": f"{path}@{ref}", "sha": "c" * 40}
    if ref:
        called["ref"] = ref
    run = {"id": number, "path": ".github/workflows/ci.yml", "head_sha": sha, "event": event}
    return {**run, "conclusion": "success", "referenced_workflows": [called], **more}


def runs(*found, total=None):
    return {"total_count": len(found) if total is None else total, "workflow_runs": list(found)}


def jobs(run=1, total=None, **conclusions):
    listed = [
        {"id": run * 100 + n, "run_id": run, "name": name.replace("_", " "), "conclusion": c}
        for n, (name, c) in enumerate(conclusions.items())
    ]
    return {"total_count": len(listed) if total is None else total, "jobs": listed}


def green(run=1):
    return {
        "total_count": 3,
        "jobs": [
            {"id": run * 100 + n, "run_id": run, "name": name, "conclusion": c}
            for n, (name, c) in enumerate(
                [("ci / lint", "success"), ("ci / kind", "skipped"), ("ci / CI OK", "success")]
            )
        ],
    }


def ci_ok(run, conclusion):
    found = green(run)
    found["jobs"][2]["conclusion"] = conclusion
    return found


def evidence(tmp_path, kind, *reports, mode="required", extra=(), old=True):
    files = []
    for n, report in enumerate(reports):
        file = tmp_path / f"r{n}.json"
        if report is not ENOENT:
            file.write_text(report if isinstance(report, str) else json.dumps(report))
        files.append(str(file))
    out = tmp_path / "out.json"
    if old:
        out.write_text('{"result": "passed"}')
    if kind == "vulnerability-scan" and "--fail-on" not in extra:
        extra = (*extra, "--fail-on", "high")
    argv = [sys.executable, str(SCRIPT), kind, "--commit", SHA, "--profile", "standard"]
    argv += ["--mode", mode, "--tool-version", "1.0", "--out", str(out), *extra, *files]
    done = subprocess.run(argv, capture_output=True, text=True, check=False)
    return done, json.loads(out.read_text()) if out.is_file() else None


PASSED = {
    "vulnerability-scan": [grype("Medium", "Low", ignored=1)],
    "licences": [grant()],
    "dast": [verdict("RED", 2), zap(3, 2, 1, 0)],
    "test-summary": [runs(workflow_run()), green()],
}
FAILED = {
    "vulnerability-scan": [grype("Critical")],
    "licences": [grant(denied=1)],
    "dast": [verdict("ERROR", 3), zap(1)],
    "test-summary": [runs(workflow_run()), ci_ok(1, "failure")],
}
SUMMARIES = {
    "vulnerability-scan": {
        "failOn": "high",
        "critical": 0,
        "high": 0,
        "medium": 1,
        "low": 1,
        "negligible": 0,
        "unknown": 0,
        "ignored": 1,
        "databaseBuilt": "2026-12-21T06:26:26Z",
        "platforms": ["r0"],
    },
    "licences": {"packages": 3, "denied": 0, "unlicensed": 1},
    "dast": {"high": 1, "medium": 1, "low": 1, "informational": 1},
    "test-summary": {
        "runs": [{"id": 1, "workflow": ".github/workflows/ci.yml", "conclusion": "success"}],
        "jobs": {"passed": 2, "failed": 0, "skipped": 1},
    },
}


@pytest.mark.parametrize("kind", NAMES)
def test_a_passed_check_is_written(tmp_path, kind):
    done, found = evidence(tmp_path, kind, *PASSED[kind])
    assert done.returncode == 0, done.stderr
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", found.pop("finishedAt"))
    assert found.pop("tool")["version"] == "1.0"
    assert found == {
        "result": "passed",
        "mode": "required",
        "profile": "standard",
        "commit": SHA,
        "summary": SUMMARIES[kind],
    }
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith(("out", "."))) == [
        "out.json"
    ]


@pytest.mark.parametrize("kind", NAMES)
def test_a_failed_required_check_writes_nothing(tmp_path, kind):
    done, found = evidence(tmp_path, kind, *FAILED[kind])
    assert (done.returncode, found) == (1, None), done.stderr


@pytest.mark.parametrize("kind", NAMES)
def test_a_failed_advisory_check_is_written_as_failed(tmp_path, kind):
    done, found = evidence(tmp_path, kind, *FAILED[kind], mode="advisory")
    assert done.returncode == 0, done.stderr
    assert found["result"] == "failed" and len(done.stderr.splitlines()) == 1


@pytest.mark.parametrize("kind", NAMES)
@pytest.mark.parametrize("bad", ["", '{"matches": [', "{}", "[]", ENOENT, "another"])
def test_a_report_that_cannot_be_judged_writes_nothing(tmp_path, kind, bad):
    if bad == "another":
        bad = grant() if kind != "licences" else grype()
    for mode in ("required", "advisory"):
        done, found = evidence(tmp_path, kind, *PASSED[kind][:-1], bad, mode=mode)
        assert (done.returncode, found) == (2, None), done.stderr


def without(report, *path):
    copy = json.loads(json.dumps(report))
    node = copy
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    return copy


@pytest.mark.parametrize(
    "kind, number, path",
    [
        ("vulnerability-scan", 0, ("matches",)),
        ("vulnerability-scan", 0, ("descriptor", "db")),
        ("vulnerability-scan", 0, ("matches", 0, "vulnerability", "severity")),
        ("licences", 0, ("run", "targets", 0, "evaluation", "summary", "packages", "denied")),
        ("licences", 0, ("run", "targets", 0, "evaluation", "status")),
        ("dast", 0, ("status",)),
        ("dast", 1, ("site", 0, "alerts")),
        ("dast", 1, ("site", 0, "alerts", 0, "riskcode")),
        ("test-summary", 0, ("total_count",)),
        ("test-summary", 0, ("workflow_runs", 0, "head_sha")),
        ("test-summary", 1, ("jobs", 0, "conclusion")),
    ],
)
def test_a_missing_field_writes_nothing(tmp_path, kind, number, path):
    reports = list(PASSED[kind])
    reports[number] = without(reports[number], *path)
    done, found = evidence(tmp_path, kind, *reports)
    assert (done.returncode, found) == (2, None), done.stderr


@pytest.mark.parametrize(
    "kind, reports",
    [
        ("licences", [grant(status="unevaluated")]),  # `grant list`: nothing was judged
        ("licences", [grant(status="error")]),
        ("licences", [grant(denied=1, status="compliant")]),
        ("licences", [{**grant(), "run": {"targets": []}}]),
        ("vulnerability-scan", [grype("Severe")]),
        ("vulnerability-scan", [grype(), grype(built="yesterday")]),
        ("dast", [verdict(), {"@programName": "ZAP", "site": []}]),
        ("dast", [verdict()]),
        ("dast", [zap()]),
        ("dast", [verdict(), zap(7)]),
    ],
)
def test_a_report_of_an_unfinished_check_is_refused(tmp_path, kind, reports):
    done, found = evidence(tmp_path, kind, *reports, mode="advisory")
    assert (done.returncode, found) == (2, None), done.stderr


@pytest.mark.parametrize(
    "level, severity, code",
    [
        ("high", "High", 1),
        ("high", "Critical", 1),
        ("high", "Medium", 0),
        ("critical", "High", 0),
        ("negligible", "Negligible", 1),
        ("negligible", "Unknown", 0),
    ],
)
def test_the_level_of_the_gate_decides(tmp_path, level, severity, code):
    done, _ = evidence(tmp_path, "vulnerability-scan", grype(severity), extra=("--fail-on", level))
    assert done.returncode == code, done.stderr


def test_platforms_are_added_up(tmp_path):
    older = grype("Low", built="2026-12-01T00:00:00Z")
    done, found = evidence(tmp_path, "vulnerability-scan", grype("Low", ignored=2), older)
    assert done.returncode == 0, done.stderr
    summary = found["summary"]
    assert (summary["low"], summary["ignored"], summary["platforms"]) == (2, 2, ["r0", "r1"])
    assert summary["databaseBuilt"] == "2026-12-01T00:00:00Z"
    done, found = evidence(tmp_path, "licences", grant(), grant(total=2, denied=1), mode="advisory")
    assert found["summary"] == {"packages": 5, "denied": 1, "unlicensed": 2}


def test_the_same_report_twice_is_refused(tmp_path):
    report = tmp_path / "r0.json"
    report.write_text(json.dumps(grype()))
    done, found = evidence(
        tmp_path, "vulnerability-scan", grype(), extra=("--fail-on", "high", str(report))
    )
    assert (done.returncode, found) == (2, None), done.stderr


@pytest.mark.parametrize(
    "extra",
    [
        ("--fail-on", "severe"),
        ("--fail-on", "High"),
        ("--nonsense",),
        ("--commit", "abc"),
        ("--profile", "gold"),
        ("--mode", "off"),
        ("--tool-version", ""),
        ("--allow-commit-ref",),
    ],
)
def test_misuse_writes_nothing(tmp_path, extra):
    done, found = evidence(tmp_path, "licences", grant(), extra=extra)
    assert done.returncode == 2 and found is None, done.stderr


def test_a_scan_without_a_level_is_misuse(tmp_path):
    argv = [
        sys.executable,
        str(SCRIPT),
        "vulnerability-scan",
        "--commit",
        SHA,
        "--profile",
        "lite",
        "--mode",
        "advisory",
        "--tool-version",
        "1",
        "--out",
        str(tmp_path / "o"),
        "x",
    ]
    done = subprocess.run(argv, capture_output=True, text=True, check=False)
    assert done.returncode == 2 and "--fail-on" in done.stderr


def test_a_report_named_as_the_output_is_kept(tmp_path):
    report = tmp_path / "out.json"
    report.write_text(json.dumps(grant()))
    done, _ = evidence(tmp_path, "licences", extra=(str(report),), old=False)
    assert done.returncode == 2 and json.loads(report.read_text()) == grant(), done.stderr


@pytest.mark.parametrize(
    "found",
    [
        workflow_run(sha=OTHER_SHA),
        workflow_run(event="pull_request"),
        workflow_run(ref="refs/heads/main"),
        workflow_run(ref="refs/tags/v1.0.0-rc.1"),
        workflow_run(ref="refs/tags/v1"),
        workflow_run(ref="d" * 40),
        workflow_run(path="someone/pipelines/.github/workflows/reusable-ci.yml"),
        workflow_run(referenced_workflows=[]),
    ],
    ids=[
        "commit",
        "pull-request",
        "branch",
        "candidate",
        "short-tag",
        "commit-ref",
        "repository",
        "no-call",
    ],
)
def test_a_run_that_does_not_count_is_no_evidence(tmp_path, found):
    done, written = evidence(tmp_path, "test-summary", runs(found), green(), mode="advisory")
    assert (done.returncode, written) == (2, None), done.stderr


@pytest.mark.parametrize("ref", ["d" * 40, ""])
def test_a_commit_ref_counts_only_when_asked(tmp_path, ref):
    found = workflow_run(ref=ref or "d" * 40)
    if not ref:
        del found["referenced_workflows"][0]["ref"]
        found["referenced_workflows"][0]["sha"] = "d" * 40
        done, _ = evidence(tmp_path, "test-summary", runs(found), green())
        assert done.returncode == 2
    done, written = evidence(
        tmp_path, "test-summary", runs(found), green(), extra=("--allow-commit-ref",)
    )
    assert done.returncode == 0 and written["candidate"] is True, done.stderr


@pytest.mark.parametrize("ref", ["refs/heads/main", "refs/tags/v1.0.0-rc.1"])
def test_asking_for_commits_accepts_no_branch_or_candidate_tag(tmp_path, ref):
    reports = (runs(workflow_run(ref=ref)), green())
    done, written = evidence(tmp_path, "test-summary", *reports, extra=("--allow-commit-ref",))
    assert (done.returncode, written) == (2, None), done.stderr


def test_a_failed_second_run_fails_the_summary(tmp_path):
    reports = (runs(workflow_run(1), workflow_run(2)), green(1), ci_ok(2, "failure"))
    done, written = evidence(tmp_path, "test-summary", *reports, mode="advisory")
    assert written["result"] == "failed" and written["summary"]["jobs"]["failed"] == 1, done.stderr


@pytest.mark.parametrize("conclusion", ["skipped", "cancelled", None])
def test_a_ci_ok_that_did_not_succeed_fails(tmp_path, conclusion):
    done, written = evidence(tmp_path, "test-summary", runs(workflow_run()), ci_ok(1, conclusion))
    assert (done.returncode, written) == (1, None), done.stderr


@pytest.mark.parametrize(
    "reports",
    [
        [runs(workflow_run()), jobs(lint="success")],
        [runs(workflow_run()), jobs(total=4, CI_OK="success")],
        [runs(workflow_run(), total=2), green()],
        [runs(workflow_run(1), workflow_run(2)), green(1)],
        [runs(workflow_run(1), workflow_run(2)), green(1), jobs(2, lint="success")],
        [runs(workflow_run())],
        [green()],
        [runs()],
    ],
    ids=[
        "no-ci-ok",
        "jobs-page",
        "runs-page",
        "run-without-jobs",
        "run-without-ci-ok",
        "no-jobs",
        "no-runs",
        "empty",
    ],
)
def test_an_incomplete_answer_is_no_evidence(tmp_path, reports):
    done, written = evidence(tmp_path, "test-summary", *reports, mode="advisory")
    assert (done.returncode, written) == (2, None), done.stderr


def test_the_pages_of_one_run_are_added_up(tmp_path):
    first = jobs(total=2, lint="success")
    second = jobs(total=2, CI_OK="success")
    second["jobs"][0]["id"] = 999
    done, written = evidence(tmp_path, "test-summary", runs(workflow_run()), first, second)
    assert written["summary"]["jobs"]["passed"] == 2, done.stderr


def test_the_schemas_are_the_four_types():
    assert sorted(p.name for p in SCHEMAS.iterdir()) == [f"{n}.schema.json" for n in NAMES]
    text = (ROOT / "docs" / "evidence.md").read_text()
    found = re.findall(r"https://lodestar-platform\.github\.io/attestations/([a-z-]+)/v1", text)
    assert sorted(set(found)) == list(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_every_schema_refuses_an_extra_field(tmp_path, name):
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import evidence as script
    finally:
        sys.path.pop(0)
    done, document = evidence(tmp_path, name, *PASSED[name])
    assert done.returncode == 0, done.stderr
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text())
    script.check(document, schema)
    places = [lambda d: d, lambda d: d["tool"], lambda d: d["summary"]]
    if name == "test-summary":
        places += [lambda d: d["summary"]["runs"][0], lambda d: d["summary"]["jobs"]]
    for place in places:
        copy = json.loads(json.dumps(document))
        place(copy)["extra"] = 1
        with pytest.raises(script.Misuse):
            script.check(copy, schema)
    for key in document:
        with pytest.raises(script.Misuse):
            script.check({k: v for k, v in document.items() if k != key}, schema)
