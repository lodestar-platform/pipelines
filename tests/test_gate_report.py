"""scripts/gate_report.py: the results of a called workflow's jobs as one result for each gate."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "gate_report.py"
GATES = {"lint": ["lint"], "integration-tests": ["integration", "e2e"]}


def job(result="success", failed=None):
    return {"result": result, "outputs": {} if failed is None else {"failed": failed}}


def needs(lint=None, integration=None, e2e=None):
    return {"lint": lint or job(), "integration": integration or job(), "e2e": e2e or job()}


def run(tmp_path, found, gates=GATES):
    out = tmp_path / "out"
    env = {**os.environ, "GITHUB_OUTPUT": str(out)}
    env["NEEDS"] = found if isinstance(found, str) else json.dumps(found)
    env["GATES"] = gates if isinstance(gates, str) else json.dumps(gates)
    done = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True, text=True)
    text = out.read_text() if out.exists() else ""
    return done, json.loads(text.removeprefix("report=")) if text else None


def test_every_gate_is_reported(tmp_path):
    done, report = run(tmp_path, needs())
    assert done.returncode == 0, done.stderr
    assert report == {"lint": "success", "integration-tests": "success"}
    assert (tmp_path / "out").read_text().count("\n") == 1


@pytest.mark.parametrize("result", ["failure", "cancelled", "skipped"])
def test_one_job_of_two_decides_the_gate(tmp_path, result):
    assert run(tmp_path, needs(e2e=job(result)))[1]["integration-tests"] == result


@pytest.mark.parametrize(
    ("first", "second", "worst"),
    [
        ("failure", "skipped", "failure"),
        ("skipped", "failure", "failure"),
        ("cancelled", "skipped", "cancelled"),
        ("skipped", "success", "skipped"),
    ],
)
def test_the_worst_result_wins(tmp_path, first, second, worst):
    found = needs(integration=job(first), e2e=job(second))
    assert run(tmp_path, found)[1]["integration-tests"] == worst


def test_an_advisory_failure_stays_a_failure(tmp_path):
    # GitHub calls a job with continue-on-error a success; its last step said that it failed.
    assert run(tmp_path, needs(lint=job("success", "true")))[1]["lint"] == "failure"


@pytest.mark.parametrize(
    "found",
    ["", "{", "[]", {}, {"lint": job()}, needs(lint=job("neutral")), needs(lint={"outputs": {}})],
)
def test_what_cannot_be_read_gives_no_report(tmp_path, found):
    done, report = run(tmp_path, found)
    assert done.returncode == 2 and report is None


@pytest.mark.parametrize("gates", ["", "{}", '{"lint": []}', '{"lint": "lint"}'])
def test_a_wrong_gate_map_gives_no_report(tmp_path, gates):
    done, report = run(tmp_path, needs(), gates)
    assert done.returncode == 2 and report is None
