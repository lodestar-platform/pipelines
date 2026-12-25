"""The verdict on a Scorecard result (scorecard.py)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "scorecard.py"
TOP = ("Dangerous-Workflow", "Token-Permissions", "Binary-Artifacts", "Vulnerabilities")


def result(score=6.2, **scores):
    checks = {**dict.fromkeys(TOP, 10), "Fuzzing": 0, **scores}
    listed = [
        {"name": name, "score": found, "reason": f"why {name}"}
        for name, found in checks.items()
        if found != "gone"
    ]
    return {"date": "2027-01-10", "score": score, "checks": listed}


@pytest.fixture
def judge(tmp_path):
    def run(data, limit="6"):
        path, summary = tmp_path / "results.json", tmp_path / "summary"
        summary.write_text("")
        if data is not None:
            path.write_text(data if isinstance(data, str) else json.dumps(data))
        env = {"PATH": "/usr/bin:/bin", "GITHUB_STEP_SUMMARY": str(summary)}
        argv = [sys.executable, str(SCRIPT), str(path), limit]
        done = subprocess.run(argv, env=env, capture_output=True, text=True)
        done.summary, done.said = summary.read_text(), done.stdout + done.stderr
        assert "Traceback" not in done.said
        return done

    return run


@pytest.mark.parametrize(
    ("score", "limit", "code"),
    [(6.0, "6", 0), (6.2, "6.0", 0), (5.9, "6", 1), (10, "6", 0), (6.9, "7", 1), (0, "6", 1)],
)
def test_the_total_must_reach_the_limit(judge, score, limit, code):
    done = judge(result(score), limit)
    assert done.returncode == code, done.said
    assert f"`{float(score)}`" in done.summary


@pytest.mark.parametrize("name", TOP)
@pytest.mark.parametrize("found", [9, 0, -1, "gone", None, "10", True])
def test_each_of_the_four_checks_must_be_ten(judge, name, found):
    """-1 is Scorecard's word for a check without a result."""
    done = judge(result(9.9, **{name: found}))
    assert done.returncode == 1, done.said
    assert name in done.summary and "::error" in done.stdout


def test_another_check_without_a_result_is_named_and_does_not_block(judge):
    done = judge(result(Packaging=-1))
    assert done.returncode == 0 and "Packaging" in done.summary and "no result" in done.summary


def test_without_a_limit_the_score_is_only_reported(judge):
    done = judge(result(3.1, Vulnerabilities=0), "none")
    assert done.returncode == 0 and "`3.1`" in done.summary and "Vulnerabilities" in done.summary


@pytest.mark.parametrize("limit", ["none", "6"])
@pytest.mark.parametrize(
    "data",
    [
        None,
        "",
        "{",
        "[]",
        {},
        {"score": 7.0},
        {"score": 7.0, "checks": []},
        {**result(), "score": -1},
        {**result(), "score": 11},
        {**result(), "score": "7"},
        {**result(), "score": True},
        json.dumps(result()).replace("6.2", "NaN"),
        {**result(), "checks": [*result()["checks"], {"name": TOP[0], "score": 10}]},
        {**result(), "checks": ["x"]},
    ],
)
def test_a_result_that_cannot_be_read_is_red(judge, data, limit):
    done = judge(data, limit)
    assert done.returncode == 2 and "gave no verdict" in done.summary, done.said


@pytest.mark.parametrize("limit", ["", "null", "0", "-1", "11", "nan", "six"])
def test_a_limit_that_is_none_must_say_so(judge, limit):
    done = judge(result(), limit)
    assert done.returncode == 2 and "limit" in done.summary


def test_text_of_the_result_stays_text(judge):
    data = result(Fuzzing=-1)
    data["checks"].append({"name": "x`\n::error::boo", "score": 1, "reason": "##[error]"})
    done = judge(data)
    assert (
        done.returncode == 0
        and "\n::error::boo" not in done.stdout
        and "##[" not in done.said + done.summary
    )
