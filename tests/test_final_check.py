"""scripts/final_check.py: every result of a job against every mode."""

import json
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import final_check  # noqa: E402

GATES = [g["id"] for g in yaml.safe_load((ROOT / "policy" / "gates.yaml").read_text())["gates"]]
RESULTS = ("success", "failure", "cancelled", "skipped")


def make_plan(**modes):
    """Every gate off but the ones named (`_` for `-`)."""
    gates = {gate: {"mode": "off", "reason": "why"} for gate in GATES}
    for name, mode in modes.items():
        gates[name.replace("_", "-")] = {"mode": mode, "reason": "why"}
    return {
        "profile": "standard",
        "context": "main",
        "gates": gates,
        "settings": {},
        "overrides": [],
        "notes": [],
    }


@pytest.fixture
def run(tmp_path, capsys):
    def check(plan, needs, jobs):
        argv = []
        for name, value in (("plan", plan), ("needs", needs), ("jobs", jobs)):
            path = tmp_path / f"{name}.json"
            path.write_text(value if isinstance(value, str) else json.dumps(value))
            argv += [f"--{name}", str(path)]
        code = final_check.main(argv)
        out, err = capsys.readouterr()
        return code, out, err

    return check


def results(**found):
    return {job: {"result": result, "outputs": {}} for job, result in found.items()}


# What each mode makes of each result: ok, warn or fail.
MATRIX = {
    "required": {"success": "ok", "failure": "fail", "cancelled": "fail", "skipped": "fail"},
    "advisory": {"success": "ok", "failure": "warn", "cancelled": "warn", "skipped": "fail"},
    "off": {"success": "ok", "failure": "warn", "cancelled": "warn", "skipped": "ok"},
}


def verdict(code, out):
    if code == 1:
        return "fail"
    assert code == 0, out
    return "warn" if "warning:" in out else "ok"


@pytest.mark.parametrize("result", RESULTS)
@pytest.mark.parametrize("mode", list(MATRIX))
def test_every_result_against_every_mode(run, mode, result):
    code, out, _ = run(make_plan(lint=mode), results(a=result), {"a": ["lint"]})
    assert verdict(code, out) == MATRIX[mode][result]
    if MATRIX[mode][result] != "ok":
        line = out.splitlines()[0]
        assert "`a`" in line and "lint" in line and result in line


@pytest.mark.parametrize("result", RESULTS)
@pytest.mark.parametrize("other", list(MATRIX))
@pytest.mark.parametrize("mode", list(MATRIX))
def test_a_job_with_two_gates_takes_the_stricter_answer(run, mode, other, result):
    plan = make_plan(lint=mode, docs=other)
    code, out, _ = run(plan, results(a=result), {"a": ["lint", "docs"]})
    order = ["ok", "warn", "fail"]
    expected = max(MATRIX[mode][result], MATRIX[other][result], key=order.index)
    # A skip passes only when all are off; a failure warns when nothing is required.
    assert verdict(code, out) == expected


@pytest.mark.parametrize("result", RESULTS)
def test_a_job_without_gates_must_succeed(run, result):
    code, out, _ = run(make_plan(), results(plan=result), {"plan": []})
    assert code == (0 if result == "success" else 1)


@pytest.mark.parametrize("result", ["", "neutral", "Success", None, 1])
@pytest.mark.parametrize("mode", list(MATRIX))
def test_an_unknown_result_fails(run, mode, result):
    code, out, _ = run(make_plan(lint=mode), {"a": {"result": result}}, {"a": ["lint"]})
    assert code == 1 and "`a`" in out and "lint" in out


@pytest.mark.parametrize("job", [{}, {"outputs": {}}, "success", None])
def test_a_job_without_a_result_fails(run, job):
    assert run(make_plan(lint="off"), {"a": job}, {"a": ["lint"]})[0] == 1


@pytest.mark.parametrize(
    ("needs", "jobs", "words"),
    [
        (results(a="success", b="success"), {"a": ["lint"]}, ("`b`", "job map")),
        (results(a="success"), {"a": ["lint"], "b": []}, ("`b`", "needs")),
        (results(a="success"), {"A": ["lint"]}, ("`a`", "`A`")),
        (results(a="success"), {"a": ["lint", "lnt"]}, ("`a`", "lnt")),
        (results(a="success"), {"a": []}, ("lint", "no job")),
        (results(a="success"), {"a": ["docs"]}, ("lint", "no job")),
    ],
)
def test_the_jobs_and_the_gates_must_match(run, needs, jobs, words):
    code, out, _ = run(make_plan(lint="required"), needs, jobs)
    assert code == 1
    for word in words:
        assert word in out


def test_an_advisory_gate_needs_a_job_too(run):
    code, out, _ = run(make_plan(lint="advisory"), results(a="success"), {"a": []})
    assert code == 1 and "lint" in out


def test_a_name_cannot_start_a_workflow_command(run):
    name = "x\n::error::y ##[debug]z"
    code, out, err = run(make_plan(), results(**{name: "failure"}), {name: []})
    assert code == 1 and "::" not in out + err and "#[" not in out and out.count("\n") == 1


def good():
    return make_plan(lint="required"), results(a="success"), {"a": ["lint"]}


def changed(change):
    plan = make_plan(lint="required")
    change(plan)
    return plan


def test_the_good_case_passes(run):
    code, out, err = run(*good())
    assert code == 0 and err == "" and "passed" in out


@pytest.mark.parametrize(
    "plan",
    [
        "",
        "{",
        "[]",
        "{}",
        changed(lambda p: p.pop("gates")),
        changed(lambda p: p.pop("context")),
        changed(lambda p: p.pop("profile")),
        changed(lambda p: p.pop("settings")),
        changed(lambda p: p.pop("overrides")),
        changed(lambda p: p.__setitem__("context", "release")),
        changed(lambda p: p["gates"].pop("secret-scan")),
        changed(lambda p: p.__setitem__("gates", {})),
        changed(lambda p: p["gates"].__setitem__("new", {"mode": "off", "reason": "x"})),
        changed(lambda p: p["gates"]["docs"].__setitem__("mode", "optional")),
        changed(lambda p: p["gates"]["docs"].pop("mode")),
        changed(lambda p: p["gates"]["docs"].pop("reason")),
        changed(lambda p: p["gates"]["docs"].__setitem__("reason", " ")),
        changed(lambda p: p["gates"].__setitem__("docs", "off")),
        json.dumps(make_plan(lint="off"))[:-1] + ', "gates": {}}',
    ],
)
def test_a_broken_plan_is_refused(run, plan):
    _, needs, jobs = good()
    code, out, err = run(plan, needs, jobs)
    assert code == 2 and out == "" and "plan.json" in err


@pytest.mark.parametrize("which", ["needs", "jobs"])
@pytest.mark.parametrize("text", ["", "{", "[]", "{}", '{"a": 1, "a": 2}'])
def test_broken_needs_or_jobs_are_refused(run, which, text):
    plan, needs, jobs = good()
    files = {"needs": needs, "jobs": jobs, which: text}
    code, out, err = run(plan, files["needs"], files["jobs"])
    assert code == 2 and f"{which}.json" in err


@pytest.mark.parametrize("gates", ["lint", [1], {"lint": True}, ["lint", "lint"]])
def test_a_job_map_value_must_be_a_list_of_gates(run, gates):
    plan, needs, _ = good()
    assert run(plan, needs, {"a": gates})[0] == 2


def test_a_missing_file_is_refused(tmp_path, capsys):
    path = str(tmp_path / "none")
    assert final_check.main(["--plan", path, "--needs", path, "--jobs", path]) == 2
    assert "none" in capsys.readouterr().err
