"""scripts/final_check.py: every result of a job against every mode."""

import contextlib
import functools
import io
import json
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import final_check  # noqa: E402
import gate_planner  # noqa: E402

RESULTS = ("success", "failure", "cancelled", "skipped")
# The floor gates that run in each context.
FLOOR = {
    "main": ["secret-scan", "workflow-hardening", "signed-images", "chart-libraries"],
    "pull_request": ["secret-scan", "workflow-hardening", "dependency-review", "chart-libraries"],
}


@functools.cache
def planned(context, profile="production"):
    """What the planner prints for a project of the profile."""
    with tempfile.TemporaryDirectory() as folder:
        project = Path(folder) / "project.yaml"
        project.write_text(f"profile: {profile}\n")
        overrides = Path(folder) / "base.yaml"
        overrides.write_text("[]\n")
        argv = ["plan", "--context", context, "--project", str(project), "--today", "2027-01-10"]
        if context == "pull_request":
            argv += ["--base-absent", "--base-overrides", str(overrides)]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            assert gate_planner.main(argv) == 0
    return out.getvalue()


def make_plan(context="main", **modes):
    """A real plan: the floor as planned, every other gate off but the ones named (`_` for `-`)."""
    plan = json.loads(planned(context))
    if context == "main":
        plan["release-caller"] = True
    for gate, cell in plan["gates"].items():
        if gate not in FLOOR[context] and cell["reason"] not in gate_planner.RUNS_ON.values():
            plan["gates"][gate] = {"mode": "off", "reason": "why"}
    for name, mode in modes.items():
        plan["gates"][name.replace("_", "-")] = {"mode": mode, "reason": "why"}
    return plan


def reported(needs, jobs):
    """Each gated job that names no outputs of its own reports its result for each of its gates."""
    if not (isinstance(needs, dict) and isinstance(jobs, dict)):
        return needs
    full = dict(needs)
    for job, gates in jobs.items():
        cell = full.get(job)
        if isinstance(cell, dict) and "outputs" not in cell and isinstance(gates, list) and gates:
            found = {str(gate): cell.get("result") for gate in gates}
            full[job] = {**cell, "outputs": {"report": json.dumps(found)}}
    return full


@pytest.fixture
def run(tmp_path, capsys):
    def check(plan, needs, jobs, floor=True):
        if floor and isinstance(plan, dict) and isinstance(needs, dict) and needs:
            cells = plan.get("gates") or {}
            names = [
                gate
                for gate in FLOOR.get(plan.get("context"), [])
                if gate in cells and cells[gate]["mode"] != "off"
            ]
            if isinstance(jobs, dict) and jobs:
                needs = {**needs, "floor": {"result": "success"}}
                jobs = {**jobs, "floor": names}
        needs = reported(needs, jobs)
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
    return {job: {"result": result} for job, result in found.items()}


# What each mode makes of each result of a call and its report. An advisory gate that failed leaves
# the call successful and is only named in the report (below).
MATRIX = {
    "required": {"success": "ok", "failure": "fail", "cancelled": "fail", "skipped": "fail"},
    "advisory": {"success": "ok", "failure": "fail", "cancelled": "fail", "skipped": "fail"},
    "off": {"success": "ok", "failure": "fail", "cancelled": "fail", "skipped": "ok"},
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
    # A skip passes only when all are off.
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


@pytest.mark.parametrize("context", ["pull_request", "main"])
def test_in_lite_a_failed_check_of_the_chart_libraries_fails(run, context):
    plan = json.loads(planned(context, "lite"))
    if context == "main":
        plan["release-caller"] = True
    assert plan["gates"]["chart-libraries"]["mode"] == "required"
    names = [gate for gate, cell in plan["gates"].items() if cell["mode"] != "off"]
    for result, status in (("success", 0), ("failure", 1)):
        report = dict.fromkeys(names, "success") | {"chart-libraries": result}
        needs = {"a": {"result": "success", "outputs": {"report": json.dumps(report)}}}
        code, out, err = run(plan, needs, {"a": names}, floor=False)
        assert code == status, out + err
    assert "chart-libraries" in out


RELEASED = ("signed-images", "sbom", "vulnerability", "licences")


def test_the_gates_of_the_release_workflow_are_named_and_not_judged(run):
    modes = dict.fromkeys(("signed_images", "sbom", "vulnerability", "licences"), "required")
    jobs = {"a": ["secret-scan", "workflow-hardening", "chart-libraries"]}
    code, out, err = run(make_plan(**modes), results(a="success"), jobs, floor=False)
    assert code == 0, out + err
    for gate in RELEASED:
        assert f"gate {gate} (required): runs in reusable-build-sign-attest.yml" in out


def test_a_gate_of_the_release_workflow_that_runs_here_is_judged(run):
    jobs = {"a": ["secret-scan", "workflow-hardening", "chart-libraries"], "b": ["signed-images"]}
    needs = results(a="success", b="failure")
    code, out, _ = run(make_plan(signed_images="required"), needs, jobs, floor=False)
    assert code == 1 and "signed-images" in out


def test_a_gate_of_no_job_still_fails_beside_the_released_ones(run):
    jobs = {"a": ["secret-scan"]}
    plan = make_plan(signed_images="required", lint="required")
    code, out, _ = run(plan, results(a="success"), jobs, floor=False)
    assert code == 1
    assert "gate lint (required): no job runs it" in out
    assert "gate workflow-hardening (required): no job runs it" in out


def test_the_projects_own_ai_review_is_named_and_does_not_fail(run):
    jobs = {"a": ["secret-scan", "workflow-hardening", "dependency-review", "chart-libraries"]}
    plan = make_plan("pull_request", ai_review="advisory")
    code, out, err = run(plan, results(a="success"), jobs, floor=False)
    assert code == 0, out + err
    assert "warning: gate ai-review (advisory): no job runs it" in out


@pytest.mark.parametrize("context", ["pull_request", "main"])
@pytest.mark.parametrize("profile", ["lite", "standard", "production"])
def test_the_shared_ci_can_pass_with_the_plan_of_every_profile(run, profile, context):
    """The real plan against the real job map of reusable-ci.yml, every job green."""
    plan = json.loads(planned(context, profile))
    if context == "main":
        plan["release-caller"] = True
    workflow = yaml.safe_load((ROOT / ".github/workflows/reusable-ci.yml").read_text("utf-8"))
    (final,) = [
        step["with"]
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
        if step.get("uses", "").endswith("check-gates")
    ]
    jobs = json.loads(final["jobs"])
    code, out, err = run(plan, results(**dict.fromkeys(jobs, "success")), jobs, floor=False)
    assert code == 0, out + err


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


@pytest.mark.parametrize(
    ("context", "gate", "mode", "reason", "code"),
    [
        (context, gate, mode, "why", 2)
        for context, gates in FLOOR.items()
        for gate in gates
        for mode in ("advisory", "off")
    ]
    + [
        ("main", "signed-images", "off", "no-images", 0),
        ("main", "signed-images", "advisory", "no-images", 2),
        ("main", "signed-images", "off", "no-images ", 2),
        ("main", "secret-scan", "off", "no-images", 2),
        ("main", "dependency-review", "off", "runs on pull requests", 0),
        ("pull_request", "signed-images", "off", "runs on main", 0),
    ],
)
def test_a_floor_gate_that_runs_here_must_be_required(run, context, gate, mode, reason, code):
    plan = make_plan(context)
    plan["gates"][gate] = {"mode": mode, "reason": reason}
    found, _, err = run(plan, results(a="success"), {"a": []})
    assert found == code, err
    assert code == 0 or gate in err


@pytest.mark.parametrize("context", list(FLOOR))
def test_the_planner_s_own_plan_passes_with_a_job_for_each_gate(run, context):
    plan = json.loads(planned(context))
    plan["release-caller"] = True  # plan_run.py adds it
    jobs = {f"j-{g}": [g] for g in plan["gates"]}
    needs = {
        f"j-{g}": {"result": "skipped" if c["mode"] == "off" else "success"}
        for g, c in plan["gates"].items()
    }
    code, out, err = run(plan, needs, jobs, floor=False)
    assert code == 0, out + err


@pytest.mark.parametrize("context", [None, "release"])
def test_an_unknown_or_missing_context_is_refused(run, context):
    plan = make_plan()
    if context is None:
        del plan["context"]
    else:
        plan["context"] = context
    assert run(plan, results(a="success"), {"a": []}, floor=False)[0] == 2


@pytest.mark.parametrize(("mode", "expected"), [("required", 1), ("advisory", 1), ("off", 0)])
def test_a_gate_in_two_jobs_with_one_skipped(run, mode, expected):
    jobs = {"a": ["lint"], "b": ["lint"]}
    code, out, _ = run(make_plan(lint=mode), results(a="success", b="skipped"), jobs)
    assert code == expected
    assert code == 0 or ("`b`" in out and "`a`" not in out)


def call(result="success", report=None, text=None):
    """What `needs` holds of a call: its result and the report of its last job."""
    outputs = {} if report is None and text is None else {"report": text or json.dumps(report)}
    return {"a": {"result": result, "outputs": outputs}}


JOBS = {"a": ["lint", "unit-tests"]}


def two(lint="required", unit="required"):
    return make_plan(lint=lint, unit_tests=unit)


def test_a_call_with_a_report_of_every_gate_passes(run):
    code, out, _ = run(two(), call(report={"lint": "success", "unit-tests": "success"}), JOBS)
    assert code == 0, out
    assert "warning" not in out


@pytest.mark.parametrize("mode", ["required", "advisory"])
def test_an_inner_job_skipped_by_a_wrong_condition_fails(run, mode):
    found = {"lint": "success", "unit-tests": "skipped"}
    code, out, _ = run(two(unit=mode), call(report=found), JOBS)
    assert code == 1 and "unit-tests" in out and "skipped" in out


def test_an_inner_job_of_an_off_gate_may_be_skipped(run):
    found = {"lint": "success", "unit-tests": "skipped"}
    assert run(two(unit="off"), call(report=found), JOBS)[0] == 0


@pytest.mark.parametrize("mode", ["required", "advisory", "off"])
def test_a_report_without_a_gate_fails(run, mode):
    code, out, _ = run(two(unit=mode), call(report={"lint": "success"}), JOBS)
    assert code == 1 and "unit-tests" in out and "not reported" in out


def test_a_report_naming_a_gate_of_no_job_fails(run):
    found = {"lint": "success", "unit-tests": "success", "lnt": "success"}
    code, out, _ = run(two(), call(report=found), JOBS)
    assert code == 1 and "lnt" in out


@pytest.mark.parametrize("result", ["success", "failure"])
@pytest.mark.parametrize("text", [None, "", "{", "[]", '"x"', '{"lint": "success", "lint": "x"}'])
def test_a_call_without_a_readable_report_fails(run, result, text):
    needs = {"a": {"result": result, "outputs": {} if text is None else {"report": text}}}
    code, out, _ = run(two(), needs, JOBS)
    assert code == 1 and "report" in out


@pytest.mark.parametrize("value", ["neutral", "", None, 1])
def test_an_unknown_result_in_a_report_fails(run, value):
    found = {"lint": value, "unit-tests": "success"}
    code, out, _ = run(two(), call(report=found), JOBS)
    assert code == 1 and "lint" in out


@pytest.mark.parametrize("mode", ["required", "advisory"])
def test_a_call_that_never_ran_fails(run, mode):
    code, out, _ = run(two(lint=mode, unit="off"), call("skipped"), JOBS)
    assert code == 1 and "skipped" in out


def test_a_call_with_every_gate_off_may_be_skipped(run):
    assert run(two("off", "off"), call("skipped"), JOBS)[0] == 0


@pytest.mark.parametrize("mode", ["advisory", "off"])
def test_an_advisory_failure_passes_and_is_named(run, mode):
    found = {"lint": "success", "unit-tests": "failure"}
    code, out, _ = run(two(unit=mode), call(report=found), JOBS)
    assert code == 0, out
    assert "warning:" in out and "unit-tests" in out and "failure" in out


def test_a_required_failure_in_a_report_fails_although_the_call_succeeded(run):
    found = {"lint": "failure", "unit-tests": "success"}
    code, out, _ = run(two(), call(report=found), JOBS)
    assert code == 1 and "lint" in out


# The calls of reusable-ci, with the parts of the plan (scripts/parts.py).
CALL_JOBS = {
    "backend": ["lint", "unit-tests", "api-compatibility"],
    "frontend": ["lint", "unit-tests", "api-compatibility"],
}


def project(states, lint="required", drift="required"):
    plan = make_plan(lint=lint, unit_tests=lint, api_compatibility=drift)
    return {**plan, "parts": states}


def part_call(job, result="success", **found):
    report = {gate: found.get(gate.replace("-", "_"), "success") for gate in CALL_JOBS[job]}
    if result == "skipped":
        return {"result": "skipped", "outputs": {}}
    return {"result": result, "outputs": {"report": json.dumps(report)}}


def of(run, states, backend=None, frontend=None, **modes):
    needs = {
        "backend": backend or part_call("backend"),
        "frontend": frontend or part_call("frontend"),
    }
    return run(project(states, **modes), needs, CALL_JOBS)


BOTH = {"backend": "run", "frontend": "run"}
SKIPPED = {"result": "skipped", "outputs": {}}


@pytest.mark.parametrize("job", ["backend", "frontend"])
@pytest.mark.parametrize("states", [BOTH, {}, {"backend": "gone", "frontend": "gone"}])
def test_a_call_skipped_although_its_part_runs_fails(run, job, states):
    code, out, _ = of(run, states, **{job: SKIPPED})
    assert code == 1 and job in out and "skipped" in out


def test_a_frontend_that_fails_while_the_backend_passes_fails(run):
    code, out, _ = of(run, BOTH, frontend=part_call("frontend", unit_tests="failure"))
    assert code == 1 and "`frontend`" in out and "unit-tests" in out and "`backend`" not in out


@pytest.mark.parametrize("state", ["unchanged", "absent", "removed"])
def test_an_unchanged_backend_may_skip_its_call_while_the_frontend_runs(run, state):
    code, out, _ = of(run, {"backend": state, "frontend": "run"}, backend=SKIPPED)
    assert code == 0, out


def test_a_changed_backend_runs_the_drift_check_of_an_unchanged_frontend(run):
    states = {"backend": "run", "frontend": "unchanged", "frontend-astro": "unchanged"}
    skipped = {"lint": "skipped", "unit_tests": "skipped"}
    code, out, _ = of(run, states, frontend=part_call("frontend", **skipped))
    assert code == 0, out
    code, out, _ = of(run, states, frontend=SKIPPED)
    assert code == 1 and "api-compatibility" in out
    drift = part_call("frontend", **skipped, api_compatibility="skipped")
    code, out, _ = of(run, states, frontend=drift)
    assert code == 1 and "api-compatibility" in out


def test_a_gate_skipped_in_a_changed_part_fails_although_another_part_passed(run):
    code, out, _ = of(run, BOTH, frontend=part_call("frontend", lint="skipped"))
    assert code == 1 and "lint" in out


def test_a_failure_in_an_unchanged_part_still_fails(run):
    states = {"backend": "run", "frontend": "unchanged"}
    code, _, _ = of(run, states, frontend=part_call("frontend", lint="failure"))
    assert code == 1


def test_both_parts_unchanged_with_the_gates_off_may_skip_both(run):
    states = {"backend": "unchanged", "frontend": "unchanged"}
    code, out, _ = of(run, states, SKIPPED, SKIPPED, lint="off", drift="off")
    assert code == 0, out


@pytest.mark.parametrize(("mode", "code"), [("required", 1), ("advisory", 0)])
def test_a_gate_that_no_part_runs_is_not_passed_in_silence(run, mode, code):
    states = {"backend": "absent", "frontend": "absent", "frontend-astro": "absent"}
    found, out, _ = of(run, states, SKIPPED, SKIPPED, lint=mode, drift="off")
    assert found == code and "no part" in out


def test_a_change_of_the_static_frontend_alone_needs_the_frontend_guards(run):
    states = {"backend": "unchanged", "frontend": "unchanged", "frontend-astro": "run"}
    skipped = {"unit_tests": "skipped", "api_compatibility": "skipped"}
    code, out, _ = of(run, states, SKIPPED, part_call("frontend", lint="skipped", **skipped))
    assert code == 1 and "lint" in out
    code, out, _ = of(run, states, SKIPPED, SKIPPED)
    assert code == 1 and "`frontend`" in out and "lint" in out


@pytest.mark.parametrize("state", ["absent", "removed"])
def test_without_any_frontend_the_drift_check_is_not_the_frontend_call_s(run, state):
    states = {"backend": "run", "frontend": state, "frontend-astro": state}
    code, out, _ = of(run, states, frontend=SKIPPED)
    assert code == 0, out


def test_with_the_static_frontend_alone_the_drift_check_still_runs(run):
    states = {"backend": "run", "frontend": "absent", "frontend-astro": "unchanged"}
    code, out, _ = of(run, states, frontend=SKIPPED)
    assert code == 1 and "api-compatibility" in out


@pytest.mark.parametrize(("mode", "status"), [("required", 1), ("advisory", 0)])
def test_without_a_caller_of_the_release_its_gates_have_no_job(run, mode, status):
    plan = make_plan(sbom=mode)
    plan["gates"]["signed-images"] = {"mode": "off", "reason": "no-images"}
    plan["release-caller"] = False
    jobs = {"a": ["secret-scan", "workflow-hardening", "chart-libraries"]}
    code, out, err = run(plan, results(a="success"), jobs, floor=False)
    assert code == status, out + err
    line = f"gate sbom ({mode}): no workflow of the project calls reusable-build-sign-attest.yml"
    assert line in out and "runs in" not in out


@pytest.mark.parametrize("value", ["true", 1, None])
def test_whether_the_project_releases_is_read_strictly(run, value):
    plan = make_plan()
    plan["release-caller"] = value
    code, _, err = run(plan, results(a="success"), {"a": []})
    assert code == 2 and "release-caller" in err


def test_a_plan_that_does_not_say_has_no_caller(run):
    plan = make_plan(sbom="required")
    del plan["release-caller"]
    jobs = {"a": ["secret-scan", "workflow-hardening", "chart-libraries"]}
    code, out, _ = run(plan, results(a="success"), jobs, floor=False)
    assert code == 1 and "no workflow of the project calls" in out
