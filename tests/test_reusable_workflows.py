"""reusable-ci and the workflows it calls: gates, inputs, reports and permissions."""

import itertools
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from scan_repo import Repo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import final_check  # noqa: E402
import gate_report  # noqa: E402
import parts  # noqa: E402

WORKFLOWS = ROOT / ".github" / "workflows"
ACTIONS = ROOT / ".github" / "actions"
SETTINGS = {
    "python-version": "3.13",
    "python-versions": '["3.12", "3.13"]',
    "advisory-python-versions": '["3.14"]',
    "unit-tools": "helm4 helm-unittest yq jq node promtool crd-sources",
    "coverage-floor": 85,
}
# Where the parts are; the planner and the called workflows take these.
PLACES = {
    "frontend-directory": "frontend-nextjs",
    "astro-directory": "frontend-astro",
    "docs-directory": "docs-site",
    "astro-dockerfile": "Dockerfile.frontend-astro",
    "astro-lighthouse-port": 3419,
    "openapi-file": "frontend-nextjs/lib/api/openapi.json",
    "chart-directory": "charts/app",
    "charts-folder": "",
    "healthcheck-exempt-ids": "frontend-astro waf",
    "unsigned-base-images": "",
    "policy-directory": "deploy/policies",
    "bats-directories": "infra/security/local/tests tests/scripts",
    "bats-tools": "shellcheck shfmt bats yq kyverno squawk oasdiff lychee helm4 promtool jq mise",
    "kind-cluster": "fst",
    "kind-tools": (
        "helm4 kubectl kubectl-floor kind ct yq jq node pnpm uv crd-sources cosign kyverno-chart"
        " external-secrets-chart"
    ),
    "live-tools": "jq",
}
# call -> input of the called workflow -> what reusable-ci passes into it.
PASSED = {
    "frontend": {
        "directory": "frontend-directory",
        "astro-directory": "astro-directory",
        "python-version": "python-version",
    },
    "frontend-astro": {
        "directory": "astro-directory",
        "dockerfile": "astro-dockerfile",
        "lighthouse-port": "astro-lighthouse-port",
    },
    "docs-site": {"directory": "docs-directory", "python-version": "python-version"},
}
NEW_PASSED = {
    "chart": {"chart-directory": "chart-directory", "charts-folder": "charts-folder"},
    "container-hardening": {
        "healthcheck-exempt-ids": "healthcheck-exempt-ids",
        "unsigned-base-images": "unsigned-base-images",
    },
    "shell-policy-tests": {
        "bats-directories": "bats-directories",
        "bats-tools": "bats-tools",
        "policy-directory": "policy-directory",
    },
    "kind": {
        "kind-cluster": "kind-cluster",
        "kind-tools": "kind-tools",
        "frontend-directory": "frontend-directory",
        "astro-directory": "astro-directory",
        "python-version": "python-version",
    },
    "live-suite": {
        "live-tools": "live-tools",
        "frontend-directory": "frontend-directory",
        "astro-directory": "astro-directory",
        "python-version": "python-version",
    },
}
# The settings the planning job takes.
PLANNED = [name for name in PLACES if name.endswith("-directory")]
PLANNED += ["openapi-file", "bats-directories", "charts-folder"]
GATES = [g["id"] for g in yaml.safe_load((ROOT / "policy/gates.yaml").read_text())["gates"]]


def load(name: str) -> dict:
    data = yaml.safe_load((WORKFLOWS / name).read_text())
    data["on"] = data.pop(True)  # YAML 1.1 reads the key `on` as true
    return data


CI = load("reusable-ci.yml")
# Every job that calls a workflow, so that no new call escapes the tests below.
CALLED = {name: Path(job["uses"]).name for name, job in CI["jobs"].items() if "uses" in job}
BACKEND = load("reusable-backend.yml")


def steps(job: dict) -> list:
    return job.get("steps", [])


def check_step() -> dict:
    (step,) = [s for s in steps(CI["jobs"]["ci-ok"]) if "check-gates" in s.get("uses", "")]
    return step


def job_map() -> dict:
    return json.loads(check_step()["with"]["jobs"])


def gates_of_inputs(workflow: str) -> list[str]:
    inputs = load(workflow)["on"]["workflow_call"]["inputs"]
    named = [n.removeprefix("required-") for n in inputs if n.startswith("required")]
    single = workflow.removeprefix("reusable-").removesuffix(".yml")
    return [{"docs-site": "docs"}.get(single, single)] if named == ["required"] else named


# The one gate without a `required` input, on purpose: it fails its call whatever a caller passes
# (tests/test_chart_libraries.py). Every other gate has one.
NO_SWITCH = ("security", "chart-libraries")


def report_step(workflow: str) -> dict:
    (step,) = steps(load(workflow)["jobs"]["report"])
    return step


def listed_gates(workflow: str, switch: bool = True) -> dict:
    """gate -> jobs of the report; with an input that switches, the list for `switch`."""
    text = report_step(workflow)["with"]["gates"]
    switches = r"(?:inputs\.[\w-]+|github\.event_name == 'pull_request')"
    found = re.fullmatch(r"\$\{\{ " + switches + r" && '(.*)' \|\| '(.*)' \}\}", text)
    if found:
        text = found[1] if switch else found[2]
    return json.loads(text)


def test_ci_ok_is_the_last_job_and_always_runs():
    job = CI["jobs"]["ci-ok"]
    assert job["name"] == "CI OK" and job["if"] == "always()"
    assert sorted(job["needs"]) == sorted(set(CI["jobs"]) - {"ci-ok"})
    assert check_step()["with"]["needs"] == "${{ toJSON(needs) }}"
    assert check_step()["with"]["plan"] == "${{ needs.plan.outputs.plan }}"
    assert set(job_map()) == set(job["needs"]) and job_map()["plan"] == []


@pytest.mark.parametrize("call", list(CALLED))
def test_the_job_map_the_inputs_and_the_report_name_the_same_gates(call):
    gates = gates_of_inputs(CALLED[call])
    if call == NO_SWITCH[0]:
        assert NO_SWITCH[1] not in gates
        gates.append(NO_SWITCH[1])
    assert sorted(job_map()[call]) == sorted(gates) and set(gates) <= set(GATES)
    assert sorted(listed_gates(CALLED[call])) == sorted(gates)


@pytest.mark.parametrize("call", list(CALLED))
def test_a_call_takes_each_mode_from_the_plan_and_runs_unless_all_are_off(call):
    job = CI["jobs"][call]
    assert job["uses"] == f"./.github/workflows/{CALLED[call]}" and job["needs"] == ["plan"]
    plan = "fromJSON(needs.plan.outputs.plan).gates"
    gates = job_map()[call]
    prefixed = len(gates) > 1
    switched = [gate for gate in gates if (call, gate) != NO_SWITCH]
    for gate in switched:
        name = f"required-{gate}" if prefixed else "required"
        assert job["with"][name] == "${{ " + f"{plan}.{gate}.mode == 'required'" + " }}"
    modes = {name for name in job["with"] if name.startswith("required")}
    assert len(modes) == len(switched)


@pytest.mark.parametrize("call", list(CALLED))
def test_each_called_workflow_ends_with_a_report_of_all_its_jobs(call):
    workflow = load(CALLED[call])
    jobs = workflow["jobs"]
    report = jobs["report"]
    assert report["if"] == "always()"
    listed = listed_gates(CALLED[call])
    used = {job for names in listed.values() for job in names}
    assert set(report["needs"]) == used == set(jobs) - {"report", "unit-advisory"}
    assert report_step(CALLED[call])["with"]["needs"] == "${{ toJSON(needs) }}"
    assert report["outputs"] == {"report": "${{ steps.report.outputs.report }}"}
    outputs = workflow["on"]["workflow_call"]["outputs"]
    assert outputs["report"]["value"] == "${{ jobs.report.outputs.report }}"


@pytest.mark.parametrize("call", list(CALLED))
def test_every_gate_job_says_when_it_failed_and_follows_its_gate_s_mode(call):
    workflow = load(CALLED[call])
    listed = listed_gates(CALLED[call])
    inputs = workflow["on"]["workflow_call"]["inputs"]
    for gate, names in listed.items():
        if (call, gate) == NO_SWITCH:
            continue
        name = f"required-{gate}" if "required" not in inputs else "required"
        for job in (workflow["jobs"][n] for n in names if n != "settings"):
            assert job["continue-on-error"] == "${{ !inputs." + name + " }}"
            assert job["outputs"]["failed"] == "${{ steps.result.outputs.failed }}"
            last = steps(job)[-1]
            # Only an advisory job needs the note: GitHub calls it a success. When part of a matrix
            # job is repeated, GitHub keeps the outputs of the first try, so a note would keep a
            # required gate red.
            note = "always() && job.status != 'success' && !inputs." + name
            assert last["id"] == "result" and last["if"] == note
            assert last["run"] == 'echo "failed=true" >> "$GITHUB_OUTPUT"'


def condition(call: str, states: dict, modes: dict) -> bool:
    """The `if:` of a call as GitHub reads it: names, `==`, `!=`, `&&`, `||` and brackets."""
    text = CI["jobs"][call]["if"]
    plan = "fromJSON(needs.plan.outputs.plan)"
    text = re.sub(re.escape(plan) + r"\.parts\.([\w-]+)", lambda m: repr(states.get(m[1])), text)
    text = re.sub(re.escape(plan) + r"\.gates\.([\w-]+)\.mode", lambda m: repr(modes[m[1]]), text)
    return eval(text.replace("&&", " and ").replace("||", " or "), {"__builtins__": {}})


@pytest.mark.parametrize("call", list(CALLED))
def test_a_call_runs_exactly_when_the_table_says_so(call):
    held = parts.CALLS[call]
    assert sorted(held) == sorted(job_map()[call])
    others = {p for (c, _), found in parts.ALSO.items() if c == call for p in found}
    names = sorted({part for holders in held.values() for part in holders} | others)
    states = ("run", "unchanged", "absent", "removed", None)
    for found in itertools.product(states, repeat=len(names)):
        state = dict(zip(names, found, strict=True))
        for one in (None, *held):
            modes = {gate: "required" if gate == one else "off" for gate in held}
            wanted = one is not None and parts.held(state, call, one)
            assert condition(call, state, modes) is wanted, (state, one)


def test_every_call_has_a_row_in_the_table_of_parts():
    assert set(CALLED) <= set(parts.CALLS)
    for call in CALLED:
        assert sorted(parts.CALLS[call]) == sorted(job_map()[call])


def test_the_advisory_versions_never_fail_and_never_count():
    job = BACKEND["jobs"]["unit-advisory"]
    assert "continue-on-error" not in job
    wanted = "needs.settings.outputs.advisory-python-versions != '[]'"
    assert job["if"] == f"inputs.run-unit-tests && {wanted}"
    (run,) = [s for s in steps(job) if "run-unit-tests" in s.get("uses", "")]
    assert run["with"]["advisory"] == "true"
    (run,) = [s for s in steps(BACKEND["jobs"]["unit"]) if "run-unit-tests" in s.get("uses", "")]
    assert run["with"]["advisory"] == "false"


def test_no_backend_job_uses_a_setting_before_it_is_checked():
    for name, job in BACKEND["jobs"].items():
        if name in ("settings", "report"):
            continue
        assert "settings" in job["needs"], name
        for found in re.findall(r"inputs\.([\w-]+)", json.dumps(job)):
            assert found.startswith(("required-", "run-")), (name, found)


def test_the_backend_s_call_compares_the_committed_openapi_file_with_the_base_s():
    job = BACKEND["jobs"]["api-compatibility"]
    assert job["continue-on-error"] == "${{ !inputs.required-api-compatibility }}"
    checkout, check, _ = steps(job)
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 2}
    assert check["uses"] == "$/.github/actions/check-api-compatibility"
    label = "contains(github.event.pull_request.labels.*.name, 'breaking-change')"
    assert check["with"] == {
        "openapi-file": "${{ needs.settings.outputs.openapi-file }}",
        "base-file": "${{ needs.settings.outputs.openapi-base-file }}",
        "breaking-change": "${{ " + label + " }}",
    }
    (run,) = [s for s in action("check-api-compatibility") if "oasdiff.sh" in s["run"]]
    assert run["env"]["BREAKING_CHANGE_LABEL"] == "${{ inputs.breaking-change }}"
    assert run["env"]["OPENAPI_BASE_SNAPSHOT"] == "${{ inputs.base-file }}"
    assert run["env"]["EVENT_NAME"] == "${{ github.event_name }}"
    passed = CI["jobs"]["backend"]["with"]
    assert passed["openapi-file"] == "${{ inputs.openapi-file }}"
    assert passed["openapi-base-file"] == "${{ fromJSON(needs.plan.outputs.plan).openapi_base }}"


def test_the_settings_have_today_s_defaults_in_both_workflows():
    for workflow in (CI, BACKEND):
        inputs = workflow["on"]["workflow_call"]["inputs"]
        modes = ("required", "run-")  # what reusable-ci takes from the plan
        found = {n: s["default"] for n, s in inputs.items() if not n.startswith(modes)}
        base = {"openapi-base-file": PLACES["openapi-file"]}
        backend = {"openapi-file": PLACES["openapi-file"], **base}
        assert found == {**SETTINGS, **(PLACES if workflow is CI else backend)}
    assert CI["jobs"]["backend"]["with"].items() >= {
        (name, "${{ inputs." + name + " }}") for name in SETTINGS
    }


def test_no_input_names_a_ref_a_script_or_a_mode_of_the_plan():
    assert set(CI["on"]["workflow_call"]["inputs"]) == set(SETTINGS) | set(PLACES)


def test_the_planning_job_reads_the_whole_history_without_credentials():
    checkout, plan = steps(CI["jobs"]["plan"])
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 0}
    assert plan["uses"] == "$/.github/actions/plan-gates"
    assert plan["with"] == {name: "${{ inputs." + name + " }}" for name in PLANNED}


def grants(workflow: str) -> dict[str, str]:
    """The most each scope is asked for by any job of the workflow or of one it calls."""
    order = ["none", "read", "write"]
    found: dict[str, str] = {}
    for job in load(workflow)["jobs"].values():
        wanted = dict(job.get("permissions", {}))
        if "uses" in job:
            inner = grants(job["uses"].rsplit("/", 1)[1])
            # A called job cannot get more than the calling job grants.
            for scope, level in inner.items():
                assert order.index(wanted.get(scope, "none")) >= order.index(level), (
                    workflow,
                    scope,
                )
        for scope, level in wanted.items():
            found[scope] = max(level, found.get(scope, "none"), key=order.index)
    return found


def example() -> dict:
    text = (ROOT / "docs/use-shared-ci.md").read_text()
    blocks = re.findall(r"```yaml\n(.*?)```", text, re.S)
    callers = [b for b in blocks if "reusable-ci.yml@" in b]
    # The second is that of a repository of charts: the same caller, plus the folder of its charts.
    (block,) = [b for b in callers if "charts-folder" not in b]
    data = yaml.safe_load(block)
    data["on"] = data.pop(True)
    return data


def test_the_caller_of_a_repository_of_charts_is_the_example_plus_its_folder():
    text = (ROOT / "docs/chart-gate.md").read_text()
    blocks = re.findall(r"```yaml\n(.*?)```", text, re.S)
    (block,) = [b for b in blocks if "reusable-ci.yml@" in b and "charts-folder" in b]
    charts = yaml.safe_load(block)
    charts["on"] = charts.pop(True)
    assert charts["jobs"]["ci"].pop("with") == {"charts-folder": "."}
    assert charts == example()


def test_the_example_caller_grants_exactly_what_the_called_jobs_ask_for():
    caller = example()
    assert set(caller) == {"name", "on", "permissions", "concurrency", "jobs"}
    assert caller["permissions"] == {}
    ((name, job),) = caller["jobs"].items()
    assert name == "ci" and set(job) == {"permissions", "uses"}
    assert job["permissions"] == grants("reusable-ci.yml")
    assert {"opened", "synchronize", "reopened", "edited", "labeled", "unlabeled"} <= set(
        caller["on"]["pull_request"]["types"]
    )


def test_a_merged_pull_requests_event_cannot_cancel_the_run_of_main():
    group = example()["concurrency"]["group"]
    assert group == "ci-${{ github.event.pull_request.number || github.ref }}"


def test_the_plan_reads_the_event_from_github():
    env = next(s for s in action("plan-gates") if s.get("id") == "plan")["env"]
    assert env["REF"] == "${{ github.ref }}"
    assert env["MERGED"] == "${{ github.event.pull_request.merged }}"


def action(name: str) -> list:
    return yaml.safe_load((ACTIONS / name / "action.yml").read_text())["runs"]["steps"]


@pytest.mark.parametrize(
    ("name", "script"),
    [
        ("plan-gates", "scripts/plan_run.py"),
        ("check-gates", "scripts/final_check.py"),
        ("report-gates", "scripts/gate_report.py"),
        ("check-settings", "scripts/backend_settings.py"),
        ("check-pr-title", "scripts/ci/pr-title.sh"),
        ("label-pull-request", "scripts/ci/pr_labels.py"),
        ("lint-migrations", "scripts/ci/squawk.sh"),
        ("check-api-compatibility", "scripts/ci/oasdiff.sh"),
    ],
)
def test_an_action_runs_the_script_of_its_own_commit(name, script):
    text = json.dumps(action(name))
    assert "${{ github.action_path }}/../../.." in text
    assert script in text and (ROOT / script).is_file()
    for step in action(name):
        assert "${{" not in step.get("run", "")


@pytest.mark.parametrize(("code", "expected"), [("success", 0), ("failure", 1)])
def test_the_final_check_step_ends_with_the_check_s_status(tmp_path, code, expected):
    (step,) = [s for s in action("check-gates") if "final_check.py" in s.get("run", "")]
    venv = tmp_path / "gate-venv" / "bin"
    venv.mkdir(parents=True)
    # A link would lose the venv and its PyYAML.
    (venv / "python").write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    (venv / "python").chmod(0o755)
    gates = {g: {"mode": "off", "reason": "x"} for g in GATES}
    for gate in ("secret-scan", "workflow-hardening", "signed-images", "chart-libraries"):
        gates[gate]["mode"] = "off" if gate == "signed-images" else "required"
    gates["signed-images"]["reason"] = "no-images"
    plan = {
        "profile": "standard",
        "context": "main",
        "gates": gates,
        "settings": {},
        "overrides": [],
    }
    jobs = {"a": ["secret-scan", "workflow-hardening", "chart-libraries"]}
    report = {"secret-scan": code, "workflow-hardening": "success", "chart-libraries": "success"}
    env = {
        "PATH": "/usr/bin:/bin",
        "OWN": str(ROOT),
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "PLAN": json.dumps(plan),
        "NEEDS": json.dumps(
            {"a": {"result": "success", "outputs": {"report": json.dumps(report)}}}
        ),
        "JOBS": json.dumps(jobs),
    }
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert done.returncode == expected, done.stdout + done.stderr
    assert "secret-scan" in (tmp_path / "summary").read_text() or code == "success"


@pytest.mark.parametrize(
    ("status", "advisory", "code"), [(0, "true", 0), (1, "true", 0), (1, "false", 1)]
)
def test_the_unit_test_step_fails_unless_advisory(tmp_path, status, advisory, code):
    (step,) = [s for s in action("run-unit-tests") if s.get("id") == "tests"]
    for name, text in (("bin/make", f"exit {status}"), (".venv/bin/coverage", 'echo "$@" >cov')):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\n{text}\n")
        path.chmod(0o755)
    env = {
        "PATH": f"{tmp_path}/bin:/usr/bin:/bin",
        "ADVISORY": advisory,
        "FLOOR": "90",
        "VERSION": "3.14",
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert done.returncode == code, done.stdout + done.stderr
    assert ("::warning" in done.stdout) is (status == 1 and advisory == "true")
    if status == 0:
        assert (tmp_path / "cov").read_text() == "report --fail-under=90\n"


def test_the_coverage_floor_alone_fails_the_tests(tmp_path):
    (step,) = [s for s in action("run-unit-tests") if s.get("id") == "tests"]
    for name, text in (("bin/make", "exit 0"), (".venv/bin/coverage", "exit 2")):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"#!/bin/sh\n{text}\n")
        path.chmod(0o755)
    env = {"PATH": f"{tmp_path}/bin:/usr/bin:/bin", "ADVISORY": "false", "FLOOR": "90"}
    env["GITHUB_OUTPUT"] = str(tmp_path / "out")
    done = subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]], env=env, cwd=tmp_path)
    assert done.returncode != 0


def test_pyyaml_alone_is_the_version_and_hashes_of_the_dev_lock():
    def rows(name):
        lines = (ROOT / f"tools/requirements/{name}.txt").read_text().splitlines()
        start = next(i for i, line in enumerate(lines) if line.startswith("pyyaml=="))
        end = start + 1
        while end < len(lines) and lines[end].startswith("    --hash"):
            end += 1
        return lines[start:end]

    assert rows("pyyaml") == rows("dev") and len(rows("pyyaml")) > 1
    packages = [li for li in (ROOT / "tools/requirements/pyyaml.txt").read_text().splitlines()]
    assert [li for li in packages if li and li[0] not in " #"] == rows("pyyaml")[:1]
    renovate = json.loads((ROOT / "renovate.json").read_text())
    (pattern,) = renovate["pip_requirements"]["managerFilePatterns"]
    assert re.search(pattern.strip("/"), "tools/requirements/pyyaml.txt")


FRONTENDS = ("frontend", "frontend-astro", "docs-site")


@pytest.mark.parametrize("call", FRONTENDS)
def test_a_frontend_call_gets_its_places_from_the_callers_settings(call):
    job = CI["jobs"][call]
    inputs = load(CALLED[call])["on"]["workflow_call"]["inputs"]
    passed = {n: v for n, v in job["with"].items() if not n.startswith(("required", "run-"))}
    changed = passed.pop("frontend-changed", None)
    there = passed.pop("backend-present", None), passed.pop("site", None)
    part = {"frontend": ("backend", there[0]), "docs-site": ("site", there[1])}.get(call)
    if part:
        plan = f"fromJSON(needs.plan.outputs.plan).parts.{part[0]}"
        assert part[1] == "${{ " + f"{plan} != 'absent' && {plan} != 'removed'" + " }}"
    assert passed == {n: "${{ inputs." + v + " }}" for n, v in PASSED[call].items()}
    for name, ours in PASSED[call].items():
        default = {**SETTINGS, **PLACES}[ours]
        assert inputs[name]["default"] == default
    if call == "frontend":
        plan = "fromJSON(needs.plan.outputs.plan).parts.frontend"
        states = " && ".join(f"{plan} != '{s}'" for s in parts.SKIPPABLE)
        assert changed == "${{ " + states + " }}"


@pytest.mark.parametrize("call", FRONTENDS)
def test_no_frontend_job_uses_a_setting_before_it_is_checked(call):
    for name, job in load(CALLED[call])["jobs"].items():
        if name in ("settings", "report"):
            continue
        assert "settings" in job["needs"], name
        for found in re.findall(r"inputs\.([\w-]+)", json.dumps(job)):
            switches = ("frontend-changed", "backend-present", "site")
            assert found.startswith(("required", "run-")) or found in switches, (name, found)


@pytest.mark.parametrize("call", ["frontend", "frontend-astro"])
def test_a_frontend_job_waits_only_for_what_it_uses(call):
    """Each link of a chain queues for a runner again. The report reads every job's result."""
    jobs = load(CALLED[call])["jobs"]
    assert set(jobs["report"]["needs"]) == set(jobs) - {"report"}
    for name, job in jobs.items():
        if name != "report":
            used = set(re.findall(r"needs\.([\w-]+)\.", json.dumps(job)))
            assert set(job.get("needs", [])) <= used, name


@pytest.mark.parametrize("call", FRONTENDS)
def test_install_scripts_run_with_a_read_only_token_and_no_secret(call):
    workflow = load(CALLED[call])
    text = json.dumps(workflow)
    assert "secrets." not in text and "github.token" not in text and "TOKEN" not in text
    assert 'continue-on-error": true' not in text
    for name, job in workflow["jobs"].items():
        assert job["permissions"] in ({}, {"contents": "read"}), name
        for step in steps(job):
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False, name


def runs_of(call: str, job: str) -> list[str]:
    found = steps(load(CALLED[call])["jobs"][job])
    return [s["run"] if "run" in s else s.get("uses", "") for s in found]


GATE_COMMANDS = {
    "frontend": {
        "lint": [
            "pnpm run lint",
            "pnpm run format-check",
            "pnpm run typecheck",
            "make ci-frontend-guards",
        ],
        "unit-tests": [
            "pnpm run build",
            "pnpm run test:unit",
            "pnpm run test:coverage",
            "pnpm exec playwright test --list",
        ],
        "api-compatibility": ["make openapi-drift-check"],
        "accessibility": ["pnpm run build", "pnpm run test:a11y"],
        "lighthouse": ["pnpm run build", "collect-lighthouse-runs"],
    },
    "frontend-astro": {
        "lint": ["pnpm run lint", "pnpm run format-check", "pnpm run typecheck"],
        "unit-tests": ["pnpm run test:unit", "pnpm run build"],
        "accessibility": ["pnpm run build", "pnpm run test:e2e"],
        "lighthouse": ["docker build", "collect-lighthouse-runs"],
    },
    "docs-site": {
        "docs": [
            "scripts/tools.sh install lychee",
            "make docs-links",
            "make docs-shell-lint",
            "pnpm install --frozen-lockfile",
            "pnpm test",
            "pnpm run build",
            "pnpm run test:a11y",
            "make ci-docs-guards",
        ]
    },
}


@pytest.mark.parametrize("call", FRONTENDS)
def test_each_gate_runs_today_s_commands(call):
    listed = listed_gates(CALLED[call])
    for gate, commands in GATE_COMMANDS[call].items():
        found = [run for job in listed[gate] if job != "settings" for run in runs_of(call, job)]
        # setup-node installs the dependencies; the docs check names it as a command of its own.
        if "pnpm install --frozen-lockfile" in commands:
            uses = [
                s.get("uses", "")
                for job in listed[gate]
                for s in steps(load(CALLED[call])["jobs"][job])
            ]
            assert "$/.github/actions/setup-node" in uses
            commands = [c for c in commands if not c.startswith("pnpm install")]
        for command in commands:
            assert any(command in run for run in found), (gate, command)


@pytest.mark.parametrize("call", FRONTENDS)
def test_no_shared_workflow_names_a_module_of_the_project(call):
    text = (WORKFLOWS / CALLED[call]).read_text()
    assert "tests/" not in text and "pytest" not in text and "scripts/ci/" not in text


@pytest.mark.parametrize(
    ("name", "script"),
    [
        ("check-frontend-settings", "scripts/frontend_settings.py"),
        ("install-playwright-deps", "scripts/ci/playwright-deps.sh"),
        ("download-chromium", "scripts/ci/retry.sh"),
        ("collect-lighthouse-runs", "scripts/ci/lighthouse-collect.sh"),
        ("check-lighthouse-budgets", "scripts/ci/lighthouse-assert.sh"),
    ],
)
def test_a_frontend_action_runs_the_script_of_its_own_commit(name, script):
    test_an_action_runs_the_script_of_its_own_commit(name, script)


@pytest.mark.parametrize("call", ["frontend", "frontend-astro"])
def test_the_budget_check_gets_the_mode_of_the_gate(call):
    job = load(CALLED[call])["jobs"]["lighthouse"]
    (step,) = [s for s in steps(job) if "check-lighthouse-budgets" in s.get("uses", "")]
    assert step["with"]["required"] == "${{ inputs.required-lighthouse }}"
    (check,) = [s for s in action("check-lighthouse-budgets") if "PROJECT_ROOT" in s.get("env", {})]
    assert check["env"]["LIGHTHOUSE_REQUIRED"] == "${{ inputs.required }}"


def job_runs(expression: str, **values: object) -> bool:
    """The `if:` of a job: inputs, and the settings job's outputs."""
    text = expression.replace("needs.settings.outputs.", "").replace("inputs.", "")
    text = re.sub(r"[a-z][\w-]*(?![\w']| *')", lambda m: repr(values[m[0]]), text)
    return eval(text.replace("||", " or ").replace("&&", " and "), {"__builtins__": {}})


@pytest.mark.parametrize("present", ["true", "false"])
@pytest.mark.parametrize("astro", ["true", "false"])
def test_the_frontend_guards_run_when_either_frontend_is_there(present, astro):
    job = load("reusable-frontend.yml")["jobs"]["guards"]
    values = {"present": present, "astro-present": astro, "run-lint": True}
    found = job_runs(job["if"], **values)
    assert found is ("true" in (present, astro))


def test_an_unchanged_frontend_counts_only_the_guards_as_lint():
    full = listed_gates("reusable-frontend.yml")
    other = listed_gates("reusable-frontend.yml", switch=False)
    assert full["lint"] == ["settings", "eslint", "prettier", "type-check", "guards"]
    assert other == {**full, "lint": ["settings", "guards"]}
    assert "inputs.frontend-changed &&" in report_step("reusable-frontend.yml")["with"]["gates"]


def test_without_a_backend_there_is_no_drift_check_and_no_python_for_the_guards():
    jobs = load("reusable-frontend.yml")["jobs"]
    drift = jobs["openapi-drift"]["if"]
    for backend, one, two in itertools.product((True, False), ("true", "false"), ("true", "false")):
        values = {"backend-present": backend, "present": one, "astro-present": two}
        values["run-api-compatibility"] = True
        assert job_runs(drift, **values) is (backend and "true" in (one, two))
    (python,) = [s for s in steps(jobs["guards"]) if "setup-python" in s.get("uses", "")]
    assert python["if"] == "inputs.backend-present"


def test_without_a_docs_site_only_its_jobs_are_left_out():
    workflow = load("reusable-docs-site.yml")
    jobs = workflow["jobs"]
    assert jobs["build"]["if"] == jobs["guards"]["if"] == "inputs.site"
    assert "if" not in jobs["checks"]
    assert listed_gates("reusable-docs-site.yml") == {
        "docs": ["settings", "checks", "build", "guards"]
    }
    assert listed_gates("reusable-docs-site.yml", switch=False) == {"docs": ["settings", "checks"]}
    assert "inputs.site &&" in report_step("reusable-docs-site.yml")["with"]["gates"]
    (settings,) = [s for s in steps(jobs["settings"]) if s.get("id") == "settings"]
    assert settings["with"]["changed"] == "${{ inputs.site }}"


@pytest.mark.parametrize("call", list(NEW_PASSED))
def test_a_call_of_group_3_gets_its_places_from_the_callers_settings(call):
    job = CI["jobs"][call]
    inputs = load(CALLED[call])["on"]["workflow_call"]["inputs"]
    passed = {n: v for n, v in job["with"].items() if not n.startswith(("required", "run-"))}
    passed.pop("policies", None)
    passed.pop("charts-only", None)  # the plan's answer too: test_chart_repository.py
    assert passed == {n: "${{ inputs." + v + " }}" for n, v in NEW_PASSED[call].items()}
    for name, ours in NEW_PASSED[call].items():
        assert inputs[name]["default"] == {**SETTINGS, **PLACES}[ours]
    assert job["permissions"] == {"contents": "read"}
    for name, inner in load(CALLED[call])["jobs"].items():
        assert inner["permissions"] in ({}, {"contents": "read"}), name
        for step in steps(inner):
            if step.get("uses", "").startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False, name


def commands(name: str) -> list[str]:
    return [s["run"] for s in action(name) if "run" in s]


def test_the_chart_gate_runs_today_s_checks_in_today_s_order():
    text = "\n".join(commands("check-chart"))
    wanted = [
        'scripts/tools.sh" only helm kubeconform promtool yq ct helm-unittest',
        'scripts/tools.sh" k8s-openapi',
        'scripts/chart_settings.py"',
        "scripts/ci/release-name.sh",
        'scripts/config_guard.py" ct',
        'ct lint "$@" --charts',  # it also fetches the chart's dependencies
        "scripts/ci/chart-values.sh",
        'scripts/ci/kube_schemas.py" crds fetch',
        'scripts/ci/kube_schemas.py" crds check',
        "scripts/ci/rules-test.sh",
        "scripts/ci/kubeconform.sh",
        "make ci-chart-tests",
    ]
    places = [text.index(command) for command in wanted]
    assert places == sorted(places)
    job = load("reusable-chart.yml")["jobs"]["chart"]
    assert job["timeout-minutes"] == 10 and "if" not in job
    (check,) = [s for s in steps(job) if s.get("uses") == "$/.github/actions/check-chart"]
    assert check["with"] == {
        "chart-directory": "${{ matrix.chart.directory }}",
        "charts-folder": "${{ inputs.charts-folder }}",
        "service-name": "${{ vars.SERVICE_NAME }}",
    }


@pytest.mark.parametrize(
    ("name", "script"),
    [
        ("check-part-settings", "scripts/part_settings.py"),
        ("check-chart", "scripts/ci/kubeconform.sh"),
    ],
)
def test_a_group_3_action_runs_the_script_of_its_own_commit(name, script):
    test_an_action_runs_the_script_of_its_own_commit(name, script)


CONTAINERS = "reusable-container-hardening.yml"


def test_every_dockerfile_is_linted_and_images_are_built_on_pull_requests_only():
    jobs = load(CONTAINERS)["jobs"]
    assert "if" not in jobs["hadolint"]
    assert jobs["plan"]["if"] == "github.event_name == 'pull_request'"
    # A plan that failed while advisory leaves no matrix: fromJSON of it would fail the run.
    assert jobs["images"]["if"] == (
        "github.event_name == 'pull_request' && needs.plan.outputs.matrix != ''"
    )
    assert jobs["images"]["needs"] == ["settings", "plan"]
    assert jobs["images"]["strategy"] == {
        "fail-fast": False,
        "matrix": "${{ fromJSON(needs.plan.outputs.matrix) }}",
    }
    assert jobs["images"]["runs-on"] == "${{ matrix.runner }}"
    timeouts = [jobs[name]["timeout-minutes"] for name in ("hadolint", "plan", "images")]
    assert timeouts == [10, 5, 45]
    assert listed_gates(CONTAINERS) == {
        "container-hardening": ["settings", "hadolint", "plan", "images"]
    }
    assert listed_gates(CONTAINERS, switch=False) == {
        "container-hardening": ["settings", "hadolint"]
    }


def test_a_pull_requests_images_get_no_registry_no_secret_and_no_push():
    text = (WORKFLOWS / CONTAINERS).read_text()
    for name in ("lint-dockerfiles", "plan-images", "check-image"):
        text += (ACTIONS / name / "action.yml").read_text()
    for word in ("secrets.", "github.token", "docker login", "login-action", "--push", "packages:"):
        assert word not in text
    plan = "\n".join(commands("plan-images"))
    assert "container_matrix.py" in plan and "unbuilt_dockerfiles.py" in plan
    (step,) = [s for s in action("plan-images") if s.get("id") == "matrix"]
    # linux/amd64 only: the input's default, which this workflow leaves alone.
    action_file = yaml.safe_load((ACTIONS / "plan-images/action.yml").read_text())
    assert step["env"]["BUILD_ARM64"] == "${{ inputs.arm64 }}"
    assert action_file["inputs"]["arm64"]["default"] == "false"
    assert "arm64" not in str(load(CONTAINERS)["jobs"]["plan"])
    built = "\n".join(commands("check-image"))
    order = ["verify-base-images.sh", "build-image.sh", 'image-checks.sh" --strict']
    assert [built.index(c) for c in order] == sorted(built.index(c) for c in order)


@pytest.mark.parametrize(
    ("name", "script"),
    [
        ("lint-dockerfiles", "scripts/ci/hadolint.sh"),
        ("plan-images", ".github/scripts/container_matrix.py"),
        ("check-image", "scripts/ci/image-checks.sh"),
    ],
)
def test_an_image_action_runs_the_script_of_its_own_commit(name, script):
    test_an_action_runs_the_script_of_its_own_commit(name, script)


def test_the_shell_gate_runs_today_s_checks_in_today_s_order():
    text = "\n".join(commands("check-shell"))
    wanted = [
        'scripts/tools.sh" only shellcheck shfmt bats kyverno',
        "scripts/ci/shell-lint.sh",
        "scripts/ci/check-secrets.sh",
        'kyverno" test',
        "scripts/tools.sh install",
        "scripts/ci/project-bats.sh",
    ]
    places = [text.index(command) for command in wanted]
    assert places == sorted(places)
    assert "--require-tests" in text
    (kyverno,) = [s for s in action("check-shell") if 'kyverno" test' in s.get("run", "")]
    assert kyverno["if"] == "inputs.policies == 'true'"
    job = load("reusable-shell-policy-tests.yml")["jobs"]["shell"]
    assert job["timeout-minutes"] == 25 and "if" not in job
    plan = "fromJSON(needs.plan.outputs.plan).parts.policies"
    passed = CI["jobs"]["shell-policy-tests"]["with"]["policies"]
    assert passed == "${{ " + f"{plan} != 'absent' && {plan} != 'removed'" + " }}"


def test_the_project_s_tools_cache_is_saved_only_from_a_push_to_main():
    (save,) = [s for s in action("check-shell") if "cache/save@" in s.get("uses", "")]
    assert "github.event_name == 'push' && github.ref == 'refs/heads/main'" in save["if"]


@pytest.mark.parametrize("name", ["check-shell"])
def test_the_shell_action_runs_the_scripts_of_its_own_commit(name):
    test_an_action_runs_the_script_of_its_own_commit(name, "scripts/ci/shell-lint.sh")


PROJECT_CODE = re.compile(
    r"\bmake [a-z]|\bpnpm (install|run|exec|test|build)\b|\buv (sync|run)\b"
    r"|(^|\s)(bash )?scripts/tools\.sh|project-bats\.sh|kubeconform\.sh|run-suites\.sh"
    r"|lighthouse-collect\.sh",
    re.M,
)
# What may follow project code, each with the reason in docs/gates.md.
AFTER_PROJECT_CODE = {
    ("setup-node", "Check the pnpm version"),  # it judges what the project's script installed
    ("check-shell", "The project's bats files"),  # the project's own tests
    # The project's own tests: they get the pinned Helm and the comparison, and nothing is judged.
    ("check-chart", "The project's chart tests (unit tests, golden renders, its own guards)"),
}

# The same for whole jobs: the shared actions that come after project code, also in docs/gates.md.
BROWSER = {"download-chromium", "install-playwright-deps"}
LIGHTHOUSE = {*BROWSER, "collect-lighthouse-runs", "check-lighthouse-budgets"}
LATE_IN_A_JOB = {
    ("reusable-backend.yml", "migration-lint"): {"lint-migrations"},
    ("reusable-docs-site.yml", "build"): BROWSER,
    ("reusable-frontend-astro.yml", "e2e"): BROWSER,
    ("reusable-frontend-astro.yml", "lighthouse"): LIGHTHOUSE,
    ("reusable-frontend.yml", "a11y"): BROWSER,
    ("reusable-frontend.yml", "guards"): {"setup-node"},
    ("reusable-frontend.yml", "lighthouse"): LIGHTHOUSE,
    ("reusable-frontend.yml", "openapi-drift"): {"setup-node"},
    ("reusable-kind.yml", "kind"): {
        *BROWSER,
        "check-chart-libraries",  # the guard: what the project's targets left below charts/
        "setup-node",
        "run-suites",
        "scan-dast",
        "end-kind-cluster",
    },
    ("reusable-live-suite.yml", "live"): {*BROWSER, "setup-node", "run-suites"},
}


def runs_project_code(step: dict) -> bool:
    uses = step.get("uses", "")
    if uses.startswith("$/.github/actions/"):
        return any(runs_project_code(s) for s in action(uses.rsplit("/", 1)[1]))
    return bool(PROJECT_CODE.search(step.get("run", "")))


def shared_check(step: dict) -> bool:
    """A step that runs a script or a tool of this repository to judge or set up something."""
    run = re.sub(r'\b(PATH|HELM_PLUGINS)="[^"]*"', "", step.get("run", ""))
    return "$OWN" in run or "$CHECK" in run or "ct lint" in run


@pytest.mark.parametrize("name", sorted(p.name for p in ACTIONS.iterdir()))
def test_no_shared_script_follows_project_code(name):
    ran = False
    for step in action(name):
        if ran and shared_check(step):
            assert (name, step.get("name")) in AFTER_PROJECT_CODE, step.get("name")
        ran = ran or runs_project_code(step)


JOBS = [
    (path.name, job)
    for path in sorted(WORKFLOWS.glob("reusable-*.yml"))
    for job, body in load(path.name)["jobs"].items()
    if "steps" in body
]


def judges(step: dict) -> bool:
    uses = step.get("uses", "")
    if uses.startswith("$/.github/actions/"):
        return any(judges(s) for s in action(uses.rsplit("/", 1)[1]))
    return shared_check(step)


@pytest.mark.parametrize(("workflow", "job"), JOBS)
def test_no_shared_check_follows_project_code_in_a_job(workflow, job):
    ran, late = False, set()
    for step in load(workflow)["jobs"][job]["steps"]:
        if ran and judges(step):
            late.add(step.get("uses", step.get("name", "")).rsplit("/", 1)[-1])
        ran = ran or runs_project_code(step)
    assert late == LATE_IN_A_JOB.get((workflow, job), set())


def test_the_rule_about_project_code_sees_it():
    assert runs_project_code({"uses": "$/.github/actions/setup-python"})
    assert runs_project_code({"run": 'PATH="$OWN/.tools/bin" make ci-chart-tests'})
    assert shared_check({"run": 'bash "$OWN/scripts/ci/x.sh"'})
    assert not shared_check({"run": 'PATH="$OWN/.tools/bin:$PATH" make x'})


def step_of(name: str, title: str) -> str:
    (step,) = [s for s in action(name) if s.get("name") == title]
    return step["run"]


@pytest.mark.parametrize(("passed", "code"), [(0, 1), (2, 0)])
def test_policy_tests_that_test_nothing_fail(tmp_path, passed, code):
    fake = tmp_path / ".tools" / "bin" / "kyverno"
    fake.parent.mkdir(parents=True)
    fake.write_text(f"#!/bin/sh\necho 'Test Summary: {passed} tests passed and 0 tests failed'\n")
    fake.chmod(0o755)
    done = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step_of("check-shell", "Admission policy tests")],
        env={
            "OWN": str(tmp_path),
            "POLICY_DIRECTORY": "p",
            "RUNNER_TEMP": str(tmp_path),
            "PATH": "/usr/bin:/bin",
        },
        capture_output=True,
        text=True,
    )
    assert done.returncode == code, done.stdout + done.stderr


def test_ct_is_told_to_validate_on_the_command_line():
    run = "\n".join(commands("check-chart"))
    for flag in (
        "--validate-chart-schema=true",
        "--validate-yaml=true",
        "--exclude-deprecated=false",
    ):
        assert flag in run


@pytest.mark.parametrize(
    ("name", "kind", "check"),
    [
        ("lint-dockerfiles", "hadolint", "scripts/ci/hadolint.sh"),
        ("check-shell", "shellcheck", "scripts/ci/shell-lint.sh"),
        ("check-chart", "ct", "ct lint"),
    ],
)
def test_a_configuration_is_looked_at_before_its_check(name, kind, check):
    text = "\n".join(commands(name))
    assert text.index(f'config_guard.py" {kind}') < text.index(check)


RUNNERS = {"kind": "reusable-kind.yml", "live-suite": "reusable-live-suite.yml"}
RUN_JOB = {"kind": "kind", "live-suite": "live"}


def uses(job: dict) -> list[str]:
    return [s["uses"].rsplit("/", 1)[1] for s in steps(job) if s.get("uses", "").startswith("$/")]


def place(job: dict, title: str) -> int:
    (found,) = [
        n for n, s in enumerate(steps(job)) if title in (s.get("uses", "") + s.get("run", ""))
    ]
    return found


@pytest.mark.parametrize("call", list(RUNNERS))
def test_the_list_of_suites_is_read_before_any_project_code(call):
    jobs = load(RUNNERS[call])["jobs"]
    listing = jobs["suites"]
    assert uses(listing) == ["plan-suites"]
    assert steps(listing)[0]["with"] == {"persist-credentials": False, "fetch-depth": 0}
    job = jobs[RUN_JOB[call]]
    assert sorted(job["needs"]) == ["settings", "suites"]
    switch = "(inputs.run-kind || inputs.run-dast) && " if call == "kind" else ""
    assert job["if"] == switch + "needs.suites.outputs.matrix != ''"
    assert job["strategy"]["matrix"] == "${{ fromJSON(needs.suites.outputs.matrix) }}"
    assert job["strategy"]["fail-fast"] is False
    for name, inner in jobs.items():
        assert inner["permissions"] in ({}, {"contents": "read"}), name


def test_the_cluster_is_ours_and_is_always_deleted():
    job = load("reusable-kind.yml")["jobs"]["kind"]
    create = place(job, "create-kind-cluster")
    first = min(n for n, s in enumerate(steps(job)) if "run-suites" in s.get("uses", ""))
    assert create < place(job, "scripts/tools.sh") < first
    end = steps(job)[place(job, "end-kind-cluster")]
    assert end["if"] == "always()"
    assert end["with"]["failed"] == "${{ job.status != 'success' }}"
    show, delete = action("end-kind-cluster")
    assert show["if"] == "inputs.failed == 'true'" and 'kind-cluster.sh" state' in show["run"]
    assert 'kind-cluster.sh" delete' in delete["run"] and delete["if"] == "always()"


def test_the_deploy_gets_the_checked_base_and_runs_before_the_suites():
    job = load("reusable-kind.yml")["jobs"]["kind"]
    deploy, suites = [s for s in steps(job) if "run-suites" in s.get("uses", "")]
    assert deploy["with"]["targets"] == "ci-kind-deploy"
    assert deploy["with"]["base"] == "${{ needs.suites.outputs.base }}"
    assert suites["with"]["targets"] == "${{ matrix.targets }}"
    assert "base" not in suites["with"]


def test_no_cluster_or_live_job_is_given_a_secret_or_a_registry():
    for workflow in RUNNERS.values():
        text = (WORKFLOWS / workflow).read_text()
        for word in ("secrets.", "docker/login", "docker login", "docker.sock", "packages:"):
            assert word not in text, (workflow, word)


def step_env(name: str, title: str) -> dict:
    (step,) = [s for s in action(name) if s.get("name") == title]
    return step["env"]


OWN = "${{ github.action_path }}/../../.."


def test_the_list_of_suites_gets_the_event_and_the_base_from_github():
    assert step_env("plan-suites", "List the suites") == {
        "OWN": OWN,
        "GATE": "${{ inputs.gate }}",
        "EVENT_NAME": "${{ github.event_name }}",
        "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
        "BASE_REF": "${{ github.event.pull_request.base.ref }}",
    }


def test_the_targets_get_exactly_this_environment():
    assert step_env("run-suites", "Run the targets") == {
        "OWN": OWN,
        "TARGETS": "${{ inputs.targets }}",
        "REQUIRED": "${{ inputs.required }}",
        "SUITE_LIMIT": "${{ inputs.limit }}",
        "FRONTEND": "${{ inputs.frontend }}",
        "CLUSTER": "${{ inputs.cluster }}",
        "KIND_BASE": "${{ inputs.base }}",
        "CHART_TOOLS": "${{ inputs.chart-tools }}",
        "SOURCE_URL": "${{ github.server_url }}/${{ github.repository }}",
        "VCS_REF": "${{ github.sha }}",
        "VCS_BRANCH": "${{ github.ref_name }}",
    }


@pytest.mark.parametrize(("call", "gate"), [("kind", "kind"), ("live-suite", "live")])
def test_each_workflow_lists_its_own_gate(call, gate):
    jobs = load(RUNNERS[call])["jobs"]
    (step,) = [s for s in steps(jobs["suites"]) if "plan-suites" in s.get("uses", "")]
    assert step["with"] == {"gate": gate}
    assert step["id"] == "suites" and "if" not in step


CLUSTER_NAME = "${{ needs.settings.outputs.kind-cluster }}"
EACH_RUN = {
    "kind": [
        {
            "targets": "ci-kind-deploy",
            "required": "${{ inputs.required-kind }}",
            "frontend": "${{ matrix.frontend }}",
            "limit": "40m",
            "cluster": CLUSTER_NAME,
            "base": "${{ needs.suites.outputs.base }}",
            "chart-tools": "true",
        },
        {
            "targets": "${{ matrix.targets }}",
            "required": "${{ inputs.required-kind }}",
            "frontend": "${{ matrix.frontend }}",
            "limit": "25m",
            "cluster": CLUSTER_NAME,
        },
    ],
    "live-suite": [
        {
            "targets": "${{ matrix.targets }}",
            "required": "${{ inputs.required }}",
            "frontend": "${{ matrix.frontend }}",
        }
    ],
}


@pytest.mark.parametrize("call", list(RUNNERS))
def test_each_run_of_targets_is_exactly_this_and_has_no_condition(call):
    job = load(RUNNERS[call])["jobs"][RUN_JOB[call]]
    found = [s for s in steps(job) if "run-suites" in s.get("uses", "")]
    assert [s["with"] for s in found] == EACH_RUN[call]
    for step in found:
        assert set(step) == {"name", "uses", "with"}


def test_zap_runs_in_the_cluster_job_and_is_judged_in_a_job_of_its_own():
    jobs = load("reusable-kind.yml")["jobs"]
    job = jobs["kind"]
    zap = place(job, "scan-dast")
    # Last of the project's code: its spider uses up the app's rate limit.
    last = max(n for n, s in enumerate(steps(job)) if "run-suites" in s.get("uses", ""))
    assert zap == last + 1 == place(job, "end-kind-cluster") - 1
    assert steps(job)[zap] == {
        "name": "ZAP baseline (make ci-kind-dast)",
        "if": "matrix.dast && inputs.run-dast",
        "uses": "$/.github/actions/scan-dast",
        "with": {
            "required": "${{ inputs.required-dast }}",
            "frontend": "${{ matrix.frontend }}",
            "cluster": CLUSTER_NAME,
        },
    }
    judge_ = jobs["dast"]
    # It runs when the cluster job failed too, and then finds no report.
    assert judge_["if"] == "${{ !cancelled() && inputs.run-dast }}"
    assert judge_["needs"] == ["kind"] and judge_["permissions"] == {}
    assert uses(judge_) == ["check-dast"]
    assert not any(runs_project_code(step) for step in steps(judge_))
    assert listed_gates("reusable-kind.yml") == {
        "kind": ["settings", "suites", "kind"],
        "dast": ["settings", "dast"],
    }


@pytest.mark.parametrize(
    ("make", "kept"),
    [("exit 0", "0"), ("exit 1", "1"), ("echo \"make: Nothing to be done for '$2'.\"", "1")],
)
def test_the_zap_step_keeps_the_result_and_never_fails_the_cluster_job(tmp_path, make, kept):
    (tmp_path / "bin").mkdir()
    stub = tmp_path / "bin/make"
    seen = '"$2 $DAST_SCAN $KUBECONFIG $KIND_CLUSTER $FRONTEND_KIND"'
    stub.write_text(f"#!/bin/bash\necho {seen} >{tmp_path}/seen\n{make}\n")
    stub.chmod(0o755)
    # A result that was there before does not count.
    old = tmp_path / "scan-dast/dast"
    old.mkdir(parents=True)
    (old / "report.json").write_text('{"status": "GREEN"}')
    env = {
        "OWN": str(ROOT),
        "RUNNER_TEMP": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "PATH": f"{tmp_path}/bin:/usr/bin:/bin",
        "TARGETS": "ci-kind-dast",
        "SUITE_LIMIT": "1m",
        "REQUIRED": "true",
        "FRONTEND": "nextjs",
        "CLUSTER": "fst",
    }
    argv = ["bash", "-eo", "pipefail", "-c", step_of("scan-dast", "ZAP baseline")]
    done = subprocess.run(argv, env=env, cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert (tmp_path / "scan-dast/exit-code").read_text() == f"{kept}\n"
    assert not (old / "report.json").exists()
    script = ROOT / "scripts/ci/kind-dast.sh"
    assert script.is_file()
    assert (tmp_path / "seen").read_text() == (
        f"ci-kind-dast {script} {tmp_path}/.local/kind/kubeconfig fst nextjs\n"
    )


@pytest.mark.parametrize(
    ("status", "exit_code", "code"),
    [
        ("GREEN", "0", 0),
        ("GREEN", "1", 1),
        # Findings are reported, as the template does it; only an unfinished scan is red.
        ("RED", "1", 0),
        ("RED", "0", 0),
        ("RED", "2", 2),
        ("ERROR", "1", 1),
        ("ERROR", "0", 3),
        ("SKIPPED", "0", 3),
        (None, "0", 3),
        ("GREEN", None, 1),
        ("GREEN", "", 1),
    ],
)
def test_the_zap_verdict_is_green_only_for_a_finished_scan(tmp_path, status, exit_code, code):
    (tmp_path / "dast/dast").mkdir(parents=True)
    if status:
        (tmp_path / "dast/dast/report.json").write_text(json.dumps({"status": status}))
    if exit_code is not None:
        (tmp_path / "dast/exit-code").write_text(exit_code)
    env = {"OWN": str(ROOT), "RUNNER_TEMP": str(tmp_path), "PATH": "/usr/bin:/bin"}
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "s")
    argv = ["bash", "-eo", "pipefail", "-c", step_of("check-dast", "The verdict")]
    done = subprocess.run(argv, env=env, cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == code, done.stdout + done.stderr
    assert ("::warning" in done.stdout) is (status == "RED" and code == 0)


def test_only_the_job_that_runs_zap_gets_more_time():
    # Deploy 40, suites 25 and ZAP 15 minutes, and 15 for the cluster and its tools.
    limit = load("reusable-kind.yml")["jobs"]["kind"]["timeout-minutes"]
    assert limit == "${{ matrix.dast && inputs.run-dast && 95 || 60 }}"


def test_the_report_of_zap_goes_from_one_job_to_the_other():
    (up,) = [s for s in action("scan-dast") if "upload-artifact" in s.get("uses", "")]
    (down,) = [s for s in action("check-dast") if "download-artifact" in s.get("uses", "")]
    assert up["if"] == "always()"
    assert up["with"]["name"] == down["with"]["name"] == "dast"
    assert up["with"]["path"] == "${{ runner.temp }}/scan-dast/"
    assert down["with"]["path"] == "${{ runner.temp }}/dast"


SECURITY = "reusable-security.yml"
SCANS = [
    "secret-scan",
    "workflow-hardening",
    "dependency-review",
    "chart-libraries",
    "pins",
    "iac-scan",
    "kubernetes-scan",
    "advisory-scanners",
    "sast",
    "scorecard",
]
READING = {name: [name] for name in SCANS[:6]}
READING["kubernetes-scan"] = ["kubescape"]
READING["advisory-scanners"] = ["pip-audit", "osv-scanner", "guarddog"]
CODEQL = ["codeql-languages", "codeql", "codeql-upload"]
UPLOADS = {
    "iac-scan": "iac-upload",
    "kubernetes-scan": "kubernetes-upload",
    "advisory-scanners": "advisory-upload",
}
SCAN_JOBS = {**READING, "sast": CODEQL, "scorecard": ["scorecard"]}
SCAN_JOBS |= {gate: [*READING[gate], job] for gate, job in UPLOADS.items()}


def scan_job(name: str) -> dict:
    return load(SECURITY)["jobs"][name]


def test_the_security_gates_run_whatever_changed_each_in_a_job_of_its_own():
    assert job_map()["security"] == SCANS
    assert parts.CALLS["security"] == dict.fromkeys(SCANS, ())
    assert listed_gates(SECURITY) == SCAN_JOBS


@pytest.mark.parametrize("name", [job for jobs in READING.values() for job in jobs])
def test_a_scan_job_reads_only_sees_the_history_and_runs_nothing_of_the_project(name):
    job = scan_job(name)
    assert job["permissions"] == {"contents": "read"}
    # Only the dependency review is for pull requests, and only the plan can switch a gate off:
    # a floor gate is never off, and its scan is never skipped.
    gate = next(g for g, jobs in READING.items() if name in jobs)
    wanted = {
        "dependency-review": "github.event_name == 'pull_request'",
        "pins": "inputs.run-pins",
        "iac-scan": "inputs.run-iac-scan",
        "kubernetes-scan": "inputs.run-kubernetes-scan",
        "advisory-scanners": "inputs.run-advisory-scanners",
    }.get(gate)
    assert job.get("if") == wanted and "needs" not in job
    checkout = steps(job)[0]
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 0}
    assert not any(runs_project_code(step) for step in steps(job))
    text = json.dumps(job) + "".join(json.dumps(action(a)) for a in uses(job))
    for word in (
        "secrets.",
        "-write",
        '"write"',
        "CODE_SECURITY",
        "vars.",
        'continue-on-error": true',
    ):
        assert word not in text, word


EVENT = {
    "EVENT_NAME": "${{ github.event_name }}",
    "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
    "BASE_REF": "${{ github.event.pull_request.base.ref }}",
    "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
}


@pytest.mark.parametrize(
    "name",
    [
        "scan-secrets",
        "check-workflow-hardening",
        "review-dependencies",
        "check-pins",
        "scan-iac",
        "scan-advisory",
        "scan-k8s",
    ],
)
def test_every_script_that_reads_the_base_is_told_it_by_github(name):
    found = 0
    for step in action(name):
        assert "${{" not in step.get("run", "")
        run = step.get("run", "")
        if re.search(
            r"(secret_scan|pip_audit)\.py"
            r"|scan_guard\.py\"? (?!verdict|hardening|skips|sarif|upload)",
            run,
        ):
            assert step["env"].items() >= EVENT.items(), step.get("name")
            found += 1
    assert found


def test_the_secret_scan_gets_the_head_of_the_pull_request():
    (step,) = [s for s in action("scan-secrets") if "secret_scan.py" in s.get("run", "")]
    assert step["env"]["HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"
    assert 'tools.sh" only gitleaks' in "".join(commands("scan-secrets"))


def test_the_dependency_review_blocks_from_high_with_the_base_s_licences():
    (step,) = [s for s in action("review-dependencies") if "dependency-review" in s.get("uses", "")]
    assert step["uses"].startswith("actions/dependency-review-action@")
    assert step["with"] == {
        "fail-on-severity": "high",
        "allow-licenses": "${{ steps.licences.outputs.allow }}",
        "allow-dependencies-licenses": "${{ steps.licences.outputs.exceptions }}",
        "base-ref": "${{ steps.licences.outputs.base }}",
        "head-ref": "${{ github.event.pull_request.head.sha }}",
        "comment-summary-in-pr": "never",
    }


def test_every_workflow_check_gets_the_files_and_the_shared_configuration():
    text = "\n".join(commands("check-workflow-hardening"))
    script = (ROOT / "scripts/ci/workflow-lint.sh").read_text()
    for part in (
        '-config-file "${own}/.github/actionlint.yaml"',
        '-shellcheck="${own}/.tools/bin/shellcheck"',
        "--strict-collection --config",
        'list="$2/zizmor-files"',
    ):
        assert part in script, part
    wanted = [
        'scan_guard.py" workflows',
        'check_workflows.py" --root . --project --files "$RUNNER_TEMP/workflows-check/files"',
        'scan_guard.py" hardening "$RUNNER_TEMP/workflows-check/files"',
        'workflow-lint.sh" actionlint "$RUNNER_TEMP/workflows-check"',
        'workflow-lint.sh" zizmor "$RUNNER_TEMP/workflows-check"',
        "nested-actions-check.sh",
    ]
    places = [text.index(command) for command in wanted]
    assert places == sorted(places)
    (nested,) = [s for s in action("check-workflow-hardening") if "nested" in s.get("run", "")]
    assert nested["env"]["ALLOWED_ACTIONS_FILE"] == ".github/allowed-actions.txt"
    assert nested["env"]["GITHUB_TOKEN"] == "${{ github.token }}"


@pytest.mark.parametrize(("token", "code"), [("", 1), ("x", 0)])
def test_zizmor_does_not_fall_back_to_offline_audits(tmp_path, token, code):
    run = step_of("check-workflow-hardening", "zizmor")
    bin_ = tmp_path / "own/.tools/bin"
    bin_.mkdir(parents=True)
    (bin_ / "zizmor").write_text("#!/bin/sh\n")
    (bin_ / "zizmor").chmod(0o755)
    (tmp_path / "own/scripts").symlink_to(ROOT / "scripts")
    (tmp_path / "workflows-check").mkdir()
    (tmp_path / "workflows-check/zizmor-files").write_text("a\0")
    env = {"OWN": str(tmp_path / "own"), "RUNNER_TEMP": str(tmp_path), "GH_TOKEN": token}
    env["PATH"] = "/usr/bin:/bin"
    done = subprocess.run(["bash", "-eo", "pipefail", "-c", run], env=env, cwd=tmp_path)
    assert done.returncode == code


def test_the_nested_actions_are_checked_also_after_a_red_lint():
    found = action("check-workflow-hardening")
    assert found[0]["id"] == "tools"
    (nested,) = [s for s in found if "nested" in s.get("run", "")]
    assert nested["if"] == "${{ !cancelled() && steps.tools.outcome == 'success' }}"
    assert not any("continue-on-error" in s for s in found)
    assert [s for s in found if "if" in s] == [nested]


@pytest.mark.parametrize(
    ("name", "title", "tool"),
    [
        ("scan-iac", "Install the pinned helm and Checkov", "checkov"),
        ("scan-advisory", "Install the pinned scanner", "guarddog"),
    ],
)
@pytest.mark.parametrize("code", [0, 1])
def test_the_scanner_s_version_is_printed(tmp_path, name, title, tool, code):
    own = tmp_path / "own"
    (own / ".tools/bin").mkdir(parents=True)
    (own / "scripts").mkdir()
    (own / "scripts/tools.sh").write_text("exit 0\n")
    program = own / ".tools/bin" / tool
    program.write_text(f'#!/bin/sh\n[ "$1" = --version ] && echo 9.8.7\nexit {code}\n')
    program.chmod(0o755)
    env = {"OWN": str(own), "SCANNER": tool, "PATH": "/usr/bin:/bin"}
    argv = ["bash", "-eo", "pipefail", "-c", step_of(name, title)]
    done = subprocess.run(argv, env=env, cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == code
    assert code or f"{tool} version: 9.8.7" in done.stdout


# scanner -> the job that scans, the upload job, the action and the file its scan leaves.
SARIF = {
    "pip-audit": ("pip-audit", "advisory-upload", "scan-advisory", "pip-audit.sarif"),
    "osv-scanner": ("osv-scanner", "advisory-upload", "scan-advisory", "osv/osv.sarif"),
    "kubescape": ("kubescape", "kubernetes-upload", "scan-k8s", "k8s/k8s.sarif"),
    "checkov": ("iac-scan", "iac-upload", "scan-iac", "iac/iac.sarif"),
}


@pytest.mark.parametrize("scanner", list(SARIF))
def test_a_scan_hands_over_its_findings_only_through_the_completeness_check(scanner):
    scan, _, name, _ = SARIF[scanner]
    assert set(scan_job(scan)["outputs"]) == {"failed"}
    found = action(name)
    (keep,) = [s for s in found if 'scan_guard.py" sarif' in s.get("run", "")]
    (kept,) = [s for s in found if s.get("with", {}).get("name", "").startswith("sarif-")]
    assert keep["id"] == "sarif" and keep["if"].startswith("${{ !cancelled()")
    assert kept["if"].startswith("${{ !cancelled()") and "outputs" not in kept["if"]
    assert kept["with"]["if-no-files-found"] == "error"
    assert kept["with"]["path"] == "${{ runner.temp }}/sarif/"
    named = "${{ inputs.scanner }}" if name == "scan-advisory" else scanner
    assert kept["with"]["name"] == f"sarif-{named}"
    assert "outputs" not in yaml.safe_load((ACTIONS / name / "action.yml").read_text())


@pytest.mark.parametrize("scanner", list(SARIF))
@pytest.mark.parametrize("outcome", ["success", "failure"])
def test_the_completeness_check_reads_the_scanner_s_own_file(tmp_path, scanner, outcome):
    _, _, name, file = SARIF[scanner]
    own = tmp_path / "own/scripts"
    own.mkdir(parents=True)
    (own / "scan_guard.py").write_text((ROOT / "scripts/scan_guard.py").read_text())
    source = tmp_path / "scan" / file
    source.parent.mkdir(parents=True)
    source.write_text('{"version":"2.1.0","runs":[{"results":[]}]}')
    (keep,) = [s for s in action(name) if 'scan_guard.py" sarif' in s.get("run", "")]
    env = {"OWN": str(own.parent), "RUNNER_TEMP": str(tmp_path), "PATH": "/usr/bin:/bin"}
    env |= {"SCANNER": scanner, "OUTCOME": outcome}
    argv = ["bash", "-eo", "pipefail", "-c", keep["run"]]
    assert subprocess.run(argv, env=env, cwd=tmp_path).returncode == 0
    assert (tmp_path / f"sarif/{scanner}.sarif").read_text() == source.read_text()


OWN_PR = "github.event.pull_request.head.repo.full_name == github.repository"
NOT_A_FORK = f"github.event_name != 'pull_request' || {OWN_PR}"


@pytest.mark.parametrize(
    ("job", "needs", "given"),
    [
        ("iac-upload", ["iac-scan"], ("sarif-checkov", "checkov.sarif", "checkov")),
        ("kubernetes-upload", ["kubescape"], ("sarif-kubescape", "kubescape.sarif", "kubescape")),
        (
            "advisory-upload",
            ["pip-audit", "osv-scanner"],
            (
                "sarif-${{ matrix.scanner }}",
                "${{ matrix.scanner }}.sarif",
                "${{ matrix.scanner }}",
            ),
        ),
        (
            "codeql-upload",
            ["codeql-languages", "codeql"],
            ("codeql-${{ matrix.language }}", "codeql.sarif", "/language:${{ matrix.language }}"),
        ),
    ],
)
def test_every_upload_job_uploads_through_the_same_action(job, needs, given):
    spec = scan_job(job)
    assert spec["needs"] == needs
    if job == "advisory-upload":
        assert spec["strategy"] == {"fail-fast": False, "matrix": {"scanner": needs}}
    checkout, up, _ = steps(spec)
    assert checkout["with"] == {"persist-credentials": False}
    assert up["uses"] == "$/.github/actions/upload-findings"
    assert up["with"] == dict(zip(("artifact", "file", "category"), given, strict=True))
    assert "if" not in up and "outputs.sarif" not in json.dumps(spec)


def test_the_upload_takes_the_files_of_the_scan_and_never_from_a_fork():
    fork, download, what, upload, _ = action("upload-findings")
    assert fork["if"] == "github.event_name == 'pull_request' && " + OWN_PR.replace("==", "!=")
    assert "GITHUB_STEP_SUMMARY" in fork["run"]
    assert download["if"] == what["if"] == NOT_A_FORK
    assert download["uses"].startswith("actions/download-artifact@")
    folder = "${{ runner.temp }}/findings"
    assert download["with"] == {"name": "${{ inputs.artifact }}", "path": folder}
    assert what["id"] == "what" and 'scan_guard.py" upload' in what["run"]
    assert what["env"]["GITHUB_TOKEN"] == "${{ github.token }}"
    assert what["env"]["FILE"] == "${{ inputs.file }}"
    assert upload["if"] == "steps.what.outputs.upload == 'true'"
    assert upload["uses"].startswith("github/codeql-action/upload-sarif@")
    assert upload["with"] == {
        "sarif_file": folder + "/${{ inputs.file }}",
        "category": "${{ inputs.category }}",
        "wait-for-processing": True,
    }


def test_the_kubescape_scan_installs_its_tools_and_reads_the_base_s_settings():
    text = "\n".join(commands("scan-k8s"))
    wanted = [
        'tools.sh" only helm yq jq',
        'tools.sh" kubescape',
        'tools-install.sh" kubescape',
        'scan_guard.py" k8s',
        "scan-k8s.sh",
        'scan_guard.py" verdict kubescape',
        'scan_guard.py" sarif',
    ]
    places = [text.index(one) for one in wanted]
    assert places == sorted(places)
    (kept,) = [s for s in action("scan-k8s") if s.get("if") == "always()"]
    assert kept["with"]["name"] == "kubescape"


@pytest.mark.parametrize("scanner", ["pip-audit", "osv-scanner", "guarddog"])
def test_each_advisory_scanner_has_its_job_and_leaves_its_files(scanner):
    (check,) = [s for s in steps(scan_job(scanner)) if "scan-advisory" in s.get("uses", "")]
    assert check["with"] == {"scanner": scanner}
    (upload,) = [s for s in action("scan-advisory") if s.get("if") == "always()"]
    assert upload["with"]["name"] == "${{ inputs.scanner }}"
    (upload,) = [s for s in action("scan-iac") if s.get("if") == "always()"]
    assert upload["with"]["name"] == "iac-scan"


@pytest.mark.parametrize(
    ("name", "title"),
    [
        ("scan-iac", "Checkov"),
        ("scan-advisory", "OSV-Scanner and GuardDog"),
        ("scan-k8s", "Kubescape"),
    ],
)
def test_a_scanner_s_verdict_is_the_step_s_status(tmp_path, name, title):
    """A stand-in run.sh ends 0 without a report: the step must not."""
    own = tmp_path / "own"
    (own / "infra/security").mkdir(parents=True)
    (own / "scripts").mkdir()
    (own / "infra/security/run.sh").write_text("exit 0\n")
    for script in ("scan_guard.py",):
        (own / "scripts" / script).write_text((ROOT / "scripts" / script).read_text())
    env = {"OWN": str(own), "RUNNER_TEMP": str(tmp_path), "PATH": "/usr/bin:/bin"}
    env |= {"SCANNER": "guarddog", "GITHUB_STEP_SUMMARY": str(tmp_path / "s")}
    argv = ["bash", "-eo", "pipefail", "-c", step_of(name, title)]
    assert subprocess.run(argv, env=env, cwd=tmp_path).returncode == 3


@pytest.mark.parametrize(
    ("name", "script"),
    [
        ("scan-secrets", "scripts/secret_scan.py"),
        ("check-workflow-hardening", "scripts/ci/nested-actions-check.sh"),
        ("review-dependencies", "scripts/scan_guard.py"),
        ("check-pins", "scripts/pins-refresh.sh"),
        ("scan-iac", "infra/security/run.sh"),
        ("scan-advisory", "scripts/pip_audit.py"),
        ("scan-k8s", "infra/security/run.sh"),
    ],
)
def test_a_security_action_runs_the_script_of_its_own_commit(name, script):
    test_an_action_runs_the_script_of_its_own_commit(name, script)


@pytest.mark.parametrize("base", ["abc", ""])
def test_the_pins_step_checks_what_scan_guard_says(tmp_path, base):
    own = tmp_path / "own/scripts"
    own.mkdir(parents=True)
    (own / "pins-refresh.sh").write_text('echo "pins $*"\n')
    env = {"OWN": str(own.parent), "BASE": base, "PATH": "/usr/bin:/bin"}
    run = step_of("check-pins", "Check the pins against the vendors")
    argv = ["bash", "-eo", "pipefail", "-c", run]
    done = subprocess.run(argv, env=env, cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert done.stdout.splitlines() == ["pins --check --base abc" if base else "pins --check"]


def test_the_locks_resolve_after_the_pins_check_and_without_the_token():
    found = action("check-pins")
    names = [s.get("name") for s in found]
    assert names.index("Check the pins against the vendors") < names.index("The locks resolve")
    (locks,) = [s for s in found if s.get("name") == "The locks resolve"]
    assert locks["run"].strip() == 'PROJECT_ROOT=. bash "$OWN/scripts/locks-check.sh"'
    assert locks["if"] == "steps.what.outputs.locks == 'true'"
    assert set(locks["env"]) == {"OWN"}
    token = [s["name"] for s in found if "GITHUB_TOKEN" in s.get("env", {})]
    assert token == ["Check the pins against the vendors"]


def test_each_step_of_the_advisory_scan_has_its_scanner_and_a_verdict_is_required(tmp_path):
    conditions = {s["name"]: s.get("if") for s in action("scan-advisory") if "run" in s}
    assert conditions == {
        "Install the pinned scanner": None,
        "pip-audit": "inputs.scanner == 'pip-audit'",
        "The configuration of the base": "inputs.scanner != 'pip-audit'",
        "OSV-Scanner and GuardDog": "inputs.scanner != 'pip-audit'",
        "Keep the findings of a complete scan": (
            "${{ !cancelled() && inputs.scanner != 'guarddog' }}"
        ),
        "A verdict for this scanner": None,
    }
    assert action("scan-advisory")[-2]["name"] == "A verdict for this scanner"
    run = step_of("scan-advisory", "A verdict for this scanner")
    env = {"RUNNER_TEMP": str(tmp_path), "SCANNER": "guarddog", "PATH": "/usr/bin:/bin"}
    argv = ["bash", "-eo", "pipefail", "-c", run]
    (tmp_path / "verdict-pip-audit").write_text("")
    assert subprocess.run(argv, env=env, cwd=tmp_path).returncode != 0
    (tmp_path / "verdict-guarddog").write_text("")
    assert subprocess.run(argv, env=env, cwd=tmp_path).returncode == 0


def test_the_verdict_of_the_scan_knows_the_base_commit():
    """It reads the tracked files of the base to tell that there was nothing to scan."""
    (scan,) = [s for s in action("scan-advisory") if s.get("name") == "OSV-Scanner and GuardDog"]
    (base,) = [s for s in action("scan-advisory") if s.get("name") == "pip-audit"]
    assert {k: v for k, v in base["env"].items() if k != "OWN"}.items() <= scan["env"].items()


@pytest.mark.parametrize(
    ("step", "scanner", "code"),
    [("pip-audit", "pip-audit", 0), ("pip-audit", "pip-audit", 1)]
    + [("OSV-Scanner and GuardDog", "osv-scanner", 0), ("OSV-Scanner and GuardDog", "guarddog", 1)],
)
def test_only_a_green_scan_leaves_a_verdict(tmp_path, step, scanner, code):
    own = tmp_path / "own"
    (own / "infra/security").mkdir(parents=True)
    (own / "scripts").mkdir()
    (own / "infra/security/run.sh").write_text("exit 0\n")
    for script in ("scan_guard.py", "pip_audit.py"):
        (own / "scripts" / script).write_text(f"raise SystemExit({code})\n")
    env = {"OWN": str(own), "RUNNER_TEMP": str(tmp_path), "PATH": "/usr/bin:/bin"}
    env["SCANNER"] = scanner
    argv = ["bash", "-eo", "pipefail", "-c", step_of("scan-advisory", step)]
    assert subprocess.run(argv, env=env, cwd=tmp_path).returncode == code
    assert (tmp_path / f"verdict-{scanner}").exists() is (code == 0)


# Writes what Checkov writes: one skipped check for each word of the project's file `skipped`.
CHECKOV = """#!{python}
import json, os, pathlib, sys
out = pathlib.Path(sys.argv[2]) / "iac"
out.mkdir(parents=True)
found = pathlib.Path(os.environ["PROJECT_ROOT"], "skipped")
rows = found.read_text().split() if found.is_file() else []
entries = [{{"check_id": r, "file_path": "/m.yaml", "resource": "Pod.default.p"}} for r in rows]
data = [{{"check_type": "kubernetes", "results": {{"skipped_checks": entries}}}}]
(out / "checkov.json").write_text(json.dumps(data))
(out / "report.json").write_text(json.dumps({{"status": "GREEN"}}))
"""


@pytest.mark.parametrize(
    ("head", "base", "code"),
    [("A", "A", 0), ("A B", "A", 1), ("A", "", 1), ("", "A", 0), ("A", None, 0)],
)
@pytest.mark.parametrize("libraries", [0, 1], ids=["checked", "refused"])
def test_checkov_s_own_skips_are_compared_with_the_base_s(tmp_path, head, base, code, libraries):
    """base=None: no base tree, as on the default branch. libraries: the exit of the check of the
    base tree's chart libraries; when it cannot be told the base is not scanned, never greener."""
    if libraries and base is not None:
        code = 1 if head else 0
    own = tmp_path / "own"
    (own / "infra/security").mkdir(parents=True)
    (own / "scripts").mkdir()
    (own / "scripts/scan_guard.py").write_text((ROOT / "scripts/scan_guard.py").read_text())
    (tmp_path / "checkov").write_text(CHECKOV.format(python=sys.executable))
    (tmp_path / "checkov").chmod(0o755)
    (own / "infra/security/run.sh").write_text(f'shift; exec "{tmp_path}/checkov" scan "$@"\n')
    project = tmp_path / "project"
    project.mkdir()
    (project / "skipped").write_text(head)
    (tmp_path / "temp").mkdir()
    if base is not None:
        folder = tmp_path / "temp/scan-config/base"
        folder.mkdir(parents=True)
        (folder / "skipped").write_text(base)
    python = tmp_path / "temp/libraries-venv/bin/python"
    python.parent.mkdir(parents=True)
    python.write_text(
        f'#!/bin/sh\necho "$PWD $EVENT_NAME $*" >>"{tmp_path}/seen"\nexit {libraries}\n'
    )
    python.chmod(0o755)
    env = {"OWN": str(own), "RUNNER_TEMP": str(tmp_path / "temp"), "PATH": "/usr/bin:/bin"}
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "s")
    env["EVENT_NAME"] = "pull_request"
    argv = ["bash", "-eo", "pipefail", "-c", step_of("scan-iac", "Checkov")]
    done = subprocess.run(argv, env=env, cwd=project, capture_output=True, text=True)
    assert done.returncode == code, done.stdout + done.stderr
    if base is not None:
        assert (tmp_path / "seen").read_text() == (
            f"{tmp_path}/temp/scan-config/base push {own}/scripts/chart_libraries.py base\n"
            f"{project} pull_request {own}/scripts/library_skips.py {tmp_path}/temp/scan/iac "
            f"{tmp_path}/temp/scan-render {tmp_path}/temp/scan-config/signed-skips.json\n"
        )
        assert (tmp_path / "temp/scan-base").exists() is not bool(libraries)


def test_the_iac_scan_is_off_only_when_the_plan_says_so():
    spec = load(SECURITY)["on"]["workflow_call"]["inputs"]["run-iac-scan"]
    assert spec == {"type": "boolean", "default": True}
    given = CI["jobs"]["security"]["with"]["run-iac-scan"]
    assert given == "${{ fromJSON(needs.plan.outputs.plan).gates.iac-scan.mode != 'off' }}"


def test_only_the_uploads_may_write_and_only_codeql_reads_the_alerts():
    rights = {name: job["permissions"] for name, job in load(SECURITY)["jobs"].items()}
    read = {"contents": "read"}
    assert rights.pop("report") == {}
    assert rights.pop("codeql") == {**read, "security-events": "read"}
    for job in ("codeql-upload", "iac-upload", "kubernetes-upload", "advisory-upload"):
        assert rights.pop(job) == {**read, "security-events": "write"}
    assert all(found == read for found in rights.values())
    assert CI["jobs"]["security"]["permissions"] == {**read, "security-events": "write"}
    writers = [p.name for p in WORKFLOWS.glob("reusable-*.yml") if ": write" in p.read_text()]
    # The release workflows write on a push alone: test_image_workflow.py, test_chart_workflow.py.
    releases = ["reusable-build-sign-attest.yml", "reusable-chart-release.yml"]
    assert sorted(writers) == [*releases, "reusable-ci.yml", "reusable-labels.yml", SECURITY]


@pytest.mark.parametrize("name", [*CODEQL, "scorecard"])
def test_the_jobs_of_codeql_and_scorecard_run_nothing_of_the_project(name):
    job = scan_job(name)
    assert steps(job)[0]["with"]["persist-credentials"] is False
    assert not any(runs_project_code(step) for step in steps(job))
    text = json.dumps(job) + "".join(json.dumps(action(a)) for a in uses(job))
    for word in ("secrets.", "CODE_SECURITY", "vars.", "id-token", 'continue-on-error": true'):
        assert word not in text, word


def test_codeql_scans_each_language_whole_and_judges_its_own_result():
    job = scan_job("codeql")
    listed = "needs.codeql-languages.outputs.languages"
    assert job["needs"] == ["codeql-languages"]
    assert job["if"] == f"inputs.run-sast && {listed} != ''"
    matrix = {"language": "${{ fromJSON(" + listed + ") }}"}
    assert job["strategy"] == {"fail-fast": False, "matrix": matrix}
    # On a pull request CodeQL would else leave out what is not in the changed lines.
    assert job["env"] == {"CODEQL_ACTION_DIFF_INFORMED_QUERIES": "false"}
    # The project's own settings are gone before CodeQL starts, on every event.
    checkout, clear, init, analyze, check, _ = steps(job)
    assert clear == {"uses": "$/.github/actions/clear-codeql-settings"}
    (cleared,) = action("clear-codeql-settings")
    assert cleared["run"].strip() == 'python3 "$OWN/scripts/sast.py" clear' and "if" not in cleared
    # The verdict compares with the base commit.
    assert checkout["with"] == {"persist-credentials": False, "fetch-depth": 0}
    assert init["with"] == {
        "languages": "${{ matrix.language }}",
        "build-mode": "none",
        "queries": "security-extended",
    }
    assert analyze["with"] == {
        "category": "/language:${{ matrix.language }}",
        "output": "${{ runner.temp }}/codeql-results",
        "upload": "never",
        "upload-database": False,
    }
    assert check["uses"] == "$/.github/actions/check-codeql" and "if" not in check
    assert check["with"] == {
        "language": "${{ matrix.language }}",
        "fail-level": "${{ inputs.sast-fail-level }}",
    }
    pins = {s["uses"].split("@")[1] for s in (init, analyze, action("upload-findings")[3])}
    assert len(pins) == 1


def test_the_upload_runs_after_a_red_verdict_too_and_not_for_a_fork():
    job = scan_job("codeql-upload")
    assert job["needs"] == ["codeql-languages", "codeql"]
    listed = "needs.codeql-languages.outputs.languages"
    assert job["if"] == "${{ !cancelled() && inputs.run-sast && " + listed + " != '' }}"
    assert job["strategy"] == scan_job("codeql")["strategy"]
    (kept,) = [s for s in action("check-codeql") if "upload-artifact" in s.get("uses", "")]
    assert kept["if"] == "always()" and kept["with"]["name"] == "codeql-${{ inputs.language }}"


def test_the_languages_and_the_verdict_come_from_our_script():
    (plan,) = [s for s in action("plan-codeql") if "sast.py" in s["run"]]
    assert plan["env"].items() >= EVENT.items()
    (check,) = [s for s in action("check-codeql") if "sast.py" in s.get("run", "")]
    assert check["env"]["GITHUB_TOKEN"] == "${{ github.token }}"
    assert check["env"].items() >= EVENT.items()
    for name in ("plan-codeql", "check-codeql", "scan-scorecard"):
        assert not any("${{" in step.get("run", "") for step in action(name))


def test_scorecard_runs_only_when_planned_and_publishes_nothing():
    spec = load(SECURITY)["on"]["workflow_call"]["inputs"]["run-scorecard"]
    assert spec == {"type": "boolean", "default": True}
    given = CI["jobs"]["security"]["with"]["run-scorecard"]
    assert given == "${{ fromJSON(needs.plan.outputs.plan).gates.scorecard.mode != 'off' }}"
    assert scan_job("scorecard")["if"] == "inputs.run-scorecard"
    refuse, clear, scan, judge_, keep = action("scan-scorecard")
    assert "osv-scanner.toml" in refuse["run"] and "if" not in refuse
    assert scan["uses"].startswith("ossf/scorecard-action@")
    file = scan["with"]["results_file"]
    assert scan["with"] == {
        "results_file": file,
        "results_format": "json",
        "publish_results": False,
    }
    # A file of the project in its place would else be judged when the action wrote none.
    assert f"rm -f -- {file}" in clear["run"]
    assert f'scorecard.py" {file} "$LIMIT"' in judge_["run"] and "if" not in judge_
    assert keep["if"] == "always()" and keep["with"]["path"] == file


@pytest.mark.parametrize(
    ("name", "code"), [("osv-scanner.toml", 1), ("a b/osv-scanner.toml", 1), ("x.toml", 0)]
)
def test_scorecard_refuses_a_project_that_could_silence_its_osv_scan(tmp_path, name, code):
    repo = Repo(tmp_path)
    repo.commit({name: "x\n"})
    run = step_of("scan-scorecard", "Refuse the project's OSV-Scanner settings")
    argv = ["bash", "-eo", "pipefail", "-c", run]
    done = subprocess.run(argv, env=repo.env, cwd=repo.path, capture_output=True, text=True)
    assert done.returncode == code and (name in done.stdout) is (code == 1)
    # Where git cannot tell, nothing is taken for clean.
    done = subprocess.run(argv, env=repo.env, cwd=tmp_path / "home", capture_output=True)
    assert done.returncode != 0


def test_the_limits_come_from_the_plan_and_are_never_empty():
    given = CI["jobs"]["security"]["with"]
    settings = "fromJSON(needs.plan.outputs.plan).settings"
    assert given["sast-fail-level"] == "${{ " + settings + ".sast.fail_level }}"
    assert given["scorecard-threshold"] == ("${{ " + settings + ".scorecard.threshold || 'none' }}")
    inputs = load(SECURITY)["on"]["workflow_call"]["inputs"]
    # Whoever calls the scans alone gets the limits of `production`.
    production = yaml.safe_load((ROOT / "policy/profiles/production.yaml").read_text())["settings"]
    assert inputs["sast-fail-level"]["default"] == production["sast"]["fail_level"]
    assert float(inputs["scorecard-threshold"]["default"]) == production["scorecard"]["threshold"]
    assert not {"sast-fail-level", "scorecard-threshold"} & set(CI["on"]["workflow_call"]["inputs"])


REPORT = "reusable-override-report.yml"


def test_the_override_report_reads_only_and_opens_nothing():
    ((_, job),) = load(REPORT)["jobs"].items()
    assert job["permissions"] == {"contents": "read"}
    assert load(REPORT)["on"] == {"workflow_call": None}
    # A manual run can start on any branch; the list is the default branch's.
    default = EVENT["DEFAULT_BRANCH"]
    assert steps(job)[0]["with"] == {"persist-credentials": False, "ref": default}
    text = json.dumps(job) + json.dumps(action("report-overrides"))
    assert "github.token" not in text and "secrets." not in text and "gh " not in text


@pytest.mark.parametrize(
    ("kind", "code", "words"),
    [
        ("none", 0, "no override file"),
        ("empty", 0, "None."),
        ("broken", 2, ""),
        ("link", 1, ""),
        ("folder", 1, ""),
    ],
)
def test_the_override_report_step(tmp_path, kind, code, words):
    (tmp_path / "overrides-venv/bin").mkdir(parents=True)
    python = tmp_path / "overrides-venv/bin/python"
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    python.chmod(0o755)
    project = tmp_path / "project"
    (project / ".github").mkdir(parents=True)
    (project / "project.yaml").write_text("name: x\n")
    path = project / ".github/gate-overrides.yaml"
    if kind == "link":
        path.symlink_to(project / "project.yaml")
    elif kind == "folder":
        path.mkdir()
    elif kind != "none":
        path.write_text({"empty": "[]\n", "broken": "[\n"}[kind])
    env = {"OWN": str(ROOT), "RUNNER_TEMP": str(tmp_path), "PATH": "/usr/bin:/bin"}
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "s")
    argv = ["bash", "-eo", "pipefail", "-c", step_of("report-overrides", "List the overrides")]
    done = subprocess.run(argv, env=env, cwd=project, capture_output=True, text=True)
    assert done.returncode == code, done.stdout + done.stderr
    if code == 0:
        assert words in (tmp_path / "s").read_text()
        assert (tmp_path / "overrides/overrides.md").read_text() == (tmp_path / "s").read_text()


def test_the_example_caller_of_the_override_report_is_weekly_and_grants_what_it_needs():
    text = (ROOT / "docs/override-report.md").read_text()
    blocks = re.findall(r"```yaml\n(.*?)```", text, re.S)
    (block,) = [b for b in blocks if f"{REPORT}@" in b]
    data = yaml.safe_load(block)
    events = data.pop(True)
    assert re.fullmatch(r"\d+ \d+ \* \* [0-6]", events["schedule"][0]["cron"])
    ((_, job),) = data["jobs"].items()
    assert job["permissions"] == grants(REPORT) and data["permissions"] == {}


def test_the_chart_tests_find_the_helm_plugin_whatever_the_project_s_makefile_sets(tmp_path):
    (tmp_path / "Makefile").write_text(
        "export HELM_PLUGINS := $(CURDIR)/.tools/helm-plugins\n"
        "ci-chart-tests:\n\t@echo plugins=$$HELM_PLUGINS\n"
    )
    step = next(s for s in action("check-chart") if "ci-chart-tests" in s.get("run", ""))
    env = {"PATH": "/usr/bin:/bin", "OWN": "/own"}
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == "plugins=/own/.tools/helm-plugins"


def chart_tests(tmp_path, recipe: str, charts_folder: str, prefix: str = "own dir"):
    """The chart gate's step for the project's tests, with stand-ins for both Helm versions."""
    own, temp, project = tmp_path / prefix, tmp_path / "runner temp", tmp_path / "project"
    for folder in (own / ".tools/bin", own / "scripts", temp / "pyyaml/bin", project):
        folder.mkdir(parents=True)
    shutil.copy(ROOT / "scripts/render_compare.py", own / "scripts")
    for name, version in (("helm3", "v3.22.2"), ("helm", "v4.3.3")):
        (own / ".tools/bin" / name).write_text(f"#!/bin/sh\necho {version}\n")
        (own / ".tools/bin" / name).chmod(0o755)
    python = temp / "pyyaml/bin/python"
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    python.chmod(0o755)
    (project / "Makefile").write_text(f"ci-chart-tests:\n{recipe}")
    (project / "a.yaml").write_text("kind: ConfigMap\nmetadata: {name: a}\n")
    (step,) = [s for s in action("check-chart") if "ci-chart-tests" in s.get("run", "")]
    env = {"PATH": "/usr/bin:/bin", "OWN": str(own), "RUNNER_TEMP": str(temp)}
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=project,
        env=env | {"CHARTS_FOLDER": charts_folder},
        capture_output=True,
        text=True,
    )


SHOW = (
    '\t@"$(HELM)" version --short\n'
    "\t@$(RENDER_COMPARE) a.yaml a.yaml\n"
    "\t@sh -c 'eval \"$$RENDER_COMPARE a.yaml a.yaml\"'\n"
)


def test_the_chart_tests_of_one_chart_get_what_they_got_before(tmp_path):
    recipe = "\t@echo run helm=[$(HELM)] compare=[$(RENDER_COMPARE)] plugins=[$(HELM_PLUGINS)]\n"
    done = chart_tests(tmp_path, recipe, "", prefix="own")
    assert done.returncode == 0, done.stderr
    assert done.stdout == f"run helm=[] compare=[] plugins=[{tmp_path}/own/.tools/helm-plugins]\n"


def test_a_chart_of_several_is_tested_with_both_helm_versions_in_paths_with_spaces(tmp_path):
    done = chart_tests(tmp_path, SHOW, ".")
    assert done.returncode == 0, done.stdout + done.stderr
    lines = done.stdout.splitlines()
    for version in ("v3.22.2", "v4.3.3"):
        assert f"== make ci-chart-tests with Helm {version}" in lines
        assert version in lines
    assert lines.count("render-compare: the two renders are the same") == 4


@pytest.mark.parametrize("broken", ["v3.22.2", "v4.3.3"])
def test_a_failure_with_either_helm_version_fails_the_job_after_both_ran(tmp_path, broken):
    version = '"$$("$(HELM)" version --short)"'
    recipe = f'\t@"$(HELM)" version --short\n\t@[ {version} != {broken} ]\n'
    done = chart_tests(tmp_path, recipe, ".")
    assert done.returncode != 0
    assert {"v3.22.2", "v4.3.3"} <= set(done.stdout.splitlines())
    assert f"::error::ci-chart-tests failed with Helm {broken}" in done.stdout


def test_only_a_chart_of_several_installs_helm_3():
    (step,) = [s for s in action("check-chart") if "only helm3" in s.get("run", "")]
    assert step["if"] == "inputs.charts-folder != ''"
    text = "\n".join(commands("check-chart"))
    assert text.index("only helm3") < text.index("make ci-chart-tests")


def every_job():
    """(workflow, job name, job) of every job of the shared workflows."""
    for path in sorted(WORKFLOWS.glob("reusable-*.yml")):
        for name, job in load(path.name)["jobs"].items():
            yield path.name, name, job


def every_step():
    """(where, step) of every step of the shared workflows and of the actions."""
    for workflow, name, job in every_job():
        for step in steps(job):
            yield f"{workflow}:{name}", step
    for path in sorted(ACTIONS.glob("*/action.yml")):
        for step in action(path.parent.name):
            yield path.parent.name, step


def least_minutes(job: dict) -> int:
    """The job's limit; of an expression `condition && A || B` the smaller number."""
    limit = job.get("timeout-minutes", 360)
    return (
        limit if isinstance(limit, int) else min(map(int, re.findall(r"(?:&&|\|\|) (\d+)", limit)))
    )


def test_no_step_or_target_limit_exceeds_its_job_s():
    default = yaml.safe_load((ACTIONS / "run-suites/action.yml").read_text())
    default = default["inputs"]["limit"]["default"]
    found = 0
    for workflow, name, job in every_job():
        for step in steps(job):
            if "timeout-minutes" in step:
                found += 1
                assert 0 < step["timeout-minutes"] < least_minutes(job), (workflow, name, step)
            if step.get("uses") == "$/.github/actions/run-suites":
                limit = step["with"].get("limit", default)
                assert 0 < int(limit.removesuffix("m")) < least_minutes(job), (workflow, name, step)
    assert found


LONG_STEPS = r"pnpm (run )?(test:a11y|test:e2e|test$|build$)|collect-lighthouse-runs|docker build"


def test_every_long_browser_step_has_its_own_limit():
    """In the jobs that install a browser, whose limit grew to fit that."""
    found = 0
    for workflow, name, job in every_job():
        if not any("download-chromium" in s.get("uses", "") for s in steps(job)):
            continue
        for step in steps(job):
            run = step.get("run", step.get("uses", "")).strip()
            # A plain `pnpm run build` outside the docs site is short and has the job's limit.
            if re.search(LONG_STEPS, run, re.MULTILINE) and (
                run != "pnpm run build" or workflow == "reusable-docs-site.yml"
            ):
                found += 1
                assert "timeout-minutes" in step, (workflow, name, step)
    assert found >= 8


def test_each_playwright_install_is_two_bounded_retried_steps():
    found = 0
    for workflow, name, job in every_job():
        used = [s.get("uses", "").rsplit("/", 1)[-1] for s in steps(job)]
        if "download-chromium" not in used and "install-playwright-deps" not in used:
            continue
        found += 1
        at = used.index("install-playwright-deps")
        deps, browser = steps(job)[at : at + 2]
        assert used[at + 1] == "download-chromium", (workflow, name)
        assert (deps["timeout-minutes"], browser["timeout-minutes"]) == (22, 5), (workflow, name)
        # Both at their full limit leave room for the rest of the job.
        assert least_minutes(job) >= 22 + 5 + 10, (workflow, name)
    assert found >= 5
    assert not any("--with-deps" in step.get("run", "") for _, step in every_step())
    (download,) = action("download-chromium")
    found = re.search(r'retry\.sh" (\d+) (\d+) (\d+) pnpm exec playwright', download["run"])
    attempts, delay, limit = map(int, found.groups())
    assert attempts >= 2 and attempts * (limit + 10) + (attempts - 1) * delay <= 5 * 60


@pytest.mark.parametrize("call", list(RUNNERS))
def test_a_browser_is_installed_only_for_a_job_with_browser_suites(call):
    job = load(RUNNERS[call])["jobs"][RUN_JOB[call]]
    found = [s for s in steps(job) if re.search("playwright|chromium", s.get("uses", ""))]
    assert [s["if"] for s in found] == ["matrix.browser", "matrix.browser"]


def test_lighthouse_drives_the_playwright_chromium():
    found = 0
    for workflow, name, job in every_job():
        for n, step in enumerate(steps(job)):
            assert "lhci collect" not in step.get("run", ""), (workflow, name)
            if step.get("uses") == "$/.github/actions/collect-lighthouse-runs":
                found += 1
                before = [s.get("uses", "") for s in steps(job)[:n]]
                assert "$/.github/actions/download-chromium" in before, (workflow, name)
    assert found == 2
    (collect,) = action("collect-lighthouse-runs")
    assert "chromium.executablePath()" in collect["run"]
    assert "export CHROME_PATH" in collect["run"]


FRONT = "${{ needs.settings.outputs.directory }}/"
ASTRO = "${{ needs.settings.outputs.astro-directory }}/"
MAIN = "${{ needs.settings.outputs.frontend-directory }}/"
BROWSER = ["test-results", "playwright-report"]
# name of the artifact -> its paths.
REPORTS = {
    "backend-unit-py${{ inputs.python-version }}-reports": [
        "test-results/junit-unit.xml",
        "coverage.xml",
    ],
    "backend-integration-reports": [
        f".ci-artifacts/junit/{n}.xml"
        for n in ("integration-sqlite", "integration-postgres", "contract")
    ],
    "backend-e2e-reports": ["test-results/junit-e2e.xml"],
    "frontend-unit-reports": [FRONT + "test-results/junit.xml"],
    "frontend-integration-reports": [
        FRONT + "test-results/junit-coverage.xml",
        FRONT + "coverage/",
    ],
    "frontend-a11y-reports": [FRONT + one for one in BROWSER],
    "frontend-astro-e2e-reports": [FRONT + one for one in BROWSER],
    "docs-site-a11y-reports": [FRONT + one for one in BROWSER],
    "live-suite-reports-${{ strategy.job-index }}": [
        folder + one for folder in (MAIN, ASTRO) for one in BROWSER
    ],
}


def test_test_reports_are_uploaded_only_on_failure_each_under_its_own_name():
    found = {}
    for where, step in every_step():
        name = step.get("with", {}).get("name", "")
        # The Lighthouse runs are the gate's evidence, kept also when green.
        if "upload-artifact@" not in step.get("uses", "") or "reports" not in name:
            continue
        if name.startswith("lighthouse"):
            continue
        advisory = " || steps.tests.outputs.failed == 'true'" if where == "run-unit-tests" else ""
        assert step["if"] == "failure()" + advisory, (where, name)
        assert name not in found, name
        found[name] = step["with"]["path"].split()
    # An expression holds spaces: compare the joined text.
    assert {n: " ".join(p) for n, p in found.items()} == {
        n: " ".join(p) for n, p in REPORTS.items()
    }


BACKEND_COMMANDS = {
    "lint": [
        "make ruff-format-check",
        "make ruff-lint",
        "make mypy-check",
    ],
    "integration": ["make ci-test-integration"],
    "e2e": ["make e2e-test"],
}


@pytest.mark.parametrize("job", list(BACKEND_COMMANDS))
def test_each_backend_job_runs_today_s_make_targets(job):
    found = [run for run in runs_of("backend", job) if run.startswith("make ")]
    assert found == BACKEND_COMMANDS[job]


def test_every_tool_cache_key_holds_the_pins_and_the_mise_files():
    keys = [
        step["with"]["key"]
        for _, step in every_step()
        if "actions/cache/" in step.get("uses", "")
        and step["with"].get("path") == ".tools"
        and "cache-primary-key" not in step["with"]["key"]
    ]
    assert len(keys) >= 4
    for key in keys:
        for name in ("tools/pins.tsv", "mise.toml", "mise.lock"):
            assert f"'{name}'" in key.partition("hashFiles(")[2], key


@pytest.mark.parametrize(
    ("name", "install", "check"),
    [
        ("check-api-compatibility", 'tools.sh" only oasdiff jq', "scripts/ci/oasdiff.sh"),
        ("scan-advisory", 'tools.sh" pip-audit', 'scripts/pip_audit.py"'),
        ("scan-iac", 'tools.sh" only helm yq jq uv', 'run.sh" scan-iac.sh'),
    ],
)
def test_a_check_s_pinned_tool_is_installed_before_it_runs(name, install, check):
    found = commands(name)
    (first,) = [n for n, run in enumerate(found) if install in run]
    used = min(n for n, run in enumerate(found) if check in run)
    assert first < used


def test_the_image_build_of_a_pull_request_gets_the_release_s_build_arguments():
    env = step_env("check-image", "Build the image locally")
    assert env["SOURCE_URL"] == "${{ github.server_url }}/${{ github.repository }}"
    assert env["VCS_REF"] == "${{ github.sha }}"
    assert env["ENTRY"] == "${{ inputs.entry }}"
    images = load("reusable-container-hardening.yml")["jobs"]
    entries = [
        step["with"]["entry"]
        for job in images.values()
        for step in steps(job)
        if step.get("uses") == "$/.github/actions/check-image"
    ]
    assert entries == ["${{ toJSON(matrix) }}"]


def test_the_title_job_has_no_token_right_no_secret_no_checkout_and_no_other_action():
    job = load("reusable-pr-title.yml")["jobs"]["title"]
    assert job["permissions"] == {}
    assert [s["uses"] for s in steps(job) if "uses" in s] == ["$/.github/actions/check-pr-title"]
    (step,) = action("check-pr-title")
    assert "uses" not in step
    assert "secrets." not in (WORKFLOWS / "reusable-pr-title.yml").read_text()
    assert "token" not in str(step).lower()


def test_no_two_uploads_to_code_scanning_share_a_category():
    found = []
    for workflow, name, job in every_job():
        for step in steps(job):
            if step.get("uses") != "$/.github/actions/upload-findings":
                continue
            category = step["with"]["category"]
            matrix = job.get("strategy", {}).get("matrix", {})
            if "matrix.scanner" in category:
                found += [
                    category.replace("${{ matrix.scanner }}", one) for one in matrix["scanner"]
                ]
            else:
                found.append(category)
        assert not any("codeql-action/upload-sarif" in s.get("uses", "") for s in steps(job)), (
            workflow,
            name,
        )
    assert len(found) >= 5 and len(found) == len(set(found)), found


def test_a_refused_upload_is_red_and_one_line_names_the_artifact(tmp_path):
    *_, send, report = action("upload-findings")
    assert send["id"] == "send" and send["with"]["wait-for-processing"] is True
    assert not any("continue-on-error" in step for step in action("upload-findings"))
    assert report["if"] == "failure() && steps.send.outcome == 'failure'"
    assert report["env"] == {"ARTIFACT": "${{ inputs.artifact }}"}
    argv = ["bash", "-eo", "pipefail", "-c", report["run"]]
    env = {"ARTIFACT": "sarif-x", "PATH": "/usr/bin:/bin"}
    done = subprocess.run(argv, env=env, capture_output=True, text=True, check=True)
    (line,) = done.stdout.splitlines()
    assert line.startswith("::error::") and "sarif-x" in line


def test_zizmor_runs_with_its_online_audits():
    for name in ("check-workflow-hardening", "check-workflows"):
        assert step_of(name, "zizmor").count('workflow-lint.sh" zizmor') == 1
    run = (ROOT / "scripts/ci/workflow-lint.sh").read_text()
    assert "--offline" not in run and "--no-online-audits" not in run


def test_the_pyyaml_environment_installs_only_hashed_files():
    text = (ROOT / "scripts" / "yaml-venv.sh").read_text()
    assert re.search(r"pip install .*--require-hashes --no-deps -r ", text)


def test_each_advisory_scanner_runs_its_own_script():
    (run,) = [r for r in commands("scan-advisory") if "run.sh" in r]
    assert "osv-scanner) script=scan-osv.sh " in run
    assert "guarddog) script=scan-malware-heuristic.sh " in run


def test_the_image_build_of_a_pull_request_has_no_push_no_login_and_no_cache():
    paths = [
        ACTIONS / "check-image/action.yml",
        WORKFLOWS / "reusable-container-hardening.yml",
        ROOT / "scripts/ci/build-image.sh",
    ]
    words = ("cache-from", "cache-to", "actions/cache", "docker push", "push: true", "--push")
    words += ("push=true", "type=registry", "docker/login", "secrets.")
    for path in paths:
        text = "\n".join(
            line for line in path.read_text().splitlines() if not line.lstrip().startswith("#")
        )
        for word in words:
            assert word not in text, (path.name, word)


def test_the_cluster_job_has_no_token_no_push_no_cache_and_a_limit():
    job = load("reusable-kind.yml")["jobs"]["kind"]
    assert job["timeout-minutes"] == "${{ matrix.dast && inputs.run-dast && 95 || 60 }}"
    texts = [json.dumps(job)]
    for step in steps(job):
        if not step.get("uses", "").startswith("$/"):
            continue
        name = step["uses"].rsplit("/", 1)[1]
        if name.startswith("setup-"):
            assert step["with"]["cache"] == "false", name
        else:
            texts.append(json.dumps(action(name)))
    for word in (
        "GITHUB_TOKEN",
        "github.token",
        "secrets.",
        "--push",
        "cache-from",
        "actions/cache",
    ):
        assert not any(word in text for text in texts), word


@pytest.mark.parametrize("name", ["setup-python", "setup-node"])
def test_a_setup_action_uses_no_cache_when_told_and_saves_only_from_main(name):
    assert (
        yaml.safe_load((ACTIONS / name / "action.yml").read_text())["inputs"]["cache"]["default"]
        == "true"
    )
    found = [s for s in action(name) if "actions/cache/" in s.get("uses", "")]
    assert len(found) == 2
    restore, save = found
    assert restore["if"] == "inputs.cache == 'true'"
    assert save["if"].startswith(
        "inputs.cache == 'true' && github.event_name == 'push' && github.ref == 'refs/heads/main'"
    )


@pytest.mark.parametrize("job", ["unit", "unit-advisory"])
def test_the_unit_matrix_is_the_versions_input_and_installs_the_tools_input(job):
    settings = BACKEND["jobs"]["settings"]["steps"][0]["with"]
    for name in ("python-versions", "advisory-python-versions", "unit-tools"):
        assert settings[name] == "${{ inputs." + name + " }}"
    spec = BACKEND["jobs"][job]
    output = "python-versions" if job == "unit" else "advisory-python-versions"
    assert spec["strategy"] == {
        "fail-fast": False,
        "matrix": {"python-version": "${{ fromJSON(needs.settings.outputs." + output + ") }}"},
    }
    (run,) = [s for s in steps(spec) if s.get("uses") == "$/.github/actions/run-unit-tests"]
    assert run["with"]["tools"] == "${{ needs.settings.outputs.unit-tools }}"


def test_the_unit_tools_are_installed_before_the_tests():
    found = commands("run-unit-tests")
    (install,) = [n for n, r in enumerate(found) if 'scripts/tools.sh install "${tools[@]}"' in r]
    (tests,) = [n for n, r in enumerate(found) if "make unit-test" in r]
    assert install < tests


def test_the_browser_list_job_installs_no_browser():
    job = load("reusable-frontend.yml")["jobs"]["playwright-list"]
    assert "playwright install" not in json.dumps(job)
    assert not re.search(
        "chromium|playwright-deps", json.dumps([s.get("uses") for s in steps(job)])
    )


def test_the_docs_site_tests_then_builds_then_scans():
    found = [s["run"] for s in steps(load("reusable-docs-site.yml")["jobs"]["build"]) if "run" in s]
    wanted = [r for r in found if r.startswith("pnpm")]
    assert wanted == ["pnpm test", "pnpm run build", "pnpm run test:a11y"]


def test_the_drift_check_dumps_once_on_its_own_condition_with_both_toolchains():
    job = load("reusable-frontend.yml")["jobs"]["openapi-drift"]
    assert "frontend-changed" not in job["if"]
    assert {"setup-python", "setup-node"} <= set(uses(job))
    assert [s["run"] for s in steps(job) if "make " in s.get("run", "")] == [
        "make openapi-drift-check"
    ]
    every = "".join(p.read_text() for p in WORKFLOWS.glob("reusable-*.yml"))
    assert every.count("make openapi-drift-check") == 1 and "backend.openapi dump" not in every


def test_the_accessibility_scan_has_a_limit():
    assert load("reusable-frontend.yml")["jobs"]["a11y"]["timeout-minutes"] <= 40


def test_lighthouse_exports_the_browser_and_uploads_the_hidden_folder():
    for workflow in ("reusable-frontend.yml", "reusable-frontend-astro.yml"):
        job = load(workflow)["jobs"]["lighthouse"]
        (upload,) = [s for s in steps(job) if "upload-artifact@" in s.get("uses", "")]
        assert upload["with"]["path"].strip().endswith("/.lighthouseci")
        assert upload["with"]["include-hidden-files"] is True


def test_each_cluster_job_is_named_by_its_row():
    assert load("reusable-kind.yml")["jobs"]["kind"]["name"] == "Kind (${{ matrix.name }})"


LABELLED = "contains(github.event.pull_request.labels.*.name, 'breaking-change')"


def test_the_title_and_the_label_come_from_the_event():
    assert step_env("check-pr-title", "Check the title") == {
        "OWN": OWN,
        "PR_TITLE": "${{ github.event.pull_request.title }}",
        "PR_BREAKING": "${{ " + LABELLED + " }}",
    }


def env_docs(folder: Path, files: dict[str, str], base: str = "") -> tuple[int, str]:
    """The lint job's step for the environment reference, in a repository with these files."""
    for name, text in files.items():
        (folder / name).parent.mkdir(exist_ok=True)
        (folder / name).write_text(text)
    subprocess.run(["git", "init", "-q"], cwd=folder, check=True)
    subprocess.run(["git", "add", "-A"], cwd=folder, check=True)
    (step,) = [
        s
        for s in steps(load(CALLED["backend"])["jobs"]["lint"])
        if s.get("name") == "Environment-variable doc is current"
    ]
    env = {"PATH": "/usr/bin:/bin", "BASE_SHA": base}
    argv = ["bash", "-euo", "pipefail", "-c", step["run"]]
    done = subprocess.run(argv, cwd=folder, env=env, capture_output=True, text=True)
    return done.returncode, done.stdout


DOC = "wiki/environment-variables.md"
TARGET = "env-docs-check:\n\t@echo checked\n"


@pytest.mark.parametrize(
    ("files", "passes", "said"),
    [
        ({"Makefile": "x:\n"}, True, "nothing to check"),
        ({"Makefile": "x:\n", DOC: "x\n"}, False, ""),
        ({"Makefile": TARGET}, True, "checked"),
        ({"Makefile": TARGET, DOC: "x\n"}, True, "checked"),
        ({"Makefile": "include m.mk\n", "make/m.mk": "a env-docs-check: b\n"}, False, ""),
        ({"Makefile": ".PHONY: env-docs-check\n"}, True, "nothing to check"),
    ],
)
def test_the_environment_reference_is_checked_where_it_is(tmp_path, files, passes, said):
    code, out = env_docs(tmp_path, files)
    assert (code == 0) is passes and said in out


def test_the_reference_and_its_target_may_leave_together(tmp_path):
    from test_plan_run import commit, git

    git(tmp_path, "init", "-q")
    base = commit(tmp_path, {DOC: "x\n", "Makefile": TARGET})
    (tmp_path / DOC).unlink()
    code, out = env_docs(tmp_path, {"Makefile": "x:\n"}, base)
    assert code == 0 and "::warning title=Checks removed::" in out


def test_a_target_that_leaves_while_the_reference_stays_names_the_ways_out(tmp_path):
    from test_plan_run import commit, git

    git(tmp_path, "init", "-q")
    base = commit(tmp_path, {DOC: "x\n", "Makefile": TARGET})
    code, out = env_docs(tmp_path, {"Makefile": "x:\n"}, base)
    assert code != 0
    assert "the base has the env-docs-check target" in out
    assert "keep the target, or remove the file too" in out


def test_a_target_alone_on_the_base_may_leave(tmp_path):
    from test_plan_run import commit, git

    git(tmp_path, "init", "-q")
    base = commit(tmp_path, {"Makefile": TARGET})
    code, out = env_docs(tmp_path, {"Makefile": "x:\n"}, base)
    assert code == 0 and "are gone" in out


# A workflow with more than one gate is called when any of them is on: each leaves its own jobs out.
SEVERAL = sorted(
    path.name
    for path in WORKFLOWS.glob("reusable-*.yml")
    if len(
        [
            n
            for n in (load(path.name)["on"].get("workflow_call") or {}).get("inputs", {})
            if "required-" in n
        ]
    )
    > 1
)
RULES = yaml.safe_load((ROOT / "policy/gates.yaml").read_text())["gates"]
FLOOR = {gate["id"] for gate in RULES if gate.get("floor")}


def test_the_workflows_with_several_gates_are_all_called():
    assert SEVERAL == sorted(CALLED[c] for c in CALLED if len(job_map()[c]) > 1) and SEVERAL


@pytest.mark.parametrize("workflow", SEVERAL)
def test_a_job_of_a_gate_that_may_be_off_takes_the_plan_s_switch(workflow):
    spec = load(workflow)
    inputs = spec["on"]["workflow_call"]["inputs"]
    ((call, _),) = [(c, w) for c, w in CALLED.items() if w == workflow]
    seen = set()
    for name, job in spec["jobs"].items():
        found = re.fullmatch(
            r"\$\{\{ !inputs\.required-([\w-]+) \}\}", str(job.get("continue-on-error"))
        )
        if not found or found[1] in FLOOR:
            continue
        gate = found[1]
        seen.add(gate)
        assert re.search(rf"inputs\.run-{gate}(?![\w-])", job.get("if", "")), (name, gate)
        assert inputs[f"run-{gate}"]["type"] == "boolean", gate
        assert inputs[f"run-{gate}"]["default"] is True, gate
        mode = f"fromJSON(needs.plan.outputs.plan).gates.{gate}.mode"
        assert CI["jobs"][call]["with"][f"run-{gate}"] == "${{ " + mode + " != 'off' }}", gate
    assert seen == set(job_map()[call]) - FLOOR


def jobs_that_run(workflow: str, on: set) -> set:
    """The jobs GitHub starts in a run without failures, with the gates of `on` switched on."""
    jobs = load(workflow)["jobs"]
    ran: dict[str, bool] = {}

    def ancestors(name: str) -> set:
        needs = jobs[name].get("needs", [])
        return set(needs).union(*(ancestors(n) for n in needs))

    def value(found: re.Match) -> str:
        source, key = found[1], found[2]
        if source == "inputs":
            return repr(key.removeprefix("run-") in on if key.startswith("run-") else True)
        if source == "github":
            return repr("pull_request")
        job = source.split(".")[1]
        if not ran[job]:
            return repr("")
        return repr('["3.14"]' if key == "advisory-python-versions" else "true")

    def start(name: str) -> bool:
        if name not in ran:
            for need in jobs[name].get("needs", []):
                start(need)
            text = jobs[name].get("if", "true").removeprefix("${{").removesuffix("}}").strip()
            # Without a status function GitHub adds success(): a skipped ancestor skips the job.
            by_status = "!cancelled()" in text
            text = text.replace("!cancelled()", "True").replace("!failure()", "True")
            text = re.sub(r"(inputs|github|needs\.[\w-]+\.outputs)\.([\w-]+)", value, text)
            text = text.replace("&&", " and ").replace("||", " or ")
            found = eval(text, {"__builtins__": {}, "true": True})
            ran[name] = bool(found) and (by_status or all(ran[n] for n in ancestors(name)))
        return ran[name]

    return {name for name in jobs if name != "report" and start(name)}


# Jobs that also run for another gate, which needs what they make: the cluster for ZAP.
ALSO_FOR = {
    "reusable-kind.yml": {"suites": {"dast"}, "kind": {"dast"}},
}


@pytest.mark.parametrize("workflow", SEVERAL)
def test_a_gate_that_is_off_runs_nothing_and_takes_no_other_gate_with_it(workflow):
    listed = listed_gates(workflow)
    jobs = load(workflow)["jobs"]
    optional = sorted(set(listed) - FLOOR)
    for size in range(len(optional) + 1):
        for off in itertools.combinations(optional, size):
            on = set(listed) - set(off)
            if not on:
                continue  # the call itself is skipped
            wanted = {job for gate in on for job in listed[gate]}
            wanted |= {"settings"} & set(jobs)  # every other job needs it
            wanted |= {job for job, gates in ALSO_FOR.get(workflow, {}).items() if gates & on}
            if "unit-tests" in on and "unit-advisory" in jobs:
                wanted.add("unit-advisory")
            assert jobs_that_run(workflow, on) == wanted, off


@pytest.mark.parametrize("workflow", SEVERAL)
@pytest.mark.parametrize("mode", ["required", "advisory", "off"])
def test_a_skipped_job_passes_ci_ok_only_when_its_gate_is_off(workflow, mode):
    listed = listed_gates(workflow)
    for gate, names in listed.items():
        for skipped in names:
            results = {j: {"result": "success"} for found in listed.values() for j in found}
            results[skipped] = {"result": "skipped"}
            report = {
                g: min(
                    (gate_report.result_of(results[j]) for j in found),
                    key=gate_report.WORST_FIRST.index,
                )
                for g, found in listed.items()
            }
            modes = {g: mode if report[g] == "skipped" else "required" for g in listed}
            skippable = {g for g in listed if modes[g] == "off"}
            problems, _ = final_check.check_report(modes, "call", list(listed), report, skippable)
            wanted = [
                f"call: gate {g} ({mode}): its job was skipped"
                for g in listed
                if report[g] == "skipped" and mode != "off"
            ]
            assert report[gate] == "skipped" and problems == wanted


def judged(profile: str, context: str, failed: str) -> list[str]:
    """The problems of the final check when this one job of the security call failed."""
    rows = yaml.safe_load((ROOT / "policy" / "profiles" / f"{profile}.yaml").read_text())["gates"]
    modes = {gate: cell[context]["mode"] for gate, cell in rows.items()}
    listed = listed_gates(SECURITY)
    needs = {job: {"result": "success", "outputs": {}} for jobs in listed.values() for job in jobs}
    (gate,) = [g for g, jobs in listed.items() if failed in jobs]
    # A job of an advisory gate has `continue-on-error`: GitHub calls it a success.
    needs[failed] = (
        {"result": "failure", "outputs": {}}
        if modes[gate] == "required"
        else {"result": "success", "outputs": {"failed": "true"}}
    )
    report = {
        g: min((gate_report.result_of(needs[j]) for j in jobs), key=gate_report.WORST_FIRST.index)
        for g, jobs in listed.items()
    }
    skippable = {g for g, mode in modes.items() if mode == "off"}
    return final_check.check_report(modes, "security", list(listed), report, skippable)[0]


@pytest.mark.parametrize("context", ["pull_request", "main"])
@pytest.mark.parametrize("job", ["kubescape", "kubernetes-upload"])
def test_only_production_turns_red_for_a_failed_kubernetes_scan(context, job):
    (problem,) = judged("production", context, job)
    assert "kubernetes-scan" in problem
    assert judged("standard", context, job) == []
    assert judged("lite", context, job) == []


@pytest.mark.parametrize("context", ["pull_request", "main"])
def test_a_failed_guarddog_alone_does_not_turn_production_red(context):
    assert judged("production", context, "guarddog") == []


@pytest.mark.parametrize("code", [0, 1, 3])
def test_findings_of_kubescape_fail_its_verdict(tmp_path, code):
    report = tmp_path / "report.json"
    report.write_text('{"status": "RED"}')
    argv = [sys.executable, str(ROOT / "scripts/scan_guard.py"), "verdict", "kubescape"]
    env = {"PATH": "/usr/bin:/bin", "GITHUB_STEP_SUMMARY": str(tmp_path / "s")}
    assert subprocess.run([*argv, str(report), str(code)], env=env).returncode != 0
