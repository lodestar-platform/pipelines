"""reusable-baseline.yml: the basic checks for a repository that is not a service."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from scan_repo import Repo, token

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "infra" / "security"))
import ci_hardening_lint as lint  # noqa: E402

WORKFLOW = ROOT / ".github/workflows/reusable-baseline.yml"
ACTIONS = ROOT / ".github/actions"
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
CLEAN = f"""name: CI
on:
  push:
    branches: [main]
permissions: {{}}
jobs:
  build:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: {CHECKOUT}
        with:
          persist-credentials: false
      - run: echo ok
"""
FLOW = ".github/workflows/ci.yml"
NOT_RUN = (
    "github.event_name == 'pull_request' && "
    "format('{0}', github.event.repository.private) == 'false'"
)


def jobs() -> dict:
    return yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)["jobs"]


def action(name: str) -> list:
    return yaml.safe_load((ACTIONS / name / "action.yml").read_text())["runs"]["steps"]


# The workflow.


def test_it_takes_no_input_and_no_secret_and_reads_only():
    data = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
    assert data["on"] == {"workflow_call": ""}
    assert data["permissions"] == {}
    assert sorted(data["jobs"]) == ["dependency-review", "secret-scan", "workflow-lint"]
    text = WORKFLOW.read_text()
    assert "continue-on-error" not in text and "secrets." not in text
    for job in data["jobs"].values():
        assert job["permissions"] == {"contents": "read"}
        assert "if" not in job and "needs" not in job
        checkout = job["steps"][0]
        assert checkout["with"] == {"persist-credentials": "false", "fetch-depth": "0"}


def test_each_job_runs_its_action():
    uses = {name: [s.get("uses") for s in job["steps"][1:]] for name, job in jobs().items()}
    assert "$/.github/actions/scan-secrets" in uses["secret-scan"]
    assert "$/.github/actions/check-workflows" in uses["workflow-lint"]
    assert "$/.github/actions/review-dependencies" in uses["dependency-review"]


def test_the_dependency_review_runs_on_public_pull_requests_and_says_why_it_does_not():
    steps = jobs()["dependency-review"]["steps"]
    (review,) = [s for s in steps if "review-dependencies" in s.get("uses", "")]
    assert review["if"] == NOT_RUN
    (note,) = [s for s in steps if "run" in s]
    assert note["if"] == f"!({NOT_RUN})"


@pytest.mark.parametrize(
    ("event", "private", "why"),
    [
        ("push", "false", "not a pull request"),
        ("push", "", "not a pull request"),
        ("pull_request", "true", "not public"),
    ],
)
def test_the_reason_is_one_line_of_the_summary(tmp_path, event, private, why):
    (note,) = [s for s in jobs()["dependency-review"]["steps"] if "run" in s]
    env = {"PATH": "/usr/bin:/bin", "EVENT_NAME": event, "PRIVATE": private}
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "s")
    subprocess.run(["bash", "-eo", "pipefail", "-c", note["run"]], env=env, check=True)
    (line,) = (tmp_path / "s").read_text().splitlines()
    assert "not run" in line and why in line


@pytest.mark.parametrize("private", ["", "null"])
def test_a_pull_request_that_does_not_say_whether_it_is_public_is_red(tmp_path, private):
    (note,) = [s for s in jobs()["dependency-review"]["steps"] if "run" in s]
    env = {"PATH": "/usr/bin:/bin", "EVENT_NAME": "pull_request", "PRIVATE": private}
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "s")
    done = subprocess.run(["bash", "-eo", "pipefail", "-c", note["run"]], env=env)
    assert done.returncode != 0
    assert "does not say whether the repository is public" in (tmp_path / "s").read_text()


def test_it_is_offered_by_tag():
    name = "lodestar-platform/pipelines/.github/workflows/reusable-baseline.yml"
    assert lint.shared_tag_call(f"{name}@v1.2.0")


def test_this_repository_calls_it_on_itself():
    data = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    assert data["baseline"]["uses"] == "./.github/workflows/reusable-baseline.yml"
    assert data["baseline"]["permissions"] == {"contents": "read"}
    assert "baseline" in data["ci-ok"]["needs"]


# The workflow lint, run as the action runs it, with the pinned tools and zizmor offline.


def lint_project(repo: Repo, event: dict, own: Path = ROOT) -> subprocess.CompletedProcess:
    """Each step of check-workflows after the installation, until one fails."""
    temp = repo.path.parent / "runner"
    python = temp / "pyyaml/bin/python"
    python.parent.mkdir(parents=True, exist_ok=True)
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    python.chmod(0o755)
    summary = repo.path.parent / "summary"
    summary.write_text("")
    outputs: dict[str, str] = {}
    said = ""
    values = {
        "${{ github.action_path }}": str(own / ".github/actions/check-workflows"),
        "${{ github.event_name }}": event["EVENT_NAME"],
        "${{ github.event.pull_request.base.sha }}": event.get("BASE_SHA", ""),
        "${{ github.event.pull_request.base.ref }}": event.get("BASE_REF", ""),
        "${{ github.event.repository.default_branch }}": "main",
        "${{ github.token }}": "x",
    }
    code = 0
    for step in action("check-workflows"):
        if "tools.sh" in step["run"]:
            continue
        env = {**repo.env, "RUNNER_TEMP": str(temp), "ZIZMOR_OFFLINE": "true"}
        env |= {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(temp / "out")}
        for name, value in step.get("env", {}).items():
            for old, new in values.items():
                value = value.replace(old, new)
            for key, found in outputs.items():
                value = value.replace(f"${{{{ steps.files.outputs.{key} }}}}", found)
            assert "${{" not in value, value
            env[name] = value
        (temp / "out").write_text("")
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
            cwd=repo.path,
            env=env,
            capture_output=True,
            text=True,
        )
        said += done.stdout + done.stderr
        outputs |= dict(li.split("=", 1) for li in (temp / "out").read_text().splitlines())
        code = done.returncode
        if code:
            break
    result = subprocess.CompletedProcess([], code, said, "")
    result.summary = summary.read_text()
    return result


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def test_a_clean_repository_passes(repo):
    repo.commit({FLOW: CLEAN})
    done = lint_project(repo, repo.main())
    assert done.returncode == 0, done.stdout


def test_a_repository_without_workflows_passes_and_says_so(repo):
    repo.commit({"README.md": "x\n"})
    done = lint_project(repo, repo.main())
    assert done.returncode == 0, done.stdout
    assert "no workflow" in done.summary


def test_an_action_without_a_workflow_is_checked(repo):
    repo.commit(
        {
            ".github/actions/a/action.yml": (
                "name: a\ndescription: a\nruns:\n  using: composite\n  steps:\n"
                "    - uses: actions/checkout@v7\n"
            )
        }
    )
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and "rule a" in done.stdout, done.stdout


def test_a_repository_without_the_templates_shape_passes(repo):
    """No top-level permissions rule, no time limit, no rule on expressions: only the pins."""
    text = CLEAN.replace("permissions: {}\n", "").replace(
        "- run: echo ok", "- run: echo ${{ github.job }}"
    )
    repo.commit({FLOW: text})
    done = lint_project(repo, repo.main())
    assert "check_workflows: 1 files, no problem" in done.stdout, done.stdout


@pytest.mark.parametrize(
    "uses",
    [
        "actions/checkout@v7",
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "lodestar-platform/pipelines/.github/actions/scan-secrets@v1.0.0",
    ],
)
def test_an_unpinned_action_is_red(repo, uses):
    repo.commit({FLOW: CLEAN.replace(CHECKOUT, uses)})
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and "rule a" in done.stdout, done.stdout


def test_a_shared_workflow_at_a_final_tag_passes(repo):
    name = "lodestar-platform/pipelines/.github/workflows/reusable-baseline.yml"
    call = f"""  baseline:
    permissions:
      contents: read
    uses: {name}@v1.2.0
"""
    repo.commit({FLOW: CLEAN + call})
    done = lint_project(repo, repo.main())
    assert done.returncode == 0, done.stdout


def test_a_broken_expression_is_red(repo):
    repo.commit({FLOW: CLEAN.replace("echo ok", "echo ${{ github.nonsense }}")})
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and "nonsense" in done.stdout, done.stdout


# A finding that only zizmor has.
TRIGGER = CLEAN.replace("on:\n", "on:\n  pull_request_target:\n")


def test_a_zizmor_finding_is_red(repo):
    repo.commit({FLOW: TRIGGER})
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and "dangerous-triggers" in done.stdout, done.stdout


@pytest.mark.parametrize(
    ("files", "said"),
    [
        (
            {FLOW: TRIGGER.replace("on:", "on: # zizmor: ignore[dangerous-triggers]")},
            "skips a check",
        ),
        (
            {
                FLOW: TRIGGER,
                ".github/zizmor.yml": "rules: {dangerous-triggers: {disable: true}}\n",
            },
            "dangerous-triggers",
        ),
        (
            {
                FLOW: CLEAN.replace("echo ok", "echo ${{ github.nonsense }}"),
                ".github/actionlint.yaml": "paths: {'**/*': {ignore: ['nonsense']}}\n",
            },
            "nonsense",
        ),
        (
            {
                FLOW: CLEAN.replace(
                    "echo ok", "|\n          # shellcheck disable=SC2086\n          echo $HOME"
                )
            },
            "skips a check",
        ),
        (
            {FLOW: CLEAN.replace("echo ok", "echo $HOME"), ".shellcheckrc": "disable=SC2086\n"},
            "SC2086",
        ),
    ],
    ids=[
        "zizmor-comment",
        "zizmor-config",
        "actionlint-config",
        "shellcheck-comment",
        "shellcheckrc",
    ],
)
def test_a_pull_request_cannot_hide_its_own_finding(repo, files, said):
    base = repo.commit({FLOW: CLEAN})
    repo.commit(files)
    done = lint_project(repo, repo.pull_request(base))
    assert done.returncode != 0 and said in done.stdout, done.stdout


def step(run: str) -> str:
    """CLEAN with this YAML as its only `run:`."""
    return CLEAN.replace("      - run: echo ok\n", f"      - run: {run}\n")


HIDDEN = {
    "folded": step(">\n          # shellcheck\n          disable=SC2086\n\n          echo $HOME"),
    "escaped": step('"# shellcheck dis\\x61ble=SC2086\\necho $HOME"'),
    "hash-before": step(
        '|\n          # shellcheck source="a#b" disable=SC2086\n          echo $HOME'
    ),
}
COMPOSITE = "name: a\ndescription: a\nruns:\n  using: composite\n  steps:\n"


@pytest.mark.parametrize("where", [FLOW, "action.yml"])
@pytest.mark.parametrize("how", sorted(HIDDEN))
def test_a_pull_request_cannot_write_a_shellcheck_directive_that_yaml_hides(repo, how, where):
    text = HIDDEN[how]
    if where != FLOW:
        text = COMPOSITE + "    - shell: bash\n      run:" + text.partition("      - run:")[2]
    base = repo.commit({FLOW: CLEAN})
    repo.commit({where: text})
    done = lint_project(repo, repo.pull_request(base))
    assert done.returncode != 0 and "skips a check" in done.stdout, done.stdout


def test_a_shellcheck_directive_of_the_base_stays(repo):
    base = repo.commit({FLOW: HIDDEN["folded"]})
    repo.commit({FLOW: HIDDEN["folded"] + "# more\n"})
    done = lint_project(repo, repo.pull_request(base))
    assert done.returncode == 0, done.stdout


UNPINNED = COMPOSITE + "    - uses: actions/checkout@v7\n"


@pytest.mark.parametrize("where", ["action.yml", "actions/build/action.yaml"])
def test_an_action_outside_of_dot_github_is_checked(repo, where):
    repo.commit({where: UNPINNED})
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and f"{where}:" in done.stdout, done.stdout


def test_a_link_as_an_action_is_refused(repo):
    repo.commit({"a.yml": UNPINNED})
    (repo.path / "action.yml").symlink_to("a.yml")
    repo.commit()
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and "a link" in done.stdout, done.stdout


def docker_action(image: str) -> str:
    return f"name: a\ndescription: a\nruns:\n  using: docker\n  image: {image}\n"


@pytest.mark.parametrize(
    ("image", "red"),
    [
        ("docker://alpine:3", True),
        (f"docker://alpine@sha256:{'0' * 64}", False),
        ("Dockerfile", False),
    ],
)
def test_the_image_of_a_docker_action_needs_a_digest(repo, image, red):
    repo.commit({"action.yml": docker_action(image)})
    done = lint_project(repo, repo.main())
    assert (done.returncode != 0) == red, done.stdout
    assert ("rule a" in done.stdout) == red, done.stdout


def test_towards_another_branch_the_default_branch_s_configuration_counts(repo):
    repo.git("update-ref", "refs/remotes/origin/main", repo.commit({FLOW: CLEAN}))
    weak = "rules: {dangerous-triggers: {disable: true}}\n"
    base = repo.commit({".github/zizmor.yml": weak})
    repo.commit({FLOW: TRIGGER})
    done = lint_project(repo, {**repo.pull_request(base), "BASE_REF": "feature"})
    assert done.returncode != 0 and "dangerous-triggers" in done.stdout, done.stdout


@pytest.mark.parametrize("missing", ["actionlint", "shellcheck", "zizmor"])
def test_a_missing_tool_is_red(repo, tmp_path, missing):
    own = tmp_path / "own"
    (own / ".tools/bin").mkdir(parents=True)
    for name in (".github", "scripts", "infra", "policy"):
        (own / name).symlink_to(ROOT / name)
    for name in {"actionlint", "shellcheck", "zizmor"} - {missing}:
        (own / ".tools/bin" / name).symlink_to(ROOT / ".tools/bin" / name)
    repo.commit({FLOW: CLEAN})
    repo.env["PATH"] = "/usr/bin:/bin"
    done = lint_project(repo, repo.main(), own)
    assert done.returncode != 0 and f"no {missing}" in done.stdout, done.stdout


def test_a_list_that_is_empty_although_there_are_workflows_is_red(repo, tmp_path):
    """The script that lints takes the number from the step that listed the files."""
    lists = tmp_path / "lists"
    lists.mkdir()
    (lists / "workflows").write_text("")
    argv = ["bash", str(ROOT / "scripts/ci/workflow-lint.sh"), "actionlint", str(lists)]
    for count in ("1", ""):
        env = {**os.environ, "EXPECTED_FILES": count}
        assert subprocess.run(argv, env=env, capture_output=True).returncode == 1, count


def test_the_secret_scan_is_red_on_a_secret(repo, tmp_path):
    base = repo.commit({"a": "a\n"})
    secret = token()
    repo.commit({"b": f"token = {secret}\n"})
    (step,) = [s for s in action("scan-secrets") if "secret_scan.py" in s["run"]]
    env = {**repo.env, **repo.pull_request(base), "OWN": str(ROOT)}
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "s")
    done = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=repo.path,
        env=env,
        capture_output=True,
        text=True,
    )
    assert done.returncode == 1 and secret not in done.stdout + done.stderr
    assert "github-pat" in done.stdout, json.dumps(done.stdout)


FIXTURE = "tests/x/fixtures/a/action.yml"


def test_an_unused_fixture_action_under_tests_is_left_out_and_named(repo):
    repo.commit({FLOW: CLEAN, FIXTURE: UNPINNED, "tests/fixtures/action.yaml": UNPINNED})
    done = lint_project(repo, repo.main())
    assert done.returncode == 0, done.stdout
    (line,) = [li for li in done.summary.splitlines() if "left out" in li]
    assert "2 action file(s)" in line
    assert "`tests/fixtures`" in line and "`tests/x/fixtures`" in line


def test_a_fixture_action_that_a_workflow_uses_is_checked(repo):
    use = CLEAN.replace("      - run: echo ok\n", "      - uses: ./tests/x/fixtures/a\n")
    repo.commit({FLOW: use, FIXTURE: UNPINNED})
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and f"{FIXTURE}:" in done.stdout, done.stdout
    assert "left out" not in done.summary


@pytest.mark.parametrize(
    "where",
    [
        "fixtures/a/action.yml",
        ".github/fixtures/a/action.yml",
        "tests/fixtures-not/a/action.yml",
        "pkg/tests/fixtures/a/action.yml",
    ],
)
def test_no_other_fixtures_folder_is_left_out(repo, where):
    repo.commit({where: UNPINNED})
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and f"{where}:" in done.stdout, done.stdout


def test_a_link_among_the_fixtures_is_refused(repo):
    repo.commit({"a.yml": UNPINNED, "tests/fixtures/keep": ""})
    (repo.path / "tests/fixtures/action.yml").symlink_to("../../a.yml")
    repo.commit()
    done = lint_project(repo, repo.main())
    assert done.returncode != 0 and "a link" in done.stdout, done.stdout


def test_this_repository_passes_its_own_lint(tmp_path):
    """The committed files, its broken fixtures included, as the baseline job reads them."""
    env = {**os.environ, "EVENT_NAME": "push", "GITHUB_OUTPUT": str(tmp_path / "out")}
    env["GITHUB_STEP_SUMMARY"] = str(tmp_path / "s")
    lists = tmp_path / "lists"
    for argv in (
        [str(ROOT / "scripts/scan_guard.py"), "any-workflows", str(lists)],
        [str(ROOT / "scripts/check_workflows.py"), "--root", ".", "--pins", "--files"]
        + [str(lists / "files")],
    ):
        done = subprocess.run(
            [sys.executable, *argv], cwd=ROOT, env=env, capture_output=True, text=True
        )
        assert done.returncode == 0, done.stdout + done.stderr
    assert "`tests/scripts/fixtures`" in (tmp_path / "s").read_text()


# Text that only a parser sees, in forms that PyYAML could refuse or resolve.

ESCAPED = '"# shellcheck dis\\x61ble=SC2086\\necho $HOME"'


@pytest.mark.parametrize(
    "text",
    [
        step(f"!x {ESCAPED}"),
        CLEAN.replace(
            "      - run: echo ok\n", f"      - env:\n          X: &x {ESCAPED}\n        run: *x\n"
        ),
        CLEAN.replace(
            "      - run: echo ok\n",
            f"      - env: &e\n          run: {ESCAPED}\n        <<: *e\n",
        ),
    ],
    ids=["unknown-tag", "alias", "merge-key"],
)
def test_a_hidden_directive_is_seen_however_the_text_gets_into_run(repo, text):
    base = repo.commit({FLOW: CLEAN})
    repo.commit({FLOW: text})
    done = lint_project(repo, repo.pull_request(base))
    said = "cannot be read as YAML" if "!x" in text else "skips a check"
    assert done.returncode != 0 and said in done.stdout, done.stdout


def test_a_base_file_that_cannot_be_read_excuses_nothing(repo):
    base = repo.commit({FLOW: step(f"!x {ESCAPED}")})
    repo.commit({FLOW: step(ESCAPED)})
    done = lint_project(repo, repo.pull_request(base))
    assert done.returncode != 0 and "skips a check" in done.stdout, done.stdout


def test_only_the_base_may_be_unreadable_to_the_guard_of_parsed_text(monkeypatch):
    sys.path.insert(0, str(ROOT / "scripts"))
    import scan_guard

    monkeypatch.setattr(scan_guard, "content", lambda commit, name: b"run: !x y\n")
    assert not scan_guard.directives("0" * 40, {FLOW})
    with pytest.raises(scan_guard.Refused, match="ci.yml"):
        scan_guard.directives("HEAD", {FLOW}, strict=True)
