"""What the security scans read of a project: from the base where a pull request could use it."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from scan_repo import Repo

ROOT = Path(__file__).resolve().parents[1]
CONFIG = "infra/security/config.yaml"


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def run(repo: Repo, event: dict, script: str, *args: str, **env: str):
    out = repo.path.parent / "out"
    summary = repo.path.parent / "summary"
    for path in (out, summary):
        path.write_text("")
    env = {**repo.env, **event, "GITHUB_OUTPUT": str(out), **env}
    env["GITHUB_STEP_SUMMARY"] = str(summary)
    done = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / script), *args],
        cwd=repo.path,
        env=env,
        capture_output=True,
        text=True,
    )
    done.outputs = dict(line.split("=", 1) for line in out.read_text().splitlines())
    done.summary = summary.read_text()
    done.said = done.stdout + done.stderr
    return done


def guard(repo: Repo, event: dict, *args: str, **env: str):
    return run(repo, event, "scan_guard.py", *args, **env)


def work(repo: Repo) -> str:
    return str(repo.path.parent / "work")


# dependency review


def test_the_licences_and_the_exceptions_come_from_the_base(repo):
    base = repo.commit(
        {
            "infra/security/grant.yaml": "allow: [MIT, Apache-2.0, 'MIT License']\n",
            ".github/dependency-review-exceptions.txt": "# why\npkg:npm/a\npkg:npm/b\n",
        }
    )
    repo.commit(
        {
            "infra/security/grant.yaml": "allow: [GPL-3.0]\n",
            ".github/dependency-review-exceptions.txt": "pkg:npm/evil\n",
        }
    )
    done = guard(repo, repo.pull_request(base), "licences")
    assert done.returncode == 0, done.said
    assert done.outputs == {
        "allow": "MIT,Apache-2.0",
        "exceptions": "pkg:npm/a,pkg:npm/b",
        "base": base,
    }
    assert "grant.yaml" in done.summary and "exceptions" in done.summary


def test_without_a_grant_file_on_the_base_the_shared_one_holds(repo):
    base = repo.commit({"a": "a\n"})
    repo.commit({"infra/security/grant.yaml": "allow: [GPL-3.0]\n"})
    done = guard(repo, repo.pull_request(base), "licences")
    shared = yaml.safe_load((ROOT / "infra/security/grant.yaml").read_text())["allow"]
    assert done.outputs["allow"].split(",") == [n for n in shared if " " not in n]
    assert done.outputs["exceptions"] == ""


@pytest.mark.parametrize(
    "files",
    [
        {"infra/security/grant.yaml": "allow: []\n"},
        {"infra/security/grant.yaml": "deny: [x]\n"},
        {".github/dependency-review-exceptions.txt": "pkg:npm/a,pkg:npm/b\n"},
    ],
)
def test_a_broken_licence_setting_of_the_base_fails(repo, files):
    base = repo.commit(files)
    repo.commit({"b": "b\n"})
    assert guard(repo, repo.pull_request(base), "licences").returncode == 1


# pins


def test_the_pins_check_only_changed_rows_towards_the_default_branch(repo):
    base = repo.commit({"tools/pins.tsv": "x\n", "tools/requirements/a.txt": "a==1\n"})
    repo.git("update-ref", "refs/remotes/origin/main", base)
    repo.commit({"b": "b\n"})
    done = guard(repo, repo.pull_request(base), "pins")
    assert done.outputs == {"base": base, "locks": "true"}, done.said
    assert guard(repo, {**repo.pull_request(base), "BASE_REF": "x"}, "pins").outputs["base"] == ""
    assert guard(repo, repo.main(), "pins").outputs["base"] == ""


def test_a_removed_pin_source_is_named(repo):
    base = repo.commit({"tools/requirements/a.txt": "a==1\n", "mise.toml": "[tools]\n"})
    repo.commit({"tools/requirements/a.txt": None, "mise.toml": None})
    done = guard(repo, repo.pull_request(base), "pins")
    assert done.returncode == 0 and done.outputs["locks"] == "false"
    for name in ("mise.toml", "tools/requirements"):
        assert f"::warning title=Scan input removed::{name}" in done.stdout
        assert name in done.summary


# configuration of the scanners


def test_the_scanners_configuration_is_the_base_s(repo):
    base = repo.commit({CONFIG: "exceptions:\n  osv: []\n"})
    repo.commit({CONFIG: "exceptions:\n  osv: [{id: GHSA-x, reason: r}]\n", "uv.lock": "x\n"})
    done = guard(repo, repo.pull_request(base), "config", work(repo))
    assert done.returncode == 0, done.said
    assert (Path(work(repo)) / "config.yaml").read_text() == "exceptions:\n  osv: []\n"
    assert CONFIG in done.summary
    done = guard(repo, repo.main(), "config", work(repo))
    assert "GHSA-x" in (Path(work(repo)) / "config.yaml").read_text()


def test_without_a_configuration_on_the_base_it_is_empty_and_removed_locks_are_named(repo):
    base = repo.commit({"uv.lock": "x\n", "web/pnpm-lock.yaml": "x\n"})
    repo.commit({"uv.lock": None, "web/pnpm-lock.yaml": None, CONFIG: "exceptions: {}\n"})
    done = guard(repo, repo.pull_request(base), "config", work(repo))
    assert (Path(work(repo)) / "config.yaml").read_text() == "{}\n"
    assert "uv.lock" in done.summary and "web/pnpm-lock.yaml" in done.summary


# iac


@pytest.mark.parametrize(
    "line",
    [
        "# checkov:skip=CKV_K8S_1:no\n",
        "# CHECKOV:SKIP=CKV_K8S_1:no\n",
        "# bridgecrew:skip=CKV_K8S_1\n",
        "    checkov.io/skip1: CKV_K8S_40=no\n",
        "    bridgecrew.cloud/skip1: CKV_K8S_40=no\n",
    ],
)
def test_a_pull_request_cannot_add_a_skip_comment(repo, line):
    base = repo.commit({"m.yaml": "kind: Pod\n"})
    repo.commit({"m.yaml": "kind: Pod\n" + line})
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert done.returncode == 1 and "m.yaml" in done.said, done.said
    done = guard(repo, repo.main(), "iac", work(repo))
    assert done.returncode == 0 and "m.yaml" in done.summary


def test_a_skip_comment_of_the_base_stays_but_a_second_one_is_refused(repo):
    skip = "# checkov:skip=CKV_K8S_1:why\n"
    base = repo.commit({"m.yaml": skip})
    repo.commit({"m.yaml": skip + "kind: Pod\n"})
    assert guard(repo, repo.pull_request(base), "iac", work(repo)).returncode == 0
    repo.commit({"m.yaml": skip + skip, ".gitattributes": "m.yaml binary\n"})
    assert guard(repo, repo.pull_request(base), "iac", work(repo)).returncode == 1


def test_the_values_of_the_iac_render_are_the_base_s(repo):
    base = repo.commit(
        {"c/Chart.yaml": "name: c\n", "c/ci/scan-iac.yaml": "a: 1\n", "d/Chart.yaml": "name: d\n"}
    )
    repo.commit(
        {
            "c/ci/scan-iac.yaml": "a: off\n",
            "d/ci/scan-iac.yaml": "x: off\n",
            "c/Chart.yaml": "n: c\n",
        }
    )
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert done.returncode == 0, done.said
    assert (repo.path / "c/ci/scan-iac.yaml").read_text() == "a: 1\n"
    assert not (repo.path / "d/ci/scan-iac.yaml").exists()
    assert "c/ci/scan-iac.yaml" in done.summary and "d/ci/scan-iac.yaml" in done.summary


def test_a_removed_chart_is_named(repo):
    base = repo.commit({"c/Chart.yaml": "name: c\n"})
    repo.commit({"c/Chart.yaml": None})
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert "c/Chart.yaml" in done.summary and "::warning" in done.stdout


def test_a_linked_folder_never_gets_the_base_s_values_written_through_it(repo, tmp_path):
    base = repo.commit({"c/ci/scan-iac.yaml": "a: 1\n"})
    (tmp_path / "outside").mkdir()
    (repo.path / "c/ci/scan-iac.yaml").unlink()
    (repo.path / "c/ci").rmdir()
    (repo.path / "c/ci").symlink_to(tmp_path / "outside")
    repo.commit()
    done = guard(repo, repo.pull_request(base), "iac", work(repo))
    assert done.returncode == 1 and not list((tmp_path / "outside").iterdir())


# the verdict of a scanner script


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [("GREEN", 0, 0), ("RED", 1, 1), ("SKIPPED", 3, 3), (None, 127, 127), ("GREEN", 2, 2)]
    + [(None, 0, 3), ("SKIPPED", 0, 3), ("INCOMPLETE", 0, 3)],
)
def test_only_a_green_report_with_exit_0_is_green(repo, tmp_path, status, code, expected):
    report = tmp_path / "report.json"
    if status:
        report.write_text(json.dumps({"status": status}))
    done = guard(repo, {}, "verdict", "scan", str(report), str(code))
    assert done.returncode == expected, done.said
    assert "scan" in done.summary


# workflow hardening

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
FLOW = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n"
LOCAL = FLOW + "      - uses: ./tools/act\n"


def listed(repo: Repo) -> list[str]:
    return (Path(work(repo)) / "files").read_text().split("\0")[:-1]


def test_every_workflow_and_action_is_checked(repo):
    base = repo.commit(
        {
            ".github/workflows/ci.yml": LOCAL,
            ".github/actions/b/action.yaml": "runs: {using: composite, steps: []}\n",
            "tools/act/action.yml": "runs:\n  using: composite\n  steps: [{uses: ./tools/two}]\n",
            "tools/two/action.yml": "runs: {using: composite, steps: []}\n",
            "tests/fixtures/action.yml": "bad\n",
        }
    )
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 0, done.said
    assert listed(repo) == [
        ".github/actions/b/action.yaml",
        ".github/workflows/ci.yml",
        "tools/act/action.yml",
        "tools/two/action.yml",
    ]
    flows = (Path(work(repo)) / "workflows").read_text().split("\0")[:-1]
    assert flows == [".github/workflows/ci.yml"]


@pytest.mark.parametrize(
    "files",
    [
        {"a": "a\n"},
        {".github/workflows/ci.yml": LOCAL},
        {".github/workflows/ci.yml": "[\n"},
    ],
)
def test_nothing_to_check_or_an_unreadable_file_fails(repo, files):
    base = repo.commit(files)
    assert guard(repo, repo.pull_request(base), "workflows", work(repo)).returncode == 1


def test_a_linked_workflow_fails(repo):
    base = repo.commit({"x.yml": FLOW, ".github/workflows/a.yml": FLOW})
    (repo.path / ".github/workflows/b.yml").symlink_to("../../x.yml")
    repo.commit()
    assert guard(repo, repo.pull_request(base), "workflows", work(repo)).returncode == 1


def test_zizmor_s_configuration_and_ignore_comments_are_the_base_s(repo):
    ignore = "      - run: x # zizmor: ignore[github-env]\n"
    base = repo.commit(
        {".github/workflows/ci.yml": FLOW + ignore, ".github/zizmor.yml": "rules: {a: {}}\n"}
    )
    repo.commit({".github/zizmor.yml": "rules: {b: {disable: true}}\n"})
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 0, done.said
    assert (Path(work(repo)) / "zizmor.yml").read_text() == "rules: {a: {}}\n"
    assert ".github/zizmor.yml" in done.summary
    repo.commit({".github/workflows/ci.yml": FLOW + ignore + ignore.replace("x", "y")})
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert done.returncode == 1 and "ci.yml" in done.said


def test_without_a_base_configuration_zizmor_gets_ours_without_rules(repo):
    base = repo.commit({".github/workflows/ci.yml": FLOW})
    repo.commit(
        {"zizmor.yml": "rules: {b: {disable: true}}\n", ".github/actionlint.yaml": "x: 1\n"}
    )
    done = guard(repo, repo.pull_request(base), "workflows", work(repo))
    assert (Path(work(repo)) / "zizmor.yml").read_text() == "rules: {}\n"
    assert "actionlint.yaml" in done.summary


def test_the_hardening_lint_runs_on_the_project_without_the_template_s_osv_rule(repo):
    pinned = f"      - uses: actions/checkout@{SHA} # v7.0.1\n"
    good = FLOW.replace("    steps:\n", "    timeout-minutes: 5\n    steps:\n") + pinned
    repo.commit({".github/workflows/ci.yml": good})
    done = guard(repo, repo.main(), "hardening")
    assert done.returncode == 0, done.said
    repo.commit({".github/workflows/ci.yml": good.replace(SHA, "v7")})
    done = guard(repo, repo.main(), "hardening")
    assert done.returncode == 1 and "pinned-uses" in done.said
    assert "osv-coverage" not in done.said


# pip-audit

PYPROJECT = '[project]\nname = "p"\nversion = "1"\nrequires-python = ">=3.12"\ndependencies = []\n'


def tools(repo: Repo, export: str, audit: str, code: int) -> str:
    """Stand-ins: `uv export` writes `export`; pip-audit writes `audit` and ends with `code`."""
    folder = repo.path.parent / "bin"
    folder.mkdir(exist_ok=True)
    (folder / "export").write_text(export)
    (folder / "audit").write_text(audit)
    out = 'while [ $# -gt 1 ]; do case "$1" in -o|--output-file) out="$2";; esac; shift; done'
    (folder / "uv").write_text(f'#!/bin/sh\n{out}\ncat "{folder}/export" >"$out"\n')
    body = (
        f'#!/bin/sh\n{out}\n[ -s "{folder}/audit" ] && cat "{folder}/audit" >"$out"\nexit {code}\n'
    )
    (folder / "pip-audit").write_text(body)
    for name in ("uv", "pip-audit"):
        (folder / name).chmod(0o755)
    return f"{folder}:{repo.env['PATH']}"


REQUIREMENT = "a==1 --hash=sha256:00\n"


def report(*deps: dict) -> str:
    return json.dumps({"dependencies": list(deps), "fixes": []})


FINE = {"name": "a", "version": "1", "vulns": []}
BAD = {"name": "a", "version": "1", "vulns": [{"id": "PYSEC-1", "fix_versions": ["2"]}]}
SKIPPED = {"name": "a", "skip_reason": "no"}


@pytest.mark.parametrize(
    ("export", "audit", "code", "expected"),
    [
        (REQUIREMENT, report(FINE), 0, 0),
        (REQUIREMENT, report(BAD), 1, 1),
        (REQUIREMENT, "", 1, 3),
        (REQUIREMENT, "not json", 0, 3),
        (REQUIREMENT, report(), 0, 3),
        (REQUIREMENT, report(FINE, SKIPPED), 0, 3),
        (REQUIREMENT, report(FINE), 1, 3),
        (REQUIREMENT, report(FINE), 2, 3),
        ("# nothing\n", "", 0, 0),
    ],
)
def test_pip_audit_is_green_only_when_every_package_was_audited(
    repo, export, audit, code, expected
):
    base = repo.commit({"pyproject.toml": PYPROJECT, "uv.lock": "x\n"})
    path = tools(repo, export, audit, code)
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == expected, done.said
    assert "pip-audit" in done.summary


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"a": "a\n"}, 0),
        ({"pyproject.toml": PYPROJECT}, 3),
        ({"requirements.txt": "a==1\n"}, 3),
        ({"uv.lock": "x\n"}, 3),
    ],
)
def test_pip_audit_without_a_lock(repo, files, expected):
    base = repo.commit(files)
    path = tools(repo, REQUIREMENT, "", 2)
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == expected, done.said


def test_a_removed_lock_is_named_by_pip_audit(repo):
    base = repo.commit({"pyproject.toml": PYPROJECT, "uv.lock": "x\n"})
    repo.commit({"pyproject.toml": None, "uv.lock": None})
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo))
    assert done.returncode == 0 and "uv.lock" in done.summary and "::warning" in done.stdout


def test_a_pip_audit_that_is_missing_is_127(repo):
    base = repo.commit({"pyproject.toml": PYPROJECT, "uv.lock": "x\n"})
    path = tools(repo, REQUIREMENT, "", 0)
    (repo.path.parent / "bin" / "pip-audit").unlink()
    done = run(repo, repo.pull_request(base), "pip_audit.py", work(repo), PATH=path)
    assert done.returncode == 127, done.said
