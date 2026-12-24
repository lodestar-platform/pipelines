"""Tests for the CI-hardening lint of the GitHub workflows (static, offline).

infra/security/ci_hardening_lint.py is the program, infra/security/check-ci-hardening.sh the frozen
entry point. Every check has pass* and fail* fixture dirs under fixtures/ci-hardening/<check>/.
A fail fixture must report exactly its own check.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

LINTER = REPO / "infra/security/ci_hardening_lint.py"
WRAPPER = REPO / "infra/security/check-ci-hardening.sh"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "ci-hardening"
BASH: str = shutil.which("bash") or "/usr/bin/bash"

CHECKS = (
    "pinned-uses",
    "top-permissions",
    "no-prt-checkout",
    "no-inline-secrets",
    "image-digest",
    "image-push-isolation",
    "provenance",
    "osv-coverage",
    "environment-for-secrets",
    "timeouts",
    "no-dry-run-env",
    "documented-permissions",
    "no-release-cache",
)
USAGE_ERROR = 2
FINDING = re.compile(r"^(?P<file>\S+?):(?P<line>\d+): (?P<check>[a-z-]+) ", re.MULTILINE)


def run_lint(root: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(LINTER), *extra, str(root)],
        capture_output=True,
        text=True,
        check=False,
    )


def staged(fixture: Path, tmp_path: Path, *, with_security: bool = True) -> Path:
    """Copy a fixture and add a clean security.yml, so a fixture is judged on its own check only."""
    dest = tmp_path / "repo"
    shutil.copytree(fixture, dest)
    security = dest / ".github/workflows/security.yml"
    if with_security and not security.exists() and not security.with_suffix(".yaml").exists():
        security.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(FIXTURES / "all-good/pass/.github/workflows/security.yml", security)
    return dest


def found(root: Path) -> set[str]:
    return {m["check"] for m in FINDING.finditer(run_lint(root).stdout)}


def variants(prefix: str) -> list[tuple[str, str]]:
    names = [*CHECKS, "composite"]
    return [
        (c, d.name)
        for c in names
        for d in sorted((FIXTURES / c).iterdir())
        if d.name.startswith(prefix)
    ]


ISOLATION = "image-push-isolation"
DEPLOY_REFUSALS = (
    "fail-deploy-caller-inherit",
    "fail-deploy-caller-other-name",
    "fail-deploy-caller-renamed",
    "fail-deploy-caller-composed",
    "fail-deploy-caller-fallback",
    "fail-deploy-other-caller",
    "fail-deploy-other-callee",
    "fail-deploy-caller-with-secret",
    "fail-deploy-callee-missing",
    "fail-deploy-callee-undeclared",
    "fail-deploy-callee-no-environment",
    "fail-deploy-caller-upper-composed",
    "fail-deploy-callee-mixed-case-read",
    "fail-deploy-callee-env-empty",
    "fail-deploy-callee-env-expression",
    "fail-deploy-callee-env-name-expression",
    "fail-deploy-callee-env-no-name",
)

# What each fail fixture must report, and nothing else; the default is the directory's check.
EXPECTED: dict[tuple[str, str], set[str]] = {
    ("composite", "fail"): {"pinned-uses"},
    ("composite", "fail-yaml-suffix"): {"no-inline-secrets"},
    # write-all also grants packages, id-token and attestations, so the isolation rule fires too.
    ("environment-for-secrets", "fail-write-all"): {"environment-for-secrets", ISOLATION},
    ("environment-for-secrets", "fail-top-write-all"): {"environment-for-secrets", ISOLATION},
    ("documented-permissions", "fail-write-all"): {"documented-permissions", ISOLATION},
}


@pytest.mark.parametrize(("check", "variant"), variants("pass"))
def test_pass_fixture_is_clean(check: str, variant: str, tmp_path: Path) -> None:
    root = staged(FIXTURES / check / variant, tmp_path, with_security=check != "osv-coverage")
    result = run_lint(root)
    if check == "osv-coverage":
        assert "osv-coverage" not in found(root)
    else:
        assert result.returncode == 0, result.stdout
        assert found(root) == set()


@pytest.mark.parametrize(("check", "variant"), variants("fail"))
def test_fail_fixture_reports_exactly_its_check(check: str, variant: str, tmp_path: Path) -> None:
    expected = EXPECTED.get((check, variant), {check})
    root = staged(FIXTURES / check / variant, tmp_path, with_security=check != "osv-coverage")
    result = run_lint(root)
    assert found(root) == expected, result.stdout
    assert result.returncode == 1


def test_malformed_yaml_is_a_parse_error_not_a_traceback() -> None:
    result = run_lint(FIXTURES / "parse-error" / "fail")
    assert result.returncode == USAGE_ERROR
    assert re.search(r"^\.github/workflows/bad\.yml:\d+: parse-error ", result.stdout, re.MULTILINE)
    assert "Traceback" not in result.stderr
    assert (
        json.loads(run_lint(FIXTURES / "parse-error" / "fail", "--json").stdout)["status"]
        == "error"
    )


def test_clean_fixture_exits_zero_and_prints_a_summary() -> None:
    result = run_lint(FIXTURES / "all-good" / "pass")
    assert result.returncode == 0, result.stdout
    assert "ci-hardening: 0 finding(s)" in result.stdout


def test_findings_print_as_file_line_id_message() -> None:
    out = run_lint(FIXTURES / "timeouts" / "fail").stdout
    assert ".github/workflows/ci.yml:" in out
    assert re.search(
        r"^\.github/workflows/ci\.yml:\d+: timeouts job j has no timeout-minutes$",
        out,
        re.MULTILINE,
    )


def test_provenance_is_not_a_skip_any_more() -> None:
    result = run_lint(FIXTURES / "provenance" / "pass")
    assert "SKIP" not in result.stdout
    assert "PROVENANCE_ENABLED" not in LINTER.read_text()


def test_provenance_findings_name_what_is_missing() -> None:
    out = run_lint(FIXTURES / "provenance" / "fail-no-sbom-attest").stdout
    assert "actions/attest-sbom" in out
    assert (
        "reusable-build.yml" in run_lint(FIXTURES / "provenance" / "fail-missing-reusable").stdout
    )


def test_docker_reference_needs_a_digest_and_a_local_reference_is_exempt() -> None:
    out = run_lint(FIXTURES / "pinned-uses" / "fail").stdout
    assert "docker reference docker://alpine:3.20" in out
    assert "./.github/actions/local" not in out
    assert "actions/checkout@v4 is not pinned" in out
    assert "no '# vX.Y.Z' version comment" in out


def test_pull_request_target_is_banned_outright() -> None:
    assert "pull_request_target is banned" in run_lint(FIXTURES / "no-prt-checkout" / "fail").stdout


def test_json_report_is_valid_and_matches_the_exit_code() -> None:
    bad = run_lint(FIXTURES / "timeouts" / "fail", "--json")
    assert bad.returncode == 1
    doc = json.loads(bad.stdout)
    assert doc["status"] == "red"
    assert "skipped" not in doc
    assert (
        json.loads(run_lint(FIXTURES / "all-good" / "pass", "--json").stdout)["status"] == "green"
    )


def test_json_file_option_writes_the_same_report_while_printing_the_human_one(
    tmp_path: Path,
) -> None:
    out = tmp_path / "report.json"
    plain = run_lint(FIXTURES / "timeouts" / "fail")
    filed = run_lint(FIXTURES / "timeouts" / "fail", "--json-file", str(out))
    assert filed.returncode == plain.returncode == 1
    assert filed.stdout == plain.stdout
    assert json.loads(out.read_text())["status"] == "red"


def test_json_file_that_cannot_be_written_is_a_usage_error(tmp_path: Path) -> None:
    out = tmp_path / "no" / "r.json"
    result = run_lint(FIXTURES / "all-good" / "pass", "--json-file", str(out))
    assert result.returncode == USAGE_ERROR
    assert "cannot write" in result.stderr
    assert not list(tmp_path.rglob("*.tmp"))


def test_a_repo_without_workflows_is_a_usage_error(tmp_path: Path) -> None:
    assert run_lint(tmp_path).returncode == USAGE_ERROR


def test_wrapper_runs_the_lint_and_propagates_a_red_verdict(tmp_path: Path) -> None:
    env = {
        "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin",
        "SEC_OUTPUT_DIR": str(tmp_path / "out"),
    }
    good = subprocess.run(
        [BASH, str(WRAPPER), str(FIXTURES / "all-good" / "pass")],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert good.returncode == 0, good.stdout + good.stderr
    assert json.loads((tmp_path / "out/ci-hardening/report.json").read_text())["status"] == "green"
    bad = subprocess.run(
        [BASH, str(WRAPPER), str(FIXTURES / "timeouts" / "fail")],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert bad.returncode == 1
    assert json.loads((tmp_path / "out/ci-hardening/report.json").read_text())["status"] == "red"


def test_the_deploy_caller_exemption_is_narrow_and_each_refusal_names_environment_for_secrets(
    tmp_path: Path,
) -> None:
    ok = staged(FIXTURES / "environment-for-secrets" / "pass-deploy-caller", tmp_path)
    assert run_lint(ok).returncode == 0, run_lint(ok).stdout
    refused = sorted(
        d.name
        for d in (FIXTURES / "environment-for-secrets").iterdir()
        if d.name.startswith("fail-deploy-")
    )
    assert len(refused) == len(DEPLOY_REFUSALS)
    assert set(refused) == set(DEPLOY_REFUSALS)


def test_the_deploy_callee_environment_must_be_a_literal_name(tmp_path: Path) -> None:
    ok = staged(FIXTURES / "environment-for-secrets" / "pass-deploy-caller-env-mapping", tmp_path)
    assert run_lint(ok).returncode == 0, run_lint(ok).stdout
    for name in DEPLOY_REFUSALS:
        if "-env-" in name:
            root = staged(FIXTURES / "environment-for-secrets" / name, tmp_path / name)
            out = run_lint(root).stdout
            assert "environment-for-secrets job deploy needs a literal environment name" in out, (
                name
            )


def test_only_the_sign_attest_job_is_exempt_from_the_environment_rule() -> None:
    root = FIXTURES / "environment-for-secrets" / "fail-reusable-build-other-job"
    out = run_lint(root).stdout
    flagged = re.findall(r"environment-for-secrets job (\S+) ", out)
    assert flagged == ["other"], out


def test_only_the_scorecard_analysis_job_is_exempt_in_scorecard_yml() -> None:
    root = FIXTURES / "environment-for-secrets" / "fail-scorecard-other-job"
    out = run_lint(root).stdout
    flagged = re.findall(r"environment-for-secrets job (\S+) ", out)
    assert flagged == ["other"], out


def test_a_pull_request_caller_of_the_reusable_build_is_flagged() -> None:
    out = run_lint(FIXTURES / "image-push-isolation" / "fail-caller-pull-request").stdout
    assert "pull_request" in out
    assert "image-push-isolation" in out


def test_a_nested_composite_action_is_linted() -> None:
    out = run_lint(FIXTURES / "image-push-isolation" / "fail-composite-nested").stdout
    assert ".github/actions/docker/publish/action.yml:" in out


def _classify(
    tmp_path: Path, ref: str, *, job: bool, with_: object = None
) -> tuple[str, str | None]:
    actions = tmp_path / ".github" / "actions"
    for name, body in {
        "comp": "runs:\n  using: composite\n  steps: []\n",
        "node": "runs:\n  using: node24\n  main: i.js\n",
        "docker": "runs:\n  using: docker\n  image: Dockerfile\n",
        "norun": "name: x\n",
    }.items():
        (actions / name).mkdir(parents=True, exist_ok=True)
        (actions / name / "action.yml").write_text(body, encoding="utf-8")
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "release.yml").write_text("on: push\njobs: {}\n", encoding="utf-8")
    (wf / "reusable-x.yml").write_text("on: workflow_call\njobs: {}\n", encoding="utf-8")
    sys.path.insert(0, str(LINTER.parent))
    try:
        import ci_hardening_lint  # noqa: PLC0415

        docs, _ = ci_hardening_lint.gather(tmp_path)
        result: tuple[str, str | None] = ci_hardening_lint.classify_uses(
            ref, with_, job=job, prefix="", by_name={d.name: d for d in docs}
        )
        return result
    finally:
        sys.path.remove(str(LINTER.parent))


SHA40 = "a" * 40
CLASSIFY_ROWS = [
    # (reference, job level, form, refusal fragment or None)
    (f"actions/checkout@{SHA40}", False, "remote-action", None),
    (f"Actions/Checkout@{SHA40}", False, "remote-action", None),
    (f"actions/cache@{SHA40}", False, "remote-action", "is a cache"),
    (f"example/unknown@{SHA40}", False, "remote-action", "not in RELEASE_ACTIONS"),
    (f"github/codeql-action/upload-sarif@{SHA40}", False, "remote-subdir-action", None),
    (f"GitHub/CodeQL-Action/Upload-SARIF@{SHA40}", False, "remote-subdir-action", None),
    (f"example/repo/sub/dir@{SHA40}", False, "remote-subdir-action", "not in RELEASE_ACTIONS"),
    (f"o/r/.github/workflows/x.yml@{SHA40}", True, "remote-workflow", "remote workflow"),
    (f"o/r@{SHA40}", True, "refused", "action used as a job"),
    ("./.github/workflows/reusable-x.yml", True, "local-workflow", None),
    ("./.github/workflows/reusable-x.yml", False, "refused", "workflow used as a step"),
    ("./.github/actions/comp", False, "local-action", None),
    ("./.github/actions/comp", True, "refused", "not a reusable workflow"),
    ("./.github/actions/node", False, "refused", "only composite"),
    ("./.github/actions/docker", False, "refused", "only composite"),
    ("./.github/actions/norun", False, "refused", "no runs: block"),
    ("./.github/actions/ghost", False, "refused", "no action.yml"),
    ("./tools/x", False, "refused", "outside .github/actions/"),
    ("./tools/c", False, "refused", "outside .github/actions/"),
    ("./", False, "refused", "outside .github/actions/"),
    (".", False, "refused", "outside .github/actions/"),
    ("./.github/actions/../../tools/x", False, "refused", "climbs out"),
    ("docker://alpine@sha256:" + "e" * 64, False, "docker", "container"),
    ("not a valid reference", False, "refused", "not a reference the lint understands"),
    ("owner/repo", False, "refused", "not a reference the lint understands"),
    ("", False, "refused", "empty"),
]


@pytest.mark.parametrize(("ref", "job", "form", "refusal"), CLASSIFY_ROWS)
def test_every_uses_form_is_classified_or_refused(
    tmp_path: Path,
    ref: str,
    job: bool,  # noqa: FBT001
    form: str,
    refusal: str | None,
) -> None:
    got_form, got_refusal = _classify(tmp_path, ref, job=job)
    assert got_form == form
    if refusal is None:
        assert got_refusal is None
    else:
        assert got_refusal is not None
        assert refusal in got_refusal
