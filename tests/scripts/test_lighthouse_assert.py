"""The Lighthouse budget check turns a budget miss into warnings, and fails only on a tool error.

A run that looked at nothing is a tool error too: no report, a results file jq cannot read.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci" / "lighthouse-assert.sh"

TOOL_ERROR_CODE = 3
MISUSE_CODE = 2
MISSING_TOOL_CODE = 127

MISS = {
    "name": "maxNumericValue",
    "expected": 350000,
    "actual": 400000,
    "operator": "<=",
    "passed": False,
    "auditProperty": "script.size",
    "auditId": "resource-summary",
    "url": "http://127.0.0.1:3419/items",
}


def _run(  # noqa: PLR0913 - one helper, keyword options
    tmp_path: Path,
    *,
    exit_code: int,
    results: list[dict[str, object]] | None,
    raw: str | None = None,
    reports: bool = True,
    path: str | None = None,
    args: tuple[str, ...] = (),
    script: Path = SCRIPT,
    required: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run the script with a fake ``pnpm``: write ``results``, then exit with ``exit_code``.

    ``raw`` is written as the results file as it is; ``reports`` puts one lhr report in place;
    ``path`` replaces the search path after the fake's folder. The fake leaves ``ran`` when it runs.
    """
    work = tmp_path / "frontend-nextjs"
    work.mkdir()
    if reports:
        (work / ".lighthouseci").mkdir()
        (work / ".lighthouseci" / "lhr-1.json").write_text("{}", encoding="utf-8")
    fake = tmp_path / "pnpm"
    write = "yes" if raw is not None or results is not None else ""
    payload = raw if raw is not None else (json.dumps(results) if results is not None else "")
    fake.write_text(
        "#!/usr/bin/env bash\n"
        f"touch '{tmp_path}/ran'\n"
        "mkdir -p .lighthouseci\n"
        f"if [[ -n '{write}' ]]; then\n"
        f"  printf '%s' '{payload}' > .lighthouseci/assertion-results.json\n"
        "fi\n"
        f"exit {exit_code}\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    summary = tmp_path / "summary.md"
    result = subprocess.run(
        ["bash", str(script), *args],  # noqa: S607 - bash from PATH, as CI does
        cwd=work,
        capture_output=True,
        text=True,
        check=False,
        env={
            "PATH": f"{tmp_path}:{path if path is not None else os.environ['PATH']}",
            "GITHUB_STEP_SUMMARY": str(summary),
            **({} if required is None else {"LIGHTHOUSE_REQUIRED": required}),
        },
    )
    return result, summary.read_text(encoding="utf-8") if summary.exists() else ""


def test_met_budgets_pass_with_a_summary_line(tmp_path: Path) -> None:
    result, summary = _run(tmp_path, exit_code=0, results=[])
    assert result.returncode == 0
    assert "all budgets met" in summary
    assert "::warning" not in result.stdout


def test_a_budget_miss_warns_and_does_not_fail(tmp_path: Path) -> None:
    result, summary = _run(tmp_path, exit_code=1, results=[MISS])
    assert result.returncode == 0, result.stderr
    warning = "::warning title=Lighthouse (advisory)::"
    assert f"{warning}http://127.0.0.1:3419/items resource-summary script.size" in result.stdout
    assert "found 400000" in result.stdout
    assert "1 budget finding(s)" in summary


@pytest.mark.parametrize("results", [None, [], [{**MISS, "passed": True}]])
def test_a_tool_error_fails_the_job(
    tmp_path: Path, results: list[dict[str, object]] | None
) -> None:
    result, summary = _run(tmp_path, exit_code=1, results=results)
    assert result.returncode == 1
    assert "tool error" in result.stderr
    assert "::warning" not in result.stdout
    assert "budget finding" not in summary


def test_the_exit_code_of_a_tool_error_is_kept(tmp_path: Path) -> None:
    result, _ = _run(tmp_path, exit_code=TOOL_ERROR_CODE, results=None)
    assert result.returncode == TOOL_ERROR_CODE


def test_no_report_is_a_tool_error_and_lhci_does_not_run(tmp_path: Path) -> None:
    result, summary = _run(tmp_path, exit_code=0, results=[], reports=False)
    assert result.returncode == 1
    assert "lhr-" in result.stderr
    assert not (tmp_path / "ran").exists()
    assert "all budgets met" not in summary


def test_a_warn_level_miss_with_lhci_exit_0_is_reported_and_not_met(tmp_path: Path) -> None:
    result, summary = _run(tmp_path, exit_code=0, results=[MISS, {**MISS, "passed": True}])
    assert result.returncode == 0, result.stderr
    assert "::warning title=Lighthouse (advisory)::" in result.stdout
    assert "1 budget finding(s)" in summary
    assert "all budgets met" not in summary


def test_passed_entries_with_lhci_exit_0_are_all_met(tmp_path: Path) -> None:
    result, summary = _run(tmp_path, exit_code=0, results=[{**MISS, "passed": True}])
    assert result.returncode == 0
    assert "all budgets met" in summary
    assert "::warning" not in result.stdout


def test_the_annotation_escapes_percent_and_line_breaks(tmp_path: Path) -> None:
    miss = {**MISS, "url": "http://127.0.0.1:3419/a%20b", "auditId": "one\ntwo\rthree"}
    result, _ = _run(tmp_path, exit_code=1, results=[miss])
    assert result.returncode == 0, result.stderr
    lines = [line for line in result.stdout.splitlines() if "::warning" in line]
    assert len(lines) == 1
    assert "/a%2520b one%0Atwo%0Dthree" in lines[0]
    assert "\r" not in result.stdout


def test_a_missing_jq_is_127(tmp_path: Path) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("bash", "env", "dirname", "date", "cat", "rm", "mkdir", "touch", "tr", "sed"):
        found = shutil.which(name)
        assert found is not None
        (tools / name).symlink_to(found)
    # A copy without .tools, or the pinned jq would be found beside the script.
    root = tmp_path / "root"
    for part in ("ci", "lib"):
        shutil.copytree(ROOT / "scripts" / part, root / "scripts" / part)
    script = root / "scripts" / "ci" / SCRIPT.name
    result, _ = _run(tmp_path, exit_code=0, results=[], path=str(tools), script=script)
    assert result.returncode == MISSING_TOOL_CODE
    assert "jq" in result.stderr
    assert not (tmp_path / "ran").exists()


@pytest.mark.parametrize(("lhci_code", "expected"), [(0, 1), (TOOL_ERROR_CODE, TOOL_ERROR_CODE)])
def test_a_results_file_jq_cannot_read_fails_with_that_reason(
    tmp_path: Path, lhci_code: int, expected: int
) -> None:
    result, summary = _run(tmp_path, exit_code=lhci_code, results=None, raw="{not json")
    assert result.returncode == expected
    assert "assertion-results.json" in result.stderr
    assert "all budgets met" not in summary
    assert "::warning" not in result.stdout


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_prints_the_usage(tmp_path: Path, flag: str) -> None:
    result, _ = _run(tmp_path, exit_code=0, results=[], args=(flag,))
    assert result.returncode == 0
    assert "Usage: lighthouse-assert.sh" in result.stdout
    assert not (tmp_path / "ran").exists()


def test_two_arguments_are_misuse(tmp_path: Path) -> None:
    result, _ = _run(tmp_path, exit_code=0, results=[], args=("a.json", "b.json"))
    assert result.returncode == MISUSE_CODE
    assert not (tmp_path / "ran").exists()


@pytest.mark.parametrize(("lhci_code", "expected"), [(0, 1), (TOOL_ERROR_CODE, TOOL_ERROR_CODE)])
def test_an_empty_results_file_is_not_all_met(
    tmp_path: Path, lhci_code: int, expected: int
) -> None:
    result, summary = _run(tmp_path, exit_code=lhci_code, results=None, raw="")
    assert result.returncode == expected
    assert "assertion-results.json" in result.stderr
    assert "all budgets met" not in summary


def test_no_results_file_after_lhci_exit_0_is_a_tool_error(tmp_path: Path) -> None:
    result, summary = _run(tmp_path, exit_code=0, results=None)
    assert result.returncode == 1
    assert "assertion-results.json" in result.stderr
    assert "all budgets met" not in summary


def test_an_empty_list_after_lhci_exit_0_is_all_met(tmp_path: Path) -> None:
    result, summary = _run(tmp_path, exit_code=0, results=[])
    assert result.returncode == 0
    assert "all budgets met" in summary


@pytest.mark.parametrize("raw", ["{}", '{"a":{"passed":false}}', "[1]", "[] []"])
def test_a_results_file_that_is_not_a_list_of_results_is_not_all_met(
    tmp_path: Path, raw: str
) -> None:
    result, summary = _run(tmp_path, exit_code=0, results=None, raw=raw)
    assert result.returncode == 1
    assert "assertion-results.json" in result.stderr
    assert "all budgets met" not in summary
    assert "::warning" not in result.stdout


@pytest.mark.parametrize("exit_code", [0, 1])
@pytest.mark.parametrize("required", ["true", "1", "yes", "on"])
def test_a_budget_miss_fails_a_required_gate(tmp_path: Path, exit_code: int, required: str) -> None:
    result, summary = _run(tmp_path, exit_code=exit_code, results=[MISS], required=required)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "::error title=Lighthouse::" in result.stdout and "resource-summary" in result.stdout
    assert "budget finding" in summary


@pytest.mark.parametrize("required", ["false", "0", "no", "off", ""])
def test_a_budget_miss_of_an_advisory_gate_stays_a_warning(tmp_path: Path, required: str) -> None:
    result, _ = _run(tmp_path, exit_code=1, results=[MISS], required=required)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "::warning title=Lighthouse (advisory)::" in result.stdout


def test_met_budgets_pass_a_required_gate(tmp_path: Path) -> None:
    result, _ = _run(tmp_path, exit_code=0, results=[], required="true")
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_mode_it_cannot_read_is_misuse(tmp_path: Path) -> None:
    result, _ = _run(tmp_path, exit_code=0, results=[], required="maybe")
    assert result.returncode == MISUSE_CODE and "LIGHTHOUSE_REQUIRED" in result.stderr
