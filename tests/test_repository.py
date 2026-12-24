"""The repository's own settings: the actionlint ignores and the tool pins."""

import subprocess
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".github" / "actionlint.yaml"
WORKFLOW = """\
name: T
on: push
jobs:
  j:
    runs-on: ubuntu-24.04
    steps:
      - uses: $/.github/actions/x
      - uses: $/.github/actions/a/b
      - env:
          A: ${{ job.workflow_repository }} ${{ job.workflow_sha }}
          B: ${{ job.workflow_ref }} ${{ job.workflow_file_path }}
        run: echo "$A $B"
"""


def actionlint(tmp_path: Path, text: str) -> subprocess.CompletedProcess[str]:
    workflow = tmp_path / ".github" / "workflows" / "t.yml"
    workflow.parent.mkdir(parents=True)
    workflow.write_text(text)
    return subprocess.run(
        ["actionlint", "-config-file", str(CONFIG), str(workflow)],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        check=False,
    )


def test_the_two_new_github_forms_are_accepted(tmp_path):
    result = actionlint(tmp_path, WORKFLOW)
    assert result.returncode == 0, result.stdout


def test_other_errors_are_still_found(tmp_path):
    extra = (
        "      - uses: actions/checkout\n"
        "      - uses: $/elsewhere\n"
        "      - run: echo ${{ job.nonsense }} ${{ job.workflow_other }}\n"
        "      - run: echo ${{ github.workflow_sha_typo }}\n"
    )
    result = actionlint(tmp_path, WORKFLOW + extra)
    assert result.returncode == 1
    for word in ("actions/checkout", "$/elsewhere", "nonsense", "workflow_other", "_typo"):
        assert word in result.stdout


def test_every_tool_is_locked_for_both_platforms():
    tools = tomllib.loads((ROOT / "mise.toml").read_text())["tools"]
    lock = tomllib.loads((ROOT / "mise.lock").read_text())["tools"]
    assert sorted(tools) == sorted(lock)
    for name, version in tools.items():
        (entry,) = lock[name]
        assert entry["version"] == version
        for platform in ("linux-x64", "macos-arm64"):
            assert entry[f"platforms.{platform}"]["checksum"].startswith("sha256:")


def test_ci_ok_needs_every_other_job():
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]
    assert sorted(jobs["ci-ok"]["needs"]) == sorted(set(jobs) - {"ci-ok"})
