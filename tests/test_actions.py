"""The composite actions setup-python and setup-node."""

import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = ROOT / ".github" / "actions"


def action(name: str) -> dict:
    return yaml.safe_load((ACTIONS / name / "action.yml").read_text())


@pytest.mark.parametrize("name", ["setup-python", "setup-node"])
def test_every_step_that_runs_works_in_the_project(name):
    loaded = action(name)
    assert loaded["inputs"]["project-root"]["default"] == "."
    for step in loaded["runs"]["steps"]:
        if "run" in step:
            assert step["working-directory"].startswith("${{ inputs.project-root }}"), step
            assert "${{" not in step["run"]


def test_a_script_of_this_repository_is_reached_from_the_action_folder():
    (step,) = [s for s in action("setup-node")["runs"]["steps"] if "CHECK" in s.get("env", {})]
    prefix = "${{ github.action_path }}/"
    path = step["env"]["CHECK"]
    assert path.startswith(prefix)
    assert (ACTIONS / "setup-node" / path.removeprefix(prefix)).resolve().is_file()
    assert step["env"]["PROJECT_ROOT"] == "."


def test_the_cache_keys_come_from_the_projects_lockfiles():
    python = str(action("setup-python"))
    assert "hashFiles(format('{0}/uv.lock', inputs.project-root))" in python
    node = str(action("setup-node"))
    lock = "hashFiles(format('{0}/{1}/pnpm-lock.yaml', inputs.project-root, inputs.directory))"
    assert lock in node


@pytest.mark.parametrize(
    ("mise", "status", "written"),
    [('"core:node" = "26.1.0"\n', 0, "node-version=26.1.0\n"), ('node = "26"\n', 1, "")],
)
def test_the_node_version_is_the_projects_pin(tmp_path, mise, status, written):
    (step,) = [s for s in action("setup-node")["runs"]["steps"] if s.get("id") == "pin"]
    (tmp_path / "mise.toml").write_text(mise)
    output = tmp_path / "out"
    output.touch()
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]],
        cwd=tmp_path,
        env={**os.environ, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == status, result.stdout
    assert output.read_text() == written


def test_every_use_is_a_commit():
    for name in ("setup-python", "setup-node"):
        for step in action(name)["runs"]["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"actions/[\w/-]+@[0-9a-f]{40}", step["uses"])
