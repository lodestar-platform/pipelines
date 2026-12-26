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


PNPM = '"aqua:pnpm/pnpm" = "12.0.1"\n'


@pytest.mark.parametrize(
    ("mise", "status", "written"),
    [
        ('"core:node" = "26.1.0"\n' + PNPM, 0, "node-version=26.1.0\npnpm-version=12.0.1\n"),
        ('node = "26"\n' + PNPM, 1, ""),
        ('"core:node" = "26.1.0"\n', 1, ""),
    ],
)
def test_the_versions_are_the_projects_pins(tmp_path, mise, status, written):
    (tmp_path / "mise.toml").write_text(mise)
    result = run_step("pin", tmp_path, GITHUB_OUTPUT=tmp_path / "out")
    assert result.returncode == status, result.stdout
    assert (tmp_path / "out").read_text() == written


def step_of(key: str) -> dict:
    steps = action("setup-node")["runs"]["steps"]
    (step,) = [s for s in steps if key in (s.get("id"), s.get("name"))]
    return step


def run_step(key: str, project: Path, **files: Path) -> subprocess.CompletedProcess[str]:
    for path in files.values():
        path.touch()
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step_of(key)["run"]],
        cwd=project,
        env={**os.environ, **{name: str(path) for name, path in files.items()}},
        capture_output=True,
        text=True,
        check=False,
    )


def test_pnpm_never_switches_to_another_version(tmp_path):
    tools = tmp_path / "scripts" / "tools.sh"
    tools.parent.mkdir()
    tools.write_text("#!/bin/sh\n")
    tools.chmod(0o755)
    result = run_step(
        "Install the pinned pnpm",
        tmp_path,
        GITHUB_PATH=tmp_path / "path",
        GITHUB_ENV=tmp_path / "env",
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "env").read_text() == "pnpm_config_pm_on_fail=ignore\n"
    for name in ("Check the pnpm version", "Install the dependencies"):
        assert step_of(name)["env"]["pnpm_config_pm_on_fail"] == "ignore"
    pinned = step_of("Check the pnpm version")["env"]["PINNED_PNPM_VERSION"]
    assert pinned == "${{ steps.pin.outputs.pnpm-version }}"


def test_every_use_is_a_commit():
    for name in ("setup-python", "setup-node"):
        for step in action(name)["runs"]["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"actions/[\w/-]+@[0-9a-f]{40}", step["uses"])


def test_setup_python_installs_the_pinned_uv_and_the_locked_set_and_nothing_floating():
    steps = action("setup-python")["runs"]["steps"]
    text = "\n".join(step.get("run", "") for step in steps)
    assert "scripts/tools.sh install uv" in text
    assert 'uv sync --locked --python "$python_bin"' in text
    assert not re.search(r"pip3? +install|--upgrade|latest|uv +(pip|add|tool)\b", text)
    assert not any("setup-uv" in step.get("uses", "") for step in steps)


def test_the_uv_cache_is_keyed_on_the_lock_and_python_and_pruned_before_it_is_saved():
    steps = action("setup-python")["runs"]["steps"]
    (restore,) = [s for s in steps if "cache/restore@" in s.get("uses", "")]
    key = restore["with"]["key"]
    assert "${{ inputs.python-version }}" in key and "uv.lock" in key
    (save,) = [s for s in steps if "cache/save@" in s.get("uses", "")]
    (prune,) = [s for s in steps if "cache prune --ci" in s.get("run", "")]
    assert steps.index(prune) < steps.index(save) and prune["if"] == save["if"]


def own_action_steps(body):
    for step in body.get("steps") or []:
        if "/.github/actions/" in str(step.get("uses")):
            yield step, str(step["uses"]).split("@")[0].split("/")[-1]


def test_every_output_and_input_of_our_actions_is_declared():
    # GitHub reads an output that the action does not declare as empty, and says nothing.
    root = Path(__file__).resolve().parents[1] / ".github"
    actions = {
        p.parent.name: yaml.safe_load(p.read_text()) for p in root.glob("actions/*/action.yml")
    }
    bodies = [(f"action {name}", action["runs"], action) for name, action in actions.items()]
    for path in root.glob("workflows/*.yml"):
        jobs = yaml.safe_load(path.read_text())["jobs"]
        bodies += [(f"{path.name}: {job}", body, body) for job, body in jobs.items()]
    uses, wrong = 0, []
    for where, body, whole in bodies:
        names = {}
        for step, name in own_action_steps(body):
            names[step.get("id")] = name
            inputs = actions[name].get("inputs") or {}
            given = set(step.get("with") or {})
            wrong += [f"{where}: {name} takes no {key}" for key in given - set(inputs)]
            needed = {k for k, v in inputs.items() if v.get("required") and "default" not in v}
            wrong += [f"{where}: {name} needs {key}" for key in needed - given]
        for step, output in re.findall(
            r"steps\.([\w-]+)\.outputs\.([\w-]+)", yaml.safe_dump(whole)
        ):
            if step in names:
                uses += 1
                if output not in (actions[names[step]].get("outputs") or {}):
                    wrong.append(f"{where}: {names[step]} has no output {output}")
    assert uses > 100
    assert not wrong, "\n".join(wrong)
