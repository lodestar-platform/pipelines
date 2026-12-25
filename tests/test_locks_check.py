"""scripts/locks-check.sh: every hashed lock resolves; a stand-in uv, no network."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
STUB = """\
#!/bin/sh
echo "$@" >>"{log}"
for arg in "$@"; do
  case "$arg" in *broken*) exit 1 ;; esac
done
"""
RUNNER = "{}.{}".format(*sys.version_info[:2])


@pytest.fixture
def tree(tmp_path):
    for name in ("scripts/locks-check.sh", "tools/pins.tsv"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / name, tmp_path / name)
    uv = tmp_path / ".tools/bin/uv"
    uv.parent.mkdir(parents=True)
    uv.write_text(STUB.format(log=tmp_path / "log"))
    uv.chmod(0o755)
    # The script's `python3` is this one, so that the second version is known.
    (uv.parent / "python3").symlink_to(sys.executable)
    (tmp_path / "tools/requirements").mkdir()
    return tmp_path


def run(tree, *locks, code=0, args=()):
    for name in locks:
        (tree / f"tools/requirements/{name}.txt").write_text("x==1\n")
    done = subprocess.run(
        ["bash", str(tree / "scripts/locks-check.sh"), *args],
        cwd="/",
        capture_output=True,
        text=True,
    )
    assert done.returncode == code, done.stdout + done.stderr
    log = tree / "log"
    return done, log.read_text().splitlines() if log.exists() else []


def installs(calls):
    return [c for c in calls if c.startswith("pip install ")]


def versions_of(calls):
    return [c.split("--python ")[1].split()[0] for c in calls if c.startswith("venv ")]


def test_every_lock_is_found_and_resolved_without_installing(tree):
    _, calls = run(tree, "one", "two")
    found = installs(calls)
    assert [c.rsplit("/", 1)[1] for c in found] == ["one.txt", "two.txt"]
    for call in found:
        for flag in ("--dry-run", "--require-hashes", "--only-binary :all:"):
            assert flag in call
        assert "--no-deps" not in call
    assert versions_of(calls) == ["3.13", "3.13"]


def test_the_lock_of_the_runners_python_is_resolved_for_it_too(tree):
    (tree / "tools/pins.tsv").write_text("python\t3.99\n")
    _, calls = run(tree, "pyyaml")
    assert len(installs(calls)) == 2
    assert versions_of(calls) == ["3.99", RUNNER]


def test_a_lock_that_cannot_be_resolved_fails_after_the_others_were_tried(tree):
    done, calls = run(tree, "a-broken", "b", code=1)
    assert "a-broken.txt" in done.stderr
    assert len(installs(calls)) == 2


@pytest.mark.parametrize("text", ["", "# x==1\n", "-r other.txt\n", "x>=1\n"])
def test_a_lock_without_a_pinned_row_fails(tree, text):
    (tree / "tools/requirements/empty.txt").write_text(text)
    done, calls = run(tree, "one", code=1)
    assert "empty.txt" in done.stderr and "==" in done.stderr
    assert len(installs(calls)) == 1


def test_no_lock_at_all_is_a_failure(tree):
    done, calls = run(tree, code=1)
    assert "no lock" in done.stderr and calls == []


def test_no_pinned_python_is_a_failure(tree):
    (tree / "tools/pins.tsv").write_text("")
    done, _ = run(tree, "one", code=1)
    assert "python" in done.stderr


def test_an_argument_is_refused(tree):
    run(tree, "one", code=2, args=["x"])


def test_a_missing_uv_is_a_missing_tool(tree):
    (tree / ".tools/bin/uv").unlink()
    done = subprocess.run(
        ["/bin/bash", str(tree / "scripts/locks-check.sh")],
        env={"PATH": "/nowhere"},
        capture_output=True,
        text=True,
    )
    assert done.returncode == 127, done.stderr


@pytest.mark.parametrize("workflow", ["ci.yml", "pins.yml"])
def test_the_pins_job_resolves_the_locks(workflow):
    job = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text())["jobs"]["pins"]
    assert job["name"] == "Pins against the vendors"
    (step,) = [s for s in job["steps"] if "locks-check.sh" in s.get("run", "")]
    assert step["run"].split("\n")[:2] == ["scripts/tools.sh only uv", "scripts/locks-check.sh"]
    assert "if" not in step


def test_project_root_names_whose_locks_are_resolved(tree, tmp_path):
    project = tmp_path / "project"
    (project / "tools/requirements").mkdir(parents=True)
    (project / "tools/requirements/theirs.txt").write_text("x==1\n")
    (tree / "tools/requirements/ours.txt").write_text("x==1\n")
    env = {"PATH": "/usr/bin:/bin", "PROJECT_ROOT": str(project), "HOME": str(tmp_path)}
    argv = ["bash", str(tree / "scripts/locks-check.sh")]
    done = subprocess.run(argv, env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    calls = (tree / "log").read_text().splitlines()
    assert [c.rsplit("/", 1)[1] for c in installs(calls)] == ["theirs.txt"]
    # Without a python row of the project, ours; and no uv configuration of the project is read.
    assert versions_of(calls) == ["3.13"]
    assert all("--no-config" in call for call in calls)
    (project / "tools/pins.tsv").write_text("python\t3.98\n")
    (tree / "log").unlink()
    subprocess.run(argv, env=env, check=True, capture_output=True)
    assert versions_of((tree / "log").read_text().splitlines()) == ["3.98"]


@pytest.mark.parametrize("value", ["/tmp/x/python3", "./python3", "3", "pypy@3.13", "3.13;id"])
def test_a_python_row_that_is_no_version_never_reaches_uv(tree, value):
    project = tree / "project"
    (project / "tools/requirements").mkdir(parents=True)
    (project / "tools/requirements/theirs.txt").write_text("x==1\n")
    (project / "tools/pins.tsv").write_text(f"python\t{value}\n")
    env = {"PATH": "/usr/bin:/bin", "PROJECT_ROOT": str(project), "HOME": str(tree)}
    argv = ["bash", str(tree / "scripts/locks-check.sh")]
    done = subprocess.run(argv, env=env, capture_output=True, text=True)
    assert done.returncode == 1 and "python" in done.stderr, done.stdout
    assert not (tree / "log").exists()


def test_uv_does_not_run_in_the_project(tree):
    uv = tree / ".tools/bin/uv"
    uv.write_text(f'#!/bin/sh\npwd >>"{tree}/cwd"\n')
    (tree / "tools/requirements/one.txt").write_text("x==1\n")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tree)}
    argv = ["bash", str(tree / "scripts/locks-check.sh")]
    subprocess.run(argv, env=env, check=True, capture_output=True, cwd=tree / "tools")
    assert all(
        line.startswith("/") and line != str(tree / "tools")
        for line in (tree / "cwd").read_text().splitlines()
    )


def test_no_uv_or_pip_variable_of_the_caller_reaches_uv(tree):
    uv = tree / ".tools/bin/uv"
    uv.write_text(f'#!/bin/sh\nenv >>"{tree}/env"\n')
    (tree / "tools/requirements/one.txt").write_text("x==1\n")
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tree),
        "UV_INDEX_URL": "planted",
        "PIP_X": "planted",
    }
    argv = ["bash", str(tree / "scripts/locks-check.sh")]
    subprocess.run(argv, env=env, check=True, capture_output=True)
    assert "planted" not in (tree / "env").read_text()
