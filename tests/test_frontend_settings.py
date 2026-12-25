"""scripts/frontend_settings.py: the settings of the frontend and docs workflows."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "frontend_settings.py"


@pytest.fixture
def project(tmp_path):
    repo = tmp_path / "repo"
    for name in ("web/a", "site/a", "Dockerfile.web"):
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("x\n")
    return repo


def run(project, code=0, **env):
    out = project.parent / "out"
    out.write_text("")
    base = {"DIRECTORY": "web", "CHANGED": "true", "PYTHON_VERSION": "3.13"}
    done = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=project,
        env={"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), **base, **env},
        capture_output=True,
        text=True,
    )
    assert done.returncode == code, done.stdout + done.stderr
    found = dict(line.split("=", 1) for line in out.read_text().splitlines())
    if code:
        assert found == {}
        return done.stderr
    return found


def test_the_checked_values_are_written(project):
    found = run(project, ASTRO_DIRECTORY="site", DOCKERFILE="Dockerfile.web", PORT="3419")
    assert found == {
        "directory": "web",
        "present": "true",
        "python-version": "3.13",
        "astro-directory": "site",
        "astro-present": "true",
        "dockerfile": "Dockerfile.web",
        "port": "3419",
    }


def test_a_missing_folder_is_fine_only_when_its_jobs_do_not_run(project):
    assert run(project, DIRECTORY="gone", CHANGED="false")["present"] == "false"
    assert "directory" in run(project, 2, DIRECTORY="gone")
    assert run(project, ASTRO_DIRECTORY="gone")["astro-present"] == "false"


@pytest.mark.parametrize(
    "value", ["", ".", "..", "../repo/web", "/tmp", "web/", "-x", "a b", "a\nb"]
)
@pytest.mark.parametrize("name", ["DIRECTORY", "ASTRO_DIRECTORY", "DOCKERFILE"])
def test_a_path_outside_the_checkout_is_refused(project, name, value):
    if value == "" and name != "DIRECTORY":
        pytest.skip("an empty optional setting is left out")
    assert name.lower().replace("_", "-") in run(project, 2, CHANGED="false", **{name: value})


@pytest.mark.parametrize("name", ["DIRECTORY", "ASTRO_DIRECTORY", "DOCKERFILE"])
@pytest.mark.parametrize("target", ["inside", "outside", "nowhere"])
def test_a_link_is_refused(project, tmp_path, name, target):
    (tmp_path / "outside").mkdir()
    to = {"inside": project / "web", "outside": tmp_path / "outside", "nowhere": "none"}[target]
    (project / "link").symlink_to(to)
    assert "link" in run(project, 2, CHANGED="false", **{name: "link"})


def test_a_dockerfile_that_is_not_there_is_refused(project):
    assert "dockerfile" in run(project, 2, DOCKERFILE="Dockerfile.none")
    assert "dockerfile" in run(project, 2, DOCKERFILE="web")


@pytest.mark.parametrize("value", ["0", "65536", "80a", "-1", "3419 "])
def test_a_bad_port_is_refused(project, value):
    assert "port" in run(project, 2, PORT=value)


@pytest.mark.parametrize(("name", "value"), [("PYTHON_VERSION", "3"), ("CHANGED", "yes")])
def test_a_bad_value_is_refused(project, name, value):
    run(project, 2, **{name: value})
