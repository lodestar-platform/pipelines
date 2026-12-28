"""scripts/part_settings.py: the settings of the chart, image and shell workflows."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "part_settings.py"
NAMES = (
    "CHART_DIRECTORY",
    "POLICY_DIRECTORY",
    "BATS_DIRECTORIES",
    "BATS_TOOLS",
    "UNSIGNED_BASE_IMAGES",
    "HEALTHCHECK_EXEMPT_IDS",
)


def run(project, **settings):
    out = project.parent / "out"
    env = {k: v for k, v in os.environ.items() if k not in NAMES}
    env |= {**settings, "GITHUB_OUTPUT": str(out)}
    done = subprocess.run(
        [sys.executable, str(SCRIPT)], cwd=project, env=env, capture_output=True, text=True
    )
    return done, out.read_text() if out.exists() else ""


@pytest.fixture
def project(tmp_path):
    repo = tmp_path / "repo"
    (repo / "charts" / "app").mkdir(parents=True)
    (repo / "unsigned.tsv").write_text("x\n")
    (repo / "out-of-it").symlink_to(tmp_path)
    return repo


def test_the_settings_of_today(project):
    done, out = run(
        project,
        CHART_DIRECTORY="charts/app",
        POLICY_DIRECTORY="deploy/policies",
        BATS_DIRECTORIES="infra/security/local/tests tests/scripts",
        BATS_TOOLS="bats yq helm4",
        UNSIGNED_BASE_IMAGES="unsigned.tsv",
        HEALTHCHECK_EXEMPT_IDS="frontend-astro waf",
    )
    assert done.returncode == 0, done.stderr
    assert out.splitlines() == [
        "chart-directory=charts/app",
        'charts=[{"directory": "charts/app", "name": "Helm lint and template"}]',
        "policy-directory=deploy/policies",
        "bats-directories=infra/security/local/tests tests/scripts",
        "bats-tools=bats yq helm4",
        f"bats-tools-key={'-'.join(['bats', 'yq', 'helm4'])}",
        "unsigned-base-images=unsigned.tsv",
        "healthcheck-exempt-ids=frontend-astro waf",
    ]


def test_what_is_not_given_is_not_written(project):
    done, out = run(project)
    assert done.returncode == 0 and out.strip() == ""


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CHART_DIRECTORY", "charts/none"),
        ("CHART_DIRECTORY", ".."),
        ("CHART_DIRECTORY", "out-of-it"),
        ("POLICY_DIRECTORY", "../x"),
        ("POLICY_DIRECTORY", "out-of-it"),
        ("BATS_DIRECTORIES", "tests ../x"),
        ("BATS_DIRECTORIES", "-x"),
        ("BATS_DIRECTORIES", "a\nb=1"),
        ("BATS_TOOLS", "bats;id"),
        ("UNSIGNED_BASE_IMAGES", "none.tsv"),
        ("UNSIGNED_BASE_IMAGES", "/etc/passwd"),
        ("HEALTHCHECK_EXEMPT_IDS", "a b\nc=1"),
    ],
)
def test_a_wrong_setting_writes_nothing(project, name, value):
    done, out = run(project, **{name: value})
    assert done.returncode == 2 and out == "" and name.lower().replace("_", "-") in done.stderr
