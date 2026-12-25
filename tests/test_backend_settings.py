"""scripts/backend_settings.py: reusable-backend's settings, checked before any job uses them."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "backend_settings.py"
TOOLS = "helm4 helm-unittest yq jq node promtool crd-sources"
GOOD = {
    "PYTHON_VERSION": "3.13",
    "PYTHON_VERSIONS": '["3.12","3.13"]',
    "ADVISORY_PYTHON_VERSIONS": '["3.14"]',
    "UNIT_TOOLS": TOOLS,
    "COVERAGE_FLOOR": "85",
    "OPENAPI_FILE": "frontend-nextjs/lib/api/openapi.json",
    "OPENAPI_BASE_FILE": "openapi.json",
}


def run(tmp_path, **changed):
    out = tmp_path / "out"
    env = {**os.environ, **GOOD, **changed, "GITHUB_OUTPUT": str(out)}
    done = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True, text=True)
    return done, out.read_text() if out.exists() else ""


def test_today_s_values(tmp_path):
    done, out = run(tmp_path)
    assert done.returncode == 0, done.stderr
    assert out.splitlines() == [
        "python-version=3.13",
        'python-versions=["3.12", "3.13"]',
        'advisory-python-versions=["3.14"]',
        f"unit-tools={TOOLS}",
        "unit-tools-key=" + TOOLS.replace(" ", "-"),
        "coverage-floor=85",
        "openapi-file=frontend-nextjs/lib/api/openapi.json",
        "openapi-base-file=openapi.json",
    ]


def test_there_may_be_no_advisory_version(tmp_path):
    done, out = run(tmp_path, ADVISORY_PYTHON_VERSIONS="[]")
    assert done.returncode == 0 and "advisory-python-versions=[]\n" in out


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("PYTHON_VERSION", ""),
        ("PYTHON_VERSION", "3"),
        ("PYTHON_VERSION", "3.13\nx=1"),
        ("PYTHON_VERSION", "3.13\n"),
        ("PYTHON_VERSIONS", "[]"),
        ("PYTHON_VERSIONS", ""),
        ("PYTHON_VERSIONS", '"3.13"'),
        ("PYTHON_VERSIONS", "[3.13]"),
        ("PYTHON_VERSIONS", '["3.13", "3.13"]'),
        ("PYTHON_VERSIONS", '["pypy"]'),
        ("ADVISORY_PYTHON_VERSIONS", '["3.13"]'),
        ("ADVISORY_PYTHON_VERSIONS", "{}"),
        ("UNIT_TOOLS", ""),
        ("UNIT_TOOLS", "jq --dry-run"),
        ("UNIT_TOOLS", "jq; true"),
        ("UNIT_TOOLS", "jq\nyq"),
        ("COVERAGE_FLOOR", "0"),
        ("COVERAGE_FLOOR", "101"),
        ("COVERAGE_FLOOR", "-1"),
        ("COVERAGE_FLOOR", "85.5"),
        ("COVERAGE_FLOOR", "085"),
        ("COVERAGE_FLOOR", ""),
    ],
)
def test_a_wrong_setting_is_refused(tmp_path, name, value):
    done, out = run(tmp_path, **{name: value})
    assert done.returncode == 2 and out == ""
    assert name.lower().replace("_", "-") in done.stderr
    assert "::" not in done.stderr


@pytest.mark.parametrize("value", ["", "..", "../x", "/tmp/x", "a b", "-x", "x\ny=1"])
@pytest.mark.parametrize("name", ["OPENAPI_FILE", "OPENAPI_BASE_FILE"])
def test_an_openapi_file_is_a_path_inside_the_project(tmp_path, name, value):
    done, out = run(tmp_path, **{name: value})
    assert done.returncode == 2 and out == ""
