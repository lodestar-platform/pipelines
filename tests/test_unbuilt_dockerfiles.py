"""scripts/unbuilt_dockerfiles.py: a Dockerfile that no image builds is named."""

import json
import os
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "unbuilt_dockerfiles.py"


def run(tmp_path, built, *tracked):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for name in tracked:
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text("FROM x\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    matrix = json.dumps({"include": [{"id": "a", "dockerfile": name} for name in built]})
    summary = tmp_path / "summary"
    env = {**os.environ, "MATRIX": matrix, "GITHUB_STEP_SUMMARY": str(summary)}
    done = subprocess.run(
        [sys.executable, str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True
    )
    return done, summary.read_text() if summary.exists() else ""


def test_an_unbuilt_dockerfile_is_named(tmp_path):
    names = ("Dockerfile.a", "tools/x.Dockerfile", "a\n::error::x.Dockerfile", "Dockerfile.md")
    done, summary = run(tmp_path, ["./Dockerfile.a"], *names)
    assert done.returncode == 0, done.stderr
    assert "tools/x.Dockerfile" in summary and "::warning" in done.stdout
    assert "Dockerfile.a`" not in summary and "Dockerfile.md" not in summary
    assert not any(line.startswith("::error") for line in done.stdout.splitlines())


def test_nothing_is_said_when_all_are_built(tmp_path):
    done, summary = run(tmp_path, ["Dockerfile.a"], "Dockerfile.a")
    assert done.returncode == 0 and done.stdout == "" and summary == ""
